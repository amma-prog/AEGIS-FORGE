"""Intelligent forensic timeline reconstruction & anomaly detector (Module D)."""
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from sqlalchemy.orm import Session

from app.models import ForensicArtifact, Investigation, TimelineEvent
from app.services.audit import record_audit


ARTIFACT_TO_EVENT_TYPE = {
    "browser_download": "browser",
    "browser_history": "browser",
    "prefetch": "execution",
    "lnk_file": "execution",
    "executable": "filesystem",
    "filesystem_macb": "filesystem",
    "scheduled_task": "persistence",
    "startup_entry": "persistence",
    "persistence": "persistence",
    "registry": "persistence",
    "network_log": "network",
    "user_account": "authentication",
    "event_log": "execution",
}


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _parse_iso(ts: Any) -> datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def reconstruct_timeline(db: Session, investigation: Investigation, actor: str = "DFIR Analyst") -> Dict[str, Any]:
    """
    Rebuild normalized UTC timeline events from all ForensicArtifacts of an investigation,
    preserving original timestamps and flagging temporal inconsistencies.
    """
    artifacts: List[ForensicArtifact] = (
        db.query(ForensicArtifact)
        .filter(ForensicArtifact.investigation_id == investigation.id)
        .all()
    )

    # Clear non-locked auto-reconstructed events and rebuild cleanly
    db.query(TimelineEvent).filter(TimelineEvent.investigation_id == investigation.id).delete()
    db.flush()

    now_utc = datetime.now(timezone.utc)
    download_items: List[Tuple[datetime, ForensicArtifact]] = []
    exec_items: List[Tuple[datetime, ForensicArtifact]] = []
    network_items: List[Tuple[datetime, ForensicArtifact]] = []
    inconsistencies: List[str] = []
    created_events: List[TimelineEvent] = []

    for art in artifacts:
        vals = art.extracted_values or {}
        ts = _ensure_utc(art.timestamp_utc)
        if art.artifact_type == "browser_download" and ts:
            download_items.append((ts, art))
        if art.artifact_type in ("prefetch", "lnk_file") and ts:
            exec_items.append((ts, art))
        if art.artifact_type == "network_log" and ts:
            network_items.append((ts, art))

        if ts is None:
            continue

        inconsistency_flag = False
        inconsistency_detail = ""
        ev_type = ARTIFACT_TO_EVENT_TYPE.get(art.artifact_type, "filesystem")
        severity = "high" if art.suspicious_flag else "info"

        # Check $SI Created vs $FN Created timestomping
        si_dt = _parse_iso(vals.get("si_created"))
        fn_dt = _parse_iso(vals.get("fn_created"))
        si_mtime = _parse_iso(vals.get("si_mtime"))
        if si_dt and fn_dt and (fn_dt - si_dt).total_seconds() > 86400:
            inconsistency_flag = True
            inconsistency_detail = (
                f"Timestomping indicator: $STANDARD_INFORMATION ({si_dt.isoformat()}) predates "
                f"$FILE_NAME ({fn_dt.isoformat()}) by {int((fn_dt - si_dt).days)} days."
            )
            ev_type = "anomaly"
            severity = "critical"
            inconsistencies.append(inconsistency_detail)
        elif si_mtime and fn_dt and (fn_dt - si_mtime).total_seconds() > 86400:
            inconsistency_flag = True
            inconsistency_detail = (
                f"Timestomping / backdated mtime indicator: $SI Modified ({si_mtime.isoformat()}) predates "
                f"$FILE_NAME Created ({fn_dt.isoformat()}) by {int((fn_dt - si_mtime).days)} days."
            )
            ev_type = "anomaly"
            severity = "high"
            inconsistencies.append(inconsistency_detail)

        # Check future timestamp anomaly
        if ts > now_utc:
            inconsistency_flag = True
            inconsistency_detail = f"Timestamp {ts.isoformat()} lies in the future relative to current UTC clock."
            ev_type = "anomaly"
            severity = "high"
            inconsistencies.append(inconsistency_detail)

        # Check log rollover gap
        if vals.get("status") == "log_rollover_gap":
            inconsistency_flag = True
            inconsistency_detail = vals.get("note", "Event log rollover created visibility gap.")
            ev_type = "anomaly"
            severity = "medium"
            inconsistencies.append(inconsistency_detail)

        user_acct = str(vals.get("user") or vals.get("username") or vals.get("author") or "SYSTEM")
        fname = art.original_path.replace("\\", "/").split("/")[-1]
        title = f"[{art.artifact_type.upper()}] {fname}"
        if inconsistency_flag:
            title = f"ANOMALY: {title}"

        ev = TimelineEvent(
            investigation_id=investigation.id,
            artifact_id=art.id,
            evidence_id=art.evidence_id,
            timestamp_utc=ts,
            original_timestamp_raw=art.original_timestamp_raw or ts.isoformat(),
            original_timezone=art.timezone_source or "UTC",
            event_type=ev_type,
            user_account=user_acct,
            severity=severity,
            title=title[:240],
            description=art.suspicious_reason or art.limitations or "Normalized artifact event.",
            source_path=art.original_path,
            inconsistency_flag=inconsistency_flag,
            inconsistency_detail=inconsistency_detail,
            is_demo=art.is_demo,
        )
        db.add(ev)
        created_events.append(ev)

    # Cross-artifact temporal contradiction: execution before any download (if both present and same filename)
    if download_items and exec_items:
        earliest_dl_ts, earliest_dl_art = min(download_items, key=lambda x: x[0])
        earliest_ex_ts, earliest_ex_art = min(exec_items, key=lambda x: x[0])
        if earliest_ex_ts < earliest_dl_ts and (earliest_dl_ts - earliest_ex_ts).total_seconds() > 5:
            msg = (
                f"Execution timestamp ({earliest_ex_ts.isoformat()}) precedes earliest browser download "
                f"({earliest_dl_ts.isoformat()}); possible clock skew, pre-existing binary, or timestomping."
            )
            inconsistencies.append(msg)
            anomaly_ev = TimelineEvent(
                investigation_id=investigation.id,
                artifact_id=earliest_ex_art.id,
                evidence_id=earliest_ex_art.evidence_id,
                timestamp_utc=earliest_ex_ts,
                original_timestamp_raw=earliest_ex_ts.isoformat(),
                original_timezone="UTC",
                event_type="anomaly",
                user_account="SYSTEM",
                severity="high",
                title="TEMPORAL SEQUENCE CONTRADICTION: Execution precedes download",
                description=msg,
                source_path=earliest_ex_art.original_path,
                inconsistency_flag=True,
                inconsistency_detail=msg,
                is_demo=investigation.is_demo,
            )
            db.add(anomaly_ev)
            created_events.append(anomaly_ev)

    # Cross-artifact temporal contradiction: suspicious network flow precedes earliest download
    if download_items and network_items:
        earliest_dl_ts, earliest_dl_art = min(download_items, key=lambda x: x[0])
        earliest_net_ts, earliest_net_art = min(network_items, key=lambda x: x[0])
        if earliest_net_ts < earliest_dl_ts and (earliest_dl_ts - earliest_net_ts).total_seconds() > 60:
            msg = (
                f"Network telemetry ({earliest_net_ts.isoformat()}) precedes earliest recorded download "
                f"({earliest_dl_ts.isoformat()}); possible timezone offset, clock skew, or pre-existing implant."
            )
            inconsistencies.append(msg)
            anomaly_ev = TimelineEvent(
                investigation_id=investigation.id,
                artifact_id=earliest_net_art.id,
                evidence_id=earliest_net_art.evidence_id,
                timestamp_utc=earliest_net_ts,
                original_timestamp_raw=earliest_net_ts.isoformat(),
                original_timezone="UTC",
                event_type="anomaly",
                user_account="SYSTEM",
                severity="high",
                title="TEMPORAL SEQUENCE CONTRADICTION: Network flow precedes download",
                description=msg,
                source_path=earliest_net_art.original_path,
                inconsistency_flag=True,
                inconsistency_detail=msg,
                is_demo=investigation.is_demo,
            )
            db.add(anomaly_ev)
            created_events.append(anomaly_ev)

    record_audit(
        db,
        action="timeline_reconstructed",
        actor=actor,
        investigation_id=investigation.id,
        target_type="investigation",
        target_id=investigation.id,
        details={"events_count": len(created_events), "inconsistencies_detected": len(inconsistencies)},
    )
    db.commit()

    return {
        "investigation_id": investigation.id,
        "events_count": len(created_events),
        "inconsistencies_detected": len(inconsistencies),
        "inconsistencies": inconsistencies,
    }
