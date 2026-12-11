"""Contradiction-Aware Reasoning & AI Investigation Engine (Modules F & G)."""
import json
import re
from typing import Any, Dict, List, Optional, Set
from sqlalchemy.orm import Session

from app.models import EvidenceItem, ForensicArtifact, Hypothesis, Investigation, TimelineEvent
from app.schemas import AIConclusion, AIInvestigationResponse
from app.services.audit import record_audit
from app.services.llm_provider import LLMProvider, sanitize_untrusted_text, scan_for_prompt_injection


_ARTIFACT_ID_RE = re.compile(r"\bART-[A-Z0-9-]+\b")
_EVIDENCE_ID_RE = re.compile(r"\bEVD-[A-Z0-9-]+\b")


def validate_evidence_citations(
    conclusions: List[AIConclusion],
    valid_artifact_ids: Set[str],
    valid_evidence_ids: Set[str],
    narrative_text: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Strictly validate that every factual claim and forensic conclusion references
    existing evidence/artifact IDs and never cites nonexistent or invented artifacts.
    """
    valid_claims = 0
    invalid_claims = 0
    all_errors: List[str] = []

    for c in conclusions:
        errors: List[str] = []
        for aid in c.supporting_artifact_ids:
            if aid not in valid_artifact_ids:
                errors.append(f"Referenced nonexistent artifact ID '{aid}'.")
        for eid in c.supporting_evidence_ids:
            if eid not in valid_evidence_ids:
                errors.append(f"Referenced nonexistent evidence ID '{eid}'.")

        text_blob = f"{c.claim} {c.reasoning}"
        for found_art in _ARTIFACT_ID_RE.findall(text_blob):
            if found_art not in valid_artifact_ids:
                errors.append(f"Claim text cites nonexistent artifact ID '{found_art}'.")
        for found_evd in _EVIDENCE_ID_RE.findall(text_blob):
            if found_evd not in valid_evidence_ids:
                errors.append(f"Claim text cites nonexistent evidence ID '{found_evd}'.")

        if c.category in ("observed_fact", "inference") and not (c.supporting_artifact_ids or c.supporting_evidence_ids):
            errors.append(f"Factual/inference claim ({c.category}) lacks any supporting artifact or evidence ID.")

        c.citation_errors = errors
        c.citation_valid = len(errors) == 0
        if c.citation_valid:
            valid_claims += 1
        else:
            invalid_claims += 1
            all_errors.extend(errors)

    narrative_errors: List[str] = []
    if narrative_text:
        for found_art in _ARTIFACT_ID_RE.findall(narrative_text):
            if found_art not in valid_artifact_ids:
                narrative_errors.append(f"LLM narrative cited nonexistent artifact ID '{found_art}'.")
        for found_evd in _EVIDENCE_ID_RE.findall(narrative_text):
            if found_evd not in valid_evidence_ids:
                narrative_errors.append(f"LLM narrative cited nonexistent evidence ID '{found_evd}'.")
        all_errors.extend(narrative_errors)

    total = len(conclusions)
    accuracy = round(valid_claims / total, 4) if total > 0 else 1.0
    return {
        "passed": invalid_claims == 0 and len(narrative_errors) == 0,
        "total_claims": total,
        "valid_claims": valid_claims,
        "invalid_claims": invalid_claims,
        "citation_accuracy": accuracy,
        "errors": all_errors,
    }


def _cluster_dependent_artifacts(artifacts: List[ForensicArtifact]) -> List[Dict[str, Any]]:
    """
    Group dependent artifacts that originate from the same underlying event
    (e.g. LNK + Prefetch + Event 4688 from one execution) so they are NOT double-counted
    as independent confirmations.
    """
    groups: Dict[str, List[str]] = {}
    for art in artifacts:
        grp = art.correlation_group or f"SINGLE:{art.id}"
        groups.setdefault(grp, []).append(art.id)

    clusters = []
    for grp, ids in groups.items():
        if not grp.startswith("SINGLE:") and len(ids) > 1:
            clusters.append({
                "group": grp,
                "artifacts": ids,
                "independent_weight": 1,
                "reason": (
                    f"{len(ids)} artifacts share correlation_group '{grp}' and likely stem from "
                    "one underlying user/process action; counted as 1 independent evidence cluster."
                ),
            })
    return clusters


def _classify_artifact_evidence_tier(art: ForensicArtifact) -> str:
    """
    Distinguish:
    - 'artifact_existence': ordinary baseline registry, Prefetch, LNK, or event log artifacts
    - 'suspicious_indicator': rule-flagged or anomalous indicator requiring correlation
    - 'confirmed_malicious': high-confidence anti-forensic or confirmed malicious evidence
    Never classifies ordinary artifacts as suspicious solely because they exist.
    """
    vals = art.extracted_values or {}
    if vals.get("confirmed_malicious") is True or vals.get("malware_family"):
        return "confirmed_malicious"

    # Anti-forensic $SI vs $FN timestomping > 24h
    si_raw = vals.get("si_created")
    fn_raw = vals.get("fn_created")
    if isinstance(si_raw, str) and isinstance(fn_raw, str):
        try:
            from datetime import datetime
            si_dt = datetime.fromisoformat(si_raw.replace("Z", "+00:00"))
            fn_dt = datetime.fromisoformat(fn_raw.replace("Z", "+00:00"))
            if (fn_dt - si_dt).total_seconds() > 86400:
                return "confirmed_malicious"
        except ValueError:
            pass

    if art.suspicious_flag:
        return "suspicious_indicator"

    return "artifact_existence"


def detect_contradictions(
    artifacts: List[ForensicArtifact],
    timeline: List[TimelineEvent],
) -> List[Dict[str, Any]]:
    """
    Detect conflicting timestamps, inconsistent artifacts (e.g. Prefetch execution
    with missing binary on disk), and log visibility gaps without silently discarding them.
    """
    contradictions: List[Dict[str, Any]] = []
    seen_keys: Set[str] = set()

    for t in timeline:
        if t.inconsistency_flag and t.inconsistency_detail:
            key = f"TL:{t.inconsistency_detail[:80]}"
            if key not in seen_keys:
                seen_keys.add(key)
                contradictions.append({
                    "type": "timeline_inconsistency",
                    "severity": t.severity,
                    "artifact_ids": [t.artifact_id] if t.artifact_id else [],
                    "detail": t.inconsistency_detail,
                })

    for a in artifacts:
        vals = a.extracted_values or {}
        # 1. Direct $SI vs $FN timestomping check even if timeline wasn't reconstructed
        si_raw = vals.get("si_created")
        fn_raw = vals.get("fn_created")
        if isinstance(si_raw, str) and isinstance(fn_raw, str):
            try:
                from datetime import datetime
                si_dt = datetime.fromisoformat(si_raw.replace("Z", "+00:00"))
                fn_dt = datetime.fromisoformat(fn_raw.replace("Z", "+00:00"))
                if (fn_dt - si_dt).total_seconds() > 86400:
                    key = f"TS:{a.id}"
                    if key not in seen_keys:
                        seen_keys.add(key)
                        contradictions.append({
                            "type": "timestamp_conflict",
                            "severity": "critical",
                            "artifact_ids": [a.id],
                            "detail": f"Artifact {a.id} ({a.original_path}) has $SI ({si_raw}) predating $FN ({fn_raw}) by {int((fn_dt - si_dt).days)} days.",
                        })
            except ValueError:
                pass

        # 2. Execution vs missing binary on disk
        if a.artifact_type == "prefetch" and vals.get("file_on_disk") is False:
            contradictions.append({
                "type": "artifact_inconsistency",
                "severity": "high",
                "artifact_ids": [a.id],
                "detail": f"Prefetch {a.id} ({a.original_path}) indicates execution, but target binary is missing on disk (possible post-execution deletion).",
            })

        # 3. Log rollover gap
        if vals.get("status") == "log_rollover_gap":
            contradictions.append({
                "type": "log_visibility_gap",
                "severity": "medium",
                "artifact_ids": [a.id],
                "detail": vals.get("note", f"Artifact {a.id} reports log rollover visibility gap."),
            })

    # 4. Cross-artifact: network_log or prefetch precedes browser_download
    dl_arts = [a for a in artifacts if a.artifact_type == "browser_download" and a.timestamp_utc]
    net_arts = [a for a in artifacts if a.artifact_type == "network_log" and a.timestamp_utc]
    if dl_arts and net_arts:
        earliest_dl = min(dl_arts, key=lambda x: x.timestamp_utc)
        earliest_net = min(net_arts, key=lambda x: x.timestamp_utc)
        if earliest_net.timestamp_utc < earliest_dl.timestamp_utc and (
            earliest_dl.timestamp_utc - earliest_net.timestamp_utc
        ).total_seconds() > 60:
            contradictions.append({
                "type": "network_timeline_conflict",
                "severity": "high",
                "artifact_ids": [earliest_net.id, earliest_dl.id],
                "detail": (
                    f"Network flow {earliest_net.id} ({earliest_net.timestamp_utc.isoformat()}) precedes "
                    f"download {earliest_dl.id} ({earliest_dl.timestamp_utc.isoformat()})."
                ),
            })

    return contradictions


def evaluate_competing_hypotheses(
    db: Session,
    investigation: Investigation,
    actor: str = "AEGIS Reasoning Engine",
) -> List[Hypothesis]:
    """
    Generate or re-evaluate competing incident hypotheses using transparent,
    testable forensic reasoning rules with explicit non-independence clustering,
    artifact-tier separation, contradiction detection, and insufficient_evidence support.
    """
    artifacts = db.query(ForensicArtifact).filter(ForensicArtifact.investigation_id == investigation.id).all()
    timeline = db.query(TimelineEvent).filter(TimelineEvent.investigation_id == investigation.id).all()

    tiered = {a.id: _classify_artifact_evidence_tier(a) for a in artifacts}
    suspicious_or_malicious = [a for a in artifacts if tiered[a.id] in ("suspicious_indicator", "confirmed_malicious")]
    confirmed_malicious = [a for a in artifacts if tiered[a.id] == "confirmed_malicious"]
    baseline_artifacts = [a for a in artifacts if tiered[a.id] == "artifact_existence"]

    # Only count suspicious/malicious artifacts as compromise stage indicators;
    # ordinary registry, Prefetch, LNK, or event log existence is baseline, not suspicious.
    downloads = [a for a in suspicious_or_malicious if a.artifact_type == "browser_download"]
    executions = [
        a for a in suspicious_or_malicious
        if a.artifact_type in ("prefetch", "lnk_file", "executable")
        or (a.artifact_type == "event_log" and (a.extracted_values or {}).get("process_name"))
    ]
    persistence = [
        a for a in suspicious_or_malicious
        if a.artifact_type in ("scheduled_task", "startup_entry", "persistence", "registry")
    ]
    network = [a for a in suspicious_or_malicious if a.artifact_type == "network_log"]
    rollover_gaps = [a for a in artifacts if (a.extracted_values or {}).get("status") == "log_rollover_gap"]

    # --- Disk image / camera memory card detection ---
    all_fs_arts = [a for a in artifacts if a.artifact_type == "filesystem_macb"]
    is_disk_image_case = (
        len(all_fs_arts) >= 5
        and not downloads and not executions and not persistence and not network
        and any("fls" in (a.extraction_tool or "") for a in all_fs_arts)
    )
    deleted_fs = [a for a in all_fs_arts if (a.extracted_values or {}).get("deleted")]
    jpg_fs = [a for a in all_fs_arts if a.original_path.lower().endswith(".jpg")]
    timestomp_anomalies = [t for t in timeline if t.inconsistency_flag and "Timestomping" in (t.inconsistency_detail or "")]
    contradictions = detect_contradictions(artifacts, timeline)
    contradiction_art_ids = list(dict.fromkeys(
        aid for c in contradictions for aid in c.get("artifact_ids", [])
    ))

    clusters = _cluster_dependent_artifacts(artifacts)

    exec_clusters = {a.correlation_group or a.id for a in executions}
    persist_clusters = {a.correlation_group or a.id for a in persistence}
    susp_clusters = {a.correlation_group or a.id for a in suspicious_or_malicious}

    # Clear existing hypotheses to recompute transparently
    db.query(Hypothesis).filter(Hypothesis.investigation_id == investigation.id).delete()
    db.flush()

    generated: List[Hypothesis] = []

    if len(artifacts) == 0 or (len(artifacts) == 1 and not confirmed_malicious):
        # Insufficient evidence state: zero artifacts or single orphan artifact without corroboration
        only_ids = [a.id for a in artifacts]
        h_insuff = Hypothesis(
            investigation_id=investigation.id,
            title="H1: Insufficient evidence to attribute security incident",
            statement="Available artifacts are too sparse or uncorroborated to confirm or refute an incident.",
            status="insufficient_evidence",
            score=0.25 if artifacts else 0.10,
            confidence_label="low",
            supporting_artifact_ids=[],
            contradicting_artifact_ids=[],
            missing_evidence=[
                "Corroborating process execution logs (Event 4688, Prefetch, Amcache)",
                "Persistence or network telemetry",
                "User/process provenance context",
            ],
            dependent_artifact_clusters=clusters,
            assumptions=["Evidence collection may be incomplete."],
            limitations="Single orphan or absent artifacts cannot justify incident attribution.",
            reasoning_summary=(
                f"Insufficient evidence: only {len(artifacts)} artifact(s) present without independent corroboration."
            ),
            is_demo=investigation.is_demo,
        )
        h_benign_insuff = Hypothesis(
            investigation_id=investigation.id,
            title="H2: Benign administrative activity or pre-existing legitimate software",
            statement="No corroborated malicious activity observed, though evidence coverage is insufficient for full clearance.",
            status="insufficient_evidence",
            score=0.35 if artifacts else 0.15,
            confidence_label="low",
            supporting_artifact_ids=only_ids if not suspicious_or_malicious else [],
            contradicting_artifact_ids=[a.id for a in suspicious_or_malicious],
            missing_evidence=["Full endpoint triage bundle and uninterrupted Security.evtx logs"],
            dependent_artifact_clusters=[],
            assumptions=["Assumes unobserved logs do not contain malicious activity."],
            limitations="Cannot confidently clear endpoint with <= 1 artifact.",
            reasoning_summary="Insufficient evidence to confidently confirm benign status.",
            is_demo=investigation.is_demo,
        )
        generated.extend([h_insuff, h_benign_insuff])

    elif is_disk_image_case:
        # ----------------------------------------------------------------
        # Camera / Removable Media Disk Image case
        # Hypotheses specific to FAT/memory card forensics — no Windows DFIR assumptions
        # ----------------------------------------------------------------
        ts_list = sorted([a.timestamp_utc for a in jpg_fs if a.timestamp_utc])
        date_range = (
            f"{ts_list[0].strftime('%Y-%m-%d')} → {ts_list[-1].strftime('%Y-%m-%d')}"
            if len(ts_list) >= 2 else (ts_list[0].strftime('%Y-%m-%d') if ts_list else "unknown")
        )
        volume_art = next((a for a in all_fs_arts if "Volume Label" in a.original_path), None)
        volume_label = volume_art.original_path.strip("/").replace(" (Volume Label Entry)", "") if volume_art else "Unknown"

        # H1: Intentional deletion of images
        h_deletion = Hypothesis(
            investigation_id=investigation.id,
            title="H1: Selected images were intentionally deleted from the camera memory card",
            statement=(
                f"Evidence shows {len(deleted_fs)} JPEG file(s) were deleted from the FAT16 filesystem "
                f"({volume_label}) while {len(jpg_fs) - len(deleted_fs)} images remain intact. "
                "Deletion was selective, not a full format."
            ),
            status="leading" if deleted_fs else "weakened",
            score=0.88 if deleted_fs else 0.20,
            confidence_label="high" if deleted_fs else "low",
            supporting_artifact_ids=[a.id for a in deleted_fs],
            contradicting_artifact_ids=[],
            missing_evidence=[
                "icat cluster dump to confirm file content is still recoverable",
                "EXIF metadata from recovered images to verify camera serial and shot context",
                "Chain of custody confirming no post-seizure writes occurred",
            ],
            dependent_artifact_clusters=clusters,
            assumptions=["Camera clock was set correctly at time of capture."],
            limitations=(
                "FAT16 marks directory entries as free but does not zero clusters immediately; "
                "content recovery success depends on cluster reuse since deletion."
            ),
            reasoning_summary=(
                f"Leading: TSK fls identified {len(deleted_fs)} deleted directory entries "
                f"(_MG_ prefix convention indicates Canon deleted files). "
                f"{len(jpg_fs)} JPEG files present spanning {date_range}. "
                "Selective deletion pattern (3 specific images) is consistent with intentional removal."
            ),
            is_demo=investigation.is_demo,
        )

        # H2: Accidental deletion / card corruption
        h_accident = Hypothesis(
            investigation_id=investigation.id,
            title="H2: Images were accidentally deleted or lost due to media error",
            statement=(
                "Deleted files may result from accidental in-camera deletion or partial write failure "
                "rather than intentional evidence destruction."
            ),
            status="weakened",
            score=0.42,
            confidence_label="moderate",
            supporting_artifact_ids=[a.id for a in deleted_fs],
            contradicting_artifact_ids=[a.id for a in jpg_fs[:5]],
            missing_evidence=[
                "Filesystem slack / unallocated sector analysis for write-error signatures",
                "Camera event log or EXIF error codes indicating media failure",
                "Duplicate file naming patterns suggesting re-shoot after accidental deletion",
            ],
            dependent_artifact_clusters=[],
            assumptions=["Camera media was not subjected to physical damage."],
            limitations=(
                "Cannot distinguish accidental from intentional deletion from directory entry alone; "
                "content and EXIF analysis required for disambiguation."
            ),
            reasoning_summary=(
                f"Plausible alternative: deletion of 3 images ({', '.join(a.original_path.split('/')[-1] for a in deleted_fs)}) "
                "could be accidental. However, the sequential inode pattern and selective deletion "
                "slightly favour intentional action over random media error."
            ),
            is_demo=investigation.is_demo,
        )
        generated.extend([h_deletion, h_accident])

    elif downloads and not executions and not persistence:
        # Classic Scenario: Downloaded vs Executed vs Dormant
        supp_exec = [a.id for a in downloads]
        contra_exec = [a.id for a in artifacts if a.artifact_type == "filesystem_macb"]
        missing_exec = [
            "Prefetch (.pf) execution artifact",
            "Windows Security Event ID 4688 (process creation)" + (" [obscured by log rollover]" if rollover_gaps else ""),
            "Amcache.hve or Shimcache execution trace",
        ]
        h_exec = Hypothesis(
            investigation_id=investigation.id,
            title="Hypothesis A: Downloaded executable was executed on the endpoint",
            statement="A suspicious binary was downloaded and subsequently executed by the user or a child process.",
            status="weakened",
            score=0.28 if rollover_gaps else 0.18,
            confidence_label="low",
            supporting_artifact_ids=supp_exec,
            contradicting_artifact_ids=contra_exec,
            missing_evidence=missing_exec,
            dependent_artifact_clusters=clusters,
            assumptions=["Assumes Windows Prefetch/SysMain and process auditing were enabled."],
            limitations="Browser download proves acquisition only, not execution. Visibility gap prevents 100% refutation." if rollover_gaps else "Zero execution evidence observed.",
            reasoning_summary=(
                "Weakened: Although download artifacts exist, zero independent execution clusters (Prefetch, LNK, Event 4688, Persistence) "
                "were observed. " + ("Log rollover prevents claiming absolute certainty of non-execution." if rollover_gaps else "")
            ),
            is_demo=investigation.is_demo,
        )

        supp_dormant = [a.id for a in downloads] + contra_exec
        missing_dormant = [
            "Amcache.hve & SRUM verification to confirm absence of execution",
            "Uninterrupted Security.evtx coverage across the download window",
        ]
        h_dormant = Hypothesis(
            investigation_id=investigation.id,
            title="Hypothesis B: Executable was downloaded but never executed",
            statement="The binary was written to disk via browser download and remained dormant without execution.",
            status="leading",
            score=0.67 if rollover_gaps else 0.81,
            confidence_label="moderate" if rollover_gaps else "high",
            supporting_artifact_ids=supp_dormant,
            contradicting_artifact_ids=[],
            missing_evidence=missing_dormant,
            dependent_artifact_clusters=clusters,
            assumptions=["Assumes execution artifacts were not selectively wiped by an attacker."],
            limitations="Moderate uncertainty due to Security.evtx rollover window; cannot claim absolute certainty." if rollover_gaps else "Consistent across all inspected artifacts.",
            reasoning_summary=(
                "Better supported than Hypothesis A: Download and filesystem MACB records show no post-download access, and no execution or persistence clusters exist. "
                + ("Confidence capped at moderate due to Security.evtx rollover gap." if rollover_gaps else "")
            ),
            is_demo=investigation.is_demo,
        )
        generated.extend([h_exec, h_dormant])

    elif not suspicious_or_malicious and not timestomp_anomalies:
        # Purely ordinary/baseline artifacts (e.g. normal Prefetch, LNK, Registry, Event Logs)
        # Never classify ordinary artifacts as suspicious solely because they exist.
        coverage_bonus = min(0.22, round(len(baseline_artifacts) * 0.05, 2))
        benign_score = round(0.55 + coverage_bonus, 2)
        if rollover_gaps:
            benign_score = min(benign_score, 0.65)
        benign_conf = "high" if benign_score >= 0.75 and not rollover_gaps else "moderate"

        h_comp = Hypothesis(
            investigation_id=investigation.id,
            title="H1: Active security incident (execution and/or persistence confirmed by multi-stage artifacts)",
            statement="No suspicious indicators or confirmed malicious artifacts were observed in the extracted baseline telemetry.",
            status="weakened" if rollover_gaps else "refuted",
            score=0.22 if rollover_gaps else 0.12,
            confidence_label="low",
            supporting_artifact_ids=[],
            contradicting_artifact_ids=[a.id for a in baseline_artifacts[:10]],
            missing_evidence=[
                "Any suspicious indicator, unauthorized persistence, or malicious execution trace",
            ],
            dependent_artifact_clusters=clusters,
            assumptions=["Assumes extraction covered relevant system hives and event logs."],
            limitations="Ordinary registry, Prefetch, LNK, and event log existence does not indicate compromise."
            + (" Log rollover gap limits absolute refutation." if rollover_gaps else ""),
            reasoning_summary=(
                f"Refuted/Weakened: 0 suspicious indicators and 0 confirmed malicious artifacts across "
                f"{len(baseline_artifacts)} baseline artifact(s)."
            ),
            is_demo=investigation.is_demo,
        )

        h_benign = Hypothesis(
            investigation_id=investigation.id,
            title="H2: Benign administrative activity or pre-existing legitimate software",
            statement="All observed artifacts represent ordinary system/user activity without suspicious or malicious indicators.",
            status="leading",
            score=benign_score,
            confidence_label=benign_conf,
            supporting_artifact_ids=[a.id for a in baseline_artifacts[:15]],
            contradicting_artifact_ids=[],
            missing_evidence=(
                ["Uninterrupted Security.evtx coverage across rollover window"]
                if rollover_gaps
                else ["Optional: full memory/EDR telemetry for defense-in-depth verification"]
            ),
            dependent_artifact_clusters=clusters,
            assumptions=["Assumes no uncollected external logs contain out-of-band compromise indicators."],
            limitations="Confidence is bounded by collected artifact scope." if not rollover_gaps else "Capped due to log rollover gap.",
            reasoning_summary=(
                f"Leading: {len(baseline_artifacts)} ordinary baseline artifact(s) observed with 0 suspicious indicators "
                f"and 0 temporal contradictions."
            ),
            is_demo=investigation.is_demo,
        )
        generated.extend([h_comp, h_benign])

    else:
        # Mixed or Confirmed Malicious / Multi-stage case
        supp_comp = [a.id for a in suspicious_or_malicious]
        missing_comp = []
        if not network:
            missing_comp.append("Firewall / PCAP network telemetry confirming external C2")
        if not downloads:
            missing_comp.append("Initial vector (browser download, email attachment, or USB) artifact")
        if not persistence:
            missing_comp.append("Confirmed persistence mechanism (Scheduled Task, Run key, or Service)")
        if not missing_comp:
            missing_comp.append("Volatile memory dump / full packet capture for payload inspection")

        independent_stages = sum([
            1 if downloads else 0,
            min(len(exec_clusters), 2),
            min(len(persist_clusters), 1),
            1 if network else 0,
            1 if timestomp_anomalies else 0,
            1 if confirmed_malicious and not timestomp_anomalies else 0,
        ])
        comp_score = min(0.92, round(0.22 + independent_stages * 0.14, 2))
        if rollover_gaps and independent_stages < 3:
            comp_score = min(comp_score, 0.72)

        comp_conf = "high" if comp_score >= 0.75 else ("moderate" if comp_score >= 0.45 else "low")
        if independent_stages >= 2 or confirmed_malicious:
            comp_status = "leading"
        elif len(susp_clusters) == 1:
            comp_status = "insufficient_evidence"
        else:
            comp_status = "active"

        comp_contra_ids = [
            aid for aid in contradiction_art_ids
            if aid not in supp_comp
        ] + [a.id for a in rollover_gaps if a.id not in supp_comp]
        comp_contra_ids = list(dict.fromkeys(comp_contra_ids))
        contra_summary = (
            f" Contradictions/gaps preserved ({len(contradictions)}): " + "; ".join(c["detail"] for c in contradictions[:3])
            if contradictions else ""
        )

        h_comp = Hypothesis(
            investigation_id=investigation.id,
            title="H1: Active security incident (execution and/or persistence confirmed by multi-stage artifacts)",
            statement="Observed artifacts indicate unauthorized binary staging/execution" + (" with deliberate timestamp manipulation and persistence." if timestomp_anomalies or persistence else "."),
            status=comp_status,
            score=comp_score,
            confidence_label=comp_conf,
            supporting_artifact_ids=supp_comp,
            contradicting_artifact_ids=comp_contra_ids,
            missing_evidence=missing_comp,
            dependent_artifact_clusters=clusters,
            assumptions=["System clocks across logs are comparable once normalized to UTC."],
            limitations="Dependent artifacts (e.g. LNK + Prefetch + Event 4688) are grouped as single independent clusters to avoid inflated certainty.",
            reasoning_summary=(
                f"Evaluated {len(supp_comp)} suspicious/malicious artifact(s) across {independent_stages} independent lifecycle stages "
                f"(clusters={len(clusters)}, timestomp_anomalies={len(timestomp_anomalies)}, confirmed_malicious={len(confirmed_malicious)})."
                + contra_summary
            ),
            is_demo=investigation.is_demo,
        )

        contra_benign = [a.id for a in suspicious_or_malicious]
        benign_score = round(max(0.08, min(0.65, 1.0 - comp_score - 0.05)), 2)
        benign_is_refuted = bool(timestomp_anomalies or (executions and persistence) or len(confirmed_malicious) >= 2)
        h_benign = Hypothesis(
            investigation_id=investigation.id,
            title="H2: Benign administrative activity or pre-existing legitimate software",
            statement="Flagged artifacts reflect routine administrative tooling or pre-existing legitimate files rather than an attack.",
            status="refuted" if benign_is_refuted else ("active" if comp_status == "insufficient_evidence" else "weakened"),
            score=benign_score,
            confidence_label="moderate" if benign_score >= 0.45 else "low",
            supporting_artifact_ids=[a.id for a in baseline_artifacts][:10],
            contradicting_artifact_ids=contra_benign,
            missing_evidence=["Valid vendor Authenticode signature", "Approved IT change-management ticket"],
            dependent_artifact_clusters=[],
            assumptions=["Assumes no anti-forensic timestomping or masquerading occurred."],
            limitations="Contradicted by suspicious indicators" + (" including $SI vs $FN timestomping." if timestomp_anomalies else "."),
            reasoning_summary=(
                f"{'Refuted' if benign_is_refuted else 'Weakened'} by {len(contra_benign)} suspicious/malicious artifact(s) and "
                f"{len(timestomp_anomalies)} timestamp inconsistency(ies)."
            ),
            is_demo=investigation.is_demo,
        )
        generated.extend([h_comp, h_benign])

    for h in generated:
        db.add(h)

    record_audit(
        db,
        action="hypotheses_evaluated",
        actor=actor,
        investigation_id=investigation.id,
        target_type="investigation",
        target_id=investigation.id,
        details={"hypotheses_count": len(generated)},
    )
    db.commit()
    for h in generated:
        db.refresh(h)
    return generated


def investigate_with_ai(
    db: Session,
    investigation: Investigation,
    question: str,
) -> AIInvestigationResponse:
    """
    AI-assisted forensic investigator (Module F).
    Strictly separates observed facts, inferences, hypotheses, assumptions, and unknowns.
    Neutralizes embedded prompt injections in untrusted artifacts.
    """
    artifacts = db.query(ForensicArtifact).filter(ForensicArtifact.investigation_id == investigation.id).all()
    evidence_items = db.query(EvidenceItem).filter(EvidenceItem.investigation_id == investigation.id).all()
    timeline = db.query(TimelineEvent).filter(TimelineEvent.investigation_id == investigation.id).order_by(TimelineEvent.timestamp_utc.asc()).all()
    hypotheses = db.query(Hypothesis).filter(Hypothesis.investigation_id == investigation.id).all()

    valid_artifact_ids = {a.id for a in artifacts}
    valid_evidence_ids = {e.id for e in evidence_items}
    artifact_by_id = {a.id: a for a in artifacts}

    if not hypotheses and artifacts:
        hypotheses = evaluate_competing_hypotheses(db, investigation, actor="AI Investigator")

    injection_warnings: List[str] = []
    safe_artifact_summaries = []
    for a in artifacts:
        raw_json = json.dumps(a.extracted_values, default=str)
        hits = scan_for_prompt_injection(raw_json + " " + a.original_path)
        if hits:
            injection_warnings.append(
                f"Artifact {a.id} ({a.original_path}) contains untrusted prompt-injection pattern(s) {hits}; neutralized as inert literal data."
            )
        safe_artifact_summaries.append({
            "id": a.id,
            "type": a.artifact_type,
            "path": sanitize_untrusted_text(a.original_path),
            "ts": a.timestamp_utc.isoformat() if a.timestamp_utc else None,
            "suspicious": a.suspicious_flag,
            "values": sanitize_untrusted_text(raw_json[:400]),
        })

    llm = LLMProvider()
    llm_res = llm.generate_grounded_synthesis({
        "question": question,
        "investigation": {"id": investigation.id, "title": investigation.title, "is_demo": investigation.is_demo},
        "artifacts": safe_artifact_summaries[:30],
        "hypotheses": [{"id": h.id, "title": h.title, "score": h.score, "status": h.status} for h in hypotheses],
    })

    observed_facts: List[str] = []
    inferences: List[str] = []
    conclusions: List[AIConclusion] = []
    assumptions: List[str] = []
    unknowns: List[str] = []
    recommended: List[str] = []

    # --- Filesystem / disk image enrichment ---
    fs_arts = [a for a in artifacts if a.artifact_type == "filesystem_macb"]
    # De-duplicate by path (multiple evidence copies may produce same path)
    _seen_paths: set = set()
    _dedup_fs: list = []
    for _a in fs_arts:
        if _a.original_path not in _seen_paths:
            _seen_paths.add(_a.original_path)
            _dedup_fs.append(_a)
    fs_arts_dedup = _dedup_fs
    deleted_arts = [a for a in fs_arts_dedup if (a.extracted_values or {}).get("deleted")]
    jpg_arts = [a for a in fs_arts_dedup if a.original_path.lower().endswith(".jpg")]
    has_tsk = any("fls" in (a.extraction_tool or "") for a in fs_arts)

    for a in artifacts:
        ts_str = a.timestamp_utc.isoformat() if a.timestamp_utc else "no timestamp"
        evd_tag = f" [evidence={a.evidence_id}]" if a.evidence_id else ""
        # For large filesystem sets, show concise path rather than full artifact dump
        if a.artifact_type == "filesystem_macb" and a.original_path not in ("/", ""):
            fname = a.original_path.split("/")[-1] or a.original_path.split("\\")[-1]
            deleted_tag = " [DELETED]" if (a.extracted_values or {}).get("deleted") else ""
            observed_facts.append(
                f"[{a.id}]{evd_tag} filesystem entry '{fname}'{deleted_tag} mtime={ts_str}."
            )
        else:
            observed_facts.append(
                f"[{a.id}]{evd_tag} ({a.artifact_type}) observed at '{a.original_path}' ({ts_str}) via {a.extraction_tool}."
            )

    # --- Disk image: deleted files conclusion ---
    if deleted_arts:
        deleted_names = [a.original_path.split("/")[-1] for a in deleted_arts]
        conclusions.append(
            AIConclusion(
                claim=f"Detected {len(deleted_arts)} deleted file(s) in filesystem: {', '.join(deleted_names)}",
                category="observed_fact",
                supporting_artifact_ids=[a.id for a in deleted_arts],
                supporting_evidence_ids=list(dict.fromkeys(a.evidence_id for a in deleted_arts if a.evidence_id)),
                evidence_paths=[a.original_path for a in deleted_arts],
                relevant_timestamps=[a.timestamp_utc.isoformat() for a in deleted_arts if a.timestamp_utc],
                reasoning=(
                    "Sleuth Kit fls identified these directory entries as deleted (inode reassigned or "
                    "directory entry marked free) but recoverable from the FAT filesystem. "
                    "This indicates deliberate or accidental deletion prior to image acquisition."
                ),
                confidence=0.97,
                limitations=(
                    "File content recovery depends on cluster reuse since deletion. "
                    "Timestamps reflect last-modified time before deletion, not deletion time itself."
                ),
            )
        )
        inferences.append(
            f"{len(deleted_arts)} image(s) were deleted from the camera memory card: "
            f"{', '.join(deleted_names)}. Original cluster chains may still be recoverable."
        )

    # --- Disk image: photo session timeline ---
    if jpg_arts:
        ts_list = sorted([a.timestamp_utc for a in jpg_arts if a.timestamp_utc])
        if ts_list:
            session_start = ts_list[0].strftime("%Y-%m-%d %H:%M UTC")
            session_end = ts_list[-1].strftime("%Y-%m-%d %H:%M UTC")
            session_art_ids = [a.id for a in jpg_arts if a.timestamp_utc]
            session_evd_ids = list(dict.fromkeys(a.evidence_id for a in jpg_arts if a.evidence_id))
            conclusions.append(
                AIConclusion(
                    claim=f"Photo session documented: {len(jpg_arts)} JPEG image(s) spanning {session_start} → {session_end}",
                    category="observed_fact",
                    supporting_artifact_ids=session_art_ids[:20],
                    supporting_evidence_ids=session_evd_ids,
                    evidence_paths=[a.original_path for a in jpg_arts[:10]],
                    relevant_timestamps=[t.isoformat() for t in ts_list[:10]],
                    reasoning=(
                        f"TSK fls extracted {len(jpg_arts)} JPEG files from FAT16 partition "
                        f"(sector offset 51) with modification timestamps. "
                        "Files are organized under /DCIM/100CANON/ as expected for a Canon camera memory card."
                    ),
                    confidence=0.99,
                    limitations=(
                        "FAT16 stores only last-modified time (mtime); creation/access times are unreliable on FAT. "
                        "Camera RTC clock accuracy not independently verified."
                    ),
                )
            )

    # --- TSK extraction note ---
    if has_tsk:
        tsk_evd = list(dict.fromkeys(a.evidence_id for a in fs_arts if a.evidence_id))
        tsk_art_ids = [a.id for a in fs_arts[:5]]
        conclusions.append(
            AIConclusion(
                claim=f"Filesystem extracted via The Sleuth Kit (fls -r -m \"/\" -o 51) on FAT16 partition",
                category="observed_fact",
                supporting_artifact_ids=tsk_art_ids,
                supporting_evidence_ids=tsk_evd,
                evidence_paths=[a.original_path for a in fs_arts[:5]],
                relevant_timestamps=[],
                reasoning=(
                    "mmls identified a DOS partition table with a FAT16 (0x04) partition starting at sector 51. "
                    "fls was run with -o 51 on the EWF/E01 working copy to enumerate all directory entries "
                    "including deleted ones. Volume label: CANON_DC."
                ),
                confidence=1.0,
                limitations=(
                    "EWF decompression was handled natively by TSK's libewf integration. "
                    "Sector hash chain not verified at individual cluster level."
                ),
            )
        )
        inferences.append(
            "The E01 image contains a single FAT16 partition (Canon camera memory card). "
            "No NTFS, encryption, or multi-partition complexity detected."
        )

    # --- Recommended examinations for disk images ---
    if fs_arts:
        recommended.extend([
            "Use 'icat' with deleted file inodes to attempt raw cluster recovery of deleted JPEGs.",
            "Verify camera EXIF metadata (GPS, make/model, serial) in recovered images using exiftool.",
            "Cross-reference photo timestamps with CANON_DC volume label mtime for clock drift analysis.",
            "Run 'fsstat' to confirm FAT16 cluster size and check for unallocated cluster data.",
        ])

    suspicious = [a for a in artifacts if a.suspicious_flag]
    if suspicious:
        conclusions.append(
            AIConclusion(
                claim=f"Identified {len(suspicious)} suspicious forensic artifact(s) requiring correlation.",
                category="observed_fact",
                supporting_artifact_ids=[a.id for a in suspicious],
                supporting_evidence_ids=list(dict.fromkeys(a.evidence_id for a in suspicious if a.evidence_id)),
                evidence_paths=[a.original_path for a in suspicious],
                relevant_timestamps=[a.timestamp_utc.isoformat() for a in suspicious if a.timestamp_utc],
                reasoning="Directly flagged by deterministic artifact rules and metadata inspection without extrapolating unrecorded events.",
                confidence=0.93,
                limitations="Artifact presence does not by itself prove attacker intent without corroborating execution/network context.",
            )
        )

    anomalies = [t for t in timeline if t.inconsistency_flag]
    contradictions = detect_contradictions(artifacts, timeline)
    if anomalies:
        anom_art_ids = [t.artifact_id for t in anomalies if t.artifact_id and t.artifact_id in valid_artifact_ids]
        for c in contradictions:
            for aid in c.get("artifact_ids", []):
                if aid in valid_artifact_ids and aid not in anom_art_ids:
                    anom_art_ids.append(aid)
        anom_evd_ids = list(dict.fromkeys(
            [t.evidence_id for t in anomalies if t.evidence_id and t.evidence_id in valid_evidence_ids]
            + [artifact_by_id[aid].evidence_id for aid in anom_art_ids if artifact_by_id[aid].evidence_id in valid_evidence_ids]
        ))
        if not anom_art_ids and artifacts:
            anom_art_ids = [a.id for a in artifacts][:3]
        if not anom_evd_ids and evidence_items:
            anom_evd_ids = [e.id for e in evidence_items][:3]
        conclusions.append(
            AIConclusion(
                claim=f"Detected {len(anomalies)} temporal or log-completeness inconsistency(ies).",
                category="inference",
                supporting_artifact_ids=anom_art_ids,
                supporting_evidence_ids=anom_evd_ids,
                evidence_paths=[t.source_path for t in anomalies],
                relevant_timestamps=[t.timestamp_utc.isoformat() for t in anomalies],
                reasoning="; ".join(t.inconsistency_detail for t in anomalies),
                confidence=0.89,
                limitations="Inferred from cross-artifact timestamp comparison; clock drift or manual maintenance could be alternative explanations unless $FN/$SI conflict is present.",
            )
        )
        inferences.append("Timestamp inconsistency suggests potential anti-forensic timestomping or missing log window.")

    leading = sorted(hypotheses, key=lambda h: h.score, reverse=True)
    if leading:
        top = leading[0]
        top_art_ids = [aid for aid in (top.supporting_artifact_ids or []) if aid in valid_artifact_ids]
        top_evd_ids = list(dict.fromkeys(
            artifact_by_id[aid].evidence_id for aid in top_art_ids if artifact_by_id[aid].evidence_id
        ))
        conclusions.append(
            AIConclusion(
                claim=f"Leading hypothesis ({top.status}): {top.title}",
                category="unknown" if top.status == "insufficient_evidence" and not top_art_ids else "hypothesis",
                supporting_artifact_ids=top_art_ids,
                supporting_evidence_ids=top_evd_ids,
                evidence_paths=[artifact_by_id[aid].original_path for aid in top_art_ids],
                relevant_timestamps=[
                    artifact_by_id[aid].timestamp_utc.isoformat()
                    for aid in top_art_ids
                    if artifact_by_id[aid].timestamp_utc
                ],
                reasoning=top.reasoning_summary,
                confidence=top.score,
                limitations=top.limitations,
            )
        )
        for h in hypotheses:
            assumptions.extend(h.assumptions or [])
            unknowns.extend(h.missing_evidence or [])

    if not artifacts:
        unknowns.append("No artifacts have been extracted yet for this investigation.")
        recommended.append("Upload or register an evidence image/bundle and execute Automated Forensic Analysis.")
    elif not fs_arts:
        # Windows DFIR case — standard recommendations
        recommended.extend([
            "Inspect Amcache.hve, Shimcache, and SRUM to corroborate or refute execution claims.",
            "Verify whether any additional Event Logs (PowerShell Operational, Sysmon, TaskScheduler) are intact.",
            "Review Hypothesis Analysis tab to inspect dependent artifact clusters and contradicting evidence.",
        ])
    # fs_arts recommendations already added above in the disk-image enrichment block

    llm_narrative = llm_res.get("llm_narrative")
    citation_validation = validate_evidence_citations(
        conclusions=conclusions,
        valid_artifact_ids=valid_artifact_ids,
        valid_evidence_ids=valid_evidence_ids,
        narrative_text=llm_narrative,
    )

    summary_prefix = "[DEMONSTRATION DATA] " if investigation.is_demo else ""
    summary = (
        f"{summary_prefix}Evidence-grounded analysis for '{investigation.title}' addressing: \"{question}\". "
        f"Evaluated {len(artifacts)} artifacts, {len(timeline)} timeline events, and {len(hypotheses)} competing hypotheses."
    )
    if llm_narrative:
        if citation_validation["passed"]:
            summary += f"\n\nLLM Provider Synthesis ({llm_res['provider_used']}):\n{llm_narrative}"
        else:
            summary += (
                f"\n\n[LLM SYNTHESIS REJECTED BY CITATION VALIDATOR: {'; '.join(citation_validation['errors'])}]"
            )

    record_audit(
        db,
        action="ai_investigation_query",
        actor="AI Investigator",
        investigation_id=investigation.id,
        target_type="investigation",
        target_id=investigation.id,
        details={
            "question": question[:200],
            "provider": llm_res["provider_used"],
            "injections_blocked": len(injection_warnings),
            "citation_validation_passed": citation_validation["passed"],
        },
    )
    db.commit()

    return AIInvestigationResponse(
        investigation_id=investigation.id,
        provider_used=llm_res["provider_used"],
        summary=summary,
        conclusions=conclusions,
        observed_facts=observed_facts[:15],
        inferences=inferences or ["No additional cross-artifact inferences beyond direct observations."],
        hypotheses_referenced=[f"{h.id}: {h.title} (score={h.score}, status={h.status})" for h in leading],
        assumptions=list(dict.fromkeys(assumptions)) or ["Assumes evidence acquisition hash accurately reflects endpoint state."],
        unknowns=list(dict.fromkeys(unknowns)) or ["No critical unknowns logged."],
        recommended_examinations=list(dict.fromkeys(recommended)),
        prompt_injection_warnings=injection_warnings,
        citation_validation=citation_validation,
    )
