"""Automated forensic analysis & artifact extraction engine (Module C)."""
import csv
import io
import json
import os
import shutil
import sqlite3
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.config import settings
from app.models import (
    ChainOfCustodyRecord,
    EvidenceItem,
    ForensicArtifact,
    Investigation,
)
from app.services.audit import record_audit
from app.services.hashing import compute_sha256_file, create_working_copy


def detect_forensic_tools() -> Dict[str, Any]:
    """Detect installed external forensic binaries and Python parsing capabilities."""
    search_path = os.environ.get("PATH", "")
    if settings.tsk_bin_dir:
        search_path = f"{settings.tsk_bin_dir}{os.pathsep}{search_path}"

    tsk_tools = {}
    for tool in ("mmls", "fls", "icat", "fsstat", "tsk_recover"):
        found = shutil.which(tool, path=search_path)
        tsk_tools[tool] = {"available": bool(found), "path": found}

    tsk_ready = all(tsk_tools[t]["available"] for t in ("mmls", "fls"))
    return {
        "sleuth_kit": {
            "available": tsk_ready,
            "tools": tsk_tools,
            "note": (
                "The Sleuth Kit CLI binaries detected."
                if tsk_ready
                else "The Sleuth Kit CLI binaries (mmls/fls) are not installed on this host. "
                     "RAW/E01 filesystem walking via TSK will be reported as unavailable; "
                     "signature inspection and artifact-bundle parsers remain active."
            ),
        },
        "native_python_parsers": {
            "zip_triage_bundle": True,
            "json_artifact_bundle": True,
            "sqlite_browser_history": True,
            "firewall_csv_log": True,
            "binary_magic_signatures": True,
            "evtx_binary_full": False,
            "registry_hive_binary_full": False,
            "e01_ewf_decompression": tsk_ready,
        },
        "unsupported_without_external_tools": [
            "Compressed E01 (EnCase EWF) sector decompression requires libewf/TSK compiled with EWF support.",
            "Raw NTFS MFT parsing without TSK requires mmls/fls or pytsk3.",
            "Native binary .evtx/.hiv parsing requires python-evtx / regipy (not bundled in minimal core).",
        ],
    }


def _parse_iso_safe(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        cleaned = ts.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _inspect_magic_signature(file_path: Path) -> Dict[str, Any]:
    """Read first 1024 bytes of a working copy to classify container / forensic format."""
    with file_path.open("rb") as f:
        header = f.read(1024)

    signatures = []
    if header.startswith(b"EVF\x09\x0d\x0a\xff\x00"):
        signatures.append("EWF/E01 EnCase Image")
    if header.startswith(b"PK\x03\x04"):
        signatures.append("ZIP Archive")
    if header.startswith(b"SQLite format 3\x00"):
        signatures.append("SQLite 3 Database")
    if header.startswith(b"MZ"):
        signatures.append("Windows PE Executable (MZ)")
    if header.startswith(b"ElfFile\x00"):
        signatures.append("Windows EVTX Event Log")
    if header[:4] == b"\x4c\x00\x00\x00":
        signatures.append("Windows Shortcut (LNK)")
    if header[:4] in (b"MAM\x04", b"SCCA") or header[4:8] == b"SCCA":
        signatures.append("Windows Prefetch")
    if len(header) >= 512 and header[510:512] == b"\x55\xaa":
        signatures.append("MBR Boot Sector (0x55AA)")
    if b"EFI PART" in header:
        signatures.append("GPT Partition Header")

    return {
        "detected_signatures": signatures or ["Unrecognized / Raw Binary"],
        "header_hex_prefix": header[:16].hex(),
        "size_bytes": file_path.stat().st_size,
    }


def _run_tsk_inspection(working_copy: Path, tools_info: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Run Sleuth Kit mmls/fls read-only on working copy if TSK binaries are installed."""
    warnings: List[str] = []
    extracted: List[Dict[str, Any]] = []
    tsk_tools = tools_info["sleuth_kit"]["tools"]
    if not tools_info["sleuth_kit"]["available"]:
        warnings.append(
            "Sleuth Kit (mmls/fls) is not installed on this host; full disk filesystem extraction skipped and reported explicitly."
        )
        return extracted, warnings

    mmls_path = tsk_tools["mmls"]["path"]
    fls_path = tsk_tools["fls"]["path"]

    try:
        mmls_res = subprocess.run(
            [mmls_path, str(working_copy)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if mmls_res.returncode == 0 and mmls_res.stdout.strip():
            extracted.append({
                "artifact_type": "filesystem_macb",
                "original_path": str(working_copy.name),
                "extracted_values": {"partition_table": mmls_res.stdout.strip()[:4000]},
                "extraction_tool": "The Sleuth Kit (mmls)",
                "confidence": 0.95,
                "limitations": "Partition layout extracted via mmls on working copy.",
            })
        fls_res = subprocess.run(
            [fls_path, "-r", "-p", str(working_copy)],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        if fls_res.returncode == 0 and fls_res.stdout.strip():
            lines = [ln for ln in fls_res.stdout.splitlines() if ln.strip()][:200]
            extracted.append({
                "artifact_type": "filesystem_macb",
                "original_path": "/",
                "extracted_values": {"file_entries_sample": lines, "total_sampled": len(lines)},
                "extraction_tool": "The Sleuth Kit (fls)",
                "confidence": 0.92,
                "limitations": "Capped at first 200 entries for responsive analysis.",
            })
        elif fls_res.stderr:
            warnings.append(f"TSK fls reported: {fls_res.stderr.strip()[:250]}")
    except Exception as exc:
        warnings.append(f"TSK execution error: {exc}")

    return extracted, warnings


def _extract_from_json_bytes(raw_bytes: bytes, source_name: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    artifacts: List[Dict[str, Any]] = []
    warnings: List[str] = []
    try:
        payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        return [], [f"JSON parse failed for {source_name}: {exc}"]

    items = payload if isinstance(payload, list) else payload.get("artifacts", [])
    if not isinstance(items, list):
        warnings.append(f"JSON file {source_name} has no 'artifacts' array; recorded metadata summary only.")
        return [], warnings

    for item in items:
        if not isinstance(item, dict):
            continue
        ts_raw = item.get("timestamp") or item.get("timestamp_utc") or ""
        artifacts.append({
            "artifact_type": str(item.get("artifact_type", "json_record")),
            "original_path": str(item.get("original_path", source_name)),
            "extracted_values": item.get("extracted_values", item),
            "timestamp_utc": _parse_iso_safe(ts_raw),
            "original_timestamp_raw": ts_raw,
            "timezone_source": str(item.get("timezone", "UTC")),
            "extraction_tool": "AEGIS JSON Artifact Parser",
            "confidence": float(item.get("confidence", 0.88)),
            "limitations": str(item.get("limitations", "Parsed from structured JSON evidence bundle.")),
            "suspicious_flag": bool(item.get("suspicious_flag", False)),
            "suspicious_reason": str(item.get("suspicious_reason", "")),
            "correlation_group": item.get("correlation_group"),
        })
    return artifacts, warnings


def _extract_from_sqlite(db_path: Path, source_name: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    artifacts: List[Dict[str, Any]] = []
    warnings: List[str] = []
    try:
        conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
        cur = conn.cursor()
        tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "downloads" in tables:
            cols = [d[1] for d in cur.execute("PRAGMA table_info(downloads)").fetchall()]
            rows = cur.execute("SELECT * FROM downloads LIMIT 100").fetchall()
            for row in rows:
                rec = dict(zip(cols, row))
                artifacts.append({
                    "artifact_type": "browser_download",
                    "original_path": str(rec.get("target_path") or source_name),
                    "extracted_values": rec,
                    "timestamp_utc": None,
                    "original_timestamp_raw": str(rec.get("start_time", "")),
                    "timezone_source": "WebKit/Epoch",
                    "extraction_tool": "AEGIS SQLite Browser Parser",
                    "confidence": 0.92,
                    "limitations": "Extracted from SQLite downloads table in read-only mode.",
                    "suspicious_flag": str(rec.get("target_path", "")).lower().endswith((".exe", ".ps1", ".bat", ".vbs")),
                    "suspicious_reason": "Executable or script file present in browser downloads table." if str(rec.get("target_path", "")).lower().endswith((".exe", ".ps1", ".bat", ".vbs")) else "",
                })
        if "urls" in tables:
            cols = [d[1] for d in cur.execute("PRAGMA table_info(urls)").fetchall()]
            rows = cur.execute("SELECT * FROM urls LIMIT 100").fetchall()
            for row in rows:
                rec = dict(zip(cols, row))
                artifacts.append({
                    "artifact_type": "browser_history",
                    "original_path": source_name,
                    "extracted_values": rec,
                    "extraction_tool": "AEGIS SQLite Browser Parser",
                    "confidence": 0.90,
                    "limitations": "Extracted from SQLite urls table in read-only mode.",
                })
        if not artifacts:
            warnings.append(f"SQLite DB {source_name} opened read-only; no recognized Chromium 'urls'/'downloads' tables found (tables: {sorted(tables)}).")
        conn.close()
    except Exception as exc:
        warnings.append(f"SQLite inspection error on {source_name}: {exc}")
    return artifacts, warnings


def _extract_from_csv_or_log(raw_bytes: bytes, source_name: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    artifacts: List[Dict[str, Any]] = []
    text = raw_bytes.decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames and len(reader.fieldnames) >= 2:
        for idx, row in enumerate(reader):
            if idx >= 200:
                break
            ts_raw = row.get("timestamp") or row.get("time") or row.get("date") or ""
            artifacts.append({
                "artifact_type": "network_log" if any(k in (reader.fieldnames or []) for k in ("dst_ip", "src_ip", "dst_port")) else "event_log",
                "original_path": source_name,
                "extracted_values": row,
                "timestamp_utc": _parse_iso_safe(ts_raw),
                "original_timestamp_raw": ts_raw,
                "timezone_source": "UTC",
                "extraction_tool": "AEGIS CSV/Log Parser",
                "confidence": 0.85,
                "limitations": "Structured CSV/log row parsed from working copy.",
                "suspicious_flag": str(row.get("severity", "")).lower() in ("high", "critical") or str(row.get("dst_port", "")) in ("4444", "8443", "1337"),
                "suspicious_reason": "Flagged port or high/critical severity in log entry." if (str(row.get("severity", "")).lower() in ("high", "critical") or str(row.get("dst_port", "")) in ("4444", "8443", "1337")) else "",
            })
        return artifacts, []
    return [], [f"File {source_name} did not match structured CSV log format."]


def run_forensic_analysis(
    db: Session,
    investigation: Investigation,
    evidence_id: Optional[str] = None,
    actor: str = "DFIR Analyst",
) -> Dict[str, Any]:
    """
    Execute read-only automated forensic extraction on working copies of evidence items.
    Explicitly reports missing external tools and unsupported disk formats.
    """
    tools_info = detect_forensic_tools()
    query = db.query(EvidenceItem).filter(EvidenceItem.investigation_id == investigation.id)
    if evidence_id:
        query = query.filter(EvidenceItem.id == evidence_id)
    items = query.all()

    if not items:
        return {
            "investigation_id": investigation.id,
            "artifacts_created": 0,
            "warnings": ["No evidence items registered for this investigation."],
            "tool_status": tools_info,
        }

    created_count = 0
    warnings: List[str] = []
    analyzed_evidence: List[str] = []

    for item in items:
        if item.is_demo and not item.storage_path:
            existing_count = db.query(ForensicArtifact).filter(ForensicArtifact.evidence_id == item.id).count()
            analyzed_evidence.append(item.id)
            warnings.append(
                f"Evidence {item.id} ({item.original_filename}) is DEMONSTRATION DATA; "
                f"{existing_count} synthetic artifacts verified in store."
            )
            continue

        if not item.storage_path or not Path(item.storage_path).exists():
            warnings.append(f"Evidence {item.id} has no accessible file on disk at '{item.storage_path}'.")
            continue

        orig_path = Path(item.storage_path)
        current_hash, _ = compute_sha256_file(orig_path)
        item.sha256_verified = current_hash
        item.last_verified_at = datetime.now(timezone.utc)
        if current_hash != item.sha256_initial:
            item.integrity_status = "mismatch"
            warnings.append(f"INTEGRITY MISMATCH on {item.id}: initial SHA-256 != current SHA-256. Analysis halted for this item.")
            continue
        item.integrity_status = "verified"

        # Always work on a copy
        working_copy = create_working_copy(orig_path, settings.working_dir, item.id)
        item.working_copy_path = str(working_copy)

        db.add(
            ChainOfCustodyRecord(
                evidence_id=item.id,
                action="copied_working",
                actor=actor,
                sha256_at_action=current_hash,
                notes=f"Created isolated working copy at {working_copy.name} prior to analysis.",
            )
        )

        magic_info = _inspect_magic_signature(working_copy)
        extracted_records: List[Dict[str, Any]] = []

        # Always record container/signature metadata
        extracted_records.append({
            "artifact_type": "filesystem_macb",
            "original_path": item.original_filename,
            "extracted_values": magic_info,
            "extraction_tool": "AEGIS Binary Magic Inspector",
            "confidence": 0.99,
            "limitations": "Header magic byte inspection only; deep filesystem parsing depends on container format and installed tools.",
        })

        suffix = working_copy.suffix.lower()
        sigs = " ".join(magic_info["detected_signatures"])

        if suffix in (".raw", ".dd", ".img") or "MBR Boot Sector" in sigs or "GPT Partition" in sigs:
            tsk_recs, tsk_warns = _run_tsk_inspection(working_copy, tools_info)
            extracted_records.extend(tsk_recs)
            warnings.extend(tsk_warns)
        elif suffix == ".e01" or "EWF/E01" in sigs:
            if tools_info["sleuth_kit"]["available"]:
                tsk_recs, tsk_warns = _run_tsk_inspection(working_copy, tools_info)
                extracted_records.extend(tsk_recs)
                warnings.extend(tsk_warns)
            else:
                warnings.append(
                    f"Evidence {item.id} is an E01 image; EWF decompression and NTFS parsing are NOT supported "
                    "without The Sleuth Kit + libewf installed on the host. Only header verification completed."
                )
        elif suffix == ".zip" or "ZIP Archive" in sigs:
            try:
                with zipfile.ZipFile(working_copy, "r") as zf:
                    for name in zf.namelist():
                        if name.endswith("/"):
                            continue
                        data = zf.read(name)
                        if name.lower().endswith(".json"):
                            recs, warns = _extract_from_json_bytes(data, name)
                            extracted_records.extend(recs)
                            warnings.extend(warns)
                        elif name.lower().endswith((".csv", ".log")):
                            recs, warns = _extract_from_csv_or_log(data, name)
                            extracted_records.extend(recs)
                            warnings.extend(warns)
                        else:
                            extracted_records.append({
                                "artifact_type": "archive_trace",
                                "original_path": name,
                                "extracted_values": {"member_name": name, "size_bytes": len(data)},
                                "extraction_tool": "AEGIS ZIP Triage Inspector",
                                "confidence": 0.90,
                                "limitations": "Binary archive member indexed; deep binary format parsing not performed for arbitrary extensions.",
                            })
            except zipfile.BadZipFile as exc:
                warnings.append(f"Invalid ZIP archive on {item.id}: {exc}")
        elif suffix == ".json":
            recs, warns = _extract_from_json_bytes(working_copy.read_bytes(), item.original_filename)
            extracted_records.extend(recs)
            warnings.extend(warns)
        elif suffix in (".sqlite", ".db") or "SQLite 3" in sigs:
            recs, warns = _extract_from_sqlite(working_copy, item.original_filename)
            extracted_records.extend(recs)
            warnings.extend(warns)
        elif suffix in (".csv", ".log"):
            recs, warns = _extract_from_csv_or_log(working_copy.read_bytes(), item.original_filename)
            extracted_records.extend(recs)
            warnings.extend(warns)
        elif suffix in (".evtx", ".hiv", ".pf", ".lnk"):
            warnings.append(
                f"Evidence {item.id} ({item.original_filename}) is a raw binary Windows artifact ({suffix}); "
                "native deep binary parsing for this extension is not installed. Header signature recorded."
            )
        else:
            warnings.append(
                f"Evidence {item.id} ({item.original_filename}) format '{suffix or 'unknown'}' has no deep parser; "
                "header magic inspection recorded."
            )

        for rec in extracted_records:
            art = ForensicArtifact(
                investigation_id=investigation.id,
                evidence_id=item.id,
                artifact_type=rec["artifact_type"],
                original_path=rec["original_path"],
                extracted_values=rec["extracted_values"],
                timestamp_utc=rec.get("timestamp_utc"),
                original_timestamp_raw=rec.get("original_timestamp_raw"),
                timezone_source=rec.get("timezone_source", "UTC"),
                extraction_tool=rec["extraction_tool"],
                source_evidence_name=item.original_filename,
                confidence=rec.get("confidence", 0.85),
                limitations=rec.get("limitations", ""),
                suspicious_flag=rec.get("suspicious_flag", False),
                suspicious_reason=rec.get("suspicious_reason", ""),
                correlation_group=rec.get("correlation_group"),
                is_demo=item.is_demo,
            )
            db.add(art)
            created_count += 1

        analyzed_evidence.append(item.id)
        db.add(
            ChainOfCustodyRecord(
                evidence_id=item.id,
                action="analyzed",
                actor=actor,
                sha256_at_action=current_hash,
                notes=f"Automated analysis completed on working copy; {len(extracted_records)} artifacts recorded.",
            )
        )

    if investigation.progress < 65:
        investigation.progress = 65
    investigation.status = "analyzing"

    record_audit(
        db,
        action="forensic_analysis_executed",
        actor=actor,
        investigation_id=investigation.id,
        target_type="investigation",
        target_id=investigation.id,
        details={"artifacts_created": created_count, "evidence_ids": analyzed_evidence, "warnings": warnings},
    )
    db.commit()

    return {
        "investigation_id": investigation.id,
        "analyzed_evidence_ids": analyzed_evidence,
        "artifacts_created": created_count,
        "warnings": warnings,
        "tool_status": tools_info,
    }
