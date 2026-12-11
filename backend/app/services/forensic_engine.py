"""Automated forensic analysis & artifact extraction engine (Module C)."""
import csv
import importlib.util
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import zipfile
from datetime import datetime, timedelta, timezone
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
from app.services.hashing import compute_sha256_bytes, compute_sha256_file, create_working_copy
from app.services.windows_parsers import (
    parse_evtx_file,
    parse_lnk_file,
    parse_prefetch_file,
    parse_registry_hive,
)

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
NTFS_SYSTEM_PREFIXES = (
    "/$MFT", "/$LogFile", "/$Volume", "/$AttrDef", "/$Bitmap",
    "/$Boot", "/$BadClus", "/$Secure", "/$UpCase", "/$Extend",
)
REGISTRY_HIVE_NAMES = {"sam", "system", "software", "security", "ntuser.dat", "usrclass.dat", "amcache.hve"}


def _has_pkg(mod_name: str) -> bool:
    return importlib.util.find_spec(mod_name) is not None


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
    evtx_ok = _has_pkg("Evtx")
    reg_ok = _has_pkg("regipy")
    pf_ok = _has_pkg("windowsprefetch")
    lnk_ok = _has_pkg("LnkParse3")

    unsupported = []
    if not tsk_ready:
        unsupported.append("Raw NTFS/FAT disk image filesystem walking requires The Sleuth Kit (mmls/fls) or pytsk3.")
    unsupported.append("Compressed E01 (EnCase EWF) sector decompression requires libewf/TSK compiled with EWF support.")
    if not evtx_ok:
        unsupported.append("Native binary .evtx parsing requires python-evtx.")
    if not reg_ok:
        unsupported.append("Native binary Registry hive parsing requires regipy.")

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
            "evtx_binary_full": evtx_ok,
            "registry_hive_binary_full": reg_ok,
            "prefetch_binary": pf_ok,
            "lnk_binary": lnk_ok,
            "e01_ewf_decompression": tsk_ready,
        },
        "unsupported_without_external_tools": unsupported,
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


def _webkit_to_utc(raw_val: Any) -> Optional[datetime]:
    """Convert Chromium/WebKit timestamp (microseconds since 1601-01-01 UTC) to UTC datetime."""
    try:
        us = int(raw_val)
        if us <= 0:
            return None
        return WEBKIT_EPOCH + timedelta(microseconds=us)
    except (TypeError, ValueError, OverflowError):
        return None


def _unix_to_utc(ts_val: Any) -> Optional[datetime]:
    try:
        sec = int(ts_val)
        if sec <= 0:
            return None
        return datetime.fromtimestamp(sec, tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _parse_mmls_partitions(mmls_stdout: str) -> List[Tuple[int, str]]:
    """Parse Sleuth Kit mmls output into (start_sector, description) tuples."""
    partitions: List[Tuple[int, str]] = []
    pat = re.compile(r"^\s*\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$")
    skip_desc = ("unallocated", "primary table", "safety table", "gpt header", "partition table")
    for line in mmls_stdout.splitlines():
        m = pat.match(line)
        if not m:
            continue
        slot, start_s, _end_s, _len_s, desc = m.groups()
        if slot.lower() == "meta" or slot.startswith("---"):
            continue
        if any(desc.strip().lower().startswith(p) for p in skip_desc):
            continue
        partitions.append((int(start_s), desc.strip()))
    return partitions


def _is_windows_artifact_name(clean_name: str) -> bool:
    low = clean_name.lower()
    base = low.rsplit("/", 1)[-1]
    return (
        low.endswith((".evtx", ".pf", ".lnk", ".hiv", ".sqlite", ".db", ".json", ".csv", ".log"))
        or base in REGISTRY_HIVE_NAMES
        or base == "history"
    )


def _parse_bodyfile_to_artifacts(
    bodyfile_text: str,
    offset: int,
    part_desc: str,
    max_entries: int = 300,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, int]]:
    """Parse `fls -o <offset> -m "/" -r` bodyfile lines into structured MACB artifacts and icat targets."""
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    sys_count = 0
    deleted_count = 0
    orphan_count = 0

    for line in bodyfile_text.splitlines():
        parts = line.split("|")
        if len(parts) < 11:
            continue
        name = parts[1]
        inode = parts[2]
        mode = parts[3]
        try:
            size = int(parts[6] or 0)
            atime = int(parts[7] or 0)
            mtime = int(parts[8] or 0)
            ctime = int(parts[9] or 0)
            crtime = int(parts[10] or 0)
        except ValueError:
            continue

        is_fn = "($FILE_NAME)" in name
        is_deleted = "(deleted)" in name or mode.startswith("-/")
        clean_name = name.replace(" ($FILE_NAME)", "").replace(" (deleted)", "").strip()

        if clean_name.startswith(NTFS_SYSTEM_PREFIXES) or clean_name == "/$OrphanFiles":
            sys_count += 1
            continue

        if is_deleted:
            deleted_count += 1
        if "/$OrphanFiles/" in clean_name:
            orphan_count += 1

        base_inode = inode.split("-")[0] if inode and inode != "0" else clean_name
        key = (base_inode, clean_name)
        entry = grouped.setdefault(key, {
            "clean_name": clean_name,
            "inode": inode,
            "mode": mode,
            "size": size,
            "is_deleted": is_deleted,
            "si": None,
            "fn": None,
        })
        ts_bundle = {"atime": atime, "mtime": mtime, "ctime": ctime, "crtime": crtime}
        if is_fn:
            entry["fn"] = ts_bundle
        else:
            entry["si"] = ts_bundle
            entry["inode"] = inode
            entry["size"] = size
            entry["mode"] = mode

    artifacts: List[Dict[str, Any]] = []
    extract_targets: List[Dict[str, Any]] = []

    for idx, (_key, rec) in enumerate(grouped.items()):
        if idx >= max_entries:
            break
        si = rec["si"] or {}
        fn = rec["fn"] or {}
        primary = si if si else fn
        primary_ts = _unix_to_utc(primary.get("crtime") or primary.get("mtime") or 0)
        si_cr = _unix_to_utc(si.get("crtime") or 0)
        fn_cr = _unix_to_utc(fn.get("crtime") or 0)
        si_mt = _unix_to_utc(si.get("mtime") or 0)

        macb_vals: Dict[str, Any] = {
            "partition_offset": offset,
            "partition_description": part_desc,
            "inode": rec["inode"],
            "mode": rec["mode"],
            "size_bytes": rec["size"],
            "deleted": rec["is_deleted"],
            "si_mtime": si_mt.isoformat() if si_mt else None,
            "si_created": si_cr.isoformat() if si_cr else None,
            "fn_created": fn_cr.isoformat() if fn_cr else None,
        }
        is_susp = rec["is_deleted"] or ("/$OrphanFiles/" in rec["clean_name"])
        susp_reason = (
            "Deleted or orphan filesystem entry recovered from filesystem metadata."
            if is_susp else ""
        )

        artifacts.append({
            "artifact_type": "filesystem_macb",
            "original_path": rec["clean_name"],
            "extracted_values": macb_vals,
            "timestamp_utc": primary_ts,
            "original_timestamp_raw": primary_ts.isoformat() if primary_ts else "",
            "timezone_source": "UTC",
            "extraction_tool": "The Sleuth Kit (fls bodyfile)",
            "extraction_method": "tsk_fls_bodyfile",
            "parser_name": "The Sleuth Kit (fls)",
            "partition": f"Offset {offset} ({part_desc})",
            "confidence": 0.94,
            "limitations": f"Extracted from partition offset {offset} ({part_desc}).",
            "suspicious_flag": is_susp,
            "suspicious_reason": susp_reason,
        })

        is_dir = rec["mode"].startswith("d/") or rec["mode"].startswith("V/")
        if not is_dir and rec["inode"] not in ("0", "") and 0 < rec["size"] <= 10 * 1024 * 1024:
            extract_targets.append({
                "inode": rec["inode"],
                "clean_name": rec["clean_name"],
                "size": rec["size"],
                "deleted": rec["is_deleted"],
                "priority": 0 if _is_windows_artifact_name(rec["clean_name"]) else 1,
            })

    extract_targets.sort(key=lambda t: (t["priority"], t["size"]))
    stats = {
        "user_and_orphan_entries": len(grouped),
        "system_metadata_skipped": sys_count,
        "deleted_entries": deleted_count,
        "orphan_entries": orphan_count,
    }
    return artifacts, extract_targets[:25], stats


def _extract_and_parse_via_icat(
    working_copy: Path,
    icat_path: str,
    offset: int,
    targets: List[Dict[str, Any]],
    extract_dir: Path,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Extract prioritized files from disk image via `icat -o <offset>` and run matching parsers."""
    extracted: List[Dict[str, Any]] = []
    warnings: List[str] = []
    extract_dir.mkdir(parents=True, exist_ok=True)

    for tgt in targets:
        inode = tgt["inode"]
        clean_name = tgt["clean_name"]
        base_name = re.sub(r"[^A-Za-z0-9._-]", "_", clean_name.rsplit("/", 1)[-1]) or f"inode_{inode}"
        out_path = extract_dir / f"p{offset}_{inode.replace('-', '_')}_{base_name}"
        try:
            res = subprocess.run(
                [icat_path, "-o", str(offset), str(working_copy), inode],
                capture_output=True,
                timeout=30,
                check=False,
            )
            if res.returncode != 0 or not res.stdout:
                continue
            out_path.write_bytes(res.stdout)
        except Exception as exc:
            warnings.append(f"icat failed for {clean_name} (inode {inode}): {exc}")
            continue

        low = clean_name.lower()
        base_low = low.rsplit("/", 1)[-1]
        sha = compute_sha256_bytes(res.stdout)

        if low.endswith(".evtx"):
            recs, warns = parse_evtx_file(out_path, clean_name)
            extracted.extend(recs)
            warnings.extend(warns)
        elif low.endswith(".hiv") or base_low in REGISTRY_HIVE_NAMES:
            recs, warns = parse_registry_hive(out_path, clean_name)
            extracted.extend(recs)
            warnings.extend(warns)
        elif low.endswith(".pf"):
            recs, warns = parse_prefetch_file(out_path, clean_name)
            extracted.extend(recs)
            warnings.extend(warns)
        elif low.endswith(".lnk"):
            recs, warns = parse_lnk_file(out_path, clean_name)
            extracted.extend(recs)
            warnings.extend(warns)
        elif low.endswith((".sqlite", ".db")) or base_low == "history":
            recs, warns = _extract_from_sqlite(out_path, clean_name)
            extracted.extend(recs)
            warnings.extend(warns)
        elif low.endswith(".json"):
            recs, warns = _extract_from_json_bytes(res.stdout, clean_name)
            extracted.extend(recs)
            warnings.extend(warns)
        elif low.endswith((".csv", ".log")):
            recs, warns = _extract_from_csv_or_log(res.stdout, clean_name)
            extracted.extend(recs)
            warnings.extend(warns)
        else:
            extracted.append({
                "artifact_type": "archive_trace",
                "original_path": clean_name,
                "extracted_values": {
                    "inode": inode,
                    "partition_offset": offset,
                    "deleted": tgt["deleted"],
                    "extracted_bytes": len(res.stdout),
                    "sha256": sha,
                    "extracted_copy": str(out_path.name),
                },
                "extraction_tool": "The Sleuth Kit (icat)",
                "extraction_method": "tsk_icat_recovery",
                "parser_name": "The Sleuth Kit (icat)",
                "partition": f"Offset {offset}",
                "artifact_sha256": sha,
                "confidence": 0.96,
                "limitations": "File bytes extracted via icat from working copy.",
                "suspicious_flag": tgt["deleted"],
                "suspicious_reason": "Deleted file recovered via icat." if tgt["deleted"] else "",
            })
    return extracted, warnings


def _run_tsk_inspection(
    working_copy: Path,
    tools_info: Dict[str, Any],
    extract_dir: Path,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Run Sleuth Kit mmls, fsstat, fls (bodyfile), and icat read-only on working copy."""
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
    fsstat_path = tsk_tools["fsstat"]["path"]
    icat_path = tsk_tools["icat"]["path"]

    partitions: List[Tuple[int, str]] = []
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
                "extraction_method": "tsk_mmls",
                "parser_name": "The Sleuth Kit (mmls)",
                "confidence": 0.95,
                "limitations": "Partition layout extracted via mmls on working copy.",
            })
            partitions = _parse_mmls_partitions(mmls_res.stdout)
    except Exception as exc:
        warnings.append(f"TSK mmls execution error: {exc}")

    if not partitions:
        partitions = [(0, "Direct Volume / Unpartitioned")]

    for offset, desc in partitions:
        if fsstat_path:
            try:
                fs_res = subprocess.run(
                    [fsstat_path, "-o", str(offset), str(working_copy)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if fs_res.returncode == 0 and fs_res.stdout.strip():
                    extracted.append({
                        "artifact_type": "filesystem_macb",
                        "original_path": f"{working_copy.name}@offset_{offset}",
                        "extracted_values": {
                            "partition_offset": offset,
                            "partition_description": desc,
                            "fsstat_summary": "\n".join(fs_res.stdout.splitlines()[:25]),
                        },
                        "extraction_tool": "The Sleuth Kit (fsstat)",
                        "extraction_method": "tsk_fsstat",
                        "parser_name": "The Sleuth Kit (fsstat)",
                        "partition": f"Offset {offset} ({desc})",
                        "confidence": 0.95,
                        "limitations": f"Filesystem metadata at sector offset {offset}.",
                    })
            except Exception as exc:
                warnings.append(f"TSK fsstat error at offset {offset}: {exc}")

        try:
            fls_res = subprocess.run(
                [fls_path, "-o", str(offset), "-m", "/", "-r", str(working_copy)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
            if fls_res.returncode == 0 and fls_res.stdout.strip():
                macb_recs, targets, stats = _parse_bodyfile_to_artifacts(fls_res.stdout, offset, desc)
                extracted.extend(macb_recs)
                extracted.append({
                    "artifact_type": "filesystem_macb",
                    "original_path": f"/@offset_{offset}",
                    "extracted_values": {"partition_offset": offset, "partition_description": desc, **stats},
                    "extraction_tool": "The Sleuth Kit (fls bodyfile summary)",
                    "extraction_method": "tsk_fls_summary",
                    "parser_name": "The Sleuth Kit (fls)",
                    "partition": f"Offset {offset} ({desc})",
                    "confidence": 0.94,
                    "limitations": "Summary of fls bodyfile entries; user/orphan files capped at 300 entries.",
                })
                if icat_path and targets:
                    icat_recs, icat_warns = _extract_and_parse_via_icat(
                        working_copy, icat_path, offset, targets, extract_dir
                    )
                    extracted.extend(icat_recs)
                    warnings.extend(icat_warns)
            elif fls_res.stderr:
                warnings.append(f"TSK fls (offset {offset}) reported: {fls_res.stderr.strip()[:250]}")
        except Exception as exc:
            warnings.append(f"TSK fls execution error at offset {offset}: {exc}")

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
            "extraction_method": str(item.get("extraction_method", "json_bundle_parse")),
            "parser_name": "AEGIS JSON Artifact Parser v2",
            "partition": str(item.get("partition", "N/A")),
            "artifact_sha256": item.get("sha256") or compute_sha256_bytes(json.dumps(item, sort_keys=True, default=str).encode("utf-8")),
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
                ts_utc = _webkit_to_utc(rec.get("start_time"))
                artifacts.append({
                    "artifact_type": "browser_download",
                    "original_path": str(rec.get("target_path") or source_name),
                    "extracted_values": rec,
                    "timestamp_utc": ts_utc,
                    "original_timestamp_raw": str(rec.get("start_time", "")),
                    "timezone_source": "WebKit/UTC" if ts_utc else "WebKit/Epoch",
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
                ts_utc = _webkit_to_utc(rec.get("last_visit_time"))
                artifacts.append({
                    "artifact_type": "browser_history",
                    "original_path": source_name,
                    "extracted_values": rec,
                    "timestamp_utc": ts_utc,
                    "original_timestamp_raw": str(rec.get("last_visit_time", "")),
                    "timezone_source": "WebKit/UTC" if ts_utc else "WebKit/Epoch",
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
        extract_dir = settings.working_dir / f"{item.id}_extracted"

        if suffix in (".raw", ".dd", ".img") or "MBR Boot Sector" in sigs or "GPT Partition" in sigs:
            tsk_recs, tsk_warns = _run_tsk_inspection(working_copy, tools_info, extract_dir)
            extracted_records.extend(tsk_recs)
            warnings.extend(tsk_warns)
        elif suffix == ".e01" or "EWF/E01" in sigs:
            if tools_info["sleuth_kit"]["available"]:
                tsk_recs, tsk_warns = _run_tsk_inspection(working_copy, tools_info, extract_dir)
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
        elif suffix == ".evtx" or "Windows EVTX" in sigs:
            recs, warns = parse_evtx_file(working_copy, item.original_filename)
            extracted_records.extend(recs)
            warnings.extend(warns)
        elif suffix == ".hiv" or item.original_filename.lower() in REGISTRY_HIVE_NAMES:
            recs, warns = parse_registry_hive(working_copy, item.original_filename)
            extracted_records.extend(recs)
            warnings.extend(warns)
        elif suffix == ".pf" or "Windows Prefetch" in sigs:
            recs, warns = parse_prefetch_file(working_copy, item.original_filename)
            extracted_records.extend(recs)
            warnings.extend(warns)
        elif suffix == ".lnk" or "Windows Shortcut" in sigs:
            recs, warns = parse_lnk_file(working_copy, item.original_filename)
            extracted_records.extend(recs)
            warnings.extend(warns)
        else:
            warnings.append(
                f"Evidence {item.id} ({item.original_filename}) format '{suffix or 'unknown'}' has no deep parser; "
                "header magic inspection recorded."
            )

        for rec in extracted_records:
            art_sha = rec.get("artifact_sha256") or compute_sha256_bytes(
                json.dumps(rec["extracted_values"], sort_keys=True, default=str).encode("utf-8")
            )
            ext_method = rec.get("extraction_method", "working_copy_inspection")
            parser_name = rec.get("parser_name") or rec["extraction_tool"]
            partition = rec.get("partition", "N/A")
            provenance = {
                "evidence_id": item.id,
                "evidence_source": item.evidence_source,
                "original_filename": item.original_filename,
                "source_evidence_sha256": current_hash,
                "artifact_sha256": art_sha,
                "original_path": rec["original_path"],
                "partition": partition,
                "extraction_method": ext_method,
                "parser_name": parser_name,
                "working_copy_name": working_copy.name,
                "acquisition_date": item.acquisition_date.isoformat() if item.acquisition_date else None,
                "timestamp_utc": rec["timestamp_utc"].isoformat() if rec.get("timestamp_utc") else None,
                "original_timestamp_raw": rec.get("original_timestamp_raw"),
            }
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
                source_evidence_sha256=current_hash,
                artifact_sha256=art_sha,
                partition=partition,
                extraction_method=ext_method,
                parser_name=parser_name,
                provenance_metadata=provenance,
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

    # Automatically reconstruct timeline and evaluate hypotheses on newly extracted artifacts
    try:
        from app.services.timeline_engine import reconstruct_timeline
        from app.services.reasoning_engine import evaluate_competing_hypotheses
        reconstruct_timeline(db, investigation, actor=actor)
        evaluate_competing_hypotheses(db, investigation, actor=actor)
    except Exception:
        pass

    return {
        "investigation_id": investigation.id,
        "analyzed_evidence_ids": analyzed_evidence,
        "artifacts_created": created_count,
        "warnings": warnings,
        "tool_status": tools_info,
    }
