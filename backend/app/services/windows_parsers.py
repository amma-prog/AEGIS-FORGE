"""Native Windows forensic artifact parsers (EVTX, Registry Hives, Prefetch, LNK)."""
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SUSPICIOUS_EVENT_IDS = {
    1102: "Security audit log was cleared",
    4625: "Failed logon attempt",
    4688: "New process created",
    4698: "Scheduled task created",
    4720: "User account created",
    7045: "New service installed",
}


def _parse_iso_utc(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        cleaned = str(ts).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def parse_evtx_file(file_path: Path, source_name: str, max_records: int = 200) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse Windows binary .evtx event log using python-evtx."""
    artifacts: List[Dict[str, Any]] = []
    warnings: List[str] = []
    try:
        import Evtx.Evtx as evtx  # type: ignore
    except ImportError:
        return [], [f"python-evtx not installed; cannot parse {source_name}."]

    try:
        with evtx.Evtx(str(file_path)) as log:
            for idx, record in enumerate(log.records()):
                if idx >= max_records:
                    warnings.append(f"EVTX {source_name} capped at {max_records} records.")
                    break
                xml_str = record.xml()
                root = ET.fromstring(xml_str)
                ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
                ev_id_el = root.find(".//e:EventID", ns)
                ev_id = int(ev_id_el.text) if ev_id_el is not None and ev_id_el.text else 0
                tc_el = root.find(".//e:TimeCreated", ns)
                ts_raw = tc_el.attrib.get("SystemTime", "") if tc_el is not None else ""
                ch_el = root.find(".//e:Channel", ns)
                comp_el = root.find(".//e:Computer", ns)

                ev_data: Dict[str, Any] = {
                    "event_id": ev_id,
                    "channel": ch_el.text if ch_el is not None else "",
                    "computer": comp_el.text if comp_el is not None else "",
                }
                for data_el in root.findall(".//e:EventData/e:Data", ns):
                    name = data_el.attrib.get("Name")
                    if name:
                        ev_data[name] = data_el.text or ""
                if "NewProcessName" in ev_data:
                    ev_data["process_name"] = ev_data["NewProcessName"]
                if "SubjectUserName" in ev_data:
                    ev_data["user"] = ev_data["SubjectUserName"]

                susp_reason = SUSPICIOUS_EVENT_IDS.get(ev_id, "")
                suspicious = ev_id in (1102, 4698, 4720, 7045)
                artifacts.append({
                    "artifact_type": "event_log",
                    "original_path": source_name,
                    "extracted_values": ev_data,
                    "timestamp_utc": _parse_iso_utc(ts_raw),
                    "original_timestamp_raw": ts_raw,
                    "timezone_source": "UTC",
                    "extraction_tool": "AEGIS python-evtx Parser",
                    "confidence": 0.94,
                    "limitations": "Parsed from Windows binary EVTX record.",
                    "suspicious_flag": suspicious,
                    "suspicious_reason": susp_reason,
                })
    except Exception as exc:
        warnings.append(f"EVTX parse error on {source_name}: {exc}")
    return artifacts, warnings


def parse_registry_hive(file_path: Path, source_name: str, max_keys: int = 100) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse Windows binary Registry hive (SAM/SYSTEM/SOFTWARE/NTUSER.DAT) using regipy."""
    artifacts: List[Dict[str, Any]] = []
    warnings: List[str] = []
    try:
        from regipy.registry import RegistryHive  # type: ignore
    except ImportError:
        return [], [f"regipy not installed; cannot parse {source_name}."]

    try:
        hive = RegistryHive(str(file_path))
        count = 0
        for entry in hive.recurse_subkeys(as_json=False):
            if count >= max_keys:
                warnings.append(f"Registry hive {source_name} capped at {max_keys} subkeys.")
                break
            path_str = getattr(entry, "path", "") or ""
            ts_val = getattr(entry, "timestamp", None)
            ts_iso = ts_val.isoformat() if hasattr(ts_val, "isoformat") else str(ts_val or "")
            vals = {}
            for v in getattr(entry, "values", []) or []:
                vname = getattr(v, "name", "") or "(Default)"
                vals[vname] = str(getattr(v, "value", ""))[:300]

            lower_p = path_str.lower()
            is_run = "\\run" in lower_p or "\\services\\" in lower_p
            if vals or is_run:
                count += 1
                artifacts.append({
                    "artifact_type": "registry",
                    "original_path": f"{source_name}:{path_str}",
                    "extracted_values": {"subkey": path_str, "values": vals},
                    "timestamp_utc": _parse_iso_utc(ts_iso),
                    "original_timestamp_raw": ts_iso,
                    "timezone_source": "UTC",
                    "extraction_tool": "AEGIS regipy Hive Parser",
                    "confidence": 0.93,
                    "limitations": "Extracted from binary Registry hive subkey.",
                    "suspicious_flag": is_run and any(ext in str(vals).lower() for ext in (".exe", ".ps1", ".bat", "temp")),
                    "suspicious_reason": "Executable/script referenced in Run or Services registry key." if is_run else "",
                })
    except Exception as exc:
        warnings.append(f"Registry hive parse error on {source_name}: {exc}")
    return artifacts, warnings


def _parse_prefetch_scca_fallback(raw: bytes, source_name: str) -> Optional[Dict[str, Any]]:
    """Fallback binary parser for uncompressed SCCA Prefetch (Win8/10/11 v26/v30/v31)."""
    import struct
    from datetime import timedelta

    if len(raw) < 224 or raw[4:8] != b"SCCA":
        return None
    version = struct.unpack_from("<I", raw, 0)[0]
    exe_name = raw[16:76].decode("utf-16-le", errors="ignore").split("\x00", 1)[0]
    pf_hash = f"{struct.unpack_from('<I', raw, 76)[0]:08X}"

    # Win10/11 v30/v31 FILETIME last_run at offset 128, run_count at offset 208 (or 200)
    last_run_iso = ""
    ts_utc = None
    run_count = 0
    if version >= 30:
        ft = struct.unpack_from("<Q", raw, 128)[0]
        if ft > 116444736000000000:
            ts_utc = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft // 10)
            last_run_iso = ts_utc.isoformat()
        run_count = struct.unpack_from("<I", raw, 208)[0] if len(raw) >= 212 else 0

    return {
        "artifact_type": "prefetch",
        "original_path": source_name,
        "extracted_values": {
            "executable_name": exe_name or source_name,
            "prefetch_version": version,
            "run_count": run_count,
            "hash": pf_hash,
            "last_run_utc": last_run_iso,
        },
        "timestamp_utc": ts_utc,
        "original_timestamp_raw": last_run_iso,
        "timezone_source": "UTC",
        "extraction_tool": "AEGIS SCCA Binary Prefetch Parser",
        "confidence": 0.91,
        "limitations": f"Parsed SCCA v{version} header metadata (executable, hash, last run, run count).",
        "suspicious_flag": False,
        "suspicious_reason": "",
    }


def parse_prefetch_file(file_path: Path, source_name: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse Windows Prefetch (.pf) file using windowsprefetch with Win10/11 SCCA fallback."""
    raw = file_path.read_bytes()
    try:
        import windowsprefetch  # type: ignore

        pf = windowsprefetch.Prefetch(str(file_path))
        timestamps = getattr(pf, "timestamps", []) or []
        last_run = timestamps[0] if timestamps else getattr(pf, "lastRunTime", None)
        last_run_iso = last_run.isoformat() if hasattr(last_run, "isoformat") else str(last_run or "")
        exe_name = getattr(pf, "executableName", file_path.stem)
        run_count = getattr(pf, "runCount", 0)
        resources = list(getattr(pf, "resources", []) or [])[:50]

        return [{
            "artifact_type": "prefetch",
            "original_path": source_name,
            "extracted_values": {
                "executable_name": exe_name,
                "run_count": run_count,
                "hash": getattr(pf, "hash", ""),
                "last_run_utc": last_run_iso,
                "resources_sample": resources,
            },
            "timestamp_utc": _parse_iso_utc(last_run_iso),
            "original_timestamp_raw": last_run_iso,
            "timezone_source": "UTC",
            "extraction_tool": "AEGIS windowsprefetch Parser",
            "confidence": 0.94,
            "limitations": "Prefetch proves execution attempt; resources list capped at 50 entries.",
            "suspicious_flag": any(p in str(resources).lower() for p in ("\\temp\\", "\\appdata\\", "\\downloads\\")),
            "suspicious_reason": "Prefetch references binary or DLL in Temp/AppData/Downloads." if any(p in str(resources).lower() for p in ("\\temp\\", "\\appdata\\", "\\downloads\\")) else "",
        }], []
    except Exception as exc:
        fallback = _parse_prefetch_scca_fallback(raw, source_name)
        if fallback:
            return [fallback], []
        return [], [f"Prefetch parse error on {source_name}: {exc}"]


def parse_lnk_file(file_path: Path, source_name: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse Windows Shortcut (.lnk) file using LnkParse3."""
    try:
        import LnkParse3  # type: ignore
    except ImportError:
        return [], [f"LnkParse3 not installed; cannot parse {source_name}."]

    try:
        with file_path.open("rb") as f:
            lnk = LnkParse3.lnk_file(f)
        info = lnk.get_json()
        header = info.get("header", {})
        data = info.get("data", {})
        link_info = info.get("link_info", {})
        target = link_info.get("local_base_path") or data.get("relative_path") or source_name
        ts_raw = header.get("creation_time") or header.get("write_time") or ""
        ts_str = ts_raw.isoformat() if hasattr(ts_raw, "isoformat") else str(ts_raw)
        is_susp = str(target).lower().endswith((".exe", ".ps1", ".bat", ".vbs"))

        return [{
            "artifact_type": "lnk_file",
            "original_path": source_name,
            "extracted_values": {
                "target_path": target,
                "command_line_arguments": data.get("command_line_arguments", ""),
                "working_directory": data.get("working_directory", ""),
                "creation_time": ts_str,
            },
            "timestamp_utc": _parse_iso_utc(ts_str),
            "original_timestamp_raw": ts_str,
            "timezone_source": "UTC",
            "extraction_tool": "AEGIS LnkParse3 Parser",
            "confidence": 0.92,
            "limitations": "Parsed from Windows Shell Link (.lnk) binary.",
            "suspicious_flag": is_susp,
            "suspicious_reason": "Shortcut targets executable or script." if is_susp else "",
        }], []
    except Exception as exc:
        return [], [f"LNK parse error on {source_name}: {exc}"]
