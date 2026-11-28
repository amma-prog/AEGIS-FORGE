"""Unit and integration tests for P0/P1 fixes: TSK offset/bodyfile, WebKit timestamps, Windows parsers, and hypothesis logic."""
import sqlite3
from datetime import datetime, timezone

from app.services.forensic_engine import (
    _extract_from_sqlite,
    _parse_bodyfile_to_artifacts,
    _parse_mmls_partitions,
    _webkit_to_utc,
    detect_forensic_tools,
)


def test_parse_mmls_partitions_extracts_valid_offsets():
    sample_mmls = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000000060   0000000061   Unallocated
002:  000:000   0000000061   0000586941   0000586881   NTFS / exFAT (0x07)
003:  -------   0000586942   0002097152   0001510211   Unallocated
"""
    parts = _parse_mmls_partitions(sample_mmls)
    assert parts == [(61, "NTFS / exFAT (0x07)")]


def test_parse_bodyfile_pairs_si_and_fn_and_flags_deleted():
    bodyfile = "\n".join([
        "0|/Arcturus.txt ($FILE_NAME)|64-48-3|r/rrwxrwxrwx|48|0|90|1328281801|1328281801|1328281801|1328281801",
        "0|/Arcturus.txt|64-128-2|r/rrwxrwxrwx|48|0|4096|915170460|915170460|1328281979|1328281801",
        "0|/Bunda.txt ($FILE_NAME) (deleted)|65-48-3|-/rrwxrwxrwx|48|0|84|1328281801|1328281801|1328281801|1328281801",
        "0|/Bunda.txt (deleted)|65-128-2|-/rrwxrwxrwx|48|0|4296|915264240|951848040|1328281979|1328281801",
        "0|/$MFT|0-128-1|r/rr-xr-xr-x|0|0|69632|1328281730|1328281730|1328281730|1328281730",
    ])
    arts, targets, stats = _parse_bodyfile_to_artifacts(bodyfile, 61, "NTFS / exFAT (0x07)")
    assert stats["system_metadata_skipped"] == 1
    assert stats["user_and_orphan_entries"] == 2
    assert len(arts) == 2

    bunda = next(a for a in arts if a["original_path"] == "/Bunda.txt")
    assert bunda["suspicious_flag"] is True
    assert bunda["timestamp_utc"] == datetime(2012, 2, 3, 15, 10, 1, tzinfo=timezone.utc)
    assert bunda["extracted_values"]["si_created"] == "2012-02-03T15:10:01+00:00"
    assert bunda["extracted_values"]["fn_created"] == "2012-02-03T15:10:01+00:00"
    assert len(targets) == 2


def test_webkit_timestamp_conversion_and_sqlite_browser_parser(tmp_path):
    # 2026-11-20T14:00:00Z in WebKit microseconds since 1601-01-01
    target_dt = datetime(2026, 11, 20, 14, 0, 0, tzinfo=timezone.utc)
    webkit_us = int((target_dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 1_000_000)
    assert _webkit_to_utc(webkit_us) == target_dt
    assert _webkit_to_utc(0) is None

    db_file = tmp_path / "History"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE downloads (id INTEGER, target_path TEXT, start_time INTEGER, tab_url TEXT)")
    conn.execute("CREATE TABLE urls (id INTEGER, url TEXT, title TEXT, last_visit_time INTEGER)")
    conn.execute(
        "INSERT INTO downloads VALUES (1, ?, ?, ?)",
        ("C:\\Users\\alice\\Downloads\\payload.exe", webkit_us, "https://bad.example/payload.exe"),
    )
    conn.execute(
        "INSERT INTO urls VALUES (1, ?, ?, ?)",
        ("https://bad.example/", "Portal", webkit_us),
    )
    conn.commit()
    conn.close()

    arts, warns = _extract_from_sqlite(db_file, "History")
    assert warns == []
    assert len(arts) == 2
    dl = next(a for a in arts if a["artifact_type"] == "browser_download")
    hist = next(a for a in arts if a["artifact_type"] == "browser_history")
    assert dl["timestamp_utc"] == target_dt
    assert dl["suspicious_flag"] is True
    assert hist["timestamp_utc"] == target_dt


def test_native_windows_parsers_reported_available():
    tools = detect_forensic_tools()
    parsers = tools["native_python_parsers"]
    assert parsers["evtx_binary_full"] is True
    assert parsers["registry_hive_binary_full"] is True
    assert parsers["prefetch_binary"] is True
    assert parsers["lnk_binary"] is True


def test_benign_hypothesis_not_weakened_without_contradictions(client):
    inv = client.post(
        "/api/investigations",
        json={"title": "Clean Benign Case", "investigator": "QA"},
    ).json()
    inv_id = inv["id"]

    # Evaluate with 0 suspicious artifacts
    hyps = client.post(f"/api/ai/{inv_id}/hypotheses/evaluate").json()
    h2 = next(h for h in hyps if "Benign" in h["title"])
    assert h2["status"] == "insufficient_evidence"
    assert "Contradicted by suspicious indicators" not in h2["limitations"]


def test_si_mtime_vs_fn_created_and_filesystem_graph_edges(client):
    import json
    inv = client.post(
        "/api/investigations",
        json={"title": "SI Mtime vs FN Created Regression", "investigator": "QA"},
    ).json()
    inv_id = inv["id"]

    bundle = {
        "artifacts": [
            {
                "artifact_type": "filesystem_macb",
                "original_path": "/Arcturus.txt",
                "timestamp": "2012-02-03T15:10:01Z",
                "extracted_values": {
                    "partition_offset": 61,
                    "partition_description": "NTFS / exFAT (0x07)",
                    "inode": "64-128-2",
                    "deleted": False,
                    "si_mtime": "1999-01-01T06:01:00+00:00",
                    "si_created": "2012-02-03T15:10:01+00:00",
                    "fn_created": "2012-02-03T15:10:01+00:00",
                },
            }
        ]
    }
    up = client.post(
        "/api/evidence/upload",
        data={"investigation_id": inv_id, "evidence_type": "ARTIFACT_ARCHIVE", "evidence_source": "Unit"},
        files={"file": ("macb_test.json", json.dumps(bundle).encode(), "application/json")},
    )
    assert up.status_code == 201
    client.post(f"/api/artifacts/analyze/{inv_id}", json={})
    tl = client.post(f"/api/timeline/{inv_id}/reconstruct").json()
    assert tl["inconsistencies_detected"] >= 1
    assert any("$SI Modified" in msg for msg in tl["inconsistencies"])

    graph = client.get(f"/api/graph/{inv_id}").json()
    assert graph["stats"]["confirmed_edges"] >= 1
    assert any(e["relation"] == "contains_file" for e in graph["edges"])
