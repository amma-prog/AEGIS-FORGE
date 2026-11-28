"""Phase 2 tests: Automated Artifact Extraction, Tool Reporting, and Timeline Reconstruction."""
import json


def test_tool_availability_reporting(client):
    res = client.get("/api/artifacts/tools/status")
    assert res.status_code == 200
    data = res.json()
    assert "sleuth_kit" in data
    assert "unsupported_without_external_tools" in data


def test_json_bundle_extraction_and_timeline_anomaly(client):
    inv = client.post(
        "/api/investigations",
        json={"title": "Phase 2 Bundle Extraction", "investigator": "Tester"},
    ).json()
    inv_id = inv["id"]

    bundle = {
        "artifacts": [
            {
                "artifact_type": "browser_download",
                "original_path": "C:\\Users\\alice\\Downloads\\dropper.exe",
                "timestamp": "2026-11-20T10:00:00Z",
                "extracted_values": {"url": "https://bad.example/dropper.exe", "target_path": "C:\\Users\\alice\\Downloads\\dropper.exe", "user": "alice"},
                "suspicious_flag": True,
                "suspicious_reason": "Suspicious download",
                "correlation_group": "G1",
            },
            {
                "artifact_type": "executable",
                "original_path": "C:\\ProgramData\\svc.exe",
                "timestamp": "2022-01-01T00:00:00Z",
                "extracted_values": {"si_created": "2022-01-01T00:00:00Z", "fn_created": "2026-11-20T10:01:00Z", "user": "alice"},
                "suspicious_flag": True,
                "suspicious_reason": "Timestomped executable",
                "correlation_group": "G2",
            },
        ]
    }

    up = client.post(
        "/api/evidence/upload",
        data={"investigation_id": inv_id, "evidence_type": "ARTIFACT_ARCHIVE", "evidence_source": "Triage"},
        files={"file": ("triage_bundle.json", json.dumps(bundle).encode(), "application/json")},
    )
    assert up.status_code == 201

    an_res = client.post(f"/api/artifacts/analyze/{inv_id}", json={"actor": "Tester"})
    assert an_res.status_code == 200
    assert an_res.json()["artifacts_created"] >= 3  # magic header + 2 bundle artifacts

    tl_build = client.post(f"/api/timeline/{inv_id}/reconstruct")
    assert tl_build.status_code == 200
    assert tl_build.json()["inconsistencies_detected"] >= 1

    tl_anomalies = client.get(f"/api/timeline/{inv_id}?inconsistency_only=true").json()
    assert any(e["inconsistency_flag"] for e in tl_anomalies)


def test_e01_explicitly_reports_unsupported_when_tsk_absent(client):
    inv = client.post(
        "/api/investigations",
        json={"title": "E01 Honest Capability Test", "investigator": "Tester"},
    ).json()
    inv_id = inv["id"]

    # EWF/E01 magic bytes header
    e01_stub = b"EVF\x09\x0d\x0a\xff\x00" + b"\x00" * 64
    client.post(
        "/api/evidence/upload",
        data={"investigation_id": inv_id, "evidence_type": "E01", "evidence_source": "Lab"},
        files={"file": ("disk.E01", e01_stub, "application/octet-stream")},
    )
    an_res = client.post(f"/api/artifacts/analyze/{inv_id}", json={}).json()
    tools = an_res["tool_status"]["sleuth_kit"]["available"]
    if not tools:
        assert any("E01" in w or "Sleuth Kit" in w for w in an_res["warnings"])
