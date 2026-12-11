"""Stage 2: Evidence Provenance Tracking Tests (7 tests)."""
import hashlib
import json
from pathlib import Path


def test_evidence_initial_sha256_computed_and_verified(client):
    inv = client.post("/api/investigations", json={"title": "Provenance Case 1"}).json()
    payload = b"FORENSIC_RAW_EVIDENCE_BYTES_12345"
    expected_sha = hashlib.sha256(payload).hexdigest()
    evd = client.post(
        "/api/evidence/upload",
        data={"investigation_id": inv["id"], "evidence_type": "RAW"},
        files={"file": ("disk.raw", payload, "application/octet-stream")},
    ).json()
    assert evd["sha256_initial"] == expected_sha
    assert evd["integrity_status"] == "verified"


def test_artifact_extraction_records_source_evidence_sha256(client):
    inv = client.post("/api/investigations", json={"title": "Provenance Case 2"}).json()
    bundle = {"artifacts": [{"artifact_type": "browser_download", "original_path": "C:\\d.exe", "extracted_values": {}}]}
    data = json.dumps(bundle).encode()
    expected_sha = hashlib.sha256(data).hexdigest()
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("b.json", data, "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    arts = client.get(f"/api/artifacts?investigation_id={inv['id']}").json()
    dl = [a for a in arts if a["artifact_type"] == "browser_download"][0]
    assert dl["source_evidence_sha256"] == expected_sha


def test_artifact_extraction_records_artifact_sha256(client):
    inv = client.post("/api/investigations", json={"title": "Provenance Case 3"}).json()
    bundle = {"artifacts": [{"artifact_type": "registry", "original_path": "HKLM\\Run", "extracted_values": {"v": 1}}]}
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("r.json", json.dumps(bundle).encode(), "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    arts = client.get(f"/api/artifacts?investigation_id={inv['id']}").json()
    reg = [a for a in arts if a["artifact_type"] == "registry"][0]
    assert reg["artifact_sha256"] is not None
    assert len(reg["artifact_sha256"]) == 64


def test_artifact_extraction_tracks_partition(client):
    inv = client.post("/api/investigations", json={"title": "Provenance Case 4"}).json()
    bundle = {"artifacts": [{"artifact_type": "temp_file", "original_path": "C:\\t.tmp", "partition": "Partition 2 (NTFS)", "extracted_values": {}}]}
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("p.json", json.dumps(bundle).encode(), "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    arts = client.get(f"/api/artifacts?investigation_id={inv['id']}").json()
    tmp = [a for a in arts if a["artifact_type"] == "temp_file"][0]
    assert tmp["partition"] == "Partition 2 (NTFS)"


def test_artifact_extraction_records_parser_name_and_method(client):
    inv = client.post("/api/investigations", json={"title": "Provenance Case 5"}).json()
    bundle = {"artifacts": [{"artifact_type": "event_log", "original_path": "sec.evtx", "extracted_values": {}}]}
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("e.json", json.dumps(bundle).encode(), "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    arts = client.get(f"/api/artifacts?investigation_id={inv['id']}").json()
    ev = [a for a in arts if a["artifact_type"] == "event_log"][0]
    assert "Parser" in ev["parser_name"]
    assert "parse" in ev["extraction_method"] or "inspection" in ev["extraction_method"]


def test_provenance_metadata_contains_full_provenance_trail(client):
    inv = client.post("/api/investigations", json={"title": "Provenance Case 6"}).json()
    bundle = {"artifacts": [{"artifact_type": "lnk_file", "original_path": "C:\\Recent\\x.lnk", "extracted_values": {}}]}
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("l.json", json.dumps(bundle).encode(), "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    arts = client.get(f"/api/artifacts?investigation_id={inv['id']}").json()
    lnk = [a for a in arts if a["artifact_type"] == "lnk_file"][0]
    meta = lnk["provenance_metadata"]
    assert "evidence_id" in meta
    assert "source_evidence_sha256" in meta
    assert "original_path" in meta


def test_evidence_working_copy_isolated_from_vault(client):
    inv = client.post("/api/investigations", json={"title": "Isolation Case"}).json()
    evd = client.post(
        "/api/evidence/upload",
        data={"investigation_id": inv["id"], "evidence_type": "RAW"},
        files={"file": ("raw.img", b"TEST_BYTES", "application/octet-stream")},
    ).json()
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    items = client.get(f"/api/evidence?investigation_id={inv['id']}").json()
    evd_after = [i for i in items if i["id"] == evd["id"]][0]
    assert evd_after["storage_path"] != evd_after["working_copy_path"]
    assert Path(evd_after["working_copy_path"]).exists()
