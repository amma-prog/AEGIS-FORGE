"""Phase 1 tests: Investigations CRUD, Evidence Upload, SHA-256 Verification, Chain of Custody, Demo Seeding."""
import hashlib


def test_health_and_seeded_demo_cases(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"

    invs = client.get("/api/investigations").json()
    demo_ids = {i["id"] for i in invs if i["is_demo"]}
    assert "INV-DEMO-001" in demo_ids
    assert "INV-DEMO-002" in demo_ids


def test_investigation_crud_and_audit_trail(client):
    create_res = client.post(
        "/api/investigations",
        json={
            "title": "Test Workstation Intrusion",
            "description": "Unit test case",
            "incident_type": "Ransomware Triage",
            "investigator": "Unit Tester",
        },
    )
    assert create_res.status_code == 201
    inv = create_res.json()
    inv_id = inv["id"]
    assert inv["is_demo"] is False

    upd = client.patch(f"/api/investigations/{inv_id}", json={"status": "analyzing", "progress": 40})
    assert upd.status_code == 200
    assert upd.json()["status"] == "analyzing"
    assert upd.json()["progress"] == 40

    logs = client.get(f"/api/investigations/{inv_id}/audit-logs").json()
    assert len(logs) >= 2

    del_res = client.delete(f"/api/investigations/{inv_id}")
    assert del_res.status_code == 204
    assert client.get(f"/api/investigations/{inv_id}").status_code == 404


def test_evidence_upload_sha256_readonly_and_verify(client):
    inv = client.post(
        "/api/investigations",
        json={"title": "Hash Verification Case", "investigator": "Analyst"},
    ).json()
    inv_id = inv["id"]

    payload = b"MZ\x90\x00SYNTHETIC_BINARY_FOR_HASH_CHECK"
    expected_sha = hashlib.sha256(payload).hexdigest()

    up = client.post(
        "/api/evidence/upload",
        data={
            "investigation_id": inv_id,
            "evidence_type": "RAW",
            "evidence_source": "Unit Test",
            "custody_notes": "Acquired cleanly",
            "actor": "Tester",
        },
        files={"file": ("sample_evidence.raw", payload, "application/octet-stream")},
    )
    assert up.status_code == 201
    ev = up.json()
    assert ev["sha256_initial"] == expected_sha
    assert ev["integrity_status"] == "verified"
    assert ev["is_read_only"] is True
    assert len(ev["custody_records"]) == 1

    ver = client.post(f"/api/evidence/{ev['id']}/verify")
    assert ver.status_code == 200
    assert ver.json()["integrity_status"] == "verified"
    assert ver.json()["sha256_verified"] == expected_sha
    assert len(ver.json()["custody_records"]) == 2
