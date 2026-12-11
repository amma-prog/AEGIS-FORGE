"""Stage 2: Contradiction Detection Tests (8 tests)."""
from datetime import datetime, timezone
from app.models import ForensicArtifact, TimelineEvent
from app.services.reasoning_engine import detect_contradictions


def _dt(iso_str):
    return datetime.fromisoformat(iso_str.replace("Z", "+00:00"))


def test_detects_standard_info_vs_file_name_timestomping():
    art = ForensicArtifact(
        id="ART-TS",
        artifact_type="executable",
        original_path="C:\\svc.exe",
        extracted_values={"si_created": "2021-01-01T00:00:00Z", "fn_created": "2026-11-20T00:00:00Z"},
    )
    contras = detect_contradictions([art], [])
    assert any(c["type"] == "timestamp_conflict" for c in contras)


def test_detects_prefetch_execution_with_missing_binary_on_disk():
    art = ForensicArtifact(
        id="ART-PF",
        artifact_type="prefetch",
        original_path="C:\\payload.pf",
        extracted_values={"executable": "payload.exe", "file_on_disk": False},
    )
    contras = detect_contradictions([art], [])
    assert any(c["type"] == "artifact_inconsistency" for c in contras)


def test_detects_network_traffic_preceding_browser_download():
    dl = ForensicArtifact(id="A-DL", artifact_type="browser_download", original_path="C:\\p.exe", timestamp_utc=_dt("2026-11-20T14:00:00Z"), extracted_values={})
    net = ForensicArtifact(id="A-NET", artifact_type="network_log", original_path="firewall.log", timestamp_utc=_dt("2026-11-20T10:00:00Z"), extracted_values={})
    contras = detect_contradictions([dl, net], [])
    assert any(c["type"] == "network_timeline_conflict" for c in contras)


def test_detects_log_rollover_visibility_gap():
    art = ForensicArtifact(id="A-ROLL", artifact_type="event_log", original_path="Security.evtx", extracted_values={"status": "log_rollover_gap"})
    contras = detect_contradictions([art], [])
    assert any(c["type"] == "log_visibility_gap" for c in contras)


def test_detects_execution_preceding_download_in_timeline(client):
    inv = client.post("/api/investigations", json={"title": "Sequence Inversion Case"}).json()
    bundle = {
        "artifacts": [
            {"artifact_type": "browser_download", "original_path": "C:\\d.exe", "timestamp": "2026-11-20T14:00:00Z", "extracted_values": {}},
            {"artifact_type": "prefetch", "original_path": "C:\\d.exe.pf", "timestamp": "2026-11-20T13:00:00Z", "extracted_values": {}},
        ]
    }
    import json
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("s.json", json.dumps(bundle).encode(), "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    tl = client.post(f"/api/timeline/{inv['id']}/reconstruct").json()
    assert tl["inconsistencies_detected"] >= 1


def test_contradictions_not_silently_discarded_in_hypotheses(client):
    inv = client.post("/api/investigations", json={"title": "Contradiction Preservation Case"}).json()
    bundle = {
        "artifacts": [
            {"artifact_type": "browser_download", "original_path": "C:\\d.exe", "extracted_values": {}, "suspicious_flag": True},
            {"artifact_type": "event_log", "original_path": "Sec.evtx", "extracted_values": {"status": "log_rollover_gap"}, "suspicious_flag": False},
        ]
    }
    import json
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("c.json", json.dumps(bundle).encode(), "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    hyps = client.post(f"/api/ai/{inv['id']}/hypotheses/evaluate").json()
    h1 = hyps[0]
    assert len(h1["contradicting_artifact_ids"]) > 0 or "rollover" in h1["limitations"].lower()


def test_hypothesis_explains_contradictions_in_reasoning_summary(client):
    inv = client.post("/api/investigations", json={"title": "Reasoning Contradiction Case"}).json()
    bundle = {
        "artifacts": [
            {"artifact_type": "browser_download", "original_path": "C:\\d.exe", "timestamp": "2026-11-20T14:00:00Z", "extracted_values": {}, "suspicious_flag": True},
            {"artifact_type": "network_log", "original_path": "net.log", "timestamp": "2026-11-20T10:00:00Z", "extracted_values": {}, "suspicious_flag": True},
        ]
    }
    import json
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("n.json", json.dumps(bundle).encode(), "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    client.post(f"/api/timeline/{inv['id']}/reconstruct")
    hyps = client.post(f"/api/ai/{inv['id']}/hypotheses/evaluate").json()
    assert any("contradiction" in h["reasoning_summary"].lower() or len(h["contradicting_artifact_ids"]) > 0 for h in hyps)


def test_clean_case_detects_zero_contradictions():
    art = ForensicArtifact(id="A-CLEAN", artifact_type="registry", original_path="HKLM\\Run", extracted_values={})
    contras = detect_contradictions([art], [])
    assert len(contras) == 0
