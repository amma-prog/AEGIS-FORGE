"""Stage 2: Hypothesis Reasoning Tests (10 tests)."""
import json
from app.models import ForensicArtifact, Investigation
from app.services.reasoning_engine import (
    _classify_artifact_evidence_tier,
    _cluster_dependent_artifacts,
    evaluate_competing_hypotheses,
)


def test_benign_ordinary_artifacts_not_falsely_refuted(client):
    """Ordinary registry, Prefetch, LNK, and event logs must not falsely refute benign hypothesis."""
    inv = client.post("/api/investigations", json={"title": "Benign Base Case"}).json()
    bundle = {
        "artifacts": [
            {"artifact_type": "registry", "original_path": "HKLM\\Run", "extracted_values": {"key": "SysTray"}, "suspicious_flag": False},
            {"artifact_type": "prefetch", "original_path": "C:\\Windows\\Prefetch\\CALC.EXE-1122.pf", "extracted_values": {}, "suspicious_flag": False},
            {"artifact_type": "lnk_file", "original_path": "C:\\Users\\user\\Recent\\Doc.lnk", "extracted_values": {}, "suspicious_flag": False},
            {"artifact_type": "event_log", "original_path": "C:\\Security.evtx", "extracted_values": {"event_id": 4688}, "suspicious_flag": False},
        ]
    }
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("b.json", json.dumps(bundle).encode(), "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    hyps = client.post(f"/api/ai/{inv['id']}/hypotheses/evaluate").json()
    leading = sorted(hyps, key=lambda h: h["score"], reverse=True)[0]
    assert "benign" in leading["title"].lower()
    assert leading["status"] == "leading"


def test_ordinary_registry_run_key_not_classified_as_suspicious():
    art = ForensicArtifact(artifact_type="registry", original_path="HKLM\\Run\\SecurityHealth", extracted_values={}, suspicious_flag=False)
    assert _classify_artifact_evidence_tier(art) == "artifact_existence"


def test_ordinary_prefetch_not_classified_as_suspicious():
    art = ForensicArtifact(artifact_type="prefetch", original_path="C:\\Windows\\Prefetch\\EXPLORER.EXE-001.pf", extracted_values={}, suspicious_flag=False)
    assert _classify_artifact_evidence_tier(art) == "artifact_existence"


def test_ordinary_lnk_file_not_classified_as_suspicious():
    art = ForensicArtifact(artifact_type="lnk_file", original_path="C:\\Users\\Recent\\Work.pdf.lnk", extracted_values={}, suspicious_flag=False)
    assert _classify_artifact_evidence_tier(art) == "artifact_existence"


def test_ordinary_event_log_not_classified_as_suspicious():
    art = ForensicArtifact(artifact_type="event_log", original_path="Security.evtx", extracted_values={"event_id": 4624}, suspicious_flag=False)
    assert _classify_artifact_evidence_tier(art) == "artifact_existence"


def test_tier_distinction_confirmed_malicious_vs_suspicious_vs_existence():
    base = ForensicArtifact(artifact_type="event_log", original_path="p.evtx", extracted_values={}, suspicious_flag=False)
    susp = ForensicArtifact(artifact_type="executable", original_path="bad.exe", extracted_values={}, suspicious_flag=True)
    mal = ForensicArtifact(artifact_type="executable", original_path="svc.exe", extracted_values={"si_created": "2021-01-01T00:00:00Z", "fn_created": "2026-11-20T00:00:00Z"}, suspicious_flag=True)
    assert _classify_artifact_evidence_tier(base) == "artifact_existence"
    assert _classify_artifact_evidence_tier(susp) == "suspicious_indicator"
    assert _classify_artifact_evidence_tier(mal) == "confirmed_malicious"


def test_insufficient_evidence_state_for_zero_artifacts(client):
    inv = client.post("/api/investigations", json={"title": "Empty Case"}).json()
    hyps = client.post(f"/api/ai/{inv['id']}/hypotheses/evaluate").json()
    assert all(h["status"] == "insufficient_evidence" for h in hyps)
    assert all(h["score"] <= 0.35 for h in hyps)


def test_insufficient_evidence_state_for_single_orphan_artifact(client):
    inv = client.post("/api/investigations", json={"title": "Single Orphan Case"}).json()
    bundle = {"artifacts": [{"artifact_type": "temp_file", "original_path": "C:\\Temp\\t.tmp", "extracted_values": {}, "suspicious_flag": True}]}
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("o.json", json.dumps(bundle).encode(), "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    hyps = client.post(f"/api/ai/{inv['id']}/hypotheses/evaluate").json()
    assert any(h["status"] == "insufficient_evidence" for h in hyps)


def test_confidence_scores_capped_and_justified(client):
    inv = client.post("/api/investigations", json={"title": "Rollover Cap Case"}).json()
    bundle = {
        "artifacts": [
            {"artifact_type": "browser_download", "original_path": "C:\\d.exe", "extracted_values": {}, "suspicious_flag": True},
            {"artifact_type": "event_log", "original_path": "Security.evtx", "extracted_values": {"status": "log_rollover_gap"}, "suspicious_flag": False},
        ]
    }
    client.post("/api/evidence/upload", data={"investigation_id": inv["id"], "evidence_type": "ARTIFACT_ARCHIVE"}, files={"file": ("r.json", json.dumps(bundle).encode(), "application/json")})
    client.post(f"/api/artifacts/analyze/{inv['id']}", json={})
    hyps = client.post(f"/api/ai/{inv['id']}/hypotheses/evaluate").json()
    assert all(h["score"] <= 0.85 for h in hyps)


def test_evidence_correlation_groups_prevent_double_counting():
    arts = [
        ForensicArtifact(id="A1", artifact_type="lnk_file", correlation_group="GRP-EXEC-1", original_path="a.lnk", extracted_values={}),
        ForensicArtifact(id="A2", artifact_type="prefetch", correlation_group="GRP-EXEC-1", original_path="a.pf", extracted_values={}),
        ForensicArtifact(id="A3", artifact_type="event_log", correlation_group="GRP-EXEC-1", original_path="sec.evtx", extracted_values={}),
    ]
    clusters = _cluster_dependent_artifacts(arts)
    assert len(clusters) == 1
    assert clusters[0]["independent_weight"] == 1
    assert set(clusters[0]["artifacts"]) == {"A1", "A2", "A3"}
