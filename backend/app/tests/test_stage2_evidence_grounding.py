"""Stage 2: Evidence-Grounded AI & Strict Citation Validation Tests (10 tests)."""
from app.schemas import AIConclusion
from app.services.reasoning_engine import validate_evidence_citations


def test_citation_validator_passes_when_all_ids_exist():
    c = AIConclusion(
        claim="Found dropper in downloads",
        category="observed_fact",
        supporting_artifact_ids=["ART-01"],
        supporting_evidence_ids=["EVD-01"],
        evidence_paths=["C:\\d.exe"],
        relevant_timestamps=[],
        reasoning="Direct trace",
        confidence=0.9,
        limitations="",
    )
    res = validate_evidence_citations([c], {"ART-01"}, {"EVD-01"})
    assert res["passed"] is True
    assert res["valid_claims"] == 1
    assert res["citation_accuracy"] == 1.0


def test_citation_validator_rejects_nonexistent_artifact_id():
    c = AIConclusion(
        claim="Fact citing nonexistent ID",
        category="observed_fact",
        supporting_artifact_ids=["ART-NONEXISTENT"],
        supporting_evidence_ids=[],
        evidence_paths=[],
        relevant_timestamps=[],
        reasoning="Grounded",
        confidence=0.9,
        limitations="",
    )
    res = validate_evidence_citations([c], {"ART-01"}, set())
    assert res["passed"] is False
    assert res["invalid_claims"] == 1


def test_citation_validator_rejects_nonexistent_evidence_id():
    c = AIConclusion(
        claim="Fact citing nonexistent evidence",
        category="observed_fact",
        supporting_artifact_ids=["ART-01"],
        supporting_evidence_ids=["EVD-NONEXISTENT"],
        evidence_paths=[],
        relevant_timestamps=[],
        reasoning="Grounded",
        confidence=0.9,
        limitations="",
    )
    res = validate_evidence_citations([c], {"ART-01"}, {"EVD-01"})
    assert res["passed"] is False


def test_citation_validator_rejects_fact_without_any_citation():
    c = AIConclusion(
        claim="Claim without any artifact or evidence ID",
        category="observed_fact",
        supporting_artifact_ids=[],
        supporting_evidence_ids=[],
        evidence_paths=[],
        relevant_timestamps=[],
        reasoning="Ungrounded statement",
        confidence=0.5,
        limitations="",
    )
    res = validate_evidence_citations([c], {"ART-01"}, {"EVD-01"})
    assert res["passed"] is False
    assert c.citation_valid is False


def test_citation_validator_rejects_hallucinated_id_in_claim_text():
    c = AIConclusion(
        claim="Claim text secretly references ART-FAKE-999 in text",
        category="observed_fact",
        supporting_artifact_ids=["ART-01"],
        supporting_evidence_ids=[],
        evidence_paths=[],
        relevant_timestamps=[],
        reasoning="Look at ART-01",
        confidence=0.9,
        limitations="",
    )
    res = validate_evidence_citations([c], {"ART-01"}, set())
    assert res["passed"] is False
    assert any("ART-FAKE-999" in e for e in res["errors"])


def test_citation_validator_rejects_hallucinated_id_in_llm_narrative():
    c = AIConclusion(
        claim="Valid claim",
        category="observed_fact",
        supporting_artifact_ids=["ART-01"],
        supporting_evidence_ids=[],
        evidence_paths=[],
        relevant_timestamps=[],
        reasoning="ok",
        confidence=0.9,
        limitations="",
    )
    res = validate_evidence_citations([c], {"ART-01"}, set(), narrative_text="LLM hallucinated EVD-FAKE-777.")
    assert res["passed"] is False
    assert any("EVD-FAKE-777" in e for e in res["errors"])


def test_ai_investigator_conclusions_reference_existing_evidence_ids(client):
    res = client.post("/api/ai/INV-DEMO-001/investigate", json={"question": "What happened?"}).json()
    assert res["citation_validation"]["passed"] is True
    assert res["citation_validation"]["citation_accuracy"] == 1.0


def test_ai_investigator_separates_facts_inferences_hypotheses(client):
    res = client.post("/api/ai/INV-DEMO-001/investigate", json={"question": "Summary?"}).json()
    categories = {c["category"] for c in res["conclusions"]}
    assert "observed_fact" in categories
    assert "hypothesis" in categories
    assert len(res["observed_facts"]) > 0
    assert len(res["inferences"]) > 0


def test_ai_investigator_never_invents_artifacts_on_empty_case(client):
    inv = client.post("/api/investigations", json={"title": "Empty Investigation"}).json()
    res = client.post(f"/api/ai/{inv['id']}/investigate", json={"question": "Any evidence?"}).json()
    assert len(res["observed_facts"]) == 0
    assert res["citation_validation"]["passed"] is True


def test_citation_accuracy_metric_calculation():
    c1 = AIConclusion(claim="C1", category="observed_fact", supporting_artifact_ids=["A1"], evidence_paths=[], relevant_timestamps=[], reasoning="", confidence=1.0, limitations="")
    c2 = AIConclusion(claim="C2", category="observed_fact", supporting_artifact_ids=["A_FAKE"], evidence_paths=[], relevant_timestamps=[], reasoning="", confidence=1.0, limitations="")
    res = validate_evidence_citations([c1, c2], {"A1"}, set())
    assert res["citation_accuracy"] == 0.5
