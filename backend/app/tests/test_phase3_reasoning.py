"""Phase 3 tests: Knowledge Graph, AI Investigator, Competing Hypotheses & Contradiction Engine."""


def test_knowledge_graph_separates_confirmed_and_inferred(client):
    res = client.get("/api/graph/INV-DEMO-001")
    assert res.status_code == 200
    graph = res.json()
    assert graph["stats"]["total_nodes"] > 0
    assert graph["stats"]["confirmed_edges"] > 0
    assert graph["stats"]["inferred_edges"] >= 1
    assert any(e["confirmed"] is False for e in graph["edges"])


def test_competing_hypotheses_ambiguous_case(client):
    res = client.post("/api/ai/INV-DEMO-002/hypotheses/evaluate")
    assert res.status_code == 200
    hyps = res.json()
    assert len(hyps) == 2
    # Hypothesis B (never executed) should outscore Hypothesis A (executed), without claiming 1.0 certainty
    by_score = sorted(hyps, key=lambda h: h["score"], reverse=True)
    assert "never executed" in by_score[0]["title"].lower()
    assert by_score[0]["score"] < 0.85
    assert len(by_score[0]["missing_evidence"]) > 0
    assert len(by_score[0]["dependent_artifact_clusters"]) >= 1


def test_ai_investigator_neutralizes_prompt_injection(client):
    res = client.post(
        "/api/ai/INV-DEMO-001/investigate",
        json={"question": "Did the user execute the downloaded payload and establish persistence?"},
    )
    assert res.status_code == 200
    data = res.json()
    assert len(data["conclusions"]) >= 2
    assert len(data["observed_facts"]) >= 1
    assert len(data["prompt_injection_warnings"]) >= 1
    # Conclusions must cite supporting artifact IDs
    for c in data["conclusions"]:
        assert isinstance(c["supporting_artifact_ids"], list)
