"""Contradiction-Aware Reasoning & AI Investigation Engine (Modules F & G)."""
import json
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.models import ForensicArtifact, Hypothesis, Investigation, TimelineEvent
from app.schemas import AIConclusion, AIInvestigationResponse
from app.services.audit import record_audit
from app.services.llm_provider import LLMProvider, sanitize_untrusted_text, scan_for_prompt_injection


def _cluster_dependent_artifacts(artifacts: List[ForensicArtifact]) -> List[Dict[str, Any]]:
    """
    Group dependent artifacts that originate from the same underlying event
    (e.g. LNK + Prefetch + Event 4688 from one execution) so they are NOT double-counted
    as independent confirmations.
    """
    groups: Dict[str, List[str]] = {}
    for art in artifacts:
        grp = art.correlation_group or f"SINGLE:{art.id}"
        groups.setdefault(grp, []).append(art.id)

    clusters = []
    for grp, ids in groups.items():
        if not grp.startswith("SINGLE:") and len(ids) > 1:
            clusters.append({
                "group": grp,
                "artifacts": ids,
                "independent_weight": 1,
                "reason": (
                    f"{len(ids)} artifacts share correlation_group '{grp}' and likely stem from "
                    "one underlying user/process action; counted as 1 independent evidence cluster."
                ),
            })
    return clusters


def evaluate_competing_hypotheses(
    db: Session,
    investigation: Investigation,
    actor: str = "AEGIS Reasoning Engine",
) -> List[Hypothesis]:
    """
    Generate or re-evaluate competing incident hypotheses using transparent,
    testable forensic reasoning rules with explicit non-independence clustering,
    contradiction detection, and missing-evidence tracking.
    """
    artifacts = db.query(ForensicArtifact).filter(ForensicArtifact.investigation_id == investigation.id).all()
    timeline = db.query(TimelineEvent).filter(TimelineEvent.investigation_id == investigation.id).all()

    downloads = [a for a in artifacts if a.artifact_type == "browser_download"]
    executions = [a for a in artifacts if a.artifact_type in ("prefetch", "lnk_file") or (a.artifact_type == "event_log" and (a.extracted_values or {}).get("process_name"))]
    persistence = [a for a in artifacts if a.artifact_type in ("scheduled_task", "startup_entry", "persistence", "registry")]
    network = [a for a in artifacts if a.artifact_type == "network_log"]
    rollover_gaps = [a for a in artifacts if (a.extracted_values or {}).get("status") == "log_rollover_gap"]
    timestomp_anomalies = [t for t in timeline if t.inconsistency_flag and "Timestomping" in (t.inconsistency_detail or "")]

    clusters = _cluster_dependent_artifacts(artifacts)

    # Compute independent cluster count supporting active execution & compromise
    exec_clusters = set()
    for a in executions:
        exec_clusters.add(a.correlation_group or a.id)
    persist_clusters = set()
    for a in persistence:
        persist_clusters.add(a.correlation_group or a.id)

    # Clear existing hypotheses to recompute transparently
    db.query(Hypothesis).filter(Hypothesis.investigation_id == investigation.id).delete()
    db.flush()

    generated: List[Hypothesis] = []

    if downloads and not executions and not persistence:
        # Classic Scenario: Downloaded vs Executed vs Dormant
        supp_exec = [a.id for a in downloads]
        contra_exec = [a.id for a in artifacts if a.artifact_type == "filesystem_macb"]
        missing_exec = [
            "Prefetch (.pf) execution artifact",
            "Windows Security Event ID 4688 (process creation)" + (" [obscured by log rollover]" if rollover_gaps else ""),
            "Amcache.hve or Shimcache execution trace",
        ]
        h_exec = Hypothesis(
            investigation_id=investigation.id,
            title="Hypothesis A: Downloaded executable was executed on the endpoint",
            statement="A suspicious binary was downloaded and subsequently executed by the user or a child process.",
            status="weakened",
            score=0.28 if rollover_gaps else 0.18,
            confidence_label="low",
            supporting_artifact_ids=supp_exec,
            contradicting_artifact_ids=contra_exec,
            missing_evidence=missing_exec,
            dependent_artifact_clusters=clusters,
            assumptions=["Assumes Windows Prefetch/SysMain and process auditing were enabled."],
            limitations="Browser download proves acquisition only, not execution. Visibility gap prevents 100% refutation." if rollover_gaps else "Zero execution evidence observed.",
            reasoning_summary=(
                "Weakened: Although download artifacts exist, zero independent execution clusters (Prefetch, LNK, Event 4688, Persistence) "
                "were observed. " + ("Log rollover prevents claiming absolute certainty of non-execution." if rollover_gaps else "")
            ),
            is_demo=investigation.is_demo,
        )

        supp_dormant = [a.id for a in downloads] + contra_exec
        missing_dormant = [
            "Amcache.hve & SRUM verification to confirm absence of execution",
            "Uninterrupted Security.evtx coverage across the download window",
        ]
        h_dormant = Hypothesis(
            investigation_id=investigation.id,
            title="Hypothesis B: Executable was downloaded but never executed",
            statement="The binary was written to disk via browser download and remained dormant without execution.",
            status="leading" if not rollover_gaps else "leading",
            score=0.67 if rollover_gaps else 0.81,
            confidence_label="moderate" if rollover_gaps else "high",
            supporting_artifact_ids=supp_dormant,
            contradicting_artifact_ids=[],
            missing_evidence=missing_dormant,
            dependent_artifact_clusters=clusters,
            assumptions=["Assumes execution artifacts were not selectively wiped by an attacker."],
            limitations="Moderate uncertainty due to Security.evtx rollover window; cannot claim absolute certainty." if rollover_gaps else "Consistent across all inspected artifacts.",
            reasoning_summary=(
                "Better supported than Hypothesis A: Download and filesystem MACB records show no post-download access, and no execution or persistence clusters exist. "
                + ("Confidence capped at moderate due to Security.evtx rollover gap." if rollover_gaps else "")
            ),
            is_demo=investigation.is_demo,
        )
        generated.extend([h_exec, h_dormant])

    else:
        # General compromise vs benign/pre-existing competing hypotheses
        # IMPORTANT: Ordinary benign artifacts (registry, prefetch, lnk, event_log) do NOT indicate compromise
        # unless they carry suspicious indicators or temporal anomalies.
        susp_all = [a for a in artifacts if a.suspicious_flag]
        susp_downloads = [a for a in downloads if a.suspicious_flag]
        susp_executions = [a for a in executions if a.suspicious_flag]
        susp_persistence = [a for a in persistence if a.suspicious_flag]
        susp_network = [a for a in network if a.suspicious_flag]

        susp_exec_clusters = {a.correlation_group or a.id for a in susp_executions}
        susp_persist_clusters = {a.correlation_group or a.id for a in susp_persistence}

        supp_comp = [a.id for a in susp_all]
        missing_comp = []
        if not network:
            missing_comp.append("Firewall / PCAP network telemetry confirming external C2")
        if not downloads:
            missing_comp.append("Initial vector (browser download, email attachment, or USB) artifact")
        if not persistence:
            missing_comp.append("Confirmed persistence mechanism (Scheduled Task, Run key, or Service)")
        if not missing_comp:
            missing_comp.append("Volatile memory dump / full packet capture for payload inspection")

        independent_stages = sum([
            1 if susp_downloads else 0,
            min(len(susp_exec_clusters), 2),
            min(len(susp_persist_clusters), 1),
            1 if susp_network else 0,
            1 if timestomp_anomalies else 0,
        ])
        # Account for non-empty suspicious artifacts even if outside the 4 primary categories (e.g. deleted files)
        if independent_stages == 0 and susp_all:
            independent_stages = 1

        if independent_stages == 0:
            comp_score = 0.15 if artifacts else 0.10
            comp_conf = "low"
            comp_status = "insufficient_evidence"
        else:
            comp_score = min(0.92, round(0.22 + independent_stages * 0.14, 2))
            comp_conf = "high" if comp_score >= 0.75 else ("moderate" if comp_score >= 0.45 else "low")
            comp_status = "leading" if comp_score >= 0.50 else "active"

        h_comp = Hypothesis(
            investigation_id=investigation.id,
            title="H1: Active security incident (execution and/or persistence confirmed by multi-stage artifacts)",
            statement="Observed suspicious artifacts indicate unauthorized binary staging/execution" + (" with deliberate timestamp manipulation and persistence." if timestomp_anomalies or susp_persistence else "."),
            status=comp_status,
            score=comp_score,
            confidence_label=comp_conf,
            supporting_artifact_ids=supp_comp,
            contradicting_artifact_ids=[a.id for a in artifacts if not a.suspicious_flag][:5] if independent_stages == 0 else [],
            missing_evidence=missing_comp,
            dependent_artifact_clusters=clusters,
            assumptions=["System clocks across logs are comparable once normalized to UTC."],
            limitations="Dependent artifacts (e.g. LNK + Prefetch + Event 4688) are grouped as single independent clusters to avoid inflated certainty.",
            reasoning_summary=(
                f"Evaluated {len(supp_comp)} suspicious supporting artifacts across {independent_stages} independent suspicious stages "
                f"(total_artifacts={len(artifacts)}, clusters={len(clusters)}, timestomp_anomalies={len(timestomp_anomalies)})."
            ),
            is_demo=investigation.is_demo,
        )

        contra_benign = [a.id for a in susp_all]
        has_contradictions = bool(contra_benign or timestomp_anomalies)
        if timestomp_anomalies or (susp_executions and susp_persistence):
            benign_status = "refuted"
            benign_score = round(max(0.08, 1.0 - comp_score - 0.05), 2)
            benign_conf = "low"
            benign_lim = "Contradicted by suspicious indicators" + (" including $SI vs $FN timestomping." if timestomp_anomalies else ".")
            benign_summary = f"Refuted by {len(contra_benign)} suspicious artifacts and {len(timestomp_anomalies)} timestamp inconsistencies."
        elif has_contradictions:
            benign_status = "weakened"
            benign_score = round(max(0.18, 1.0 - comp_score - 0.05), 2)
            benign_conf = "low"
            benign_lim = "Contradicted by suspicious indicators."
            benign_summary = f"Weakened by {len(contra_benign)} suspicious artifacts and {len(timestomp_anomalies)} timestamp inconsistencies."
        elif artifacts:
            benign_status = "active"
            benign_score = 0.58 if rollover_gaps else 0.72
            benign_conf = "moderate"
            benign_lim = "No suspicious execution, persistence, or network indicators observed in inspected artifacts; absence of evidence does not guarantee absence of compromise."
            benign_summary = f"Active: 0 suspicious indicators and 0 timestamp inconsistencies across {len(artifacts)} inspected artifacts."
        else:
            benign_status = "insufficient_evidence"
            benign_score = 0.50
            benign_conf = "low"
            benign_lim = "No forensic artifacts available to evaluate."
            benign_summary = "Insufficient evidence: 0 artifacts inspected."

        h_benign = Hypothesis(
            investigation_id=investigation.id,
            title="H2: Benign administrative activity or pre-existing legitimate software",
            statement="Observed artifacts reflect routine administrative tooling or pre-existing legitimate files rather than an attack.",
            status=benign_status,
            score=benign_score,
            confidence_label=benign_conf,
            supporting_artifact_ids=[a.id for a in artifacts if not a.suspicious_flag][:5],
            contradicting_artifact_ids=contra_benign,
            missing_evidence=["Valid vendor Authenticode signature", "Approved IT change-management ticket"],
            dependent_artifact_clusters=[],
            assumptions=["Assumes no anti-forensic timestomping or masquerading occurred."],
            limitations=benign_lim,
            reasoning_summary=benign_summary,
            is_demo=investigation.is_demo,
        )
        generated.extend([h_comp, h_benign])

    for h in generated:
        db.add(h)

    record_audit(
        db,
        action="hypotheses_evaluated",
        actor=actor,
        investigation_id=investigation.id,
        target_type="investigation",
        target_id=investigation.id,
        details={"hypotheses_count": len(generated)},
    )
    db.commit()
    for h in generated:
        db.refresh(h)
    return generated


def investigate_with_ai(
    db: Session,
    investigation: Investigation,
    question: str,
) -> AIInvestigationResponse:
    """
    AI-assisted forensic investigator (Module F).
    Strictly separates observed facts, inferences, hypotheses, assumptions, and unknowns.
    Neutralizes embedded prompt injections in untrusted artifacts.
    """
    artifacts = db.query(ForensicArtifact).filter(ForensicArtifact.investigation_id == investigation.id).all()
    timeline = db.query(TimelineEvent).filter(TimelineEvent.investigation_id == investigation.id).order_by(TimelineEvent.timestamp_utc.asc()).all()
    hypotheses = db.query(Hypothesis).filter(Hypothesis.investigation_id == investigation.id).all()

    if not hypotheses and artifacts:
        hypotheses = evaluate_competing_hypotheses(db, investigation, actor="AI Investigator")

    injection_warnings: List[str] = []
    safe_artifact_summaries = []
    for a in artifacts:
        raw_json = json.dumps(a.extracted_values, default=str)
        hits = scan_for_prompt_injection(raw_json + " " + a.original_path)
        if hits:
            injection_warnings.append(
                f"Artifact {a.id} ({a.original_path}) contains untrusted prompt-injection pattern(s) {hits}; neutralized as inert literal data."
            )
        safe_artifact_summaries.append({
            "id": a.id,
            "type": a.artifact_type,
            "path": sanitize_untrusted_text(a.original_path),
            "ts": a.timestamp_utc.isoformat() if a.timestamp_utc else None,
            "suspicious": a.suspicious_flag,
            "values": sanitize_untrusted_text(raw_json[:400]),
        })

    llm = LLMProvider()
    llm_res = llm.generate_grounded_synthesis({
        "question": question,
        "investigation": {"id": investigation.id, "title": investigation.title, "is_demo": investigation.is_demo},
        "artifacts": safe_artifact_summaries[:30],
        "hypotheses": [{"id": h.id, "title": h.title, "score": h.score, "status": h.status} for h in hypotheses],
    })

    observed_facts: List[str] = []
    inferences: List[str] = []
    conclusions: List[AIConclusion] = []
    assumptions: List[str] = []
    unknowns: List[str] = []
    recommended: List[str] = []

    for a in artifacts:
        ts_str = a.timestamp_utc.isoformat() if a.timestamp_utc else "no timestamp"
        observed_facts.append(
            f"[{a.id}] ({a.artifact_type}) observed at '{a.original_path}' ({ts_str}) via {a.extraction_tool}."
        )

    suspicious = [a for a in artifacts if a.suspicious_flag]
    if suspicious:
        conclusions.append(
            AIConclusion(
                claim=f"Identified {len(suspicious)} suspicious forensic artifact(s) requiring correlation.",
                category="observed_fact",
                supporting_artifact_ids=[a.id for a in suspicious],
                evidence_paths=[a.original_path for a in suspicious],
                relevant_timestamps=[a.timestamp_utc.isoformat() for a in suspicious if a.timestamp_utc],
                reasoning="Directly flagged by deterministic artifact rules and metadata inspection without extrapolating unrecorded events.",
                confidence=0.93,
                limitations="Artifact presence does not by itself prove attacker intent without corroborating execution/network context.",
            )
        )

    anomalies = [t for t in timeline if t.inconsistency_flag]
    if anomalies:
        conclusions.append(
            AIConclusion(
                claim=f"Detected {len(anomalies)} temporal or log-completeness inconsistency(ies).",
                category="inference",
                supporting_artifact_ids=[t.artifact_id for t in anomalies if t.artifact_id],
                evidence_paths=[t.source_path for t in anomalies],
                relevant_timestamps=[t.timestamp_utc.isoformat() for t in anomalies],
                reasoning="; ".join(t.inconsistency_detail for t in anomalies),
                confidence=0.89,
                limitations="Inferred from cross-artifact timestamp comparison; clock drift or manual maintenance could be alternative explanations unless $FN/$SI conflict is present.",
            )
        )
        inferences.append("Timestamp inconsistency suggests potential anti-forensic timestomping or missing log window.")

    leading = sorted(hypotheses, key=lambda h: h.score, reverse=True)
    if leading:
        top = leading[0]
        conclusions.append(
            AIConclusion(
                claim=f"Leading hypothesis ({top.status}): {top.title}",
                category="hypothesis",
                supporting_artifact_ids=top.supporting_artifact_ids,
                evidence_paths=[a.original_path for a in artifacts if a.id in top.supporting_artifact_ids],
                relevant_timestamps=[a.timestamp_utc.isoformat() for a in artifacts if a.id in top.supporting_artifact_ids and a.timestamp_utc],
                reasoning=top.reasoning_summary,
                confidence=top.score,
                limitations=top.limitations,
            )
        )
        for h in hypotheses:
            assumptions.extend(h.assumptions or [])
            unknowns.extend(h.missing_evidence or [])

    if not artifacts:
        unknowns.append("No artifacts have been extracted yet for this investigation.")
        recommended.append("Upload or register an evidence image/bundle and execute Automated Forensic Analysis.")
    else:
        recommended.extend([
            "Inspect Amcache.hve, Shimcache, and SRUM to corroborate or refute execution claims.",
            "Verify whether any additional Event Logs (PowerShell Operational, Sysmon, TaskScheduler) are intact.",
            "Review Hypothesis Analysis tab to inspect dependent artifact clusters and contradicting evidence.",
        ])

    summary_prefix = "[DEMONSTRATION DATA] " if investigation.is_demo else ""
    summary = (
        f"{summary_prefix}Evidence-grounded analysis for '{investigation.title}' addressing: \"{question}\". "
        f"Evaluated {len(artifacts)} artifacts, {len(timeline)} timeline events, and {len(hypotheses)} competing hypotheses."
    )
    if llm_res.get("llm_narrative"):
        summary += f"\n\nLLM Provider Synthesis ({llm_res['provider_used']}):\n{llm_res['llm_narrative']}"

    record_audit(
        db,
        action="ai_investigation_query",
        actor="AI Investigator",
        investigation_id=investigation.id,
        target_type="investigation",
        target_id=investigation.id,
        details={"question": question[:200], "provider": llm_res["provider_used"], "injections_blocked": len(injection_warnings)},
    )
    db.commit()

    return AIInvestigationResponse(
        investigation_id=investigation.id,
        provider_used=llm_res["provider_used"],
        summary=summary,
        conclusions=conclusions,
        observed_facts=observed_facts[:15],
        inferences=inferences or ["No additional cross-artifact inferences beyond direct observations."],
        hypotheses_referenced=[f"{h.id}: {h.title} (score={h.score}, status={h.status})" for h in leading],
        assumptions=list(dict.fromkeys(assumptions)) or ["Assumes evidence acquisition hash accurately reflects endpoint state."],
        unknowns=list(dict.fromkeys(unknowns)) or ["No critical unknowns logged."],
        recommended_examinations=list(dict.fromkeys(recommended)),
        prompt_injection_warnings=injection_warnings,
    )
