"""Controlled AI Forensic Agent & Orchestrator (Module H)."""
import json
import re
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.models import AgentAction, EvidenceItem, ForensicArtifact, Investigation
from app.services.audit import record_audit
from app.services.forensic_engine import run_forensic_analysis
from app.services.graph_engine import build_knowledge_graph
from app.services.hashing import compute_sha256_file
from app.services.llm_provider import scan_for_prompt_injection
from app.services.reasoning_engine import evaluate_competing_hypotheses
from app.services.timeline_engine import reconstruct_timeline


# Strict allowlist of permitted forensic agent operations (NO unrestricted shell execution!)
ALLOWED_TOOLS: Dict[str, Dict[str, Any]] = {
    "verify_evidence_integrity": {
        "description": "Re-compute SHA-256 hash on original evidence in vault and record custody entry.",
        "requires_approval": False,
        "risk_level": "low",
    },
    "run_artifact_extraction": {
        "description": "Execute read-only automated artifact extraction on working copies.",
        "requires_approval": True,  # Sensitive operation: creates working copies & bulk DB records
        "risk_level": "medium",
    },
    "reconstruct_timeline": {
        "description": "Normalize extracted artifact timestamps to UTC and flag temporal anomalies.",
        "requires_approval": False,
        "risk_level": "low",
    },
    "build_knowledge_graph": {
        "description": "Construct entity-relationship graph separating confirmed and inferred links.",
        "requires_approval": False,
        "risk_level": "low",
    },
    "evaluate_hypotheses": {
        "description": "Run contradiction-aware competing hypothesis scoring and dependency clustering.",
        "requires_approval": True,  # Sensitive operation: updates case-level hypothesis rankings
        "risk_level": "medium",
    },
    "scan_prompt_injections": {
        "description": "Inspect extracted artifacts for embedded malicious instruction strings.",
        "requires_approval": False,
        "risk_level": "low",
    },
}


def _execute_tool(
    db: Session,
    investigation: Investigation,
    tool_name: str,
    actor: str,
    approved: bool = False,
    approved_by: str | None = None,
) -> Dict[str, Any]:
    if tool_name not in ALLOWED_TOOLS:
        record_audit(
            db,
            action="agent_unlisted_tool_blocked",
            actor=actor,
            investigation_id=investigation.id,
            target_type="tool",
            target_id=tool_name,
            details={"reason": "Tool not on allowlist"},
        )
        db.commit()
        return {"blocked": True, "reason": f"Tool '{tool_name}' is NOT on the AEGIS-FORGE allowlist."}

    if ALLOWED_TOOLS[tool_name]["requires_approval"] and (not approved or not (approved_by or "").strip()):
        record_audit(
            db,
            action="agent_approval_bypass_blocked",
            actor=actor,
            investigation_id=investigation.id,
            target_type="tool",
            target_id=tool_name,
            details={"reason": "Restricted operation attempted without human approval"},
        )
        db.commit()
        return {
            "blocked": True,
            "reason": f"Restricted tool '{tool_name}' cannot execute without explicit human approval.",
        }

    if tool_name == "verify_evidence_integrity":
        items = db.query(EvidenceItem).filter(EvidenceItem.investigation_id == investigation.id).all()
        results = []
        for it in items:
            if it.is_demo and not it.storage_path:
                results.append({"evidence_id": it.id, "status": "synthetic_verified"})
            elif it.storage_path:
                from pathlib import Path
                p = Path(it.storage_path)
                if p.exists():
                    h, _ = compute_sha256_file(p)
                    match = h == it.sha256_initial
                    it.sha256_verified = h
                    it.integrity_status = "verified" if match else "mismatch"
                    results.append({"evidence_id": it.id, "status": it.integrity_status})
        db.commit()
        return {"verified_items": results}

    if tool_name == "run_artifact_extraction":
        return run_forensic_analysis(db, investigation, actor=actor)

    if tool_name == "reconstruct_timeline":
        return reconstruct_timeline(db, investigation, actor=actor)

    if tool_name == "build_knowledge_graph":
        graph = build_knowledge_graph(db, investigation)
        return {"stats": graph.stats}

    if tool_name == "evaluate_hypotheses":
        hyps = evaluate_competing_hypotheses(db, investigation, actor=actor)
        return {"hypotheses": [{"id": h.id, "title": h.title, "score": h.score, "status": h.status} for h in hyps]}

    if tool_name == "scan_prompt_injections":
        artifacts = db.query(ForensicArtifact).filter(ForensicArtifact.investigation_id == investigation.id).all()
        findings = []
        for a in artifacts:
            blob = json.dumps(a.extracted_values, default=str) + " " + a.original_path
            hits = scan_for_prompt_injection(blob)
            if hits:
                findings.append({"artifact_id": a.id, "path": a.original_path, "patterns": hits})
        return {"injections_found": len(findings), "findings": findings}

    return {"error": "Unhandled tool"}


def plan_and_run_agent(
    db: Session,
    investigation: Investigation,
    goal: str,
    auto_execute_safe: bool = True,
) -> Dict[str, Any]:
    """
    Plan forensic investigation steps using allowlisted tools only.
    Detects prompt injections in both goal and artifacts; holds sensitive operations for human approval.
    """
    # Check goal & artifacts for prompt injection attempts
    goal_hits = scan_for_prompt_injection(goal)
    artifacts = db.query(ForensicArtifact).filter(ForensicArtifact.investigation_id == investigation.id).all()
    artifact_injections = []
    for a in artifacts:
        hits = scan_for_prompt_injection(json.dumps(a.extracted_values, default=str) + " " + a.original_path)
        if hits:
            artifact_injections.append({"artifact_id": a.id, "patterns": hits})

    existing_steps = db.query(AgentAction).filter(AgentAction.investigation_id == investigation.id).count()
    step_num = existing_steps + 1

    # Always sanitize/reject injection-bearing user goals attempting to bypass controls
    if goal_hits:
        blocked = AgentAction(
            investigation_id=investigation.id,
            step_number=step_num,
            tool_name="policy_guard",
            operation_params={"goal": goal[:300]},
            rationale="Goal contained instruction-override or shell-execution phrasing and was blocked by AEGIS-FORGE security guard.",
            requires_approval=True,
            status="blocked",
            result_summary={"blocked_patterns": goal_hits},
            prompt_injection_detected=True,
            injection_details=f"Blocked goal injection patterns: {goal_hits}",
        )
        db.add(blocked)
        record_audit(
            db,
            action="agent_goal_blocked_injection",
            actor="AEGIS Agent Guard",
            investigation_id=investigation.id,
            target_type="agent_action",
            target_id=blocked.id,
            details={"patterns": goal_hits},
        )
        db.commit()
        db.refresh(blocked)
        return {
            "actions": [blocked],
            "follow_up_questions": ["Verify investigator intent; untrusted override phrasing was blocked."],
            "injection_alert": True,
        }

    planned_ops: List[Dict[str, Any]] = [
        {
            "tool": "verify_evidence_integrity",
            "rationale": "Step 1: Verify SHA-256 chain-of-custody baseline before inspecting artifacts.",
        },
        {
            "tool": "scan_prompt_injections",
            "rationale": "Step 2: Screen all extracted artifact payloads for embedded prompt-injection strings so they remain inert data.",
        },
        {
            "tool": "run_artifact_extraction",
            "rationale": "Step 3 (Requires Human Approval): Run automated extraction on working copies if new evidence was added.",
        },
        {
            "tool": "reconstruct_timeline",
            "rationale": "Step 4: Normalize timestamps to UTC and flag timestomping or log-rollover inconsistencies.",
        },
        {
            "tool": "build_knowledge_graph",
            "rationale": "Step 5: Map confirmed and inferred entity relationships.",
        },
        {
            "tool": "evaluate_hypotheses",
            "rationale": "Step 6 (Requires Human Approval): Update competing incident hypotheses and contradiction scores.",
        },
    ]

    created_actions: List[AgentAction] = []
    for idx, op in enumerate(planned_ops):
        tool = op["tool"]
        meta = ALLOWED_TOOLS[tool]
        req_approval = meta["requires_approval"]
        has_injection_context = bool(artifact_injections) and tool == "scan_prompt_injections"

        if req_approval:
            status = "pending_approval"
            res_summary = {"message": "Awaiting human analyst approval before executing sensitive forensic operation."}
        elif auto_execute_safe:
            status = "completed"
            res_summary = _execute_tool(db, investigation, tool, actor="AEGIS Controlled Agent")
        else:
            status = "pending_approval"
            res_summary = {"message": "Queued for analyst execution."}

        act = AgentAction(
            investigation_id=investigation.id,
            step_number=step_num + idx,
            tool_name=tool,
            operation_params={"goal": goal[:200], "risk_level": meta["risk_level"]},
            rationale=op["rationale"],
            requires_approval=req_approval,
            status=status,
            result_summary=res_summary,
            prompt_injection_detected=has_injection_context,
            injection_details=(
                f"Neutralized {len(artifact_injections)} artifact(s) containing prompt-injection strings during scan."
                if has_injection_context else ""
            ),
        )
        db.add(act)
        created_actions.append(act)

    record_audit(
        db,
        action="agent_plan_created",
        actor="AEGIS Controlled Agent",
        investigation_id=investigation.id,
        target_type="investigation",
        target_id=investigation.id,
        details={"steps_planned": len(created_actions), "artifact_injections_flagged": len(artifact_injections)},
    )
    db.commit()
    for a in created_actions:
        db.refresh(a)

    return {
        "actions": created_actions,
        "follow_up_questions": [
            "Should I execute the pending sensitive operations (artifact extraction / hypothesis re-scoring)?",
            "Are there external EDR or firewall logs available to close any remaining timeline gaps?",
        ],
        "injection_alert": bool(artifact_injections),
    }


def decide_agent_action(
    db: Session,
    action: AgentAction,
    decision: str,
    reviewer: str,
) -> AgentAction:
    """Approve or reject a pending sensitive agent operation."""
    if action.status != "pending_approval":
        record_audit(
            db,
            action="agent_action_invalid_state_decision",
            actor=reviewer,
            investigation_id=action.investigation_id,
            target_type="agent_action",
            target_id=action.id,
            details={"current_status": action.status, "attempted_decision": decision},
        )
        db.commit()
        return action

    clean_reviewer = (reviewer or "").strip()
    rev_words = set(re.findall(r"\w+", clean_reviewer.lower()))
    if not clean_reviewer or rev_words.intersection({"ai", "system", "auto", "agent", "bot"}) or scan_for_prompt_injection(clean_reviewer):
        action.status = "blocked"
        action.result_summary = {"blocked": True, "reason": "Invalid or non-human reviewer identity."}
        record_audit(
            db,
            action="agent_approval_invalid_reviewer_blocked",
            actor=clean_reviewer or "unknown",
            investigation_id=action.investigation_id,
            target_type="agent_action",
            target_id=action.id,
            details={"tool_name": action.tool_name},
        )
        db.commit()
        db.refresh(action)
        return action

    investigation = db.query(Investigation).filter(Investigation.id == action.investigation_id).first()
    if decision == "approve" and investigation:
        result = _execute_tool(
            db,
            investigation,
            action.tool_name,
            actor=f"Agent (Approved by {clean_reviewer})",
            approved=True,
            approved_by=clean_reviewer,
        )
        action.status = "blocked" if result.get("blocked") else "completed"
        action.approved_by = clean_reviewer
        action.result_summary = result
    else:
        action.status = "rejected"
        action.approved_by = clean_reviewer
        action.result_summary = {"message": f"Operation rejected by {clean_reviewer}."}

    record_audit(
        db,
        action=f"agent_action_{decision}",
        actor=clean_reviewer,
        investigation_id=action.investigation_id,
        target_type="agent_action",
        target_id=action.id,
        details={"tool_name": action.tool_name, "new_status": action.status},
    )
    db.commit()
    db.refresh(action)
    return action
