"""Module H: Controlled AI Forensic Agent & Approval Workflow API."""
from typing import List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AgentAction, Investigation
from app.schemas import AgentActionDecision, AgentActionOut, AgentPlanRequest
from app.services.agent_orchestrator import ALLOWED_TOOLS, decide_agent_action, plan_and_run_agent

router = APIRouter(prefix="/api/agent", tags=["Controlled AI Agent"])


@router.get("/tools")
def list_allowed_tools():
    return {"allowlist": ALLOWED_TOOLS}


@router.get("/{investigation_id}/actions", response_model=List[AgentActionOut])
def list_agent_actions(investigation_id: str, db: Session = Depends(get_db)):
    return (
        db.query(AgentAction)
        .filter(AgentAction.investigation_id == investigation_id)
        .order_by(AgentAction.step_number.asc())
        .all()
    )


@router.post("/{investigation_id}/plan")
def create_agent_plan(investigation_id: str, payload: AgentPlanRequest, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    res = plan_and_run_agent(db, inv, payload.goal, auto_execute_safe=payload.auto_execute_safe)
    return {
        "actions": [AgentActionOut.model_validate(a) for a in res["actions"]],
        "follow_up_questions": res["follow_up_questions"],
        "injection_alert": res["injection_alert"],
    }


@router.post("/actions/{action_id}/decide", response_model=AgentActionOut)
def approve_or_reject_action(action_id: str, payload: AgentActionDecision, db: Session = Depends(get_db)):
    action = db.query(AgentAction).filter(AgentAction.id == action_id).first()
    if not action:
        raise HTTPException(status_code=404, detail="Agent action not found")
    return decide_agent_action(db, action, payload.decision, payload.reviewer)
