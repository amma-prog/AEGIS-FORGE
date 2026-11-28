"""Modules F & G: AI Investigation Engine & Competing Hypotheses API."""
from typing import List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Hypothesis, Investigation
from app.schemas import AIInvestigationResponse, AIQueryRequest, HypothesisOut
from app.services.reasoning_engine import evaluate_competing_hypotheses, investigate_with_ai

router = APIRouter(prefix="/api/ai", tags=["AI Investigator & Hypotheses"])


@router.post("/{investigation_id}/investigate", response_model=AIInvestigationResponse)
def run_ai_investigation(investigation_id: str, payload: AIQueryRequest, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return investigate_with_ai(db, inv, payload.question)


@router.get("/{investigation_id}/hypotheses", response_model=List[HypothesisOut])
def list_hypotheses(investigation_id: str, db: Session = Depends(get_db)):
    return (
        db.query(Hypothesis)
        .filter(Hypothesis.investigation_id == investigation_id)
        .order_by(Hypothesis.score.desc())
        .all()
    )


@router.post("/{investigation_id}/hypotheses/evaluate", response_model=List[HypothesisOut])
def reevaluate_hypotheses(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return evaluate_competing_hypotheses(db, inv)
