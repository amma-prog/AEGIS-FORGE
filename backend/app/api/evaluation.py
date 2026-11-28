"""Scientific Evaluation Benchmark API."""
from typing import List
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import EvaluationRun
from app.schemas import EvaluationRunOut
from app.services.evaluation_runner import run_comparative_evaluation

router = APIRouter(prefix="/api/evaluation", tags=["Evaluation"])


@router.get("/runs", response_model=List[EvaluationRunOut])
def list_evaluation_runs(db: Session = Depends(get_db)):
    return db.query(EvaluationRun).order_by(EvaluationRun.executed_at.desc()).limit(40).all()


@router.post("/run", response_model=List[EvaluationRunOut])
def trigger_evaluation(db: Session = Depends(get_db)):
    return run_comparative_evaluation(db)
