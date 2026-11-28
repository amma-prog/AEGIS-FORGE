"""Module C: Automated Forensic Analysis & Artifact Explorer API."""
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ForensicArtifact, Investigation
from app.schemas import AnalysisRunRequest, ArtifactOut
from app.services.forensic_engine import detect_forensic_tools, run_forensic_analysis

router = APIRouter(prefix="/api/artifacts", tags=["Artifacts"])


@router.get("", response_model=List[ArtifactOut])
def list_artifacts(
    investigation_id: str,
    artifact_type: Optional[str] = None,
    suspicious_only: bool = False,
    db: Session = Depends(get_db),
):
    q = db.query(ForensicArtifact).filter(ForensicArtifact.investigation_id == investigation_id)
    if artifact_type and artifact_type != "all":
        q = q.filter(ForensicArtifact.artifact_type == artifact_type)
    if suspicious_only:
        q = q.filter(ForensicArtifact.suspicious_flag.is_(True))
    return q.order_by(ForensicArtifact.timestamp_utc.asc().nulls_last()).all()


@router.post("/analyze/{investigation_id}")
def trigger_analysis(investigation_id: str, payload: AnalysisRunRequest, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return run_forensic_analysis(db, inv, evidence_id=payload.evidence_id, actor=payload.actor)


@router.get("/tools/status")
def get_tool_capabilities():
    return detect_forensic_tools()
