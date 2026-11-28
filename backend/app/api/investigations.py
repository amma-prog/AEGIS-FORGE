"""Module A: Investigation Management & Audit Trail API."""
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AuditLog,
    EvidenceItem,
    ForensicArtifact,
    Hypothesis,
    Investigation,
)
from app.schemas import (
    AuditLogOut,
    InvestigationCreate,
    InvestigationOut,
    InvestigationUpdate,
)
from app.services.audit import record_audit
from app.services.demo_seeder import seed_demo_data

router = APIRouter(prefix="/api/investigations", tags=["Investigations"])


def _enrich(db: Session, inv: Investigation) -> InvestigationOut:
    ev_cnt = db.query(EvidenceItem).filter(EvidenceItem.investigation_id == inv.id).count()
    art_cnt = db.query(ForensicArtifact).filter(ForensicArtifact.investigation_id == inv.id).count()
    susp_cnt = db.query(ForensicArtifact).filter(
        ForensicArtifact.investigation_id == inv.id,
        ForensicArtifact.suspicious_flag.is_(True),
    ).count()
    hyp_cnt = db.query(Hypothesis).filter(Hypothesis.investigation_id == inv.id).count()
    out = InvestigationOut.model_validate(inv)
    out.evidence_count = ev_cnt
    out.artifact_count = art_cnt
    out.suspicious_count = susp_cnt
    out.hypothesis_count = hyp_cnt
    return out


@router.get("", response_model=List[InvestigationOut])
def list_investigations(db: Session = Depends(get_db)):
    items = db.query(Investigation).order_by(Investigation.updated_at.desc()).all()
    return [_enrich(db, it) for it in items]


@router.post("", response_model=InvestigationOut, status_code=status.HTTP_201_CREATED)
def create_investigation(payload: InvestigationCreate, db: Session = Depends(get_db)):
    inv = Investigation(
        title=payload.title,
        description=payload.description,
        incident_type=payload.incident_type,
        investigator=payload.investigator,
        status="open",
        progress=10,
        is_demo=False,
    )
    db.add(inv)
    db.flush()
    record_audit(
        db,
        action="investigation_created",
        actor=payload.investigator,
        investigation_id=inv.id,
        target_type="investigation",
        target_id=inv.id,
        details={"title": inv.title, "incident_type": inv.incident_type},
    )
    db.commit()
    db.refresh(inv)
    return _enrich(db, inv)


@router.get("/{investigation_id}", response_model=InvestigationOut)
def get_investigation(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return _enrich(db, inv)


@router.patch("/{investigation_id}", response_model=InvestigationOut)
def update_investigation(investigation_id: str, payload: InvestigationUpdate, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    changes = payload.model_dump(exclude_unset=True)
    for k, v in changes.items():
        setattr(inv, k, v)

    record_audit(
        db,
        action="investigation_updated",
        actor=inv.investigator,
        investigation_id=inv.id,
        target_type="investigation",
        target_id=inv.id,
        details=changes,
    )
    db.commit()
    db.refresh(inv)
    return _enrich(db, inv)


@router.delete("/{investigation_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_investigation(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    record_audit(
        db,
        action="investigation_deleted",
        actor=inv.investigator,
        investigation_id=None,
        target_type="investigation",
        target_id=inv.id,
        details={"title": inv.title},
    )
    db.delete(inv)
    db.commit()


@router.get("/{investigation_id}/audit-logs", response_model=List[AuditLogOut])
def get_audit_logs(investigation_id: str, db: Session = Depends(get_db)):
    return (
        db.query(AuditLog)
        .filter(AuditLog.investigation_id == investigation_id)
        .order_by(AuditLog.created_at.desc())
        .limit(200)
        .all()
    )


@router.post("/demo/reseed")
def reseed_demo(db: Session = Depends(get_db)):
    return seed_demo_data(db, force=True)
