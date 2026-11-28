"""Module D: Forensic Timeline Reconstruction API."""
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Investigation, TimelineEvent
from app.schemas import TimelineEventOut
from app.services.timeline_engine import reconstruct_timeline

router = APIRouter(prefix="/api/timeline", tags=["Timeline"])


@router.get("/{investigation_id}", response_model=List[TimelineEventOut])
def get_timeline(
    investigation_id: str,
    event_type: Optional[str] = None,
    user_account: Optional[str] = None,
    severity: Optional[str] = None,
    inconsistency_only: bool = False,
    db: Session = Depends(get_db),
):
    q = db.query(TimelineEvent).filter(TimelineEvent.investigation_id == investigation_id)
    if event_type and event_type != "all":
        q = q.filter(TimelineEvent.event_type == event_type)
    if user_account and user_account != "all":
        q = q.filter(TimelineEvent.user_account == user_account)
    if severity and severity != "all":
        q = q.filter(TimelineEvent.severity == severity)
    if inconsistency_only:
        q = q.filter(TimelineEvent.inconsistency_flag.is_(True))
    return q.order_by(TimelineEvent.timestamp_utc.asc()).all()


@router.post("/{investigation_id}/reconstruct")
def rebuild_timeline(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return reconstruct_timeline(db, inv)
