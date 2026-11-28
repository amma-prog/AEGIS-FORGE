"""Module E: Forensic Knowledge Graph API."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Investigation
from app.schemas import KnowledgeGraphOut
from app.services.graph_engine import build_knowledge_graph

router = APIRouter(prefix="/api/graph", tags=["Knowledge Graph"])


@router.get("/{investigation_id}", response_model=KnowledgeGraphOut)
def get_knowledge_graph(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return build_knowledge_graph(db, inv)
