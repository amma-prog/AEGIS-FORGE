"""Module J: Forensic Report Generator API (PDF, JSON, CSV)."""
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Investigation
from app.services.report_generator import (
    assemble_report_payload,
    generate_csv_export,
    generate_json_export,
    generate_pdf_report,
)

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("/{investigation_id}/preview")
def preview_report(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return assemble_report_payload(db, inv)


@router.get("/{investigation_id}/pdf")
def export_pdf(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    pdf_path = generate_pdf_report(db, inv)
    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=f"{inv.id}_forensic_report.pdf",
    )


@router.get("/{investigation_id}/json")
def export_json(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return Response(
        content=generate_json_export(db, inv),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{inv.id}_report.json"'},
    )


@router.get("/{investigation_id}/csv")
def export_csv(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return Response(
        content=generate_csv_export(db, inv),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{inv.id}_timeline_artifacts.csv"'},
    )
