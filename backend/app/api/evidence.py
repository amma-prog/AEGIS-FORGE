"""Module B: Evidence Acquisition, SHA-256 Verification & Chain of Custody API."""
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import List
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import ChainOfCustodyRecord, EvidenceItem, Investigation, new_id
from app.schemas import EvidenceOut, EvidenceRegisterRequest
from app.services.audit import record_audit
from app.services.hashing import compute_sha256_file, set_read_only

router = APIRouter(prefix="/api/evidence", tags=["Evidence"])


def _safe_filename(name: str) -> str:
    base = Path(name).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    return cleaned or "evidence.bin"


@router.get("", response_model=List[EvidenceOut])
def list_evidence(investigation_id: str | None = None, db: Session = Depends(get_db)):
    q = db.query(EvidenceItem)
    if investigation_id:
        q = q.filter(EvidenceItem.investigation_id == investigation_id)
    return q.order_by(EvidenceItem.created_at.desc()).all()


@router.post("/upload", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED)
async def upload_evidence(
    investigation_id: str = Form(...),
    evidence_type: str = Form("RAW"),
    evidence_source: str = Form("Web Upload Acquisition"),
    custody_notes: str = Form(""),
    actor: str = Form("DFIR Analyst"),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """Securely ingest evidence into read-only vault with streaming SHA-256 verification."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    safe_name = _safe_filename(file.filename or "evidence.bin")
    evd_id = new_id("EVD")
    vault_subdir = settings.evidence_vault_dir / investigation_id
    vault_subdir.mkdir(parents=True, exist_ok=True)
    dest_path = vault_subdir / f"{evd_id}_{safe_name}"

    total_written = 0
    try:
        with dest_path.open("wb") as out_f:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_written += len(chunk)
                if total_written > settings.max_upload_bytes:
                    out_f.close()
                    dest_path.unlink(missing_ok=True)
                    raise HTTPException(
                        status_code=413,
                        detail=f"Upload exceeds limit of {settings.max_upload_bytes} bytes.",
                    )
                out_f.write(chunk)
    finally:
        await file.close()

    sha256_hex, size_bytes = compute_sha256_file(dest_path)
    set_read_only(dest_path)

    item = EvidenceItem(
        id=evd_id,
        investigation_id=investigation_id,
        original_filename=safe_name,
        evidence_type=evidence_type,
        file_size_bytes=size_bytes,
        sha256_initial=sha256_hex,
        sha256_verified=sha256_hex,
        integrity_status="verified",
        evidence_source=evidence_source,
        storage_path=str(dest_path),
        is_read_only=True,
        is_demo=False,
        custody_notes=custody_notes,
        last_verified_at=datetime.now(timezone.utc),
    )
    db.add(item)
    db.flush()

    db.add(
        ChainOfCustodyRecord(
            evidence_id=item.id,
            action="acquired",
            actor=actor,
            sha256_at_action=sha256_hex,
            notes=f"Ingested to read-only vault ({size_bytes} bytes). {custody_notes}".strip(),
        )
    )
    record_audit(
        db,
        action="evidence_uploaded",
        actor=actor,
        investigation_id=investigation_id,
        target_type="evidence",
        target_id=item.id,
        details={"filename": safe_name, "sha256": sha256_hex, "size_bytes": size_bytes},
    )
    if inv.progress < 30:
        inv.progress = 30
    db.commit()
    db.refresh(item)
    return item


@router.post("/register-local", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED)
def register_local_evidence(payload: EvidenceRegisterRequest, db: Session = Depends(get_db)):
    """Register an existing local forensic image path without modifying the original file."""
    inv = db.query(Investigation).filter(Investigation.id == payload.investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    src_path = Path(payload.file_path).resolve()
    if not src_path.exists() or not src_path.is_file():
        raise HTTPException(status_code=400, detail=f"Local file does not exist: {payload.file_path}")

    sha256_hex, size_bytes = compute_sha256_file(src_path)
    item = EvidenceItem(
        investigation_id=payload.investigation_id,
        original_filename=src_path.name,
        evidence_type=payload.evidence_type,
        file_size_bytes=size_bytes,
        sha256_initial=sha256_hex,
        sha256_verified=sha256_hex,
        integrity_status="verified",
        evidence_source=payload.evidence_source,
        storage_path=str(src_path),
        is_read_only=not os.access(src_path, os.W_OK),
        is_demo=False,
        custody_notes=payload.custody_notes,
        last_verified_at=datetime.now(timezone.utc),
    )
    db.add(item)
    db.flush()

    db.add(
        ChainOfCustodyRecord(
            evidence_id=item.id,
            action="acquired",
            actor=payload.actor,
            sha256_at_action=sha256_hex,
            notes=f"Registered local path in read-only reference mode: {src_path}",
        )
    )
    record_audit(
        db,
        action="evidence_registered_local",
        actor=payload.actor,
        investigation_id=payload.investigation_id,
        target_type="evidence",
        target_id=item.id,
        details={"path": str(src_path), "sha256": sha256_hex},
    )
    db.commit()
    db.refresh(item)
    return item


@router.post("/{evidence_id}/verify", response_model=EvidenceOut)
def verify_evidence_integrity(evidence_id: str, actor: str = "DFIR Analyst", db: Session = Depends(get_db)):
    """Recompute SHA-256 hash of original evidence and verify against initial acquisition hash."""
    item = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Evidence item not found")

    now = datetime.now(timezone.utc)
    if item.is_demo and not item.storage_path:
        item.sha256_verified = item.sha256_initial
        item.integrity_status = "synthetic"
        item.last_verified_at = now
        db.add(
            ChainOfCustodyRecord(
                evidence_id=item.id,
                action="verified",
                actor=actor,
                sha256_at_action=item.sha256_initial,
                notes="DEMONSTRATION DATA: Deterministic synthetic hash verified.",
            )
        )
        db.commit()
        db.refresh(item)
        return item

    if not item.storage_path or not Path(item.storage_path).exists():
        item.integrity_status = "unverified"
        db.commit()
        raise HTTPException(status_code=404, detail="Original evidence file missing on disk")

    current_hash, _ = compute_sha256_file(Path(item.storage_path))
    item.sha256_verified = current_hash
    item.last_verified_at = now
    matched = current_hash == item.sha256_initial
    item.integrity_status = "verified" if matched else "mismatch"

    db.add(
        ChainOfCustodyRecord(
            evidence_id=item.id,
            action="verified",
            actor=actor,
            sha256_at_action=current_hash,
            notes="SHA-256 match confirmed." if matched else "WARNING: SHA-256 MISMATCH DETECTED!",
        )
    )
    record_audit(
        db,
        action="evidence_verified",
        actor=actor,
        investigation_id=item.investigation_id,
        target_type="evidence",
        target_id=item.id,
        details={"matched": matched, "sha256": current_hash},
    )
    db.commit()
    db.refresh(item)
    return item


@router.delete("/{evidence_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_evidence(evidence_id: str, db: Session = Depends(get_db)):
    item = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Evidence item not found")
    # Only delete vault-managed uploads, never arbitrary local user paths outside vault
    if item.storage_path and str(settings.evidence_vault_dir) in item.storage_path:
        p = Path(item.storage_path)
        if p.exists():
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            p.unlink()
    db.delete(item)
    db.commit()
