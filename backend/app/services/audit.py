"""Audit logging utility for immutable forensic traceability."""
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from app.models import AuditLog


def record_audit(
    db: Session,
    action: str,
    actor: str = "system",
    investigation_id: Optional[str] = None,
    target_type: str = "system",
    target_id: str = "",
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    entry = AuditLog(
        investigation_id=investigation_id,
        actor=actor,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details or {},
    )
    db.add(entry)
    return entry
