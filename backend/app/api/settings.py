"""System Capabilities & Settings API (never exposes secret API keys)."""
from fastapi import APIRouter

from app.config import settings
from app.services.forensic_engine import detect_forensic_tools
from app.services.llm_provider import LLMProvider

router = APIRouter(prefix="/api/settings", tags=["Settings"])


@router.get("/status")
def get_system_status():
    llm = LLMProvider()
    return {
        "app_name": settings.app_name,
        "app_version": settings.app_version,
        "environment": settings.env,
        "database_backend": "postgresql" if settings.database_url.startswith("postgres") else "sqlite",
        "evidence_vault_dir": str(settings.evidence_vault_dir),
        "working_dir": str(settings.working_dir),
        "max_upload_mb": round(settings.max_upload_bytes / (1024 * 1024), 1),
        "llm": llm.status(),
        "forensic_tools": detect_forensic_tools(),
    }
