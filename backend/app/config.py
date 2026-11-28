"""AEGIS-FORGE Backend Configuration."""
from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = "development"
    app_name: str = "AEGIS-FORGE"
    app_version: str = "1.0.0"

    # Database URL: defaults to SQLite, supports postgresql+psycopg://...
    database_url: str = f"sqlite:///{(BASE_DIR / 'aegis_forge.db').as_posix()}"

    evidence_vault_dir: Path = BASE_DIR / "storage" / "evidence_vault"
    working_dir: Path = BASE_DIR / "storage" / "working_copies"
    reports_dir: Path = BASE_DIR / "storage" / "reports"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # LLM Provider settings (no hardcoded API keys)
    llm_provider: str = "local_deterministic"  # local_deterministic | ollama | openai_compatible
    llm_model: str = "llama3.1:8b"
    llm_base_url: str = "http://localhost:11434/v1"
    llm_api_key: str = ""

    # Optional Sleuth Kit bin directory
    tsk_bin_dir: str = ""

    # Upload guardrails (512 MB default limit for web upload; local registration supports larger)
    max_upload_bytes: int = 512 * 1024 * 1024

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def ensure_directories(self) -> None:
        self.evidence_vault_dir.mkdir(parents=True, exist_ok=True)
        self.working_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_directories()
