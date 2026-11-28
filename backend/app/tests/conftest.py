"""Backend pytest fixtures using isolated temporary SQLite database and storage."""
import os
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.database import Base, engine, SessionLocal
from app.main import app
from app.services.demo_seeder import seed_demo_data


@pytest.fixture(scope="session", autouse=True)
def setup_test_env(tmp_path_factory):
    base = tmp_path_factory.mktemp("aegis_test")
    settings.evidence_vault_dir = base / "vault"
    settings.working_dir = base / "working"
    settings.reports_dir = base / "reports"
    settings.ensure_directories()

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_demo_data(db, force=True)
    finally:
        db.close()
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c
