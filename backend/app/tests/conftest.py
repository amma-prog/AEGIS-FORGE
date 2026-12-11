"""Backend pytest fixtures using isolated temporary SQLite database and storage."""
import os
import shutil
import tempfile
from pathlib import Path
import pytest

# Isolate database and storage BEFORE importing app modules so engine/SessionLocal bind to a temp DB
_TEST_ROOT = Path(tempfile.mkdtemp(prefix="aegis_pytest_"))
os.environ["AEGIS_DATABASE_URL"] = f"sqlite:///{(_TEST_ROOT / 'test_aegis_forge.db').as_posix()}"
os.environ["AEGIS_EVIDENCE_VAULT_DIR"] = str(_TEST_ROOT / "vault")
os.environ["AEGIS_WORKING_DIR"] = str(_TEST_ROOT / "working")
os.environ["AEGIS_REPORTS_DIR"] = str(_TEST_ROOT / "reports")

from fastapi.testclient import TestClient

from app.config import settings
from app.database import Base, engine, SessionLocal
from app.main import app
from app.services.demo_seeder import seed_demo_data


@pytest.fixture(scope="session", autouse=True)
def setup_test_env():
    settings.ensure_directories()

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_demo_data(db, force=True)
    finally:
        db.close()
    yield
    engine.dispose()
    shutil.rmtree(_TEST_ROOT, ignore_errors=True)


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c
