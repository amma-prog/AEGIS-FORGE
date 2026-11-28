"""AEGIS-FORGE FastAPI Application Entrypoint."""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import (
    adversarial,
    agent,
    ai_investigator,
    artifacts,
    evaluation,
    evidence,
    graph,
    investigations,
    reports,
    settings as settings_router,
    timeline,
)
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.services.demo_seeder import seed_demo_data


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings.ensure_directories()
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_demo_data(db, force=False)
    finally:
        db.close()
    yield


app = FastAPI(
    title="AEGIS-FORGE Digital Forensics Platform",
    version=settings.app_version,
    description="AI-assisted digital forensic investigation platform with contradiction-aware reasoning.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(investigations.router)
app.include_router(evidence.router)
app.include_router(artifacts.router)
app.include_router(timeline.router)
app.include_router(graph.router)
app.include_router(ai_investigator.router)
app.include_router(agent.router)
app.include_router(adversarial.router)
app.include_router(reports.router)
app.include_router(evaluation.router)
app.include_router(settings_router.router)


@app.get("/api/health")
def health_check():
    return {"status": "ok", "platform": settings.app_name, "version": settings.app_version}
