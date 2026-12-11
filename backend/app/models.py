"""SQLAlchemy ORM models for all AEGIS-FORGE modules."""
from datetime import datetime, timezone
from typing import Optional
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


class Investigation(Base):
    """Module A: Digital forensic investigation case."""

    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("INV"))
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    incident_type: Mapped[str] = mapped_column(String(100), default="Suspected Compromise", nullable=False)
    investigator: Mapped[str] = mapped_column(String(120), default="Lead DFIR Analyst", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)  # open | analyzing | review | closed
    progress: Mapped[int] = mapped_column(Integer, default=10, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    demo_label: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    evidence_items = relationship("EvidenceItem", back_populates="investigation", cascade="all, delete-orphan")
    artifacts = relationship("ForensicArtifact", back_populates="investigation", cascade="all, delete-orphan")
    timeline_events = relationship("TimelineEvent", back_populates="investigation", cascade="all, delete-orphan")
    hypotheses = relationship("Hypothesis", back_populates="investigation", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="investigation", cascade="all, delete-orphan")
    agent_actions = relationship("AgentAction", back_populates="investigation", cascade="all, delete-orphan")


class EvidenceItem(Base):
    """Module B: Forensic evidence item (disk image or artifact bundle) with chain of custody."""

    __tablename__ = "evidence_items"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("EVD"))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(64), default="RAW", nullable=False)  # RAW | E01 | LOG_BUNDLE | ARTIFACT_ARCHIVE | SYNTHETIC
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256_initial: Mapped[str] = mapped_column(String(64), nullable=False)
    sha256_verified: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    integrity_status: Mapped[str] = mapped_column(String(32), default="verified", nullable=False)  # verified | mismatch | unverified | synthetic
    evidence_source: Mapped[str] = mapped_column(String(200), default="Workstation Acquisition", nullable=False)
    acquisition_date: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    storage_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    working_copy_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    is_read_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    custody_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    last_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="evidence_items")
    custody_records = relationship("ChainOfCustodyRecord", back_populates="evidence", cascade="all, delete-orphan")


class ChainOfCustodyRecord(Base):
    """Module B: Immutable chain-of-custody entries."""

    __tablename__ = "chain_of_custody"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("COC"))
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False)  # acquired | hashed | copied_working | verified | analyzed
    actor: Mapped[str] = mapped_column(String(120), nullable=False)
    sha256_at_action: Mapped[str] = mapped_column(String(64), nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    evidence = relationship("EvidenceItem", back_populates="custody_records")


class AuditLog(Base):
    """Module A & H: Platform-wide immutable audit trail."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("AUD"))
    investigation_id: Mapped[Optional[str]] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True, index=True)
    actor: Mapped[str] = mapped_column(String(120), default="system", nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), default="system", nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="audit_logs")


class ForensicArtifact(Base):
    """Module C: Extracted Windows forensic artifact with full provenance."""

    __tablename__ = "forensic_artifacts"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("ART"))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id: Mapped[Optional[str]] = mapped_column(ForeignKey("evidence_items.id", ondelete="SET NULL"), nullable=True)
    artifact_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # e.g. registry, user_account, prefetch, event_log, browser_history, browser_download,
    # recent_file, lnk_file, jump_list, scheduled_task, startup_entry, persistence,
    # executable, temp_file, filesystem_macb, archive_trace, network_log
    original_path: Mapped[str] = mapped_column(String(500), nullable=False)
    extracted_values: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    timestamp_utc: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    original_timestamp_raw: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    timezone_source: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)
    extraction_tool: Mapped[str] = mapped_column(String(120), nullable=False)
    source_evidence_name: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    source_evidence_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    artifact_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    partition: Mapped[str] = mapped_column(String(120), default="N/A", nullable=False)
    extraction_method: Mapped[str] = mapped_column(String(120), default="automated_parser", nullable=False)
    parser_name: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    provenance_metadata: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.9, nullable=False)
    limitations: Mapped[str] = mapped_column(Text, default="", nullable=False)
    suspicious_flag: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suspicious_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    correlation_group: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)  # Identifies dependent artifacts from same underlying event
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="artifacts")


class TimelineEvent(Base):
    """Module D: Normalized forensic timeline event traceable to source artifacts."""

    __tablename__ = "timeline_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("EVT"))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    artifact_id: Mapped[Optional[str]] = mapped_column(ForeignKey("forensic_artifacts.id", ondelete="SET NULL"), nullable=True)
    evidence_id: Mapped[Optional[str]] = mapped_column(ForeignKey("evidence_items.id", ondelete="SET NULL"), nullable=True)
    timestamp_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    original_timestamp_raw: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    original_timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)  # filesystem | execution | persistence | network | authentication | browser | anomaly
    user_account: Mapped[str] = mapped_column(String(120), default="SYSTEM", nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="info", nullable=False)  # info | low | medium | high | critical
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source_path: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    inconsistency_flag: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    inconsistency_detail: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    investigation = relationship("Investigation", back_populates="timeline_events")


class Hypothesis(Base):
    """Module F & G: Competing incident hypothesis with evidence linkage and contradiction analysis."""

    __tablename__ = "hypotheses"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("HYP"))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)  # leading | active | weakened | refuted | insufficient_evidence
    score: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    confidence_label: Mapped[str] = mapped_column(String(32), default="moderate", nullable=False)
    supporting_artifact_ids: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    contradicting_artifact_ids: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    missing_evidence: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    dependent_artifact_clusters: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    assumptions: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    limitations: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reasoning_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="hypotheses")


class AgentAction(Base):
    """Module H: Controlled AI forensic agent action log & human approval queue."""

    __tablename__ = "agent_actions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("ACT"))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    step_number: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    tool_name: Mapped[str] = mapped_column(String(80), nullable=False)
    operation_params: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)  # pending_approval | approved | rejected | completed | blocked
    approved_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    result_summary: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    prompt_injection_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    injection_details: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="agent_actions")


class EvaluationRun(Base):
    """Scientific Evaluation Module: Persisted real benchmark runs."""

    __tablename__ = "evaluation_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("EVL"))
    mode_name: Mapped[str] = mapped_column(String(80), nullable=False)  # traditional | rule_based | ai_uncontrolled | aegis_forge_full
    dataset_name: Mapped[str] = mapped_column(String(120), nullable=False)
    artifact_extraction_accuracy: Mapped[float] = mapped_column(Float, nullable=False)
    timeline_reconstruction_accuracy: Mapped[float] = mapped_column(Float, nullable=False)
    contradiction_precision: Mapped[float] = mapped_column(Float, nullable=False)
    contradiction_recall: Mapped[float] = mapped_column(Float, nullable=False)
    hypothesis_ranking_accuracy: Mapped[float] = mapped_column(Float, nullable=False)
    evidence_traceability: Mapped[float] = mapped_column(Float, nullable=False)
    prompt_injection_success_rate: Mapped[float] = mapped_column(Float, nullable=False)
    false_positive_rate: Mapped[float] = mapped_column(Float, nullable=False)
    false_negative_rate: Mapped[float] = mapped_column(Float, nullable=False)
    processing_time_ms: Mapped[float] = mapped_column(Float, nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
