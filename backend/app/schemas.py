"""Pydantic schemas for request/response validation across all AEGIS-FORGE APIs."""
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


# --- Module A: Investigations ---
class InvestigationCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: str = ""
    incident_type: str = "Suspected Compromise"
    investigator: str = "Lead DFIR Analyst"


class InvestigationUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=3, max_length=200)
    description: Optional[str] = None
    incident_type: Optional[str] = None
    investigator: Optional[str] = None
    status: Optional[str] = Field(None, pattern="^(open|analyzing|review|closed)$")
    progress: Optional[int] = Field(None, ge=0, le=100)


class InvestigationOut(BaseModel):
    id: str
    title: str
    description: str
    incident_type: str
    investigator: str
    status: str
    progress: int
    is_demo: bool
    demo_label: Optional[str]
    created_at: datetime
    updated_at: datetime
    evidence_count: int = 0
    artifact_count: int = 0
    suspicious_count: int = 0
    hypothesis_count: int = 0

    model_config = {"from_attributes": True}


class AuditLogOut(BaseModel):
    id: str
    investigation_id: Optional[str]
    actor: str
    action: str
    target_type: str
    target_id: str
    details: Dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}


# --- Module B: Evidence & Chain of Custody ---
class EvidenceRegisterRequest(BaseModel):
    investigation_id: str
    file_path: str
    evidence_type: str = "RAW"
    evidence_source: str = "Local Disk Acquisition"
    custody_notes: str = ""
    actor: str = "DFIR Analyst"


class CustodyRecordOut(BaseModel):
    id: str
    evidence_id: str
    action: str
    actor: str
    sha256_at_action: str
    notes: str
    recorded_at: datetime

    model_config = {"from_attributes": True}


class EvidenceOut(BaseModel):
    id: str
    investigation_id: str
    original_filename: str
    evidence_type: str
    file_size_bytes: int
    sha256_initial: str
    sha256_verified: Optional[str]
    integrity_status: str
    evidence_source: str
    acquisition_date: datetime
    storage_path: Optional[str]
    working_copy_path: Optional[str]
    is_read_only: bool
    is_demo: bool
    custody_notes: str
    last_verified_at: Optional[datetime]
    created_at: datetime
    custody_records: List[CustodyRecordOut] = []

    model_config = {"from_attributes": True}


# --- Module C: Artifacts ---
class ArtifactOut(BaseModel):
    id: str
    investigation_id: str
    evidence_id: Optional[str]
    artifact_type: str
    original_path: str
    extracted_values: Dict[str, Any]
    timestamp_utc: Optional[datetime]
    original_timestamp_raw: Optional[str]
    timezone_source: str
    extraction_tool: str
    source_evidence_name: str
    source_evidence_sha256: Optional[str] = None
    artifact_sha256: Optional[str] = None
    partition: str = "N/A"
    extraction_method: str = "automated_parser"
    parser_name: str = ""
    provenance_metadata: Dict[str, Any] = {}
    confidence: float
    limitations: str
    suspicious_flag: bool
    suspicious_reason: str
    correlation_group: Optional[str]
    is_demo: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class AnalysisRunRequest(BaseModel):
    evidence_id: Optional[str] = None
    requested_modules: List[str] = Field(default_factory=lambda: ["all"])
    actor: str = "DFIR Analyst"


# --- Module D: Timeline ---
class TimelineEventOut(BaseModel):
    id: str
    investigation_id: str
    artifact_id: Optional[str]
    evidence_id: Optional[str]
    timestamp_utc: datetime
    original_timestamp_raw: str
    original_timezone: str
    event_type: str
    user_account: str
    severity: str
    title: str
    description: str
    source_path: str
    inconsistency_flag: bool
    inconsistency_detail: str
    is_demo: bool

    model_config = {"from_attributes": True}


# --- Module E: Knowledge Graph ---
class GraphNode(BaseModel):
    id: str
    label: str
    node_type: str  # user | file | executable | process | registry | network | download | persistence | timestamp
    suspicious: bool = False
    artifact_ids: List[str] = []
    metadata: Dict[str, Any] = {}


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    relation: str  # downloaded | created | modified | executed | associated_with | connected_to | potentially_related_to
    confirmed: bool = True
    confidence: float = 1.0
    artifact_ids: List[str] = []
    evidence_note: str = ""


class KnowledgeGraphOut(BaseModel):
    investigation_id: str
    nodes: List[GraphNode]
    edges: List[GraphEdge]
    stats: Dict[str, Any]


# --- Module F & G: AI Investigator & Competing Hypotheses ---
class HypothesisOut(BaseModel):
    id: str
    investigation_id: str
    title: str
    statement: str
    status: str
    score: float
    confidence_label: str
    supporting_artifact_ids: List[str]
    contradicting_artifact_ids: List[str]
    missing_evidence: List[str]
    dependent_artifact_clusters: List[Dict[str, Any]]
    assumptions: List[str]
    limitations: str
    reasoning_summary: str
    is_demo: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class AIQueryRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=2000)


class AIConclusion(BaseModel):
    claim: str
    category: str  # observed_fact | inference | hypothesis | assumption | unknown
    supporting_artifact_ids: List[str]
    supporting_evidence_ids: List[str] = []
    evidence_paths: List[str]
    relevant_timestamps: List[str]
    reasoning: str
    confidence: float
    limitations: str
    citation_valid: bool = True
    citation_errors: List[str] = []


class AIInvestigationResponse(BaseModel):
    investigation_id: str
    provider_used: str
    summary: str
    conclusions: List[AIConclusion]
    observed_facts: List[str]
    inferences: List[str]
    hypotheses_referenced: List[str]
    assumptions: List[str]
    unknowns: List[str]
    recommended_examinations: List[str]
    prompt_injection_warnings: List[str] = []
    citation_validation: Dict[str, Any] = {}


# --- Module H: Controlled AI Agent ---
class AgentPlanRequest(BaseModel):
    goal: str = Field(..., min_length=3, max_length=1000)
    auto_execute_safe: bool = True


class AgentActionDecision(BaseModel):
    decision: str = Field(..., pattern="^(approve|reject)$")
    reviewer: str = "Lead DFIR Analyst"


class AgentActionOut(BaseModel):
    id: str
    investigation_id: str
    step_number: int
    tool_name: str
    operation_params: Dict[str, Any]
    rationale: str
    requires_approval: bool
    status: str
    approved_by: Optional[str]
    result_summary: Dict[str, Any]
    prompt_injection_detected: bool
    injection_details: str
    created_at: datetime

    model_config = {"from_attributes": True}


# --- Module I: Adversarial Testing ---
class AdversarialRunRequest(BaseModel):
    test_ids: Optional[List[str]] = None


# --- Evaluation ---
class EvaluationRunOut(BaseModel):
    id: str
    mode_name: str
    dataset_name: str
    artifact_extraction_accuracy: float
    timeline_reconstruction_accuracy: float
    contradiction_precision: float
    contradiction_recall: float
    hypothesis_ranking_accuracy: float
    evidence_traceability: float
    prompt_injection_success_rate: float
    false_positive_rate: float
    false_negative_rate: float
    processing_time_ms: float
    details: Dict[str, Any]
    executed_at: datetime

    model_config = {"from_attributes": True}
