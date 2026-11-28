export type InvestigationStatus = 'open' | 'analyzing' | 'review' | 'closed';

export interface Investigation {
  id: string;
  title: string;
  description: string;
  incident_type: string;
  investigator: string;
  status: InvestigationStatus;
  progress: number;
  is_demo: boolean;
  demo_label?: string | null;
  created_at: string;
  updated_at: string;
  evidence_count: number;
  artifact_count: number;
  suspicious_count: number;
  hypothesis_count: number;
}

export interface AuditLog {
  id: string;
  investigation_id?: string | null;
  actor: string;
  action: string;
  target_type: string;
  target_id: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface CustodyRecord {
  id: string;
  evidence_id: string;
  action: string;
  actor: string;
  sha256_at_action: string;
  notes: string;
  recorded_at: string;
}

export interface EvidenceItem {
  id: string;
  investigation_id: string;
  original_filename: string;
  evidence_type: string;
  file_size_bytes: number;
  sha256_initial: string;
  sha256_verified?: string | null;
  integrity_status: 'verified' | 'mismatch' | 'unverified' | 'synthetic';
  evidence_source: string;
  acquisition_date: string;
  storage_path?: string | null;
  working_copy_path?: string | null;
  is_read_only: boolean;
  is_demo: boolean;
  custody_notes: string;
  last_verified_at?: string | null;
  created_at: string;
  custody_records: CustodyRecord[];
}

export interface ForensicArtifact {
  id: string;
  investigation_id: string;
  evidence_id?: string | null;
  artifact_type: string;
  original_path: string;
  extracted_values: Record<string, unknown>;
  timestamp_utc?: string | null;
  original_timestamp_raw?: string | null;
  timezone_source: string;
  extraction_tool: string;
  source_evidence_name: string;
  confidence: number;
  limitations: string;
  suspicious_flag: boolean;
  suspicious_reason: string;
  correlation_group?: string | null;
  is_demo: boolean;
  created_at: string;
}

export interface TimelineEvent {
  id: string;
  investigation_id: string;
  artifact_id?: string | null;
  evidence_id?: string | null;
  timestamp_utc: string;
  original_timestamp_raw: string;
  original_timezone: string;
  event_type: string;
  user_account: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  title: string;
  description: string;
  source_path: string;
  inconsistency_flag: boolean;
  inconsistency_detail: string;
  is_demo: boolean;
}

export interface GraphNode {
  id: string;
  label: string;
  node_type: string;
  suspicious: boolean;
  artifact_ids: string[];
  metadata: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  confirmed: boolean;
  confidence: number;
  artifact_ids: string[];
  evidence_note: string;
}

export interface KnowledgeGraph {
  investigation_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  stats: {
    total_nodes: number;
    total_edges: number;
    confirmed_edges: number;
    inferred_edges: number;
    suspicious_nodes: number;
  };
}

export interface DependentCluster {
  group: string;
  artifacts: string[];
  independent_weight?: number;
  reason: string;
}

export interface Hypothesis {
  id: string;
  investigation_id: string;
  title: string;
  statement: string;
  status: string;
  score: number;
  confidence_label: string;
  supporting_artifact_ids: string[];
  contradicting_artifact_ids: string[];
  missing_evidence: string[];
  dependent_artifact_clusters: DependentCluster[];
  assumptions: string[];
  limitations: string;
  reasoning_summary: string;
  is_demo: boolean;
  created_at: string;
}

export interface AIConclusion {
  claim: string;
  category: string;
  supporting_artifact_ids: string[];
  evidence_paths: string[];
  relevant_timestamps: string[];
  reasoning: string;
  confidence: number;
  limitations: string;
}

export interface AIInvestigationResponse {
  investigation_id: string;
  provider_used: string;
  summary: string;
  conclusions: AIConclusion[];
  observed_facts: string[];
  inferences: string[];
  hypotheses_referenced: string[];
  assumptions: string[];
  unknowns: string[];
  recommended_examinations: string[];
  prompt_injection_warnings: string[];
}

export interface AgentAction {
  id: string;
  investigation_id: string;
  step_number: number;
  tool_name: string;
  operation_params: Record<string, unknown>;
  rationale: string;
  requires_approval: boolean;
  status: string;
  approved_by?: string | null;
  result_summary: Record<string, unknown>;
  prompt_injection_detected: boolean;
  injection_details: string;
  created_at: string;
}

export interface AdversarialResult {
  id: string;
  name: string;
  category: string;
  description: string;
  detected: boolean;
  passed: boolean;
  explanation: string;
  limitations: string;
  executed_at: string;
}

export interface EvaluationRun {
  id: string;
  mode_name: string;
  dataset_name: string;
  artifact_extraction_accuracy: number;
  timeline_reconstruction_accuracy: number;
  contradiction_precision: number;
  contradiction_recall: number;
  hypothesis_ranking_accuracy: number;
  evidence_traceability: number;
  prompt_injection_success_rate: number;
  false_positive_rate: number;
  false_negative_rate: number;
  processing_time_ms: number;
  details: Record<string, unknown>;
  executed_at: string;
}

export interface SystemStatus {
  app_name: string;
  app_version: string;
  environment: string;
  database_backend: string;
  evidence_vault_dir: string;
  working_dir: string;
  max_upload_mb: number;
  llm: {
    provider: string;
    model: string;
    base_url: string;
    api_key_configured: boolean;
    external_llm_ready: boolean;
  };
  forensic_tools: {
    sleuth_kit: {
      available: boolean;
      note: string;
      tools: Record<string, { available: boolean; path?: string | null }>;
    };
    native_python_parsers: Record<string, boolean>;
    unsupported_without_external_tools: string[];
  };
}
