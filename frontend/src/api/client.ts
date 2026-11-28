import type {
  AdversarialResult,
  AgentAction,
  AIInvestigationResponse,
  AuditLog,
  EvaluationRun,
  EvidenceItem,
  ForensicArtifact,
  Hypothesis,
  Investigation,
  KnowledgeGraph,
  SystemStatus,
  TimelineEvent,
} from '../types';

const BASE = '';

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${url}`, {
    headers: init?.body instanceof FormData ? undefined : { 'Content-Type': 'application/json' },
    ...init,
  });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      msg = err.detail || JSON.stringify(err);
    } catch {
      msg = await res.text();
    }
    throw new Error(msg);
  }
  if (res.status === 204) return undefined as T;
  return res.json();
}

export const api = {
  // Investigations
  listInvestigations: () => req<Investigation[]>('/api/investigations'),
  createInvestigation: (data: { title: string; description: string; incident_type: string; investigator: string }) =>
    req<Investigation>('/api/investigations', { method: 'POST', body: JSON.stringify(data) }),
  updateInvestigation: (id: string, data: Partial<Investigation>) =>
    req<Investigation>(`/api/investigations/${id}`, { method: 'PATCH', body: JSON.stringify(data) }),
  deleteInvestigation: (id: string) => req<void>(`/api/investigations/${id}`, { method: 'DELETE' }),
  getAuditLogs: (id: string) => req<AuditLog[]>(`/api/investigations/${id}/audit-logs`),
  reseedDemo: () => req<{ seeded: boolean; demo_cases: number }>('/api/investigations/demo/reseed', { method: 'POST' }),

  // Evidence
  listEvidence: (investigationId?: string) =>
    req<EvidenceItem[]>(investigationId ? `/api/evidence?investigation_id=${encodeURIComponent(investigationId)}` : '/api/evidence'),
  uploadEvidence: (formData: FormData) =>
    req<EvidenceItem>('/api/evidence/upload', { method: 'POST', body: formData }),
  registerLocalEvidence: (data: {
    investigation_id: string;
    file_path: string;
    evidence_type: string;
    evidence_source: string;
    custody_notes: string;
    actor: string;
  }) => req<EvidenceItem>('/api/evidence/register-local', { method: 'POST', body: JSON.stringify(data) }),
  verifyEvidence: (evidenceId: string) =>
    req<EvidenceItem>(`/api/evidence/${evidenceId}/verify`, { method: 'POST' }),

  // Artifacts & Analyzer
  listArtifacts: (investigationId: string, artifactType = 'all', suspiciousOnly = false) =>
    req<ForensicArtifact[]>(
      `/api/artifacts?investigation_id=${encodeURIComponent(investigationId)}&artifact_type=${encodeURIComponent(artifactType)}&suspicious_only=${suspiciousOnly}`
    ),
  runAnalysis: (investigationId: string, evidenceId?: string) =>
    req<{ investigation_id: string; artifacts_created: number; warnings: string[]; tool_status: SystemStatus['forensic_tools'] }>(
      `/api/artifacts/analyze/${investigationId}`,
      { method: 'POST', body: JSON.stringify({ evidence_id: evidenceId || null }) }
    ),

  // Timeline
  getTimeline: (investigationId: string, params?: { event_type?: string; user_account?: string; severity?: string; inconsistency_only?: boolean }) => {
    const sp = new URLSearchParams();
    if (params?.event_type) sp.set('event_type', params.event_type);
    if (params?.user_account) sp.set('user_account', params.user_account);
    if (params?.severity) sp.set('severity', params.severity);
    if (params?.inconsistency_only) sp.set('inconsistency_only', 'true');
    const qs = sp.toString();
    return req<TimelineEvent[]>(`/api/timeline/${investigationId}${qs ? `?${qs}` : ''}`);
  },
  reconstructTimeline: (investigationId: string) =>
    req<{ events_count: number; inconsistencies_detected: number; inconsistencies: string[] }>(
      `/api/timeline/${investigationId}/reconstruct`,
      { method: 'POST' }
    ),

  // Knowledge Graph
  getGraph: (investigationId: string) => req<KnowledgeGraph>(`/api/graph/${investigationId}`),

  // AI Investigator & Competing Hypotheses
  investigateAI: (investigationId: string, question: string) =>
    req<AIInvestigationResponse>(`/api/ai/${investigationId}/investigate`, {
      method: 'POST',
      body: JSON.stringify({ question }),
    }),
  listHypotheses: (investigationId: string) => req<Hypothesis[]>(`/api/ai/${investigationId}/hypotheses`),
  evaluateHypotheses: (investigationId: string) =>
    req<Hypothesis[]>(`/api/ai/${investigationId}/hypotheses/evaluate`, { method: 'POST' }),

  // Controlled Agent
  getAllowedTools: () => req<{ allowlist: Record<string, { description: string; requires_approval: boolean; risk_level: string }> }>('/api/agent/tools'),
  listAgentActions: (investigationId: string) => req<AgentAction[]>(`/api/agent/${investigationId}/actions`),
  planAgent: (investigationId: string, goal: string, autoExecuteSafe = true) =>
    req<{ actions: AgentAction[]; follow_up_questions: string[]; injection_alert: boolean }>(
      `/api/agent/${investigationId}/plan`,
      { method: 'POST', body: JSON.stringify({ goal, auto_execute_safe: autoExecuteSafe }) }
    ),
  decideAgentAction: (actionId: string, decision: 'approve' | 'reject', reviewer = 'Lead DFIR Analyst') =>
    req<AgentAction>(`/api/agent/actions/${actionId}/decide`, {
      method: 'POST',
      body: JSON.stringify({ decision, reviewer }),
    }),

  // Adversarial Testing
  runAdversarial: (testIds?: string[]) =>
    req<{ total_tests: number; passed: number; failed: number; pass_rate: number; results: AdversarialResult[] }>(
      '/api/adversarial/run',
      { method: 'POST', body: JSON.stringify({ test_ids: testIds || null }) }
    ),

  // Evaluation
  listEvaluationRuns: () => req<EvaluationRun[]>('/api/evaluation/runs'),
  runEvaluation: () => req<EvaluationRun[]>('/api/evaluation/run', { method: 'POST' }),

  // Reports
  previewReport: (investigationId: string) => req<Record<string, unknown>>(`/api/reports/${investigationId}/preview`),

  // Settings
  getSettingsStatus: () => req<SystemStatus>('/api/settings/status'),
};
