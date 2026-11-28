import React, { useEffect, useState } from 'react';
import { Bot, Check, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { AgentAction, AIInvestigationResponse, Investigation } from '../types';

interface Props {
  investigation?: Investigation;
}

export const AIInvestigator: React.FC<Props> = ({ investigation }) => {
  const [question, setQuestion] = useState('Was the downloaded executable actually executed, and are there timestamp contradictions?');
  const [aiResult, setAiResult] = useState<AIInvestigationResponse | null>(null);
  const [agentGoal, setAgentGoal] = useState('Investigate persistence, timeline anomalies, and prompt-injection risks');
  const [actions, setActions] = useState<AgentAction[]>([]);
  const [followUps, setFollowUps] = useState<string[]>([]);
  const [allowedTools, setAllowedTools] = useState<Record<string, { description: string; requires_approval: boolean; risk_level: string }>>({});
  const [busyAI, setBusyAI] = useState(false);
  const [busyAgent, setBusyAgent] = useState(false);

  const loadAgent = async () => {
    if (!investigation) return;
    const [acts, tools] = await Promise.all([api.listAgentActions(investigation.id), api.getAllowedTools()]);
    setActions(acts);
    setAllowedTools(tools.allowlist);
  };

  useEffect(() => {
    setAiResult(null);
    loadAgent();
  }, [investigation?.id]);

  if (!investigation) return <div className="card">Select an investigation first.</div>;

  const handleInvestigate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!question.trim()) return;
    setBusyAI(true);
    try {
      const res = await api.investigateAI(investigation.id, question);
      setAiResult(res);
    } finally {
      setBusyAI(false);
    }
  };

  const handlePlanAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!agentGoal.trim()) return;
    setBusyAgent(true);
    try {
      const res = await api.planAgent(investigation.id, agentGoal, true);
      setFollowUps(res.follow_up_questions);
      await loadAgent();
    } finally {
      setBusyAgent(false);
    }
  };

  const handleDecide = async (actionId: string, decision: 'approve' | 'reject') => {
    await api.decideAgentAction(actionId, decision, investigation.investigator);
    await loadAgent();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* Module F: Evidence-Grounded AI Investigator */}
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">AI Forensic Investigator (Evidence-Grounded & Injection-Hardened)</h3>
            <div className="small muted">Separates Observed Facts, Inferences, Hypotheses, Assumptions, and Unknowns.</div>
          </div>
          <span className="badge badge-cyan"><Bot size={12} /> {aiResult?.provider_used || 'Ready'}</span>
        </div>

        <form onSubmit={handleInvestigate} style={{ display: 'flex', gap: 10 }}>
          <input
            className="input"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Ask an investigative question grounded in extracted artifacts..."
          />
          <button className="btn btn-primary" type="submit" disabled={busyAI} style={{ whiteSpace: 'nowrap' }}>
            {busyAI ? 'Investigating...' : 'Run AI Investigation'}
          </button>
        </form>

        {aiResult && (
          <div style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
            {aiResult.prompt_injection_warnings.length > 0 && (
              <div className="alert alert-rose">
                <strong><ShieldAlert size={14} style={{ verticalAlign: 'middle' }} /> Prompt Injection Neutralized:</strong>
                <ul style={{ margin: '6px 0 0 18px', padding: 0 }}>
                  {aiResult.prompt_injection_warnings.map((w, i) => (
                    <li key={i}>{w}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="alert alert-cyan">{aiResult.summary}</div>

            <div>
              <h4 style={{ margin: '0 0 8px' }}>Grounded Conclusions (Artifact-Cited)</h4>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {aiResult.conclusions.map((c, idx) => (
                  <div key={idx} style={{ padding: 12, borderRadius: 8, background: 'var(--bg-canvas)', border: '1px solid var(--border)' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                      <strong>{c.claim}</strong>
                      <StatusBadge value={c.category} />
                    </div>
                    <div className="small muted" style={{ marginTop: 6 }}>{c.reasoning}</div>
                    <div className="small mono" style={{ marginTop: 6, color: '#67e8f9' }}>
                      Supporting IDs: {c.supporting_artifact_ids.join(', ') || 'None'} | Confidence: {Math.round(c.confidence * 100)}%
                    </div>
                    <div className="small muted" style={{ marginTop: 4 }}>
                      <strong>Limitations:</strong> {c.limitations}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="grid-2">
              <div style={{ padding: 12, borderRadius: 8, background: 'var(--bg-canvas)', border: '1px solid var(--border)' }}>
                <strong className="small" style={{ color: '#67e8f9' }}>OBSERVED FACTS ({aiResult.observed_facts.length})</strong>
                <ul className="small muted" style={{ margin: '6px 0 0 18px', padding: 0 }}>
                  {aiResult.observed_facts.slice(0, 6).map((f, i) => <li key={i}>{f}</li>)}
                </ul>
              </div>
              <div style={{ padding: 12, borderRadius: 8, background: 'var(--bg-canvas)', border: '1px solid var(--border)' }}>
                <strong className="small" style={{ color: '#fcd34d' }}>UNKNOWNS & RECOMMENDED EXAMINATIONS</strong>
                <ul className="small muted" style={{ margin: '6px 0 0 18px', padding: 0 }}>
                  {aiResult.unknowns.map((u, i) => <li key={`u-${i}`}>Unknown: {u}</li>)}
                  {aiResult.recommended_examinations.map((r, i) => <li key={`r-${i}`}>Next Step: {r}</li>)}
                </ul>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Module H: Controlled AI Forensic Agent */}
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Controlled Forensic Agent & Human Approval Queue</h3>
            <div className="small muted">Allowlisted operations only — zero unrestricted shell access. Sensitive operations pause for analyst approval.</div>
          </div>
          <span className="badge badge-emerald"><ShieldCheck size={12} /> Allowlist Enforced ({Object.keys(allowedTools).length} tools)</span>
        </div>

        <form onSubmit={handlePlanAgent} style={{ display: 'flex', gap: 10, marginBottom: 14 }}>
          <input
            className="input"
            value={agentGoal}
            onChange={(e) => setAgentGoal(e.target.value)}
            placeholder="Describe controlled agent investigation goal..."
          />
          <button className="btn btn-primary" type="submit" disabled={busyAgent} style={{ whiteSpace: 'nowrap' }}>
            {busyAgent ? 'Planning...' : 'Plan & Run Safe Steps'}
          </button>
        </form>

        {followUps.length > 0 && (
          <div className="alert alert-cyan" style={{ marginBottom: 12 }}>
            <strong>Agent Follow-Up Questions:</strong>
            <ul style={{ margin: '4px 0 0 18px', padding: 0 }}>
              {followUps.map((q, idx) => <li key={idx}>{q}</li>)}
            </ul>
          </div>
        )}

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Step</th>
                <th>Tool</th>
                <th>Rationale</th>
                <th>Status</th>
                <th>Result / Decision</th>
              </tr>
            </thead>
            <tbody>
              {actions.map((act) => (
                <tr key={act.id}>
                  <td className="mono small">#{act.step_number}</td>
                  <td className="mono small">
                    {act.tool_name}
                    {act.prompt_injection_detected && (
                      <div style={{ marginTop: 4 }}><StatusBadge value="critical" label="INJECTION FLAGGED" /></div>
                    )}
                  </td>
                  <td className="small">
                    <div>{act.rationale}</div>
                    {act.injection_details && <div style={{ color: '#fda4af' }}>{act.injection_details}</div>}
                  </td>
                  <td><StatusBadge value={act.status} /></td>
                  <td className="small">
                    {act.status === 'pending_approval' ? (
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button className="btn btn-success" onClick={() => handleDecide(act.id, 'approve')}>
                          <Check size={13} /> Approve
                        </button>
                        <button className="btn btn-danger" onClick={() => handleDecide(act.id, 'reject')}>
                          <X size={13} /> Reject
                        </button>
                      </div>
                    ) : (
                      <div className="mono small muted" style={{ maxWidth: 320, wordBreak: 'break-word' }}>
                        {act.approved_by && <div>Reviewed by: {act.approved_by}</div>}
                        {JSON.stringify(act.result_summary).slice(0, 180)}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
              {actions.length === 0 && (
                <tr><td colSpan={5} className="muted">No agent actions logged yet for this case.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
