import React, { useEffect, useState } from 'react';
import { RefreshCw, Scale } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { Hypothesis, Investigation } from '../types';

interface Props {
  investigation?: Investigation;
}

export const HypothesisAnalysis: React.FC<Props> = ({ investigation }) => {
  const [hypotheses, setHypotheses] = useState<Hypothesis[]>([]);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    if (!investigation) return;
    const data = await api.listHypotheses(investigation.id);
    setHypotheses(data);
  };

  useEffect(() => {
    load();
  }, [investigation?.id]);

  if (!investigation) return <div className="card">Select an investigation first.</div>;

  const handleEvaluate = async () => {
    setBusy(true);
    try {
      const updated = await api.evaluateHypotheses(investigation.id);
      setHypotheses(updated);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Contradiction-Aware Competing Hypothesis Analysis</h3>
            <div className="small muted">
              Compares supporting, contradicting, and missing evidence while grouping dependent artifacts so correlated traces are not double-counted.
            </div>
          </div>
          <button className="btn btn-primary" onClick={handleEvaluate} disabled={busy}>
            <RefreshCw size={14} /> {busy ? 'Evaluating...' : 'Re-Evaluate Competing Hypotheses'}
          </button>
        </div>
      </div>

      <div className="grid-2">
        {hypotheses.map((h) => (
          <div key={h.id} className="card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
              <div>
                <div className="mono small muted">{h.id}</div>
                <h3 className="card-title" style={{ marginTop: 2 }}>{h.title}</h3>
              </div>
              <StatusBadge value={h.status} />
            </div>

            <div className="small muted">{h.statement}</div>

            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                <span>Evidentiary Support Score ({h.confidence_label.toUpperCase()})</span>
                <strong>{Math.round(h.score * 100)}%</strong>
              </div>
              <div className="progress-track">
                <div className="progress-fill" style={{ width: `${Math.round(h.score * 100)}%` }} />
              </div>
            </div>

            <div style={{ padding: 10, borderRadius: 8, background: 'var(--bg-canvas)', border: '1px solid var(--border)' }}>
              <div className="small"><strong>Reasoning Summary:</strong> {h.reasoning_summary}</div>
              <div className="small muted" style={{ marginTop: 6 }}><strong>Limitations:</strong> {h.limitations}</div>
            </div>

            <div className="grid-2" style={{ gap: 10 }}>
              <div style={{ padding: 10, borderRadius: 8, background: 'rgba(16,185,129,0.08)', border: '1px solid rgba(16,185,129,0.25)' }}>
                <div className="small" style={{ color: '#6ee7b7', fontWeight: 600 }}>
                  Supporting Artifacts ({h.supporting_artifact_ids.length})
                </div>
                <div className="mono small muted" style={{ marginTop: 4 }}>
                  {h.supporting_artifact_ids.join(', ') || 'None'}
                </div>
              </div>
              <div style={{ padding: 10, borderRadius: 8, background: 'rgba(244,63,94,0.08)', border: '1px solid rgba(244,63,94,0.25)' }}>
                <div className="small" style={{ color: '#fda4af', fontWeight: 600 }}>
                  Contradicting Artifacts ({h.contradicting_artifact_ids.length})
                </div>
                <div className="mono small muted" style={{ marginTop: 4 }}>
                  {h.contradicting_artifact_ids.join(', ') || 'None'}
                </div>
              </div>
            </div>

            <div>
              <strong className="small" style={{ color: '#fcd34d' }}>Missing Evidence ({h.missing_evidence.length}):</strong>
              <ul className="small muted" style={{ margin: '4px 0 0 18px', padding: 0 }}>
                {h.missing_evidence.map((m, idx) => <li key={idx}>{m}</li>)}
              </ul>
            </div>

            {h.dependent_artifact_clusters.length > 0 && (
              <div>
                <strong className="small" style={{ color: '#67e8f9' }}>
                  <Scale size={12} style={{ verticalAlign: 'middle' }} /> Dependent Artifact Clusters (Non-Independence Guard):
                </strong>
                {h.dependent_artifact_clusters.map((c, idx) => (
                  <div key={idx} className="small muted" style={{ marginTop: 4 }}>
                    <span className="mono">{c.group}</span> [{c.artifacts.join(', ')}]: {c.reason}
                  </div>
                ))}
              </div>
            )}
          </div>
        ))}
        {hypotheses.length === 0 && (
          <div className="card muted">No hypotheses evaluated yet. Click "Re-Evaluate Competing Hypotheses" above.</div>
        )}
      </div>
    </div>
  );
};
