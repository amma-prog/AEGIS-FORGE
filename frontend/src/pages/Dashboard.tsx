import React, { useEffect, useState } from 'react';
import { Activity, AlertTriangle, FileCheck2, FolderLock, Scale, ShieldAlert } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { EvidenceItem, ForensicArtifact, Hypothesis, Investigation, TimelineEvent } from '../types';
import type { NavKey } from '../components/Layout';

interface Props {
  investigation?: Investigation;
  onNavigate: (nav: NavKey) => void;
}

export const Dashboard: React.FC<Props> = ({ investigation, onNavigate }) => {
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [artifacts, setArtifacts] = useState<ForensicArtifact[]>([]);
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [hypotheses, setHypotheses] = useState<Hypothesis[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!investigation) return;
    setLoading(true);
    Promise.all([
      api.listEvidence(investigation.id),
      api.listArtifacts(investigation.id),
      api.getTimeline(investigation.id),
      api.listHypotheses(investigation.id),
    ])
      .then(([ev, art, tl, hyp]) => {
        setEvidence(ev);
        setArtifacts(art);
        setTimeline(tl);
        setHypotheses(hyp);
      })
      .finally(() => setLoading(false));
  }, [investigation?.id]);

  if (!investigation) {
    return <div className="card">Select or create an investigation to view the command dashboard.</div>;
  }

  const suspiciousCount = artifacts.filter((a) => a.suspicious_flag).length;
  const anomalyCount = timeline.filter((t) => t.inconsistency_flag).length;
  const leadingHyp = [...hypotheses].sort((a, b) => b.score - a.score)[0];

  // Artifact breakdown by type for chart
  const typeCounts: Record<string, number> = {};
  for (const a of artifacts) {
    typeCounts[a.artifact_type] = (typeCounts[a.artifact_type] || 0) + 1;
  }
  const typeEntries = Object.entries(typeCounts).sort((a, b) => b[1] - a[1]);
  const maxType = Math.max(...typeEntries.map((e) => e[1]), 1);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {investigation.is_demo && (
        <div className="alert alert-amber" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <ShieldAlert size={18} />
          <div>
            <strong>DEMONSTRATION DATA (SYNTHETIC):</strong> This case uses pre-seeded synthetic Windows artifacts so you can
            test timelines, knowledge graphs, contradiction reasoning, and prompt-injection defenses without a disk image.
          </div>
        </div>
      )}

      <div className="grid-4">
        <div className="card" onClick={() => onNavigate('evidence')} style={{ cursor: 'pointer' }}>
          <div className="kpi-label">Evidence Integrity</div>
          <div className="kpi-value" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <FolderLock size={22} color="#10b981" />
            <span>{evidence.length}</span>
          </div>
          <div className="small muted" style={{ marginTop: 4 }}>
            {evidence.filter((e) => e.integrity_status === 'verified' || e.integrity_status === 'synthetic').length} verified SHA-256
          </div>
        </div>

        <div className="card" onClick={() => onNavigate('analyzer')} style={{ cursor: 'pointer' }}>
          <div className="kpi-label">Extracted Artifacts</div>
          <div className="kpi-value" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Activity size={22} color="#22d3ee" />
            <span>{artifacts.length}</span>
          </div>
          <div className="small" style={{ color: suspiciousCount > 0 ? '#fda4af' : '#94a3b8', marginTop: 4 }}>
            {suspiciousCount} suspicious indicators flagged
          </div>
        </div>

        <div className="card" onClick={() => onNavigate('timeline')} style={{ cursor: 'pointer' }}>
          <div className="kpi-label">Timeline Anomalies</div>
          <div className="kpi-value" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <AlertTriangle size={22} color={anomalyCount > 0 ? '#f43f5e' : '#10b981'} />
            <span>{anomalyCount}</span>
          </div>
          <div className="small muted" style={{ marginTop: 4 }}>
            Across {timeline.length} normalized UTC events
          </div>
        </div>

        <div className="card" onClick={() => onNavigate('hypotheses')} style={{ cursor: 'pointer' }}>
          <div className="kpi-label">Leading Hypothesis</div>
          <div className="kpi-value" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Scale size={22} color="#a78bfa" />
            <span>{leadingHyp ? `${Math.round(leadingHyp.score * 100)}%` : 'N/A'}</span>
          </div>
          <div className="small muted" style={{ marginTop: 4 }}>
            {leadingHyp ? leadingHyp.confidence_label.toUpperCase() + ' confidence' : 'Run hypothesis engine'}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Artifact Distribution by Forensic Source</h3>
            <button className="btn" onClick={() => onNavigate('analyzer')}>
              Open Analyzer
            </button>
          </div>
          {loading ? (
            <div className="muted">Loading artifact telemetry...</div>
          ) : typeEntries.length === 0 ? (
            <div className="muted">No artifacts extracted yet. Go to Evidence Manager or Forensic Analyzer.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {typeEntries.map(([t, count]) => (
                <div key={t}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                    <span className="mono">{t}</span>
                    <span>{count}</span>
                  </div>
                  <div className="progress-track">
                    <div className="progress-fill" style={{ width: `${(count / maxType) * 100}%` }} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Competing Hypotheses Snapshot</h3>
            <button className="btn" onClick={() => onNavigate('hypotheses')}>
              Compare Hypotheses
            </button>
          </div>
          {hypotheses.length === 0 ? (
            <div className="muted">No hypotheses evaluated yet.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {hypotheses.map((h) => (
                <div key={h.id} style={{ padding: 12, borderRadius: 8, background: 'var(--bg-canvas)', border: '1px solid var(--border)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, alignItems: 'center' }}>
                    <strong style={{ fontSize: 13 }}>{h.title}</strong>
                    <StatusBadge value={h.status} />
                  </div>
                  <div className="small muted" style={{ marginTop: 6 }}>
                    Score: <strong>{Math.round(h.score * 100)}%</strong> | Supporting: {h.supporting_artifact_ids.length} | Contradicting:{' '}
                    {h.contradicting_artifact_ids.length} | Missing: {h.missing_evidence.length}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Recent High-Priority Timeline Events</h3>
          <button className="btn" onClick={() => onNavigate('timeline')}>
            Explore Full Timeline
          </button>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>UTC Timestamp</th>
                <th>Type</th>
                <th>User</th>
                <th>Severity</th>
                <th>Event</th>
                <th>Source Artifact</th>
              </tr>
            </thead>
            <tbody>
              {timeline.slice(0, 6).map((ev) => (
                <tr key={ev.id}>
                  <td className="mono small">{new Date(ev.timestamp_utc).toISOString()}</td>
                  <td><StatusBadge value={ev.event_type} /></td>
                  <td className="mono small">{ev.user_account}</td>
                  <td><StatusBadge value={ev.severity} /></td>
                  <td>
                    <div>{ev.title}</div>
                    {ev.inconsistency_flag && <div className="small" style={{ color: '#fda4af' }}>{ev.inconsistency_detail}</div>}
                  </td>
                  <td className="mono small">{ev.artifact_id || '—'}</td>
                </tr>
              ))}
              {timeline.length === 0 && (
                <tr>
                  <td colSpan={6} className="muted">No timeline events reconstructed yet.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
