import React, { useEffect, useState } from 'react';
import { Plus, RefreshCw, Trash2 } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { AuditLog, Investigation } from '../types';

interface Props {
  investigations: Investigation[];
  selectedInvId: string;
  onSelectInv: (id: string) => void;
  onRefresh: () => Promise<void>;
}

export const Investigations: React.FC<Props> = ({ investigations, selectedInvId, onSelectInv, onRefresh }) => {
  const [title, setTitle] = useState('');
  const [incidentType, setIncidentType] = useState('Suspected Compromise');
  const [investigator, setInvestigator] = useState('Lead DFIR Analyst');
  const [description, setDescription] = useState('');
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  useEffect(() => {
    if (!selectedInvId) return;
    api.getAuditLogs(selectedInvId).then(setAuditLogs).catch(() => setAuditLogs([]));
  }, [selectedInvId, investigations]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    setBusy(true);
    setErr('');
    try {
      const created = await api.createInvestigation({ title, description, incident_type: incidentType, investigator });
      setTitle('');
      setDescription('');
      await onRefresh();
      onSelectInv(created.id);
    } catch (ex: unknown) {
      setErr(ex instanceof Error ? ex.message : 'Failed to create investigation');
    } finally {
      setBusy(false);
    }
  };

  const handleStatusChange = async (inv: Investigation, status: Investigation['status']) => {
    const progressMap = { open: 15, analyzing: 55, review: 85, closed: 100 };
    await api.updateInvestigation(inv.id, { status, progress: progressMap[status] });
    await onRefresh();
  };

  const handleDelete = async (id: string) => {
    await api.deleteInvestigation(id);
    await onRefresh();
  };

  const handleReseed = async () => {
    setBusy(true);
    try {
      await api.reseedDemo();
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Create New Forensic Investigation</h3>
          <button className="btn" onClick={handleReseed} disabled={busy}>
            <RefreshCw size={14} /> Reset Synthetic Demo Cases
          </button>
        </div>
        {err && <div className="alert alert-rose" style={{ marginBottom: 12 }}>{err}</div>}
        <form onSubmit={handleCreate} className="grid-3">
          <div>
            <label className="small muted">Case Title</label>
            <input className="input" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. HR Laptop Phishing Triage" required />
          </div>
          <div>
            <label className="small muted">Incident Type</label>
            <input className="input" value={incidentType} onChange={(e) => setIncidentType(e.target.value)} />
          </div>
          <div>
            <label className="small muted">Lead Investigator</label>
            <input className="input" value={investigator} onChange={(e) => setInvestigator(e.target.value)} />
          </div>
          <div style={{ gridColumn: '1 / -1' }}>
            <label className="small muted">Case Description</label>
            <textarea className="textarea" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Scope, affected hostnames, and initial indicators..." />
          </div>
          <div>
            <button className="btn btn-primary" type="submit" disabled={busy}>
              <Plus size={15} /> Create Investigation
            </button>
          </div>
        </form>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Investigations Registry ({investigations.length})</h3>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Case ID</th>
                <th>Title & Scope</th>
                <th>Investigator</th>
                <th>Status</th>
                <th>Metrics</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {investigations.map((inv) => (
                <tr key={inv.id} style={inv.id === selectedInvId ? { background: 'rgba(34,211,238,0.06)' } : undefined}>
                  <td className="mono small">
                    <div>{inv.id}</div>
                    {inv.is_demo && <StatusBadge value="synthetic" label="DEMO DATA" />}
                  </td>
                  <td>
                    <strong style={{ cursor: 'pointer', color: '#67e8f9' }} onClick={() => onSelectInv(inv.id)}>
                      {inv.title}
                    </strong>
                    <div className="small muted">{inv.description}</div>
                  </td>
                  <td className="small">{inv.investigator}</td>
                  <td>
                    <select
                      className="select"
                      style={{ width: 130 }}
                      value={inv.status}
                      onChange={(e) => handleStatusChange(inv, e.target.value as Investigation['status'])}
                    >
                      <option value="open">Open</option>
                      <option value="analyzing">Analyzing</option>
                      <option value="review">Review</option>
                      <option value="closed">Closed</option>
                    </select>
                  </td>
                  <td className="small">
                    <div>Evidence: {inv.evidence_count} | Artifacts: {inv.artifact_count}</div>
                    <div>Suspicious: {inv.suspicious_count} | Hypotheses: {inv.hypothesis_count}</div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button className="btn" onClick={() => onSelectInv(inv.id)}>Select</button>
                      <button className="btn btn-danger" onClick={() => handleDelete(inv.id)} title="Delete Investigation">
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Case Audit Trail ({selectedInvId})</h3>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="mono small">{new Date(log.created_at).toISOString()}</td>
                  <td className="small">{log.actor}</td>
                  <td className="mono small">{log.action}</td>
                  <td className="mono small">{log.target_type}:{log.target_id}</td>
                  <td className="mono small">{JSON.stringify(log.details)}</td>
                </tr>
              ))}
              {auditLogs.length === 0 && (
                <tr><td colSpan={5} className="muted">No audit entries recorded yet.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
