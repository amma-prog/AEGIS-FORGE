import React, { useEffect, useState } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { Investigation, TimelineEvent } from '../types';

interface Props {
  investigation?: Investigation;
}

export const TimelineExplorer: React.FC<Props> = ({ investigation }) => {
  const [events, setEvents] = useState<TimelineEvent[]>([]);
  const [eventType, setEventType] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [userFilter, setUserFilter] = useState('all');
  const [inconsistencyOnly, setInconsistencyOnly] = useState(false);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState('');

  const load = async () => {
    if (!investigation) return;
    const data = await api.getTimeline(investigation.id, {
      event_type: eventType,
      severity,
      user_account: userFilter,
      inconsistency_only: inconsistencyOnly,
    });
    setEvents(data);
  };

  useEffect(() => {
    load();
  }, [investigation?.id, eventType, severity, userFilter, inconsistencyOnly]);

  if (!investigation) return <div className="card">Select an investigation first.</div>;

  const handleRebuild = async () => {
    setBusy(true);
    try {
      const res = await api.reconstructTimeline(investigation.id);
      setBanner(`Reconstructed ${res.events_count} UTC-normalized events; detected ${res.inconsistencies_detected} temporal inconsistencies.`);
      await load();
    } finally {
      setBusy(false);
    }
  };

  const users = Array.from(new Set(events.map((e) => e.user_account)));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Intelligent Forensic Timeline Reconstruction</h3>
            <div className="small muted">All timestamps normalized to UTC while preserving original timezone strings and artifact provenance.</div>
          </div>
          <button className="btn btn-primary" onClick={handleRebuild} disabled={busy}>
            <RefreshCw size={14} /> Reconstruct & Check Anomalies
          </button>
        </div>

        {banner && <div className="alert alert-cyan" style={{ marginBottom: 12 }}>{banner}</div>}

        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <select className="select" style={{ width: 170 }} value={eventType} onChange={(e) => setEventType(e.target.value)}>
            <option value="all">All Event Types</option>
            <option value="authentication">Authentication</option>
            <option value="browser">Browser</option>
            <option value="execution">Execution</option>
            <option value="filesystem">Filesystem</option>
            <option value="persistence">Persistence</option>
            <option value="network">Network</option>
            <option value="anomaly">Anomaly</option>
          </select>

          <select className="select" style={{ width: 150 }} value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="info">Info</option>
          </select>

          <select className="select" style={{ width: 160 }} value={userFilter} onChange={(e) => setUserFilter(e.target.value)}>
            <option value="all">All Users</option>
            {users.map((u) => (
              <option key={u} value={u}>{u}</option>
            ))}
          </select>

          <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }} className="small">
            <input type="checkbox" checked={inconsistencyOnly} onChange={(e) => setInconsistencyOnly(e.target.checked)} />
            Temporal Inconsistencies Only
          </label>
        </div>
      </div>

      <div className="card">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {events.map((ev) => (
            <div
              key={ev.id}
              style={{
                padding: 14,
                borderRadius: 10,
                background: 'var(--bg-canvas)',
                border: `1px solid ${ev.inconsistency_flag ? 'rgba(244,63,94,0.55)' : 'var(--border)'}`,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="mono" style={{ color: '#67e8f9', fontWeight: 600 }}>
                    {new Date(ev.timestamp_utc).toISOString()}
                  </span>
                  <StatusBadge value={ev.event_type} />
                  <StatusBadge value={ev.severity} />
                  {ev.inconsistency_flag && <span className="badge badge-rose"><AlertTriangle size={11} /> INCONSISTENCY</span>}
                </div>
                <span className="mono small muted">User: {ev.user_account} | Ref: {ev.artifact_id || 'N/A'}</span>
              </div>
              <div style={{ marginTop: 8, fontWeight: 600 }}>{ev.title}</div>
              <div className="small muted" style={{ marginTop: 4 }}>{ev.description}</div>
              {ev.inconsistency_detail && (
                <div className="small" style={{ color: '#fda4af', marginTop: 6 }}>
                  <strong>Contradiction Detail:</strong> {ev.inconsistency_detail}
                </div>
              )}
              <div className="small muted mono" style={{ marginTop: 6 }}>
                Original TS: {ev.original_timestamp_raw} ({ev.original_timezone}) | Source: {ev.source_path}
              </div>
            </div>
          ))}
          {events.length === 0 && <div className="muted">No timeline events match the current filter.</div>}
        </div>
      </div>
    </div>
  );
};
