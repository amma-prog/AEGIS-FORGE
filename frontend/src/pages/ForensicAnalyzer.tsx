import React, { useEffect, useState } from 'react';
import { AlertCircle, Play, Search } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { ForensicArtifact, Investigation, SystemStatus } from '../types';

interface Props {
  investigation?: Investigation;
  onRefreshInvestigations: () => Promise<void>;
}

export const ForensicAnalyzer: React.FC<Props> = ({ investigation, onRefreshInvestigations }) => {
  const [artifacts, setArtifacts] = useState<ForensicArtifact[]>([]);
  const [typeFilter, setTypeFilter] = useState('all');
  const [suspiciousOnly, setSuspiciousOnly] = useState(false);
  const [search, setSearch] = useState('');
  const [warnings, setWarnings] = useState<string[]>([]);
  const [toolStatus, setToolStatus] = useState<SystemStatus['forensic_tools'] | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    if (!investigation) return;
    const [arts, status] = await Promise.all([
      api.listArtifacts(investigation.id, typeFilter, suspiciousOnly),
      api.getSettingsStatus(),
    ]);
    setArtifacts(arts);
    setToolStatus(status.forensic_tools);
  };

  useEffect(() => {
    load();
  }, [investigation?.id, typeFilter, suspiciousOnly]);

  if (!investigation) return <div className="card">Select an investigation first.</div>;

  const handleAnalyze = async () => {
    setBusy(true);
    try {
      const res = await api.runAnalysis(investigation.id);
      setWarnings(res.warnings);
      setToolStatus(res.tool_status);
      await load();
      await onRefreshInvestigations();
    } finally {
      setBusy(false);
    }
  };

  const filtered = artifacts.filter((a) => {
    if (!search.trim()) return true;
    const blob = `${a.id} ${a.artifact_type} ${a.original_path} ${JSON.stringify(a.extracted_values)}`.toLowerCase();
    return blob.includes(search.toLowerCase());
  });

  const types = Array.from(new Set(artifacts.map((a) => a.artifact_type)));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Automated Forensic Analysis & Artifact Explorer</h3>
            <div className="small muted">Runs read-only extraction on isolated working copies and reports missing tools honestly.</div>
          </div>
          <button className="btn btn-primary" onClick={handleAnalyze} disabled={busy}>
            <Play size={15} /> {busy ? 'Analyzing Working Copies...' : 'Run Automated Forensic Analysis'}
          </button>
        </div>

        {toolStatus && (
          <div className="alert alert-cyan" style={{ marginBottom: 12 }}>
            <strong>Tool Capabilities:</strong> Sleuth Kit CLI (mmls/fls):{' '}
            <strong>{toolStatus.sleuth_kit.available ? 'INSTALLED' : 'NOT INSTALLED ON HOST'}</strong> — {toolStatus.sleuth_kit.note}
          </div>
        )}

        {warnings.length > 0 && (
          <div className="alert alert-amber" style={{ marginBottom: 12 }}>
            <strong>Analysis Warnings & Limitations:</strong>
            <ul style={{ margin: '6px 0 0 18px', padding: 0 }}>
              {warnings.map((w, idx) => (
                <li key={idx}>{w}</li>
              ))}
            </ul>
          </div>
        )}

        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <div style={{ position: 'relative', flex: 1, minWidth: 220 }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: '#64748b' }} />
            <input
              className="input"
              style={{ paddingLeft: 32 }}
              placeholder="Search paths, artifact IDs, hashes, or extracted values..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select className="select" style={{ width: 200 }} value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
            <option value="all">All Artifact Types</option>
            {types.map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
          <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }} className="small">
            <input type="checkbox" checked={suspiciousOnly} onChange={(e) => setSuspiciousOnly(e.target.checked)} />
            Suspicious Only
          </label>
        </div>
      </div>

      <div className="card">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Artifact ID</th>
                <th>Type</th>
                <th>Original Path & Timestamp</th>
                <th>Extracted Values</th>
                <th>Provenance & Limitations</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((a) => (
                <tr key={a.id}>
                  <td className="mono small">
                    <div>{a.id}</div>
                    {a.suspicious_flag && (
                      <div style={{ marginTop: 4 }}>
                        <StatusBadge value="critical" label="SUSPICIOUS" />
                      </div>
                    )}
                    {a.correlation_group && (
                      <div className="small muted" style={{ marginTop: 4 }}>Cluster: {a.correlation_group}</div>
                    )}
                  </td>
                  <td><StatusBadge value={a.artifact_type} /></td>
                  <td className="small">
                    <div className="mono" style={{ wordBreak: 'break-all' }}>{a.original_path}</div>
                    <div className="muted" style={{ marginTop: 4 }}>
                      UTC: {a.timestamp_utc ? new Date(a.timestamp_utc).toISOString() : 'N/A'}
                      <br />
                      Raw: {a.original_timestamp_raw || 'N/A'} ({a.timezone_source})
                    </div>
                  </td>
                  <td className="mono small" style={{ maxWidth: 340 }}>
                    <pre style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word', fontSize: 11.5 }}>
                      {JSON.stringify(a.extracted_values, null, 2)}
                    </pre>
                  </td>
                  <td className="small">
                    <div><strong>Tool:</strong> {a.extraction_tool}</div>
                    <div><strong>Confidence:</strong> {Math.round(a.confidence * 100)}%</div>
                    {a.suspicious_reason && (
                      <div style={{ color: '#fda4af', marginTop: 4 }}>
                        <AlertCircle size={12} style={{ verticalAlign: 'middle' }} /> {a.suspicious_reason}
                      </div>
                    )}
                    <div className="muted" style={{ marginTop: 4 }}>{a.limitations}</div>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr><td colSpan={5} className="muted">No matching artifacts found.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
