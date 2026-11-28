import React, { useEffect, useState } from 'react';
import { CheckCircle2, Lock, ShieldCheck, Upload } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { EvidenceItem, Investigation } from '../types';

interface Props {
  investigation?: Investigation;
  onRefreshInvestigations: () => Promise<void>;
}

export const EvidenceManager: React.FC<Props> = ({ investigation, onRefreshInvestigations }) => {
  const [items, setItems] = useState<EvidenceItem[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const [evidenceType, setEvidenceType] = useState('ARTIFACT_ARCHIVE');
  const [source, setSource] = useState('Endpoint Triage Acquisition');
  const [notes, setNotes] = useState('');
  const [localPath, setLocalPath] = useState('');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const load = async () => {
    if (!investigation) return;
    const data = await api.listEvidence(investigation.id);
    setItems(data);
  };

  useEffect(() => {
    load();
  }, [investigation?.id]);

  if (!investigation) return <div className="card">Select an investigation first.</div>;

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setErr('');
    setMsg('');
    try {
      const fd = new FormData();
      fd.append('investigation_id', investigation.id);
      fd.append('evidence_type', evidenceType);
      fd.append('evidence_source', source);
      fd.append('custody_notes', notes);
      fd.append('actor', investigation.investigator);
      fd.append('file', file);
      const created = await api.uploadEvidence(fd);
      setMsg(`Ingested ${created.original_filename} into read-only vault. SHA-256: ${created.sha256_initial}`);
      setFile(null);
      setNotes('');
      await load();
      await onRefreshInvestigations();
    } catch (ex: unknown) {
      setErr(ex instanceof Error ? ex.message : 'Upload failed');
    } finally {
      setBusy(false);
    }
  };

  const handleRegisterLocal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!localPath.trim()) return;
    setBusy(true);
    setErr('');
    setMsg('');
    try {
      const created = await api.registerLocalEvidence({
        investigation_id: investigation.id,
        file_path: localPath,
        evidence_type: evidenceType,
        evidence_source: source,
        custody_notes: notes,
        actor: investigation.investigator,
      });
      setMsg(`Registered local image ${created.original_filename} (read-only reference). SHA-256: ${created.sha256_initial}`);
      setLocalPath('');
      await load();
      await onRefreshInvestigations();
    } catch (ex: unknown) {
      setErr(ex instanceof Error ? ex.message : 'Registration failed');
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async (id: string) => {
    setBusy(true);
    try {
      const res = await api.verifyEvidence(id);
      setMsg(`Verified ${res.original_filename}: status=${res.integrity_status.toUpperCase()}`);
      await load();
    } catch (ex: unknown) {
      setErr(ex instanceof Error ? ex.message : 'Verification failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {msg && <div className="alert alert-cyan">{msg}</div>}
      {err && <div className="alert alert-rose">{err}</div>}

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Upload Forensic Image / Artifact Bundle</h3>
            <span className="badge badge-emerald"><Lock size={11} /> Read-Only Vault</span>
          </div>
          <form onSubmit={handleUpload} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div>
              <label className="small muted">Evidence Type</label>
              <select className="select" value={evidenceType} onChange={(e) => setEvidenceType(e.target.value)}>
                <option value="RAW">RAW / DD Disk Image (.raw, .dd, .img)</option>
                <option value="E01">EnCase E01 Image (.E01)</option>
                <option value="ARTIFACT_ARCHIVE">Triage Archive / Bundle (.zip, .json)</option>
                <option value="LOG_BUNDLE">Firewall / Event CSV or SQLite DB</option>
              </select>
            </div>
            <div>
              <label className="small muted">Evidence Source</label>
              <input className="input" value={source} onChange={(e) => setSource(e.target.value)} />
            </div>
            <div>
              <label className="small muted">Custody Notes</label>
              <input className="input" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Acquisition hardware, write-blocker ID..." />
            </div>
            <div>
              <label className="small muted">Select File</label>
              <input className="input" type="file" onChange={(e) => setFile(e.target.files?.[0] || null)} required />
            </div>
            <button className="btn btn-primary" type="submit" disabled={busy || !file}>
              <Upload size={15} /> Ingest & Compute SHA-256
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Register Local Disk Image Path (Zero-Copy)</h3>
          </div>
          <p className="small muted" style={{ marginTop: 0 }}>
            For large RAW/E01 disk images already stored on a mounted read-only forensic volume, register the path directly.
            AEGIS-FORGE hashes the original in place and creates isolated working copies only during analysis.
          </p>
          <form onSubmit={handleRegisterLocal} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div>
              <label className="small muted">Absolute Local File Path</label>
              <input className="input mono" value={localPath} onChange={(e) => setLocalPath(e.target.value)} placeholder="D:\ForensicImages\WS01.raw" required />
            </div>
            <button className="btn" type="submit" disabled={busy}>
              <ShieldCheck size={15} /> Register & Hash Local Evidence
            </button>
          </form>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Evidence Registry & Chain of Custody ({items.length})</h3>
        </div>
        {items.map((item) => (
          <div key={item.id} style={{ padding: 14, borderRadius: 10, border: '1px solid var(--border)', background: 'var(--bg-canvas)', marginBottom: 12 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
              <div>
                <strong className="mono">{item.id}</strong> — <strong>{item.original_filename}</strong>{' '}
                <StatusBadge value={item.integrity_status} />{' '}
                {item.is_read_only && <span className="badge badge-slate">READ-ONLY</span>}
              </div>
              <button className="btn btn-success" onClick={() => handleVerify(item.id)} disabled={busy}>
                <CheckCircle2 size={14} /> Verify SHA-256 Integrity
              </button>
            </div>
            <div className="small muted mono" style={{ marginTop: 8 }}>
              Type: {item.evidence_type} | Size: {item.file_size_bytes.toLocaleString()} bytes | Source: {item.evidence_source}
              <br />
              Initial SHA-256: {item.sha256_initial}
              <br />
              Last Verified SHA-256: {item.sha256_verified || 'Pending'}
            </div>
            <div style={{ marginTop: 10 }}>
              <div className="small" style={{ fontWeight: 600, marginBottom: 4 }}>Chain of Custody Log ({item.custody_records.length}):</div>
              {item.custody_records.map((rec) => (
                <div key={rec.id} className="small muted mono">
                  [{new Date(rec.recorded_at).toISOString()}] {rec.action.toUpperCase()} by {rec.actor} — {rec.notes}
                </div>
              ))}
            </div>
          </div>
        ))}
        {items.length === 0 && <div className="muted">No evidence items registered for this case yet.</div>}
      </div>
    </div>
  );
};
