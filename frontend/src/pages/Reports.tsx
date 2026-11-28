import React, { useEffect, useState } from 'react';
import { Download, FileJson, FileSpreadsheet, FileText } from 'lucide-react';
import { api } from '../api/client';
import type { Investigation } from '../types';

interface Props {
  investigation?: Investigation;
}

export const Reports: React.FC<Props> = ({ investigation }) => {
  const [preview, setPreview] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    if (!investigation) return;
    api.previewReport(investigation.id).then(setPreview).catch(() => setPreview(null));
  }, [investigation?.id]);

  if (!investigation) return <div className="card">Select an investigation first.</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Professional Forensic Report Generator</h3>
            <div className="small muted">
              Exports complete evidence-grounded forensic reports including integrity hashes, timelines, graph stats, hypotheses, and limitations.
            </div>
          </div>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <a className="btn btn-primary" href={`/api/reports/${investigation.id}/pdf`} target="_blank" rel="noreferrer">
              <FileText size={15} /> Export PDF Report
            </a>
            <a className="btn" href={`/api/reports/${investigation.id}/json`} download>
              <FileJson size={15} /> Export JSON
            </a>
            <a className="btn" href={`/api/reports/${investigation.id}/csv`} download>
              <FileSpreadsheet size={15} /> Export CSV
            </a>
          </div>
        </div>

        <div className="alert alert-cyan">
          <Download size={14} style={{ verticalAlign: 'middle' }} /> Every conclusion and timeline event in the exported report retains direct
          references to its source Evidence ID and Artifact ID.
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Structured Report Preview ({investigation.id})</h3>
        </div>
        <pre
          className="mono small"
          style={{
            background: 'var(--bg-canvas)',
            padding: 14,
            borderRadius: 10,
            border: '1px solid var(--border)',
            maxHeight: 520,
            overflow: 'auto',
            margin: 0,
          }}
        >
          {preview ? JSON.stringify(preview, null, 2) : 'Loading report preview...'}
        </pre>
      </div>
    </div>
  );
};
