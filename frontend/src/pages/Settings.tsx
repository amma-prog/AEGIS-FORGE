import React, { useEffect, useState } from 'react';
import { api } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { SystemStatus } from '../types';

export const Settings: React.FC = () => {
  const [status, setStatus] = useState<SystemStatus | null>(null);

  useEffect(() => {
    api.getSettingsStatus().then(setStatus);
  }, []);

  if (!status) return <div className="card">Loading system diagnostics...</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Platform & Storage Architecture</h3>
            <StatusBadge value="verified" label={status.environment} />
          </div>
          <div className="small" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div><strong>Platform:</strong> {status.app_name} v{status.app_version}</div>
            <div><strong>Database Backend:</strong> <span className="mono">{status.database_backend}</span> (PostgreSQL-ready SQLAlchemy ORM)</div>
            <div><strong>Read-Only Vault:</strong> <span className="mono">{status.evidence_vault_dir}</span></div>
            <div><strong>Working Copy Dir:</strong> <span className="mono">{status.working_dir}</span></div>
            <div><strong>Max Web Upload:</strong> {status.max_upload_mb} MB (zero-copy local registration available for larger images)</div>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">LLM Provider Abstraction</h3>
            <StatusBadge value={status.llm.external_llm_ready ? 'verified' : 'weakened'} label={status.llm.provider} />
          </div>
          <div className="small" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div><strong>Active Provider:</strong> <span className="mono">{status.llm.provider}</span></div>
            <div><strong>Configured Model:</strong> <span className="mono">{status.llm.model}</span></div>
            <div><strong>Endpoint:</strong> <span className="mono">{status.llm.base_url}</span></div>
            <div><strong>API Key Configured:</strong> {status.llm.api_key_configured ? 'Yes (loaded securely from server env)' : 'No (using local deterministic grounded reasoner)'}</div>
            <div className="muted">API keys are never transmitted to or stored in the React frontend.</div>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Forensic Tool Availability & Explicit Limitations</h3>
          <StatusBadge value={status.forensic_tools.sleuth_kit.available ? 'verified' : 'weakened'} label={status.forensic_tools.sleuth_kit.available ? 'TSK READY' : 'TSK NOT INSTALLED'} />
        </div>
        <p className="small muted" style={{ marginTop: 0 }}>{status.forensic_tools.sleuth_kit.note}</p>

        <div className="grid-2">
          <div>
            <strong className="small">The Sleuth Kit Binaries</strong>
            <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
              {Object.entries(status.forensic_tools.sleuth_kit.tools).map(([name, info]) => (
                <div key={name} className="small mono" style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span>{name}</span>
                  <StatusBadge value={info.available ? 'verified' : 'mismatch'} label={info.available ? 'AVAILABLE' : 'MISSING'} />
                </div>
              ))}
            </div>
          </div>
          <div>
            <strong className="small">Native Python Parsers</strong>
            <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
              {Object.entries(status.forensic_tools.native_python_parsers).map(([name, ok]) => (
                <div key={name} className="small mono" style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span>{name}</span>
                  <StatusBadge value={ok ? 'verified' : 'weakened'} label={ok ? 'ACTIVE' : 'LIMITED'} />
                </div>
              ))}
            </div>
          </div>
        </div>

        <div style={{ marginTop: 14 }}>
          <strong className="small">Explicitly Reported Unsupported Capabilities (When External Tools Are Absent):</strong>
          <ul className="small muted" style={{ margin: '6px 0 0 18px', padding: 0 }}>
            {status.forensic_tools.unsupported_without_external_tools.map((u, idx) => (
              <li key={idx}>{u}</li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
};
