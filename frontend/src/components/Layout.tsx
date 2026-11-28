import React from 'react';
import {
  Activity,
  Bot,
  Clock,
  FileSearch,
  FileText,
  FolderLock,
  GitFork,
  LayoutDashboard,
  Scale,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  TestTube2,
} from 'lucide-react';
import type { Investigation } from '../types';

export type NavKey =
  | 'dashboard'
  | 'investigations'
  | 'evidence'
  | 'analyzer'
  | 'timeline'
  | 'graph'
  | 'ai'
  | 'hypotheses'
  | 'adversarial'
  | 'reports'
  | 'settings';

const NAV_ITEMS: { key: NavKey; label: string; icon: React.ReactNode }[] = [
  { key: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard size={17} /> },
  { key: 'investigations', label: 'Investigations', icon: <FileSearch size={17} /> },
  { key: 'evidence', label: 'Evidence Manager', icon: <FolderLock size={17} /> },
  { key: 'analyzer', label: 'Forensic Analyzer', icon: <Activity size={17} /> },
  { key: 'timeline', label: 'Timeline Explorer', icon: <Clock size={17} /> },
  { key: 'graph', label: 'Evidence Graph', icon: <GitFork size={17} /> },
  { key: 'ai', label: 'AI Investigator', icon: <Bot size={17} /> },
  { key: 'hypotheses', label: 'Hypothesis Analysis', icon: <Scale size={17} /> },
  { key: 'adversarial', label: 'Adversarial Testing', icon: <TestTube2 size={17} /> },
  { key: 'reports', label: 'Reports', icon: <FileText size={17} /> },
  { key: 'settings', label: 'Settings', icon: <SettingsIcon size={17} /> },
];

interface LayoutProps {
  activeNav: NavKey;
  onSelectNav: (nav: NavKey) => void;
  investigations: Investigation[];
  selectedInvId: string;
  onSelectInv: (id: string) => void;
  children: React.ReactNode;
}

export const Layout: React.FC<LayoutProps> = ({
  activeNav,
  onSelectNav,
  investigations,
  selectedInvId,
  onSelectInv,
  children,
}) => {
  const activeInv = investigations.find((i) => i.id === selectedInvId);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={20} />
          </div>
          <div>
            <div className="brand-title">AEGIS-FORGE</div>
            <div className="brand-sub">DFIR Reasoning Workbench</div>
          </div>
        </div>

        <nav className="nav-list">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.key}
              className={`nav-btn ${activeNav === item.key ? 'active' : ''}`}
              onClick={() => onSelectNav(item.key)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div style={{ marginTop: 'auto', padding: '10px', borderTop: '1px solid var(--border)' }}>
          <div className="small muted">Evidence Integrity Guard</div>
          <div className="small" style={{ color: '#6ee7b7', marginTop: 4 }}>
            Read-Only Vault + SHA-256 Active
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <span className="small muted" style={{ fontWeight: 600 }}>
              ACTIVE CASE:
            </span>
            <select
              className="select"
              style={{ width: 390, maxWidth: '55vw' }}
              value={selectedInvId}
              onChange={(e) => onSelectInv(e.target.value)}
            >
              {investigations.map((inv) => (
                <option key={inv.id} value={inv.id}>
                  {inv.id} — {inv.title}
                </option>
              ))}
            </select>
            {activeInv?.is_demo && (
              <span className="badge badge-amber">
                <ShieldAlert size={12} />
                DEMONSTRATION DATA (SYNTHETIC)
              </span>
            )}
          </div>

          {activeInv && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <span className="small muted">Progress: {activeInv.progress}%</span>
              <div className="progress-track" style={{ width: 110 }}>
                <div className="progress-fill" style={{ width: `${activeInv.progress}%` }} />
              </div>
            </div>
          )}
        </header>

        <main className="content">{children}</main>
      </div>
    </div>
  );
};
