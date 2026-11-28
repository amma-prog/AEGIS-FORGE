import React, { useEffect, useState } from 'react';
import { api } from './api/client';
import { Layout, type NavKey } from './components/Layout';
import { AIInvestigator } from './pages/AIInvestigator';
import { AdversarialTesting } from './pages/AdversarialTesting';
import { Dashboard } from './pages/Dashboard';
import { EvidenceGraph } from './pages/EvidenceGraph';
import { EvidenceManager } from './pages/EvidenceManager';
import { ForensicAnalyzer } from './pages/ForensicAnalyzer';
import { HypothesisAnalysis } from './pages/HypothesisAnalysis';
import { Investigations } from './pages/Investigations';
import { Reports } from './pages/Reports';
import { Settings } from './pages/Settings';
import { TimelineExplorer } from './pages/TimelineExplorer';
import type { Investigation } from './types';

export function App() {
  const [activeNav, setActiveNav] = useState<NavKey>('dashboard');
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [selectedInvId, setSelectedInvId] = useState<string>('');
  const [loadError, setLoadError] = useState<string>('');

  const loadInvestigations = async () => {
    try {
      const list = await api.listInvestigations();
      setInvestigations(list);
      setLoadError('');
      if (list.length > 0 && (!selectedInvId || !list.some((i) => i.id === selectedInvId))) {
        setSelectedInvId(list[0].id);
      }
    } catch (ex: unknown) {
      setLoadError(ex instanceof Error ? ex.message : 'Unable to reach AEGIS-FORGE backend API');
    }
  };

  useEffect(() => {
    loadInvestigations();
  }, []);

  const activeInv = investigations.find((i) => i.id === selectedInvId);

  return (
    <Layout
      activeNav={activeNav}
      onSelectNav={setActiveNav}
      investigations={investigations}
      selectedInvId={selectedInvId}
      onSelectInv={setSelectedInvId}
    >
      {loadError && (
        <div className="alert alert-rose">
          <strong>Backend Connection Error:</strong> {loadError}. Ensure FastAPI is running on port 8000.
        </div>
      )}

      {activeNav === 'dashboard' && <Dashboard investigation={activeInv} onNavigate={setActiveNav} />}
      {activeNav === 'investigations' && (
        <Investigations
          investigations={investigations}
          selectedInvId={selectedInvId}
          onSelectInv={setSelectedInvId}
          onRefresh={loadInvestigations}
        />
      )}
      {activeNav === 'evidence' && (
        <EvidenceManager investigation={activeInv} onRefreshInvestigations={loadInvestigations} />
      )}
      {activeNav === 'analyzer' && (
        <ForensicAnalyzer investigation={activeInv} onRefreshInvestigations={loadInvestigations} />
      )}
      {activeNav === 'timeline' && <TimelineExplorer investigation={activeInv} />}
      {activeNav === 'graph' && <EvidenceGraph investigation={activeInv} />}
      {activeNav === 'ai' && <AIInvestigator investigation={activeInv} />}
      {activeNav === 'hypotheses' && <HypothesisAnalysis investigation={activeInv} />}
      {activeNav === 'adversarial' && <AdversarialTesting />}
      {activeNav === 'reports' && <Reports investigation={activeInv} />}
      {activeNav === 'settings' && <Settings />}
    </Layout>
  );
}

export default App;
