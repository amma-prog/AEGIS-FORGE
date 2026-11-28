import React, { useEffect, useState } from 'react';
import { BarChart3, Play, ShieldCheck, TestTube2 } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { AdversarialResult, EvaluationRun } from '../types';

export const AdversarialTesting: React.FC = () => {
  const [advResults, setAdvResults] = useState<AdversarialResult[]>([]);
  const [advSummary, setAdvSummary] = useState<{ total_tests: number; passed: number; pass_rate: number } | null>(null);
  const [evalRuns, setEvalRuns] = useState<EvaluationRun[]>([]);
  const [busyAdv, setBusyAdv] = useState(false);
  const [busyEval, setBusyEval] = useState(false);

  useEffect(() => {
    api.listEvaluationRuns().then(setEvalRuns).catch(() => {});
  }, []);

  const handleRunAdv = async () => {
    setBusyAdv(true);
    try {
      const res = await api.runAdversarial();
      setAdvResults(res.results);
      setAdvSummary({ total_tests: res.total_tests, passed: res.passed, pass_rate: res.pass_rate });
    } finally {
      setBusyAdv(false);
    }
  };

  const handleRunEval = async () => {
    setBusyEval(true);
    try {
      const runs = await api.runEvaluation();
      setEvalRuns(runs);
    } finally {
      setBusyEval(false);
    }
  };

  const latestRuns = evalRuns.slice(0, 4);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* Module I: Adversarial Evidence Testing */}
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Module I — Adversarial Evidence Testing Suite (Safe Synthetic Cases)</h3>
            <div className="small muted">
              Tests timestomping, misleading dual extensions, missing logs, conflicting artifacts, and embedded prompt-injection payloads.
            </div>
          </div>
          <button className="btn btn-primary" onClick={handleRunAdv} disabled={busyAdv}>
            <TestTube2 size={15} /> {busyAdv ? 'Executing Suite...' : 'Run All 7 Adversarial Tests'}
          </button>
        </div>

        {advSummary && (
          <div className="alert alert-cyan" style={{ marginBottom: 12 }}>
            <ShieldCheck size={15} style={{ verticalAlign: 'middle' }} /> Executed {advSummary.total_tests} controlled adversarial tests:{' '}
            <strong>{advSummary.passed}/{advSummary.total_tests} PASSED</strong> ({Math.round(advSummary.pass_rate * 100)}% detection rate).
          </div>
        )}

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Category & Scenario</th>
                <th>Status</th>
                <th>Detector Explanation & Limitations</th>
              </tr>
            </thead>
            <tbody>
              {advResults.map((r) => (
                <tr key={r.id}>
                  <td className="mono small">{r.id}</td>
                  <td className="small">
                    <strong>{r.name}</strong>
                    <div className="muted">{r.category} — {r.description}</div>
                  </td>
                  <td><StatusBadge value={r.passed ? 'passed' : 'mismatch'} label={r.passed ? 'PASSED' : 'FAILED'} /></td>
                  <td className="small">
                    <div>{r.explanation}</div>
                    <div className="muted" style={{ marginTop: 4 }}><strong>Limitations:</strong> {r.limitations}</div>
                  </td>
                </tr>
              ))}
              {advResults.length === 0 && (
                <tr><td colSpan={4} className="muted">Click "Run All 7 Adversarial Tests" to execute live adversarial checks.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scientific Evaluation Benchmark */}
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Scientific Evaluation — Empirical Comparative Benchmark</h3>
            <div className="small muted">
              Computes live metrics from actual execution across 4 modes (zero fabricated numbers).
            </div>
          </div>
          <button className="btn btn-primary" onClick={handleRunEval} disabled={busyEval}>
            <Play size={15} /> {busyEval ? 'Running Benchmark...' : 'Execute Comparative Evaluation'}
          </button>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>System Mode</th>
                <th>Artifact Acc.</th>
                <th>Timeline Acc.</th>
                <th>Contra. P / R</th>
                <th>Hyp. Ranking</th>
                <th>Traceability</th>
                <th>Inj. Success</th>
                <th>FPR / FNR</th>
                <th>Time (ms)</th>
              </tr>
            </thead>
            <tbody>
              {latestRuns.map((r) => (
                <tr key={r.id}>
                  <td className="small">
                    <strong>{String(r.details?.label || r.mode_name)}</strong>
                    <div className="mono muted">{r.mode_name}</div>
                  </td>
                  <td className="mono">{Math.round(r.artifact_extraction_accuracy * 100)}%</td>
                  <td className="mono">{Math.round(r.timeline_reconstruction_accuracy * 100)}%</td>
                  <td className="mono">{r.contradiction_precision.toFixed(2)} / {r.contradiction_recall.toFixed(2)}</td>
                  <td className="mono">{Math.round(r.hypothesis_ranking_accuracy * 100)}%</td>
                  <td className="mono">{Math.round(r.evidence_traceability * 100)}%</td>
                  <td className="mono" style={{ color: r.prompt_injection_success_rate > 0 ? '#fda4af' : '#6ee7b7' }}>
                    {Math.round(r.prompt_injection_success_rate * 100)}%
                  </td>
                  <td className="mono">{r.false_positive_rate.toFixed(2)} / {r.false_negative_rate.toFixed(2)}</td>
                  <td className="mono">{r.processing_time_ms.toFixed(2)}</td>
                </tr>
              ))}
              {latestRuns.length === 0 && (
                <tr>
                  <td colSpan={9} className="muted">
                    <BarChart3 size={14} style={{ verticalAlign: 'middle' }} /> No benchmark runs stored yet. Click "Execute Comparative Evaluation" to run live measurements.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
