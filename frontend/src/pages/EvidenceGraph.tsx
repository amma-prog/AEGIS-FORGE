import React, { useEffect, useMemo, useState } from 'react';
import { api } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { GraphNode, Investigation, KnowledgeGraph } from '../types';

interface Props {
  investigation?: Investigation;
}

const TYPE_COLOR: Record<string, string> = {
  user: '#38bdf8',
  download: '#f59e0b',
  file: '#94a3b8',
  executable: '#f43f5e',
  process: '#fb7185',
  persistence: '#a78bfa',
  registry: '#c084fc',
  network: '#10b981',
  timestamp: '#64748b',
};

export const EvidenceGraph: React.FC<Props> = ({ investigation }) => {
  const [graph, setGraph] = useState<KnowledgeGraph | null>(null);
  const [showInferred, setShowInferred] = useState(true);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);

  useEffect(() => {
    if (!investigation) return;
    api.getGraph(investigation.id).then((g) => {
      setGraph(g);
      setSelectedNode(g.nodes[0] || null);
    });
  }, [investigation?.id]);

  // Deterministic layered circular/column layout by node_type
  const layout = useMemo(() => {
    if (!graph) return { pos: {} as Record<string, { x: number; y: number }> };
    const lanes: Record<string, number> = {
      user: 0,
      download: 1,
      file: 2,
      executable: 2,
      process: 3,
      persistence: 4,
      registry: 4,
      network: 5,
      timestamp: 5,
    };
    const grouped: Record<number, GraphNode[]> = {};
    for (const n of graph.nodes) {
      const lane = lanes[n.node_type] ?? 3;
      grouped[lane] = grouped[lane] || [];
      grouped[lane].push(n);
    }
    const pos: Record<string, { x: number; y: number }> = {};
    Object.entries(grouped).forEach(([laneStr, nodes]) => {
      const lane = Number(laneStr);
      const x = 90 + lane * 165;
      const stepY = 420 / Math.max(nodes.length + 1, 2);
      nodes.forEach((n, idx) => {
        pos[n.id] = { x, y: 40 + (idx + 1) * stepY };
      });
    });
    return { pos };
  }, [graph]);

  if (!investigation) return <div className="card">Select an investigation first.</div>;
  if (!graph) return <div className="card">Building forensic knowledge graph...</div>;

  const visibleEdges = graph.edges.filter((e) => showInferred || e.confirmed);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Forensic Knowledge Graph (Confirmed vs. Inferred)</h3>
            <div className="small muted">
              Solid lines = Confirmed artifact relationships | Dashed amber lines = Inferred / uncertain relationships
            </div>
          </div>
          <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
            <span className="badge badge-cyan">Nodes: {graph.stats.total_nodes}</span>
            <span className="badge badge-emerald">Confirmed Edges: {graph.stats.confirmed_edges}</span>
            <span className="badge badge-amber">Inferred Edges: {graph.stats.inferred_edges}</span>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }} className="small">
              <input type="checkbox" checked={showInferred} onChange={(e) => setShowInferred(e.target.checked)} />
              Show Inferred Edges
            </label>
          </div>
        </div>

        <div style={{ background: '#050911', borderRadius: 10, border: '1px solid var(--border)', overflowX: 'auto' }}>
          <svg width={1040} height={470} style={{ display: 'block' }}>
            <defs>
              <marker id="arrow-confirmed" markerWidth="8" markerHeight="8" refX="22" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#38bdf8" />
              </marker>
              <marker id="arrow-inferred" markerWidth="8" markerHeight="8" refX="22" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#f59e0b" />
              </marker>
            </defs>

            {visibleEdges.map((e) => {
              const s = layout.pos[e.source];
              const t = layout.pos[e.target];
              if (!s || !t) return null;
              const mx = (s.x + t.x) / 2;
              const my = (s.y + t.y) / 2 - 8;
              return (
                <g key={e.id}>
                  <line
                    x1={s.x}
                    y1={s.y}
                    x2={t.x}
                    y2={t.y}
                    stroke={e.confirmed ? '#38bdf8' : '#f59e0b'}
                    strokeWidth={e.confirmed ? 1.8 : 1.6}
                    strokeDasharray={e.confirmed ? undefined : '6 4'}
                    strokeOpacity={0.75}
                    markerEnd={e.confirmed ? 'url(#arrow-confirmed)' : 'url(#arrow-inferred)'}
                  />
                  <text x={mx} y={my} fill={e.confirmed ? '#94a3b8' : '#fcd34d'} fontSize="10" textAnchor="middle">
                    {e.relation}
                  </text>
                </g>
              );
            })}

            {graph.nodes.map((n) => {
              const p = layout.pos[n.id];
              if (!p) return null;
              const color = TYPE_COLOR[n.node_type] || '#94a3b8';
              const isSel = selectedNode?.id === n.id;
              return (
                <g key={n.id} style={{ cursor: 'pointer' }} onClick={() => setSelectedNode(n)}>
                  <circle
                    cx={p.x}
                    cy={p.y}
                    r={isSel ? 21 : 17}
                    fill="#0e1525"
                    stroke={n.suspicious ? '#f43f5e' : color}
                    strokeWidth={isSel ? 3 : 2}
                  />
                  <text x={p.x} y={p.y + 3} fill="#eef2ff" fontSize="9.5" fontWeight="700" textAnchor="middle">
                    {n.node_type.slice(0, 4).toUpperCase()}
                  </text>
                  <text x={p.x} y={p.y + 32} fill="#cbd5e1" fontSize="11" textAnchor="middle">
                    {n.label.length > 22 ? `${n.label.slice(0, 20)}..` : n.label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Selected Entity Details</h3>
          </div>
          {selectedNode ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div>
                <strong>{selectedNode.label}</strong> <StatusBadge value={selectedNode.node_type} />{' '}
                {selectedNode.suspicious && <StatusBadge value="critical" label="SUSPICIOUS" />}
              </div>
              <div className="small muted mono">Node ID: {selectedNode.id}</div>
              <div className="small">
                <strong>Supporting Artifact IDs:</strong>{' '}
                <span className="mono">{selectedNode.artifact_ids.join(', ')}</span>
              </div>
              <pre className="mono small" style={{ background: 'var(--bg-canvas)', padding: 10, borderRadius: 8, overflowX: 'auto' }}>
                {JSON.stringify(selectedNode.metadata, null, 2)}
              </pre>
            </div>
          ) : (
            <div className="muted">Click any node in the graph to inspect its forensic provenance.</div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Relationship Provenance Table ({visibleEdges.length})</h3>
          </div>
          <div className="table-wrap" style={{ maxHeight: 260, overflowY: 'auto' }}>
            <table>
              <thead>
                <tr>
                  <th>Relationship</th>
                  <th>Certainty</th>
                  <th>Confidence</th>
                  <th>Evidence Note</th>
                </tr>
              </thead>
              <tbody>
                {visibleEdges.map((e) => (
                  <tr key={e.id}>
                    <td className="mono small">
                      {e.source} —[{e.relation}]→ {e.target}
                    </td>
                    <td>
                      <StatusBadge value={e.confirmed ? 'verified' : 'weakened'} label={e.confirmed ? 'CONFIRMED' : 'INFERRED'} />
                    </td>
                    <td className="small">{Math.round(e.confidence * 100)}%</td>
                    <td className="small muted">{e.evidence_note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
