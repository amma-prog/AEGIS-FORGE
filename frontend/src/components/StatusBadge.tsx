import React from 'react';

const STATUS_MAP: Record<string, string> = {
  verified: 'badge-emerald',
  completed: 'badge-emerald',
  leading: 'badge-emerald',
  passed: 'badge-emerald',
  open: 'badge-cyan',
  analyzing: 'badge-cyan',
  active: 'badge-cyan',
  observed_fact: 'badge-cyan',
  synthetic: 'badge-amber',
  review: 'badge-amber',
  pending_approval: 'badge-amber',
  weakened: 'badge-amber',
  moderate: 'badge-amber',
  medium: 'badge-amber',
  inference: 'badge-violet',
  hypothesis: 'badge-violet',
  mismatch: 'badge-rose',
  critical: 'badge-rose',
  high: 'badge-rose',
  refuted: 'badge-rose',
  blocked: 'badge-rose',
  rejected: 'badge-rose',
  closed: 'badge-slate',
  info: 'badge-slate',
  low: 'badge-slate',
};

export const StatusBadge: React.FC<{ value: string; label?: string }> = ({ value, label }) => {
  const cls = STATUS_MAP[value.toLowerCase()] || 'badge-slate';
  return <span className={`badge ${cls}`}>{label || value.replace(/_/g, ' ').toUpperCase()}</span>;
};
