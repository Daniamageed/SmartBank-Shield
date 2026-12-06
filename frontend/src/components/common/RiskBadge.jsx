import React from 'react';

const riskClass = (level = '') => {
  const value = String(level).toLowerCase();
  if (value.includes('critical')) return 'critical';
  if (value.includes('high')) return 'high';
  if (value.includes('medium')) return 'medium';
  if (value.includes('low') || value.includes('info')) return 'low';
  return 'info';
};

export default function RiskBadge({ level = 'Not assessed' }) {
  return <span className={`severity ${riskClass(level)}`}>{level}</span>;
}
