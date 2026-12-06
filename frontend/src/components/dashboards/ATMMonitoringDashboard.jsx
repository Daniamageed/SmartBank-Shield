import React from 'react';
import { AlertTriangle, Server, ShieldCheck } from 'lucide-react';
import PageHeader from '../common/PageHeader';
import RiskBadge from '../common/RiskBadge';

export default function ATMMonitoringDashboard({ data = [], searchQuery = '' }) {
  const devices = Array.isArray(data) ? data : (data.devices || []);
  const query = searchQuery.trim().toLowerCase();
  const displayedDevices = query
    ? devices.filter(device =>
      [device.atm_id, device.atm_name, device.location, device.ip_address, device.ip]
        .some(value => String(value || '').toLowerCase().includes(query))
    )
    : devices;
  const online = displayedDevices.filter(device => String(device.status || '').toLowerCase() === 'online').length;
  const atRisk = displayedDevices.filter(device => ['HIGH', 'CRITICAL'].includes(String(device.risk_level).toUpperCase())).length;
  const assessedScores = displayedDevices
    .map(device => device.risk_score)
    .filter(score => score != null && Number.isFinite(Number(score)))
    .map(Number);
  const highest = assessedScores.length ? `${Math.max(...assessedScores)}/100` : '—';

  return <>
    <PageHeader title="ATM Monitoring" description="Registered ATM activity and event-based risk indicators. Connectivity checks are not configured." />
    <div className="metrics-grid">
      <article className="metric-card">
        <div className="metric-top">Managed ATMs <Server /></div>
        <div className="metric-value">{displayedDevices.length}</div>
        <div className="metric-foot">{query ? 'Matching registered devices' : 'Registered devices'}</div>
      </article>
      <article className="metric-card">
        <div className="metric-top">Operational <ShieldCheck /></div>
        <div className="metric-value">{online}</div>
        <div className="metric-foot">Currently online</div>
      </article>
      <article className="metric-card">
        <div className="metric-top">High-risk ATMs <AlertTriangle /></div>
        <div className="metric-value">{atRisk}</div>
        <div className="metric-foot">High or critical risk</div>
      </article>
      <article className="metric-card">
        <div className="metric-top">Highest risk score</div>
        <div className="metric-value">{highest}</div>
        <div className="metric-foot">Current open incident indicator</div>
      </article>
    </div>
    {displayedDevices.length
      ? <div className="atm-grid">{displayedDevices.map((device, index) => <article className="panel atm-card" key={device.atm_id || index}>
        <div className="metric-top">
          <span className="icon-box"><Server /></span>
          <RiskBadge level={device.status || 'Not Checked'} />
        </div>
        <h2>{device.atm_name || device.atm_id || device.id || `ATM-${index + 1}`}</h2>
        <p>{device.atm_id} · {device.location || 'Registered location unavailable'} · {device.ip_address || device.ip || 'IP not reported'}</p>
        <div className="atm-meta"><span>Risk level</span><RiskBadge level={device.risk_level || 'Not Assessed'} /></div>
        <div className="atm-meta"><span>Risk score</span><b>{device.risk_score == null ? 'Not Assessed' : `${device.risk_score}/100`}</b></div>
        <div className="atm-meta"><span>Correlated incidents (24h)</span><b>{device.correlated_incidents_24h ?? device.open_incidents_24h ?? 0}</b></div>
        <div className="atm-meta"><span>ATM events / failures (24h)</span><b>{device.total_atm_events_24h ?? 0} / {device.failed_atm_events_24h ?? 0}</b></div>
        <div className="atm-meta"><span>Behavior alerts (24h)</span><b>{device.behavior_alerts_24h ?? 0}</b></div>
        <div className="atm-meta"><span>Logged flows / intrusions</span><b>{device.total_flows ?? 0} / {device.intrusions ?? 0}</b></div>
        <div className="atm-meta"><span>Last activity</span><b>{device.last_activity ? new Date(Number(device.last_activity) * 1000).toLocaleString() : '—'}</b></div>
      </article>)}</div>
      : <section className="panel empty-state">
        <b>{query ? 'No ATM found for this IP address' : 'No ATM records available'}</b>
        <span>{query ? `No registered ATM matches “${query}”.` : 'Check the backend connection and refresh.'}</span>
      </section>}
  </>;
}
