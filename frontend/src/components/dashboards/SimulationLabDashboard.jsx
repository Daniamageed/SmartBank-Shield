import React, { useState } from 'react';
import { Activity, ShieldCheck } from 'lucide-react';
import PageHeader from '../common/PageHeader';
import RiskBadge from '../common/RiskBadge';

export default function SimulationLabDashboard({ data = {}, onRun }) {
  const [atm, setAtm] = useState('');
  const [scenario, setScenario] = useState('PORTSCAN');
  const [count, setCount] = useState(10);
  const [running, setRunning] = useState(false);
  const devices = data.devices || [];
  const selectedAtm = devices.some(device => device.atm_id === atm) ? atm : (devices[0]?.atm_id || '');
  const selected = devices.find(device => device.atm_id === selectedAtm) || {};

  async function run() {
    if (!selectedAtm || running) return;
    setRunning(true);
    try {
      await onRun(selectedAtm, scenario, count);
    } finally {
      setRunning(false);
    }
  }

  return <>
    <PageHeader title="Simulation Lab" description="Validate detection capabilities in a controlled security environment." />
    <div className="metrics-grid">
      <article className="metric-card">
        <div className="metric-top">Selected ATM risk level</div>
        <div className="metric-value"><RiskBadge level={selected.risk_level || 'Not Assessed'} /></div>
        <div className="metric-foot">
          {selectedAtm || 'No ATM registered'} risk score {selected.risk_score == null ? 'Not Assessed' : `${selected.risk_score}/100`}
        </div>
      </article>
      <article className="metric-card">
        <div className="metric-top">Current network threats</div>
        <div className="metric-value">{data.threats?.length ?? 0}</div>
        <div className="metric-foot">ATM-linked NIDS detections</div>
      </article>
      <article className="metric-card">
        <div className="metric-top">Open incidents</div>
        <div className="metric-value">{data.overview?.active_incidents ?? 0}</div>
        <div className="metric-foot">Correlation engine count</div>
      </article>
    </div>
    <section className="panel simulation-page-panel">
      <div className="simulation-warning"><ShieldCheck /> Synthetic events only. Simulations never touch production banking networks.</div>
      <div className="simulation-form">
        <label>SELECT ATM
          <select value={selectedAtm} onChange={event => setAtm(event.target.value)} disabled={!devices.length}>
            {devices.map(device => <option key={device.atm_id} value={device.atm_id}>{device.atm_id}</option>)}
          </select>
        </label>
        <label>THREAT PATTERN
          <select value={scenario} onChange={event => setScenario(event.target.value)}>
            <option value="BENIGN">Normal traffic</option>
            <option value="PORTSCAN">Port Scan</option>
            <option value="BRUTEFORCE">Brute Force</option>
            <option value="DOS">DoS Attack</option>
            <option value="DDOS">DDoS Attack</option>
          </select>
        </label>
        <label>SIMULATED EVENTS
          <input type="number" min="1" max="50" value={count} onChange={event => setCount(Math.max(1, Math.min(50, Number(event.target.value) || 1)))} />
        </label>
        <button className="btn-primary" disabled={running || !selectedAtm} onClick={run}>
          <Activity size={16} /> {running ? 'Running...' : 'Run simulation'}
        </button>
      </div>
    </section>
  </>;
}
