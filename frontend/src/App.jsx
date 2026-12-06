import React, { useCallback, useEffect, useState } from 'react';
import Sidebar from './components/layout/Sidebar';
import Topbar from './components/layout/Topbar';
import LandingDashboard from './components/dashboards/LandingDashboard';
import LoginDashboard from './components/dashboards/LoginDashboard';
import ATMManagementDashboard from './components/dashboards/ATMManagementDashboard';
import OverviewDashboard from './components/dashboards/OverviewDashboard';
import ATMMonitoringDashboard from './components/dashboards/ATMMonitoringDashboard';
import NetworkThreatsDashboard from './components/dashboards/NetworkThreatsDashboard';
import TransactionsDashboard from './components/dashboards/TransactionsDashboard';
import SecurityIncidentsDashboard from './components/dashboards/SecurityIncidentsDashboard';
import AIAnalyticsDashboard from './components/dashboards/AIAnalyticsDashboard';
import ReportsDashboard from './components/dashboards/ReportsDashboard';
import SimulationLabDashboard from './components/dashboards/SimulationLabDashboard';
import SettingsDashboard from './components/dashboards/SettingsDashboard';
import { apiGet, apiPost, reportUrl, API_BASE } from './services/api';

export default function App() {
  const [screen, setScreen] = useState('landing');
  const [active, setActive] = useState('Overview');
  const [user, setUser] = useState(null);
  const [open, setOpen] = useState(false);
  const [online, setOnline] = useState(false);
  const [loading, setLoading] = useState(false);
  const [toast, setToast] = useState('');
  const [atmSearch, setAtmSearch] = useState('');
  const [data, setData] = useState({});

  const notify = message => {
    setToast(message);
    window.setTimeout(() => setToast(''), 4000);
  };

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      try {
        await apiPost('/security/correlations/run?window_minutes=60', {});
      } catch (error) {
        setToast(`Risk correlation refresh failed: ${error.message}`);
        window.setTimeout(() => setToast(''), 4000);
      }
      const paths = {
        overview: '/security/overview',
        network: '/atm-network/summary',
        behavior: '/atm-behavior/summary',
        incidents: '/security/incidents?limit=100',
        threats: '/security/network/threats?limit=500&atm_only=true',
        events: '/atm/events?limit=100',
        model: '/atm-behavior/model-info',
      };
      const results = await Promise.all(Object.entries(paths).map(async ([key, path]) => {
        try {
          return [key, await apiGet(path)];
        } catch {
          return [key, null];
        }
      }));
      const response = Object.fromEntries(results);
      const devices = response.network?.devices || [];
      const monitoredDevices = devices.map(device => {
        return {
          ...device,
          risk_level: device.risk_level || 'Not Assessed',
          risk_score: device.risk_score == null ? null : Number(device.risk_score),
          open_incidents_24h: Number(device.open_incidents_24h || 0),
        };
      });

      setData({
        overview: response.overview || {},
        networkSummary: response.network || {},
        behaviorSummary: response.behavior || {},
        devices: monitoredDevices,
        risks: Object.fromEntries(monitoredDevices.map(device => [device.atm_id, device.risk_sources || {}])),
        incidents: response.incidents?.incidents || [],
        threats: response.threats?.threats || [],
        events: response.events?.events || [],
        eventSummary: response.events?.summary || {},
        model: response.model || {},
      });
      setOnline(Boolean(response.overview));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (screen !== 'app') return undefined;
    refresh();
    const intervalId = window.setInterval(refresh, 30000);
    return () => window.clearInterval(intervalId);
  }, [screen, refresh]);

  async function runSimulation(atmId, scenario, count) {
    try {
      await apiPost('/atm-network/simulate', { atm_id: atmId, scenario, count });
    } catch (error) {
      notify(`Simulation failed: ${error.message}`);
      return;
    }
    try {
      await apiPost('/security/correlations/run?window_minutes=60', {});
      await refresh();
      notify(`${scenario} simulation completed for ${atmId}; dashboard risk refreshed.`);
    } catch (error) {
      await refresh();
      notify(`Simulation completed, but risk correlation failed: ${error.message}`);
    }
  }

  function generateReport(days, atm) {
    window.open(reportUrl(days, atm), '_blank', 'noopener,noreferrer');
  }

  async function navigate(name) {
    if (name === 'Logout') {
      let logoutError;
      if (user?.access_token) {
        try {
          await apiPost('/users/logout', {}, user.access_token);
        } catch (error) {
          logoutError = error;
        }
      }
      setUser(null);
      setScreen('landing');
      setActive('Overview');
      if (logoutError) window.alert(`Could not revoke the server session: ${logoutError.message}`);
      return;
    }
    setActive(name);
    setOpen(false);
  }

  if (screen === 'landing') return <LandingDashboard onLogin={() => setScreen('login')} />;
  if (screen === 'login') {
    return <LoginDashboard onBack={() => setScreen('landing')} onSuccess={account => {
      setUser(account);
      setScreen('app');
    }} />;
  }

  let page;
  switch (active) {
    case 'Overview':
      page = <OverviewDashboard data={data} online={online} onReport={generateReport} />;
      break;
    case 'ATM Management':
      page = <ATMManagementDashboard token={user?.access_token} onDevicesChanged={refresh} />;
      break;
    case 'ATM Monitoring':
      page = <ATMMonitoringDashboard data={data.devices || []} searchQuery={atmSearch} />;
      break;
    case 'Network Threats':
      page = <NetworkThreatsDashboard data={data.threats || []} />;
      break;
    case 'Transactions':
      page = <TransactionsDashboard data={data.events || []} summary={data.eventSummary || {}} />;
      break;
    case 'Security Incidents':
      page = <SecurityIncidentsDashboard data={data.incidents || []} />;
      break;
    case 'AI Analytics':
      page = <AIAnalyticsDashboard summary={data.behaviorSummary || {}} model={data.model || {}} />;
      break;
    case 'Reports & Analytics':
      page = <ReportsDashboard data={data} onGenerate={generateReport} />;
      break;
    case 'Simulation Lab':
      page = <SimulationLabDashboard data={data} onRun={runSimulation} />;
      break;
    default:
      page = <SettingsDashboard apiBase={API_BASE} online={online} user={user} data={data} />;
  }

  return <div className="app-shell">
    <Sidebar active={active} onNavigate={navigate} open={open} onClose={() => setOpen(false)} user={user} />
    <main className="main-area">
      <Topbar
        active={active}
        onMenu={() => setOpen(true)}
        onRefresh={refresh}
        loading={loading}
        online={online}
        atmSearch={atmSearch}
        onAtmSearch={setAtmSearch}
      />
      <div className="content-area">{page}</div>
      <footer className="footer"><span>© 2026 SmartBank Shield</span><span>Synthetic demo data only</span></footer>
    </main>
    {toast && <div className="toast" role="status">{toast}</div>}
  </div>;
}
