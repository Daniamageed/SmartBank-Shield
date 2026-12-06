import React from 'react';
import {
  Activity, Cog, FileText, Fingerprint, LayoutDashboard, Network,
  Server, Settings, ShieldAlert, WalletCards, X,
} from 'lucide-react';

const nav = [
  ['Overview', LayoutDashboard],
  ['ATM Monitoring', Server],
  ['ATM Management', Cog],
  ['Network Threats', Network],
  ['Transactions', WalletCards],
  ['Security Incidents', ShieldAlert],
  ['AI Analytics', Fingerprint],
  ['Reports & Analytics', FileText],
  ['Simulation Lab', Activity],
  ['Settings', Settings],
];

export default function Sidebar({ active, onNavigate, open, onClose, user }) {
  const isAdmin = ['ADMIN', 'ADMINISTRATOR'].includes(String(user?.role || '').toUpperCase());
  const visibleNav = nav.filter(([name]) => name !== 'ATM Management' || isAdmin);

  return <>
    <div className={`sidebar-backdrop ${open ? 'show' : ''}`} onClick={onClose} />
    <aside className={`sidebar ${open ? 'open' : ''}`}>
      <div className="brand">
        <div className="brand-mark">🛡</div>
        <div><strong>SmartBank<span> Shield</span></strong><small>SECURITY OPERATIONS</small></div>
        <button className="mobile-close" onClick={onClose}><X /></button>
      </div>
      <div className="workspace-switch"><span className="workspace-dot" /><div><b>Demo Environment</b><small>Academic prototype</small></div></div>
      <div className="nav-group">
        <p>WORKSPACE</p>
        {visibleNav.map(([name, Icon]) => <button key={name} className={`nav-item ${active === name ? 'active' : ''}`} onClick={() => onNavigate(name)}>
          <Icon size={18} /><span>{name}</span>
        </button>)}
      </div>
      <div className="sidebar-bottom">
        <div className="profile">
          <div className="avatar">{(user?.username || 'SA').slice(0, 2).toUpperCase()}</div>
          <div><b>{user?.username || 'Security Analyst'}</b><small>{user?.role || 'Administrator'}</small></div>
        </div>
        <button className="nav-item" onClick={() => onNavigate('Logout')}>↪ <span>Logout</span></button>
      </div>
    </aside>
  </>;
}
