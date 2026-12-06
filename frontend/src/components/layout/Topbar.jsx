import React, { useEffect, useState } from 'react';
import { Bell, Menu, RefreshCw, Search, X } from 'lucide-react';

export default function Topbar({
  active,
  onMenu,
  onRefresh,
  loading,
  online,
  atmSearch,
  onAtmSearch,
}) {
  const [searchOpen, setSearchOpen] = useState(false);

  useEffect(() => {
    if (active !== 'ATM Monitoring') {
      setSearchOpen(false);
      onAtmSearch('');
    }
  }, [active, onAtmSearch]);

  function closeSearch() {
    setSearchOpen(false);
    onAtmSearch('');
  }

  return <header className="topbar">
    <div className="top-left">
      <button className="menu-button" onClick={onMenu}><Menu /></button>
      <div className="breadcrumb">Workspace <span>/</span> <b>{active}</b></div>
    </div>
    <div className="top-actions">
      <div className={`connection ${online ? 'online' : 'offline'}`}><i />{online ? 'API Connected' : 'API Offline'}</div>
      {active === 'ATM Monitoring' && searchOpen
        ? <div className="atm-ip-search">
          <Search size={16} aria-hidden="true" />
          <input
            type="search"
            autoFocus
            aria-label="Search ATMs by IP address"
            placeholder="Search ATM IP address"
            value={atmSearch}
            onChange={event => onAtmSearch(event.target.value)}
          />
          <button className="atm-search-close" type="button" aria-label="Close ATM search" onClick={closeSearch}><X size={15} /></button>
        </div>
        : <button
          className="round-action"
          type="button"
          aria-label={active === 'ATM Monitoring' ? 'Search ATMs by IP address' : 'Search'}
          title={active === 'ATM Monitoring' ? 'Search ATMs by IP address' : 'Search'}
          onClick={() => {
            if (active === 'ATM Monitoring') setSearchOpen(true);
          }}
        ><Search size={18} /></button>}
      <button className="round-action" type="button" aria-label="Notifications"><Bell size={18} /></button>
      <button className="refresh-btn" type="button" onClick={onRefresh} disabled={loading}><RefreshCw size={15} /><span>Refresh</span></button>
    </div>
  </header>;
}
