import React,{useMemo,useState} from 'react';import {Network,ShieldAlert} from 'lucide-react';import PageHeader from '../common/PageHeader';import DataTable from '../common/DataTable';import RiskBadge from '../common/RiskBadge';
export default function NetworkThreatsDashboard({data=[]}){
const rows=Array.isArray(data)?data:(data.threats||[]);
const [atmId,setAtmId]=useState('');const [ip,setIp]=useState('');const [attack,setAttack]=useState('');const [risk,setRisk]=useState('');
const filtered=useMemo(()=>rows.filter(row=>{
const rowAtm=String(row.atm_id||'');
const rowIps=`${row.src_ip||''} ${row.dst_ip||''}`.toLowerCase();
return (!atmId||rowAtm===atmId)&&(!ip||rowIps.includes(ip.toLowerCase()))&&(!attack||row.attack_type===attack)&&(!risk||String(row.severity||'').toUpperCase()===risk);
}),[rows,atmId,ip,attack,risk]);
const high=filtered.filter(r=>['HIGH','CRITICAL'].includes(String(r.severity).toUpperCase())).length;
const worst=filtered.reduce((level,row)=>(['LOW','INFO','MEDIUM','HIGH','CRITICAL'].indexOf(String(row.severity).toUpperCase())>['LOW','INFO','MEDIUM','HIGH','CRITICAL'].indexOf(level)?String(row.severity).toUpperCase():level),'LOW');
const atmOptions=[...new Set(rows.map(r=>r.atm_id).filter(Boolean))].sort();
const attackOptions=[...new Set(rows.map(r=>r.attack_type).filter(Boolean))].sort();
return <>
<PageHeader title="Network Threats" description="Suspicious traffic and intrusion classifications associated with ATM devices."/>
<div className="metrics-grid">
<article className="metric-card"><div className="metric-top">Detected threats <Network/></div><div className="metric-value">{filtered.length}</div><div className="metric-foot">Records returned by NIDS</div></article>
<article className="metric-card"><div className="metric-top">High / critical threats <ShieldAlert/></div><div className="metric-value">{high}</div><div className="metric-foot">Require analyst attention</div></article>
<article className="metric-card"><div className="metric-top">Highest observed severity</div><div className="metric-value"><RiskBadge level={worst}/></div><div className="metric-foot">Across filtered threat events</div></article>
<article className="metric-card"><div className="metric-top">Monitoring mode</div><div className="metric-value">ATM-aware</div><div className="metric-foot">Synthetic demo traffic</div></article>
</div>
<section className="panel"><div className="panel-heading"><div><h3>Traffic filters</h3><p>Filter synthetic network events by ATM, IP, attack, or risk.</p></div></div><div className="filters-grid">
<label>ATM ID<select value={atmId} onChange={e=>setAtmId(e.target.value)}><option value="">All ATMs</option>{atmOptions.map(v=><option key={v} value={v}>{v}</option>)}</select></label>
<label>IP address<input value={ip} onChange={e=>setIp(e.target.value)} placeholder="Search source or ATM IP"/></label>
<label>Attack type<select value={attack} onChange={e=>setAttack(e.target.value)}><option value="">All attacks</option>{attackOptions.map(v=><option key={v} value={v}>{v}</option>)}</select></label>
<label>Risk level<select value={risk} onChange={e=>setRisk(e.target.value)}><option value="">All risks</option>{['LOW','MEDIUM','HIGH','CRITICAL'].map(v=><option key={v}>{v}</option>)}</select></label>
</div></section>
<DataTable title="Detected Network Events" rows={filtered} columns={[
{key:'formatted_time',label:'Time'},
{key:'atm_id',label:'ATM ID'},
{key:'dst_ip',label:'ATM / Destination'},
{key:'src_ip',label:'Source IP'},
{key:'attack_type',label:'Classification'},
{key:'severity',label:'Risk level',render:v=><RiskBadge level={v}/>},
{key:'confidence',label:'Confidence',render:v=>`${Math.round(Number(v||0)*100)}%`}
]}/>
</>}
