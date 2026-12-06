import React, { useCallback, useEffect, useState } from 'react';
import { Eye, Pencil, Plus, Save, Trash2, X } from 'lucide-react';
import DataTable from '../common/DataTable';
import PageHeader from '../common/PageHeader';
import { apiDelete, apiGet, apiPost, apiPut } from '../../services/api';

const EMPTY_FORM = {
  atm_id: '',
  atm_name: '',
  ip_address: '',
  location: '',
  description: '',
};

function isIPv4(value) {
  const parts = value.trim().split('.');
  return parts.length === 4 && parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

export default function ATMManagementDashboard({ token, onDevicesChanged }) {
  const [devices, setDevices] = useState([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [mode, setMode] = useState('');
  const [selected, setSelected] = useState(null);
  const [form, setForm] = useState(EMPTY_FORM);

  const loadDevices = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const response = await apiGet('/atm-management/devices', token);
      setDevices(response.devices || []);
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    loadDevices();
  }, [loadDevices]);

  function openCreate() {
    setSelected(null);
    setForm(EMPTY_FORM);
    setError('');
    setMode('create');
  }

  function openEdit(device) {
    setSelected(device);
    setForm({
      atm_id: device.atm_id,
      atm_name: device.atm_name,
      ip_address: device.ip_address,
      location: device.location,
      description: device.description || '',
    });
    setError('');
    setMode('edit');
  }

  function closeModal() {
    if (busy) return;
    setMode('');
    setSelected(null);
    setError('');
  }

  function changeField(event) {
    setForm(current => ({ ...current, [event.target.name]: event.target.value }));
  }

  async function submitForm(event) {
    event.preventDefault();
    setError('');
    setNotice('');
    if (!isIPv4(form.ip_address)) {
      setError('Enter a valid IPv4 address, for example 192.168.10.20.');
      return;
    }
    const missingField = [
      ['ATM ID', form.atm_id],
      ['ATM Name', form.atm_name],
      ['Location', form.location],
    ].find(([, value]) => !value.trim());
    if (missingField) {
      setError(`${missingField[0]} is required.`);
      return;
    }
    const duplicate = devices.find(device =>
      device.ip_address.toLowerCase() === form.ip_address.trim().toLowerCase()
      && device.atm_id.toLowerCase() !== (selected?.atm_id || '').toLowerCase(),
    );
    if (duplicate) {
      setError(`IP address is already assigned to ${duplicate.atm_id}.`);
      return;
    }
    if (mode === 'create' && devices.some(device => device.atm_id.toLowerCase() === form.atm_id.trim().toLowerCase())) {
      setError('ATM ID already exists.');
      return;
    }

    setBusy(true);
    try {
      const payload = {
        atm_name: form.atm_name.trim(),
        ip_address: form.ip_address.trim(),
        location: form.location.trim(),
        description: form.description.trim(),
      };
      if (mode === 'create') {
        await apiPost('/atm-management/devices', { ...payload, atm_id: form.atm_id.trim() }, token);
        setNotice('ATM created successfully.');
      } else {
        await apiPut(`/atm-management/devices/${encodeURIComponent(selected.atm_id)}`, payload, token);
        setNotice('ATM updated successfully.');
      }
      setMode('');
      setSelected(null);
      await loadDevices();
      await onDevicesChanged?.();
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setBusy(false);
    }
  }

  async function deleteDevice(device) {
    if (!window.confirm(`Delete ${device.atm_id} (${device.atm_name})? This cannot be undone.`)) return;
    setError('');
    setNotice('');
    try {
      await apiDelete(`/atm-management/devices/${encodeURIComponent(device.atm_id)}`, token);
      setNotice(`${device.atm_id} deleted.`);
      await loadDevices();
      await onDevicesChanged?.();
    } catch (requestError) {
      setError(requestError.message);
    }
  }

  const columns = [
    { key: 'atm_id', label: 'ATM ID' },
    { key: 'atm_name', label: 'ATM NAME' },
    { key: 'ip_address', label: 'IP ADDRESS' },
    { key: 'location', label: 'LOCATION' },
    { key: 'status', label: 'STATUS' },
    {
      key: 'actions',
      label: 'ACTIONS',
      render: (_, device) => <div className="atm-row-actions">
        <button className="atm-action" type="button" aria-label={`View details for ${device.atm_id}`} title="View Details" onClick={() => { setSelected(device); setMode('view'); }}><Eye size={15} /></button>
        <button className="atm-action" type="button" aria-label={`Edit ${device.atm_id}`} title="Edit" onClick={() => openEdit(device)}><Pencil size={15} /></button>
        <button className="atm-action danger" type="button" aria-label={`Delete ${device.atm_id}`} title="Delete" onClick={() => deleteDevice(device)}><Trash2 size={15} /></button>
      </div>,
    },
  ];

  return <>
    <PageHeader
      title="ATM Management"
      description="Register and maintain ATM device records. Connectivity is not checked by this demo."
      actions={<button className="btn-primary" type="button" onClick={openCreate}><Plus size={16} /> Add New ATM</button>}
    />
    {notice && <div className="atm-feedback success" role="status">{notice}</div>}
    {error && !mode && <div className="atm-feedback error" role="alert">{error}</div>}
    {loading
      ? <section className="panel atm-management-loading">Loading registered ATMs…</section>
      : <DataTable title="Registered ATMs" description={`${devices.length} devices`} rows={devices} columns={columns} />}
    {mode && <div className="atm-modal-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) closeModal(); }}>
      <section className="atm-modal panel" role="dialog" aria-modal="true" aria-labelledby="atm-modal-title">
        <div className="atm-modal-heading">
          <div>
            <div className="eyebrow">DEVICE RECORD</div>
            <h2 id="atm-modal-title">{mode === 'create' ? 'Register ATM' : mode === 'edit' ? 'Edit ATM' : 'ATM Details'}</h2>
          </div>
          <button className="atm-action" type="button" aria-label="Close dialog" onClick={closeModal}><X size={18} /></button>
        </div>
        {mode === 'view' && selected
          ? <dl className="atm-detail-list">
            <div><dt>ATM ID</dt><dd>{selected.atm_id}</dd></div>
            <div><dt>ATM Name</dt><dd>{selected.atm_name}</dd></div>
            <div><dt>IP Address</dt><dd>{selected.ip_address}</dd></div>
            <div><dt>Location</dt><dd>{selected.location}</dd></div>
            <div><dt>Status</dt><dd>{selected.status || 'Not Checked'}</dd></div>
            <div><dt>Description</dt><dd>{selected.description || '—'}</dd></div>
          </dl>
          : <form className="atm-form" onSubmit={submitForm}>
            <label>ATM ID
              <input name="atm_id" required maxLength={50} value={form.atm_id} disabled={mode === 'edit'} onChange={changeField} />
              {mode === 'edit' && <small>ATM ID cannot be changed after registration.</small>}
            </label>
            <label>ATM Name
              <input name="atm_name" required maxLength={100} value={form.atm_name} onChange={changeField} />
            </label>
            <label>IP Address
              <input name="ip_address" required maxLength={15} placeholder="192.168.10.20" value={form.ip_address} onChange={changeField} />
            </label>
            <label>Location
              <input name="location" required maxLength={200} value={form.location} onChange={changeField} />
            </label>
            <label>Description <span>(optional)</span>
              <textarea name="description" rows={3} maxLength={1000} value={form.description} onChange={changeField} />
            </label>
            {error && <div className="atm-feedback error" role="alert">{error}</div>}
            <div className="atm-form-actions">
              <button className="btn-secondary" type="button" onClick={closeModal} disabled={busy}>Cancel</button>
              <button className="btn-primary" type="submit" disabled={busy}><Save size={15} />{busy ? 'Saving…' : mode === 'create' ? 'Save ATM' : 'Save changes'}</button>
            </div>
          </form>}
        {mode === 'view' && <div className="atm-form-actions"><button className="btn-secondary" type="button" onClick={closeModal}>Close</button></div>}
      </section>
    </div>}
  </>;
}
