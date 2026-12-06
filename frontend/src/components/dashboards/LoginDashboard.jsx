import React, { useState } from 'react';
import { ArrowUpRight, ShieldCheck } from 'lucide-react';
import { apiPost } from '../../services/api';

export default function LoginDashboard({ onBack, onSuccess }) {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [register, setRegister] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const payload = { username, password };
      if (register && email.trim()) payload.email = email.trim();
      const result = await apiPost(`/users/${register ? 'register' : 'login'}`, payload);
      onSuccess({ ...(result.user || result), access_token: result.access_token });
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setBusy(false);
    }
  }

  function toggleMode() {
    setRegister(!register);
    setError('');
  }

  return <div className="login-page">
    <button className="login-back" onClick={onBack}>← Back to home</button>
    <div className="login-card">
      <div className="login-brand"><span><ShieldCheck /></span><b>SMARTBANK <i>SHIELD</i></b></div>
      <div className="login-kicker">DEMO WORKSPACE ACCESS</div>
      <h1>{register ? 'Create your account' : 'Welcome back'}</h1>
      <p>{register ? 'Create a separate account to enter the security workspace.' : 'Sign in to your security operations workspace.'}</p>
      <form onSubmit={submit}>
        <label>USERNAME OR EMAIL
          <input required minLength="3" autoComplete="username" placeholder="Enter your username or email" value={username} onChange={event => setUsername(event.target.value)} />
        </label>
        {register && <label>EMAIL <span>(optional)</span>
          <input type="email" autoComplete="email" placeholder="you@example.com" value={email} onChange={event => setEmail(event.target.value)} />
        </label>}
        <label>PASSWORD
          <input required minLength={register ? 8 : 1} type="password" autoComplete={register ? 'new-password' : 'current-password'} value={password} onChange={event => setPassword(event.target.value)} />
        </label>
        {error && <div className="login-error" role="alert">{error}</div>}
        <button className="hero-primary login-submit" disabled={busy}>
          {busy ? 'Please wait…' : register ? 'Create account' : 'Sign in'} <ArrowUpRight />
        </button>
      </form>
      <div className="login-switch">{register ? 'Already registered?' : 'New to the workspace?'} <button type="button" onClick={toggleMode}>{register ? 'Sign in' : 'Create account'}</button></div>
      <div className="login-secure"><ShieldCheck size={15} /> Academic demo account · Synthetic data only</div>
    </div>
  </div>;
}
