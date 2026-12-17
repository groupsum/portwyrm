import React, {useEffect, useState} from 'react';
import {api} from '../store';

type Policy = {policy: string; groups?: string[]};
type Capabilities = {
  default_config: Policy;
  supported_groups: string[];
  supported_policies: string[];
  backend_version: string;
  effective: {groups: string[]; warnings: string[]};
};
const labels: Record<string, string> = {
  inherit: 'Inherit global policy', system_default: 'Backend defaults',
  classical_only: 'Classical only', hybrid_preferred: 'Hybrid preferred',
  hybrid_required: 'Hybrid required', custom: 'Custom groups',
};
const groups = ['X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024','X25519','secp256r1','secp384r1','MLKEM512','MLKEM768','MLKEM1024'];

export function TlsPolicy({value,onChange}: {value?: Policy; onChange?: (p: Policy) => void}) {
  const [caps,setCaps] = useState<Capabilities>();
  const [draft,setDraft] = useState<Policy>();
  const [error,setError] = useState('');
  const [status,setStatus] = useState('');
  const [busy,setBusy] = useState(false);
  const global = !onChange;
  const current = value ?? draft ?? {policy:'inherit'};
  const selected = current.groups ?? [];
  const update = (next: Policy) => {
    setError(''); setStatus('');
    if (onChange) onChange(next);
    else setDraft(next);
  };
  useEffect(() => {
    let active = true;
    api('/api/v2/capabilities').then(result => {
      if (!active) return;
      if (!result.tls_key_exchange) throw new Error('This server does not expose TLS policies.');
      setCaps(result.tls_key_exchange);
      if (global) setDraft(result.tls_key_exchange.default_config);
    }).catch(err => {if (active) setError(err.message);});
    return () => {active=false;};
  }, [global]);
  async function save() {
    setBusy(true); setError(''); setStatus('');
    try {
      const settings = await api('/api/settings');
      const row = settings.find((entry: {key: string}) => entry.key === 'tls_key_exchange');
      await api(row ? '/api/settings/'+row.id : '/api/settings', {
        method: row ? 'PATCH' : 'POST',
        body: JSON.stringify({key:'tls_key_exchange',value:current}),
      });
      const fresh = (await api('/api/v2/capabilities')).tls_key_exchange;
      setCaps(fresh); setDraft(fresh.default_config);
      setStatus('Global policy saved. Check the active generation for deployment status.');
    } catch (err) {setError(err instanceof Error ? err.message : 'Could not save policy.');}
    finally {setBusy(false);}
  }
  return <fieldset disabled={busy} className="col-span-full min-w-0 space-y-3 rounded-xl border border-slate-200 p-4 text-xs dark:border-zinc-700">
    <legend className="px-1 font-bold">{global ? 'Global HTTPS key exchange' : 'HTTPS key exchange'}</legend>
    {error && <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>}
    {!caps && !error && <p role="status">Checking TLS capabilities…</p>}
    {caps && <>
      <p>OpenSSL {caps.backend_version} · Global policy · {labels[caps.default_config.policy]}</p>
      <label className="block font-semibold">Policy
        <select className="mt-1 block min-h-10 w-full rounded-lg border border-slate-300 bg-white px-2 dark:border-zinc-600 dark:bg-zinc-900"
          value={current.policy} onChange={e => update(e.target.value==='custom' ? {policy:'custom',groups:[]} : {policy:e.target.value})}>
          {Object.entries(labels).filter(([key]) => !global || key!=='inherit').map(([key,label]) =>
            <option key={key} value={key} disabled={!caps.supported_policies.includes(key)}>{label}</option>)}
        </select>
      </label>
      <p>All hosts sharing port 443 must use compatible groups. QUIC passthrough uses the backend’s policy.</p>
      {current.policy==='hybrid_required' && <p role="status">Clients need TLS 1.3 and a supported hybrid group.</p>}
      {current.policy==='custom' && <>
        <p>Select groups in preference order. Clear and reselect to change their order.</p>
        <div className="grid grid-cols-1 gap-x-2 sm:grid-cols-2">
          {groups.map(group => <label key={group} className="flex min-h-10 items-center gap-2">
            <input type="checkbox" checked={selected.includes(group)} disabled={!caps.supported_groups.includes(group) && !selected.includes(group)}
              onChange={e => update({policy:'custom',groups:e.target.checked ? [...selected,group] : selected.filter(g=>g!==group)})}/>
            {selected.includes(group) && (selected.indexOf(group)+1)+'. '}{group}{!caps.supported_groups.includes(group) && ' (unavailable)'}
          </label>)}
        </div>
      </>}
      <p className="break-words">Current global groups · {caps.effective.groups.join(', ') || 'Backend defaults'}</p>
      {caps.effective.warnings.map(message => <p role="status" key={message}>{message}</p>)}
      {global && <button type="button" disabled={current.policy==='custom' && !selected.length}
        className="min-h-10 rounded-lg bg-indigo-600 px-4 font-semibold text-white disabled:opacity-50" onClick={save}>
        {busy ? 'Saving…' : 'Save global policy'}
      </button>}
      {status && <p role="status">{status}</p>}
    </>}
  </fieldset>;
}
