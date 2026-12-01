// setup-ca-model.js — pure state and command formatting for the setup wizard's
// live HTTPS CA verification step (no DOM, runs under node --test).

export const CA_FLOWS_QUERY = '/api/flows?limit=50&ai=0&collection=0';

const FLAG_TLS_FAILED = 16;
const FLAG_TLS_BYPASSED = 8192;
const NON_CLIENT_FLAGS = 64 | 128 | 256 | 512 | 1024 | 2048 | 4096;

const OUTCOME_RANK = {
  '': 0,
  unchecked: 1,
  skipped: 2,
  prior: 3,
  proven: 4,
};

function flowFlags(f) {
  return Number((f && f.flags) || 0);
}

function flowId(f) {
  return Number((f && f.id) || 0);
}

function isClientFlow(f) {
  return !!f && (flowFlags(f) & NON_CLIENT_FLAGS) === 0;
}

function isSuccessFlow(f) {
  return isClientFlow(f)
    && f.scheme === 'https'
    && Number(f.status || 0) > 0
    && (flowFlags(f) & (FLAG_TLS_FAILED | FLAG_TLS_BYPASSED)) === 0;
}

function isRejectedFlow(f) {
  return !!f && (flowFlags(f) & FLAG_TLS_FAILED) !== 0;
}

function isPassthroughFlow(f) {
  return !!f && (flowFlags(f) & FLAG_TLS_BYPASSED) !== 0;
}

function isHttpFlow(f) {
  return isClientFlow(f)
    && f.scheme === 'http'
    && (flowFlags(f) & (FLAG_TLS_FAILED | FLAG_TLS_BYPASSED)) === 0;
}

function sortByIdDesc(list) {
  return list.slice().sort((a, b) => flowId(b) - flowId(a));
}

function stripPort(addr) {
  const s = String(addr || '').trim();
  if (!s) return '';
  const br = s.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (br) return br[1];
  const idx = s.lastIndexOf(':');
  if (idx > 0 && s.indexOf(':') === idx) return s.slice(0, idx);
  return s;
}

function isLoopbackHost(host) {
  const h = String(host || '').toLowerCase();
  return h === 'localhost' || h === '::1' || h === '127.0.0.1' || h.startsWith('127.');
}

function readinessNotes(readiness) {
  const notes = [];
  const checks = Array.isArray(readiness && readiness.checks) ? readiness.checks : [];
  for (const c of checks) {
    if (!c) continue;
    if ((c.id === 'proxy_auth' || c.id === 'proxy' || c.id === 'capture') && !c.ok && c.detail) {
      notes.push(c.fix ? `${c.detail} — ${c.fix}` : c.detail);
    } else if (c.id === 'traffic' && c.detail && /suppressed/i.test(c.detail)) {
      notes.push(`${c.detail} (forwarded, not stored in History)`);
    }
  }
  return notes;
}

function viewKey(v) {
  return JSON.stringify([
    v.state,
    v.canContinue,
    v.host,
    v.status,
    v.title,
    v.action,
    v.evidence,
    v.notes,
  ]);
}

function makeView(fields) {
  const v = {
    state: fields.state || 'waiting',
    canContinue: !!fields.canContinue,
    host: fields.host || '',
    status: Number(fields.status || 0),
    flow: fields.flow || null,
    title: fields.title || '',
    action: fields.action || '',
    evidence: fields.evidence || '',
    notes: Array.isArray(fields.notes) ? fields.notes : [],
  };
  v.key = viewKey(v);
  return v;
}

export function caBaseline({ flows, diagnosis } = {}) {
  const rows = Array.isArray(flows && flows.flows) ? flows.flows : [];
  const failures = Array.isArray(diagnosis && diagnosis.recentFailures) ? diagnosis.recentFailures : [];
  let maxId = 0;
  for (const f of rows) {
    const id = flowId(f);
    if (id > maxId) maxId = id;
  }
  for (const f of failures) {
    const id = flowId(f);
    if (id > maxId) maxId = id;
  }
  const count = Number((diagnosis && diagnosis.httpsOkCount) || 0);
  const capped = !!(diagnosis && diagnosis.httpsOkCountCapped);
  const latestOk = sortByIdDesc(rows.filter(isSuccessFlow))[0];
  return {
    id: maxId,
    prior: {
      ok: count > 0,
      count,
      capped,
      host: (latestOk && latestOk.host) || '',
    },
  };
}

function buildSuccessView(flow) {
  const host = (flow && flow.host) || '';
  const status = Number((flow && flow.status) || 0);
  const method = (flow && flow.method) || 'GET';
  const path = (flow && flow.path) || '/';
  const notes = [];
  if (flow && flow.error) {
    notes.push(`Client trusted the Interseptor CA, though the origin failed (${flow.error}).`);
  }
  return makeView({
    state: 'success',
    canContinue: true,
    host,
    status,
    flow,
    title: `HTTPS decrypted: ${method} https://${host}${path} → ${status}`,
    action: 'Interseptor is decrypting HTTPS traffic for this client.',
    notes,
  });
}

function collectNewFailures(newFlows, diagnosis, baseId) {
  const byId = new Map();
  for (const f of newFlows) {
    if (isRejectedFlow(f)) byId.set(flowId(f), f);
  }
  const diagFailures = Array.isArray(diagnosis && diagnosis.recentFailures) ? diagnosis.recentFailures : [];
  for (const f of diagFailures) {
    const id = flowId(f);
    if (id > baseId && !byId.has(id)) byId.set(id, f);
  }
  return sortByIdDesc([...byId.values()]);
}

export function caCheckView({ baseline, flows, diagnosis, readiness, proven, error } = {}) {
  if (proven) return buildSuccessView(proven);

  if (error != null) {
    const msg = error instanceof Error ? error.message : String(error);
    return makeView({
      state: 'error',
      canContinue: true,
      title: `Could not check proxy traffic (${msg || 'request failed'})`,
      action: 'This check failed, which does not block setup. You can retry or continue.',
    });
  }

  if (!baseline) {
    return makeView({
      state: 'checking',
      canContinue: false,
      title: 'Checking proxy and TLS status…',
      action: 'Waiting for the first status response.',
    });
  }

  const baseId = Number(baseline.id || 0);
  const priorOk = !!(baseline.prior && baseline.prior.ok);
  const rows = Array.isArray(flows && flows.flows) ? flows.flows : [];
  const newFlows = sortByIdDesc(rows.filter((f) => flowId(f) > baseId));
  const notes = readinessNotes(readiness);

  const okFlow = newFlows.find(isSuccessFlow);
  if (okFlow) return buildSuccessView(okFlow);

  const failures = collectNewFailures(newFlows, diagnosis, baseId);
  if (failures.length) {
    const latest = failures[0];
    const host = latest.host || '';
    const errText = String(latest.error || '').trim();
    const clientIP = stripPort(latest.clientAddr);
    const evParts = [];
    if (errText) evParts.push(errText);
    if (clientIP && !isLoopbackHost(clientIP)) evParts.push(`client ${clientIP}`);

    const action = /unknown certificate authority/i.test(errText)
      ? 'The client reported an unknown certificate authority. Install and trust the CA, restart the browser (Firefox uses its own trust store; CLI tools may need --cacert), or check for certificate pinning.'
      : 'Either the client does not trust the CA yet (install and trust it, restart the browser, and check Firefox or CLI trust stores), or the app uses certificate pinning.';

    return makeView({
      state: 'rejected',
      canContinue: priorOk,
      host,
      flow: latest,
      title: `Client rejected the certificate for ${host || 'the target'}`,
      action,
      evidence: evParts.join(' · '),
      notes,
    });
  }

  const bypassFlow = newFlows.find(isPassthroughFlow);
  if (bypassFlow) {
    const host = bypassFlow.host || '';
    return makeView({
      state: 'passthrough',
      canContinue: priorOk,
      host,
      flow: bypassFlow,
      title: `${host || 'Target host'} is on the TLS passthrough list (not decrypted)`,
      action: 'Remove it from Settings → TLS → Bypass hosts to verify HTTPS interception, or test a different host.',
      notes,
    });
  }

  const httpFlow = newFlows.find(isHttpFlow);
  if (httpFlow) {
    const host = httpFlow.host || '';
    return makeView({
      state: 'http-only',
      canContinue: priorOk,
      host,
      flow: httpFlow,
      title: `The proxy works (plain HTTP to ${host || 'target'}), but HTTPS has not been tried yet`,
      action: 'Send an https:// request through the proxy. If HTTPS loads in the browser without appearing here, verify its HTTPS (secure) proxy field is also set.',
      notes,
    });
  }

  if (priorOk) {
    const count = Number((baseline.prior && baseline.prior.count) || 0);
    const countLabel = `${count}${baseline.prior && baseline.prior.capped ? '+' : ''} flow${count === 1 ? '' : 's'}`;
    return makeView({
      state: 'already',
      canContinue: true,
      host: (baseline.prior && baseline.prior.host) || '',
      title: `HTTPS interception is already working in this project (${countLabel})`,
      action: 'You can continue now, or send a new HTTPS request to verify this client.',
      notes,
    });
  }

  if (diagnosis && Number(diagnosis.tlsFailureCount || 0) > 0 && diagnosis.newestFailureAge) {
    const hosts = Array.isArray(diagnosis.hostsBlocked) && diagnosis.hostsBlocked.length
      ? ` on ${diagnosis.hostsBlocked.join(', ')}`
      : '';
    notes.push(`Earlier TLS rejection${hosts} (${diagnosis.newestFailureAge} ago) happened before this step opened.`);
  }

  return makeView({
    state: 'waiting',
    canContinue: false,
    title: 'Nothing has reached the proxy since this step opened',
    action: 'Send an https:// request through the proxy (or run the curl proof below) to verify CA trust.',
    notes,
  });
}

function normalizeDialAddr(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const bracketed = s.match(/^\[([^\]]+)\]:(\d+)$/);
  if (bracketed) {
    return bracketed[1] === '::' ? `127.0.0.1:${bracketed[2]}` : `[${bracketed[1]}]:${bracketed[2]}`;
  }
  const plain = s.match(/^([^:]*):(\d+)$/);
  if (plain) {
    const host = plain[1];
    if (!host || host === '0.0.0.0') return `127.0.0.1:${plain[2]}`;
    return `${host}:${plain[2]}`;
  }
  return s;
}

function pickProxyEndpoint(s) {
  let raw = [];
  if (s.remote && s.deviceProxy) {
    raw = [s.deviceProxy];
  } else if (Array.isArray(s.proxyAddrs) && s.proxyAddrs.length) {
    raw = s.proxyAddrs;
  } else if (typeof s.proxyAddr === 'string' && s.proxyAddr.trim()) {
    raw = s.proxyAddr.split(',');
  }
  const addrs = raw.map(normalizeDialAddr).filter(Boolean);
  if (!addrs.length) return '';
  const loopback = addrs.find((a) => /^(127\.|localhost:|\[::1\]:)/i.test(a));
  return loopback || addrs[0];
}

function quotePosix(value) {
  const s = String(value);
  if (/^[A-Za-z0-9_./=+-]+$/.test(s)) return s;
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

function quoteWin(value) {
  return `"${String(value).replace(/"/g, '\\"')}"`;
}

function quoteShell(value, isWin) {
  return isWin ? quoteWin(value) : quotePosix(value);
}

export function caCurlLines(settings) {
  const s = settings && typeof settings === 'object' ? settings : {};
  const remote = !!s.remote;
  const caPath = remote ? '' : String(s.caCertPath || '').trim();
  const downloadFirst = !caPath;
  const endpoint = pickProxyEndpoint(s);
  if (!endpoint) {
    return {
      ready: false,
      proxy: '',
      test: '',
      proof: '',
      downloadFirst,
      needsPassword: !!s.proxyAuthEnabled,
    };
  }
  const isWin = s.os === 'win';
  const cmd = isWin ? 'curl.exe' : 'curl';
  const proxy = `http://${endpoint}`;
  const needsPassword = !!s.proxyAuthEnabled;
  const authFlag = needsPassword
    ? ` -U ${quoteShell(`${String(s.proxyAuthUser || 'user')}:PASSWORD`, isWin)}`
    : '';
  const certArg = caPath
    ? quoteShell(caPath, isWin)
    : (isWin ? '"$env:USERPROFILE\\Downloads\\interseptor-ca.crt"' : '~/Downloads/interseptor-ca.crt');

  return {
    ready: true,
    proxy,
    test: `${cmd} -x ${proxy}${authFlag} https://example.com/`,
    proof: `${cmd} --cacert ${certArg} -x ${proxy}${authFlag} https://example.com/`,
    downloadFirst,
    needsPassword,
  };
}

export function caOutcome(view, how) {
  if (view && view.state === 'success') return 'proven';
  if (how === 'skip') return 'skipped';
  if (view && (view.state === 'already' || (view.state === 'rejected' && view.canContinue))) return 'prior';
  return 'unchecked';
}

export function mergeCaOutcome(prev, next) {
  const p = Object.prototype.hasOwnProperty.call(OUTCOME_RANK, prev) ? prev : '';
  if (!Object.prototype.hasOwnProperty.call(OUTCOME_RANK, next)) return p;
  return OUTCOME_RANK[next] > OUTCOME_RANK[p] ? next : p;
}

export function caOutcomeSummary(outcome) {
  switch (outcome) {
    case 'proven':
      return { verified: true, text: 'HTTPS interception verified in this wizard run.' };
    case 'prior':
      return { verified: true, text: 'HTTPS interception was already verified in this project.' };
    case 'skipped':
      return { verified: false, text: 'HTTPS interception not verified yet (CA check skipped).' };
    case 'unchecked':
      return { verified: false, text: 'HTTPS interception not verified yet.' };
    default:
      return { verified: false, text: '' };
  }
}
