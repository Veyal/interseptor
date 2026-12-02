// Pure request-options normalization, badge rendering, and send-payload shaping
// for Repeater tabs. Kept DOM-free so unit tests run directly under Node.

export function defaultRepeaterOptions() {
  return {
    identity: '',
    http2: false,
    followRedirects: false,
    maxRedirects: 10,
    verifyTls: false,
    serverName: '',
    timeoutMs: 0,
    rawHeaders: false,
  };
}

function clampInt(raw, fallback, min, max) {
  if (raw === undefined || raw === null || raw === '' || typeof raw === 'boolean') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  const t = Math.trunc(n);
  if (t < min) return min;
  if (t > max) return max;
  return t;
}

export function normalizeRepeaterOptions(raw) {
  const def = defaultRepeaterOptions();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return def;
  return {
    identity: typeof raw.identity === 'string' ? raw.identity.trim().slice(0, 120) : '',
    http2: raw.http2 === true,
    followRedirects: raw.followRedirects === true,
    maxRedirects: clampInt(raw.maxRedirects, def.maxRedirects, 1, 20),
    verifyTls: raw.verifyTls === true,
    serverName: typeof raw.serverName === 'string' ? raw.serverName.trim().slice(0, 253) : '',
    timeoutMs: clampInt(raw.timeoutMs, def.timeoutMs, 0, 600000),
    rawHeaders: raw.rawHeaders === true,
  };
}

function formatTimeoutBadge(ms) {
  if (ms >= 1000 && ms % 1000 === 0) return `${ms / 1000}s`;
  return `${ms}ms`;
}

export function repeaterOptionBadges(raw) {
  const o = normalizeRepeaterOptions(raw);
  const out = [];
  if (o.identity) {
    out.push({ key: 'identity', label: `@${o.identity}`, title: `Send as identity: ${o.identity}` });
  }
  if (o.http2) {
    out.push({ key: 'http2', label: 'H2', title: 'Prefer HTTP/2 (ALPN h2)' });
  }
  if (o.followRedirects) {
    const label = o.maxRedirects !== 10 ? `30x\u00b7${o.maxRedirects}` : '30x';
    out.push({ key: 'followRedirects', label, title: `Follow up to ${o.maxRedirects} redirects` });
  }
  if (o.verifyTls) {
    out.push({ key: 'verifyTls', label: 'TLS', title: 'Verify origin TLS certificate' });
  }
  if (o.serverName) {
    out.push({ key: 'serverName', label: 'SNI', title: `SNI override: ${o.serverName}` });
  }
  if (o.timeoutMs > 0) {
    out.push({ key: 'timeoutMs', label: formatTimeoutBadge(o.timeoutMs), title: `Request timeout: ${o.timeoutMs} ms` });
  }
  if (o.rawHeaders) {
    out.push({ key: 'rawHeaders', label: 'typed', title: 'Headers are sent exactly as typed (HTTP/1.1)' });
  }
  return out;
}

export function repeaterTabOptions(raw) {
  return normalizeRepeaterOptions(raw);
}

export function repeaterTabOptionsState(tab) {
  return { ...tab, options: repeaterTabOptions(tab && tab.options) };
}

export function serializeRepeaterTabOptions(raw) {
  return repeaterTabOptions(raw);
}

export function repeaterSendOptionsPayload(raw, base = {}) {
  const out = Object.assign({}, base && typeof base === 'object' ? base : {});
  const o = normalizeRepeaterOptions(raw);
  if (o.identity) out.identity = o.identity;
  if (o.http2) out.http2 = true;
  if (o.followRedirects) {
    out.followRedirects = true;
    if (o.maxRedirects !== 10) out.maxRedirects = o.maxRedirects;
  }
  if (o.verifyTls) out.verifyTls = true;
  if (o.serverName) out.serverName = o.serverName;
  if (o.timeoutMs > 0) out.timeoutMs = o.timeoutMs;
  if (o.rawHeaders) out.rawHeaders = true;
  return out;
}
