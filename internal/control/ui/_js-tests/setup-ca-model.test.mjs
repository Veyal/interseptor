import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CA_FLOWS_QUERY, caBaseline, caCheckView, caCurlLines, caOutcome, mergeCaOutcome, caOutcomeSummary,
} from '../js/setup-ca-model.js';

// Flow rows as GET /api/flows returns them (flowJSON in control.go).
const https = (id, o = {}) => ({ id, scheme: 'https', host: 'example.com', method: 'GET', path: '/', status: 200, flags: 0, clientAddr: '127.0.0.1:50000', error: '', ...o });
const http = (id, o = {}) => ({ id, scheme: 'http', host: 'example.com', method: 'GET', path: '/', status: 200, flags: 0, clientAddr: '127.0.0.1:50000', error: '', ...o });
// What proxy/tlsfail.go records when the client aborts the MITM handshake.
const UNKNOWN_CA = 'tls: certificate rejected — remote error: tls: unknown certificate authority';
const CLOSED = 'tls: client closed during handshake — likely SSL pinning or untrusted CA (EOF)';
const rejected = (id, o = {}) => ({ id, scheme: 'https', host: 'example.com', method: 'CONNECT', path: '(tls handshake)', status: 0, flags: 16, clientAddr: '127.0.0.1:50001', error: UNKNOWN_CA, ...o });
// GET /api/tls-diagnosis (tlsDiagnosisReport in tlsdiag.go).
const diag = (o = {}) => ({ verdict: 'no_traffic', httpsOkCount: 0, totalFlows: 0, tlsFailureCount: 0, recentFailures: [], ...o });
const page = (...flows) => ({ flows, truncated: false });
const start = (id = 0) => ({ id, prior: { ok: false, count: 0, capped: false, host: '' } });

test('the flow query hides tool traffic and stays small', () => {
  const q = new URL(CA_FLOWS_QUERY, 'http://127.0.0.1');
  assert.equal(q.pathname, '/api/flows');
  assert.ok(Number(q.searchParams.get('limit')) <= 50, 'a poll reads at most 50 rows');
  assert.equal(q.searchParams.get('ai'), '0');
  assert.equal(q.searchParams.get('collection'), '0');
});

test('checking: nothing is known before the first answer', () => {
  const v = caCheckView({});
  assert.equal(v.state, 'checking');
  assert.equal(v.canContinue, false);
  assert.ok(v.title);
});

test('waiting: no traffic since the step opened', () => {
  const v = caCheckView({ baseline: start(0), flows: page(), diagnosis: diag() });
  assert.equal(v.state, 'waiting');
  assert.equal(v.canContinue, false);
  assert.match(v.title, /nothing has reached the proxy/i);
  assert.match(v.action, /https:\/\//, 'the next action is to send an HTTPS request');
});

test('old traffic does not count: a decrypted flow from before the step is not proof', () => {
  const first = { flows: page(https(7), http(6)), diagnosis: diag({ verdict: 'ok', httpsOkCount: 1, totalFlows: 2 }) };
  const baseline = caBaseline(first);
  assert.equal(baseline.id, 7);
  const v = caCheckView({ baseline, ...first });
  assert.notEqual(v.state, 'success');
  assert.equal(v.state, 'already');
  assert.equal(v.canContinue, true, 'a project that already decrypts HTTPS may continue');
  assert.match(v.title, /already/i);
  assert.match(v.title, /1 flow/);
  assert.match(v.action, /send a new HTTPS request/i);
});

test('old traffic does not count: an earlier rejection or plain HTTP leaves the step waiting', () => {
  const failed = { flows: page(rejected(5), http(4)), diagnosis: diag({ verdict: 'tls_blocked', tlsFailureCount: 1, totalFlows: 2, newestFailureAge: '3m', hostsBlocked: ['example.com'], recentFailures: [rejected(5)] }) };
  const baseline = caBaseline(failed);
  assert.equal(baseline.id, 5);
  const v = caCheckView({ baseline, ...failed });
  assert.equal(v.state, 'waiting');
  assert.equal(v.canContinue, false);
  assert.ok(v.notes.some(n => /before this step opened/i.test(n) && /3m/.test(n)), 'the earlier rejection is named as context, not as a result');
});

test('baseline is the newest id across the flow page and the recorded rejections', () => {
  assert.equal(caBaseline({ flows: page(), diagnosis: diag() }).id, 0);
  assert.equal(caBaseline({ flows: page(http(3)), diagnosis: diag({ recentFailures: [rejected(9)] }) }).id, 9);
  assert.equal(caBaseline({ flows: null, diagnosis: null }).id, 0);
});

test('plain HTTP only: the proxy works, HTTPS has not been tried', () => {
  const v = caCheckView({ baseline: start(3), flows: page(http(4, { host: 'a.example.com' }), https(2)), diagnosis: diag({ verdict: 'no_https', totalFlows: 2 }) });
  assert.equal(v.state, 'http-only');
  assert.equal(v.canContinue, false);
  assert.match(v.title, /proxy works/i);
  assert.match(v.title, /a\.example\.com/);
  assert.match(v.title, /HTTPS has not been tried/i);
});

test('rejected: the client refused the certificate, with the host and both causes', () => {
  const v = caCheckView({ baseline: start(3), flows: page(rejected(4, { host: 'shop.example.com' }), http(2)), diagnosis: diag({ verdict: 'tls_blocked', tlsFailureCount: 1 }) });
  assert.equal(v.state, 'rejected');
  assert.equal(v.host, 'shop.example.com');
  assert.equal(v.canContinue, false);
  assert.match(v.title, /shop\.example\.com/);
  assert.match(v.title, /rejected/i);
  assert.match(v.action, /unknown certificate authority/i, 'the client named the cause, so say it');
  assert.match(v.action, /Firefox/);
  assert.match(v.action, /pinning/i);
  assert.match(v.evidence, /unknown certificate authority/);
});

test('rejected: a silent abort cannot be told apart from pinning, so both are offered', () => {
  const v = caCheckView({ baseline: start(3), flows: page(rejected(4, { error: CLOSED, clientAddr: '192.168.1.20:40000' })), diagnosis: diag() });
  assert.equal(v.state, 'rejected');
  assert.match(v.action, /^Either /);
  assert.match(v.action, /pinning/i);
  assert.match(v.evidence, /192\.168\.1\.20/, 'a non-local client is named so the user knows which device');
  assert.doesNotMatch(v.evidence, /40000/, 'the ephemeral port is noise');
});

test('rejected: seen through the diagnosis even when the flow page missed it', () => {
  const v = caCheckView({ baseline: start(3), flows: page(http(5), http(6)), diagnosis: diag({ verdict: 'tls_blocked', recentFailures: [rejected(4, { host: 'api.example.com' }), rejected(2)] }) });
  assert.equal(v.state, 'rejected');
  assert.equal(v.host, 'api.example.com');
});

test('success: a decrypted HTTPS flow arrived after the step opened', () => {
  const v = caCheckView({ baseline: start(3), flows: page(https(5, { host: 'example.com', status: 200 }), rejected(4), http(2)), diagnosis: diag({ verdict: 'ok', httpsOkCount: 1 }) });
  assert.equal(v.state, 'success');
  assert.equal(v.canContinue, true);
  assert.equal(v.host, 'example.com');
  assert.equal(v.status, 200);
  assert.equal(v.flow.id, 5);
  assert.match(v.title, /example\.com/);
  assert.match(v.title, /200/);
});

test('success needs a finished, decrypted flow that a client sent through the proxy', () => {
  const not = (flow, why) => assert.notEqual(caCheckView({ baseline: start(3), flows: page(flow), diagnosis: diag() }).state, 'success', why);
  not(https(4, { status: 0 }), 'still in flight');
  not(rejected(4), 'handshake failed');
  not(https(4, { flags: 64 }), 'Repeater sends are not client traffic');
  not(https(4, { flags: 128 }), 'Intruder');
  not(https(4, { flags: 256 }), 'imported');
  not(https(4, { flags: 512 }), 'collection run');
  not(https(4, { flags: 1024 }), 'AI/MCP send');
  not(https(4, { flags: 2048 }), 'authz replay');
  not(https(4, { flags: 4096 }), 'content discovery');
  not(https(4, { flags: 8192, status: 0 }), 'tunnelled without decryption');
});

test('success: an origin failure still proves the client accepted the certificate', () => {
  const v = caCheckView({ baseline: start(3), flows: page(https(4, { status: 502, error: 'upstream: dial tcp: connection refused' })), diagnosis: diag() });
  assert.equal(v.state, 'success');
  assert.equal(v.status, 502);
  assert.ok(v.notes.some(n => /origin/i.test(n)));
});

test('success is sticky once proven, whatever a later poll returns', () => {
  const proven = https(5);
  const v = caCheckView({ baseline: start(3), flows: page(), diagnosis: diag(), proven });
  assert.equal(v.state, 'success');
  assert.equal(v.flow.id, 5);
  assert.equal(caCheckView({ proven, error: new Error('offline') }).state, 'success');
});

test('passthrough: the host is on the TLS passthrough list, so nothing was decrypted', () => {
  const v = caCheckView({ baseline: start(3), flows: page(https(4, { host: 'pinned.example.com', method: 'CONNECT', status: 0, flags: 8192 })), diagnosis: diag() });
  assert.equal(v.state, 'passthrough');
  assert.equal(v.canContinue, false);
  assert.match(v.title, /pinned\.example\.com/);
  assert.match(v.title, /passthrough/i);
});

test('error: the check failed, say so and do not block', () => {
  const v = caCheckView({ baseline: start(3), error: new Error('HTTP 500') });
  assert.equal(v.state, 'error');
  assert.equal(v.canContinue, true);
  assert.match(v.title, /HTTP 500/);
  assert.match(v.action, /does not block/i);
  assert.equal(caCheckView({ error: 'offline' }).state, 'error', 'also before the first answer');
});

test('a project that already decrypts HTTPS keeps Continue when a new client is rejected', () => {
  const baseline = { id: 7, prior: { ok: true, count: 12, capped: false, host: 'example.com' } };
  const v = caCheckView({ baseline, flows: page(rejected(8, { host: 'app.example.com' }), https(7)), diagnosis: diag({ verdict: 'tls_blocked', httpsOkCount: 12 }) });
  assert.equal(v.state, 'rejected');
  assert.equal(v.canContinue, true);
});

test('readiness blockers and capture filtering are passed on as notes, never on success', () => {
  const readiness = { checks: [
    { id: 'proxy', ok: true, detail: 'listening 127.0.0.1:19352' },
    { id: 'proxy_auth', ok: false, detail: 'proxy authentication is on but has no password (not included in the backup): every client gets 407', fix: 're-enter the password in Settings → Proxy authentication' },
    { id: 'traffic', ok: false, detail: 'no flows captured · 3 suppressed by filters — top: example.com (out-of-scope)', fix: 'route the target through the proxy and browse the app' },
  ] };
  const waiting = caCheckView({ baseline: start(0), flows: page(), diagnosis: diag(), readiness });
  assert.equal(waiting.state, 'waiting');
  assert.ok(waiting.notes.some(n => /407/.test(n) && /re-enter the password/.test(n)));
  assert.ok(waiting.notes.some(n => /3 suppressed by filters/.test(n) && /not stored/i.test(n)));
  const ok = caCheckView({ baseline: start(0), flows: page(https(1)), diagnosis: diag(), readiness });
  assert.equal(ok.state, 'success');
  assert.ok(!ok.notes.some(n => /407|suppressed/.test(n)));
});

test('key changes only when what the user reads changes', () => {
  const a = caCheckView({ baseline: start(0), flows: page(), diagnosis: diag() });
  const b = caCheckView({ baseline: start(0), flows: page(), diagnosis: diag({ totalFlows: 0 }) });
  const c = caCheckView({ baseline: start(0), flows: page(http(1)), diagnosis: diag() });
  assert.equal(a.key, b.key);
  assert.notEqual(a.key, c.key);
});

test('curl lines use this instance, never a hard-coded port or data directory', () => {
  const l = caCurlLines({ proxyAddr: '127.0.0.1:19352', proxyAddrs: ['127.0.0.1:19352'], caCertPath: '/tmp/data/ca/ca.crt' });
  assert.equal(l.ready, true);
  assert.equal(l.proxy, 'http://127.0.0.1:19352');
  assert.equal(l.test, 'curl -x http://127.0.0.1:19352 https://example.com/');
  assert.equal(l.proof, 'curl --cacert /tmp/data/ca/ca.crt -x http://127.0.0.1:19352 https://example.com/');
  assert.equal(l.downloadFirst, false);
  for (const s of [l.test, l.proof]) { assert.doesNotMatch(s, /8080/); assert.doesNotMatch(s, /\.interseptor/); }
});

test('curl lines: listen addresses become something a client can dial', () => {
  const proxy = (s) => caCurlLines({ caCertPath: '/c', ...s }).proxy;
  assert.equal(proxy({ proxyAddrs: ['0.0.0.0:9000'] }), 'http://127.0.0.1:9000', 'a wildcard bind is reached on loopback');
  assert.equal(proxy({ proxyAddrs: [':9000'] }), 'http://127.0.0.1:9000');
  assert.equal(proxy({ proxyAddrs: ['[::]:9000'] }), 'http://127.0.0.1:9000');
  assert.equal(proxy({ proxyAddrs: ['[::1]:9000'] }), 'http://[::1]:9000');
  assert.equal(proxy({ proxyAddrs: ['192.168.1.5:9000', '127.0.0.1:9001'] }), 'http://127.0.0.1:9001', 'prefer loopback when there are several');
  assert.equal(proxy({ proxyAddrs: ['192.168.1.5:9000'] }), 'http://192.168.1.5:9000');
  assert.equal(proxy({ proxyAddr: '127.0.0.1:9000, 127.0.0.1:9001' }), 'http://127.0.0.1:9000', 'the joined display string is split');
});

test('curl lines: without the address nothing is offered', () => {
  const l = caCurlLines({});
  assert.equal(l.ready, false);
  assert.equal(l.test, '');
  assert.equal(l.proof, '');
  assert.equal(caCurlLines(null).ready, false);
});

test('curl lines: no CA path means download first, never a guessed path', () => {
  const l = caCurlLines({ proxyAddrs: ['127.0.0.1:19352'], caCertPath: '' });
  assert.equal(l.downloadFirst, true);
  assert.equal(l.proof, 'curl --cacert ~/Downloads/interseptor-ca.crt -x http://127.0.0.1:19352 https://example.com/');
});

test('curl lines: paths that need quoting are quoted', () => {
  const posix = caCurlLines({ proxyAddrs: ['127.0.0.1:1'], caCertPath: "/Users/A B/it's/ca.crt" });
  assert.equal(posix.proof, `curl --cacert '/Users/A B/it'\\''s/ca.crt' -x http://127.0.0.1:1 https://example.com/`);
  const win = caCurlLines({ proxyAddrs: ['127.0.0.1:1'], caCertPath: 'C:\\Users\\A B\\.interseptor\\ca\\ca.crt', os: 'win' });
  assert.equal(win.proof, 'curl.exe --cacert "C:\\Users\\A B\\.interseptor\\ca\\ca.crt" -x http://127.0.0.1:1 https://example.com/');
  assert.match(win.test, /^curl\.exe /, 'PowerShell aliases curl to Invoke-WebRequest');
  const winDl = caCurlLines({ proxyAddrs: ['127.0.0.1:1'], os: 'win' });
  assert.match(winDl.proof, /--cacert "\$env:USERPROFILE\\Downloads\\interseptor-ca\.crt"/);
});

test('curl lines: a remote browser gets the device endpoint and a downloaded certificate', () => {
  const l = caCurlLines({ proxyAddrs: ['0.0.0.0:9000'], deviceProxy: '192.168.1.5:9000', caCertPath: '/srv/data/ca/ca.crt', remote: true });
  assert.equal(l.proxy, 'http://192.168.1.5:9000');
  assert.equal(l.downloadFirst, true, 'the server path does not exist on the machine reading this page');
  assert.doesNotMatch(l.proof, /\/srv\/data/);
});

test('curl lines: proxy authentication is spelled out with a placeholder password', () => {
  const l = caCurlLines({ proxyAddrs: ['127.0.0.1:9000'], caCertPath: '/c', proxyAuthEnabled: true, proxyAuthUser: 'tester' });
  assert.equal(l.test, "curl -x http://127.0.0.1:9000 -U 'tester:PASSWORD' https://example.com/");
  assert.equal(l.needsPassword, true);
  assert.equal(caCurlLines({ proxyAddrs: ['127.0.0.1:9000'], caCertPath: '/c' }).needsPassword, false);
});

test('outcome: what leaving the step records', () => {
  const view = (s, extra = {}) => ({ state: s, canContinue: false, ...extra });
  assert.equal(caOutcome(view('success', { canContinue: true }), 'next'), 'proven');
  assert.equal(caOutcome(view('success', { canContinue: true }), 'skip'), 'proven', 'a proven step stays proven however it is left');
  assert.equal(caOutcome(view('already', { canContinue: true }), 'next'), 'prior');
  assert.equal(caOutcome(view('rejected', { canContinue: true }), 'next'), 'prior');
  assert.equal(caOutcome(view('error', { canContinue: true }), 'next'), 'unchecked');
  assert.equal(caOutcome(view('waiting'), 'skip'), 'skipped');
  assert.equal(caOutcome(view('already', { canContinue: true }), 'skip'), 'skipped');
  assert.equal(caOutcome(null, 'skip'), 'skipped');
});

test('outcome: a later skip never erases an earlier proof', () => {
  assert.equal(mergeCaOutcome('', 'skipped'), 'skipped');
  assert.equal(mergeCaOutcome('proven', 'skipped'), 'proven');
  assert.equal(mergeCaOutcome('proven', 'unchecked'), 'proven');
  assert.equal(mergeCaOutcome('prior', 'skipped'), 'prior');
  assert.equal(mergeCaOutcome('skipped', 'proven'), 'proven');
  assert.equal(mergeCaOutcome('prior', 'proven'), 'proven');
  assert.equal(mergeCaOutcome('skipped', 'bogus'), 'skipped', 'unknown values are ignored');
});

test('outcome summary: the last step says whether HTTPS was verified', () => {
  assert.equal(caOutcomeSummary('proven').verified, true);
  assert.match(caOutcomeSummary('proven').text, /verified/i);
  assert.equal(caOutcomeSummary('prior').verified, true);
  for (const o of ['skipped', 'unchecked']) {
    const s = caOutcomeSummary(o);
    assert.equal(s.verified, false);
    assert.match(s.text, /not verified/i);
  }
  assert.match(caOutcomeSummary('skipped').text, /skipped/i);
  assert.equal(caOutcomeSummary('').text, '', 'no record (an older wizard run) adds nothing');
});
