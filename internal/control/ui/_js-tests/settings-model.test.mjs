import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeThemeChoice, themeAttribute, themeStoragePlan, normalizeDensityChoice, readHintsPref, writeHintsPref,
  HEX_VIEW_PREF, readHexViewPref, writeHexViewPref,
  JSON_VIEW_PREF, readJsonViewPref, writeJsonViewPref,
  PARAMS_VIEW_PREF, readParamsViewPref, writeParamsViewPref,
  QUICK_DECODE_PREF, readQuickDecodePref, writeQuickDecodePref,
  highlightRanges, matchSections, searchSummary, saveStatusText, validateTargetLines, sectionHealth, typedConfirmMatches,
  projectImportSummary, restoreNoticeText, upstreamPasswordDropWarning,
  readFlowDrawerLayoutPref, writeFlowDrawerLayoutPref, normalizeFlowDrawerLayoutChoice,
  THEME_CHOICES, DENSITY_CHOICES, FLOW_DRAWER_LAYOUT_CHOICES,
} from '../js/settings-model.js';

const memory = () => { const m = new Map(); return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, v), m }; };

test('theme has four choices and System resolves through the OS preference', () => {
  assert.deepEqual(THEME_CHOICES.map((c) => c.id), ['system', 'dark', 'light', 'hc']);
  assert.equal(normalizeThemeChoice(null), 'system');
  assert.equal(normalizeThemeChoice('purple'), 'system');
  assert.equal(normalizeThemeChoice('hc'), 'hc');
  assert.equal(themeAttribute('system', true), 'light');
  assert.equal(themeAttribute('system', false), null);
  assert.equal(themeAttribute('dark', true), null);
  assert.equal(themeAttribute('light', false), 'light');
  assert.equal(themeAttribute('hc', false), 'hc');
});

test('System removes the stored theme so the pre-paint script follows the OS', () => {
  assert.deepEqual(themeStoragePlan('system'), { action: 'remove' });
  assert.deepEqual(themeStoragePlan('hc'), { action: 'set', value: 'hc' });
  assert.deepEqual(themeStoragePlan('bogus'), { action: 'remove' });
});

test('density choices normalise to the three tiers', () => {
  assert.deepEqual(DENSITY_CHOICES.map((c) => c.id), ['compact', 'default', 'comfortable']);
  assert.equal(normalizeDensityChoice('comfortable'), 'comfortable');
  assert.equal(normalizeDensityChoice('x'), 'default');
});

test('hints preference defaults off and survives a throwing storage', () => {
  const s = memory();
  assert.equal(readHintsPref(s), false);
  assert.equal(writeHintsPref(true, s), true);
  assert.equal(readHintsPref(s), true);
  assert.equal(writeHintsPref(false, s), true);
  assert.equal(readHintsPref(s), false);
  const bad = { getItem() { throw new Error('blocked'); }, setItem() { throw new Error('blocked'); } };
  assert.equal(readHintsPref(bad), false);
  assert.equal(writeHintsPref(false, bad), false);
});

test('search highlights label matches and falls back to body text', () => {
  assert.deepEqual(highlightRanges('TLS / CA and tls', 'tls'), [[0, 3], [13, 16]]);
  assert.deepEqual(highlightRanges('abc', ''), []);
  const rows = matchSections([
    { id: 'proxy', label: 'Proxy & network', text: 'listener address' },
    { id: 'tls', label: 'TLS / CA', text: 'certificate trust' },
    { id: 'api', label: 'API & MCP', text: 'tokens' },
  ], 'trust');
  assert.deepEqual(rows.map((r) => r.hit), [false, true, false]);
  assert.equal(rows[1].inBody, true);
  assert.equal(searchSummary(rows), '1 section matches');
  assert.equal(searchSummary(matchSections([{ id: 'a', label: 'A', text: '' }], 'zzz')), 'No matching settings.');
  assert.equal(searchSummary(matchSections([{ id: 'a', label: 'A', text: '' }], '')), '');
});

test('autosave status text follows the documented states', () => {
  const at = new Date(2026, 0, 2, 12, 4);
  assert.equal(saveStatusText('saving'), 'Saving...');
  assert.equal(saveStatusText('saved', at), 'Saved 12:04');
  assert.equal(saveStatusText('error'), 'Could not save. Retry');
  assert.equal(saveStatusText('dirty'), 'Unsaved changes');
  assert.equal(saveStatusText('invalid'), 'Fix the highlighted targets to save');
  assert.equal(saveStatusText('idle'), '');
});

test('target validation flags single-token mistakes and ignores prose lines', () => {
  const ok = validateTargetLines('*.example.com\napi.example.com:8443\nhttps://app.example.com/v1\n10.0.0.0/24\n# a comment\nAll staging APIs under example.com except billing');
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.targets, ['*.example.com', 'api.example.com:8443', 'https://app.example.com/v1', '10.0.0.0/24']);
  const bad = validateTargetLines('*\n*example.com\nfoo..example.com\nexa<mple>.com\n*.ex*.com\nhttps://');
  assert.equal(bad.ok, false);
  assert.deepEqual(bad.errors.map((e) => e.line), [1, 2, 3, 4, 5, 6]);
  assert.match(bad.errors[0].message, /bare wildcard/);
  assert.match(bad.errors[1].message, /\*\.example\.com/);
  assert.equal(validateTargetLines('').empty, true);
  assert.equal(validateTargetLines('').ok, true);
});

test('section health shows text and degrades per segment', () => {
  const readiness = { checks: [
    { id: 'proxy', ok: true, detail: '127.0.0.1:8080' },
    { id: 'tls_intercept', ok: false, detail: 'no HTTPS flows', fix: 'trust the CA' },
    { id: 'auth_identities', ok: true, detail: '2 identities' },
    { id: 'oob', ok: false, detail: 'off' },
  ] };
  assert.deepEqual(sectionHealth('proxy', { readiness }), { state: 'ok', text: 'Proxy: listening', detail: '127.0.0.1:8080' });
  const tls = sectionHealth('tls', { readiness });
  assert.equal(tls.state, 'warn');
  assert.equal(tls.text, 'TLS: CA not verified');
  assert.match(tls.detail, /trust the CA/);
  assert.equal(sectionHealth('session', { readiness }).text, 'Auth: 2 identities');
  assert.equal(sectionHealth('oob', { readiness }).state, 'warn');
  assert.equal(sectionHealth('tls', { readiness: null, stale: true }).state, 'unknown');
  assert.equal(sectionHealth('devices', { readiness }), null);
  assert.equal(sectionHealth('project', { readiness }), null);
  assert.equal(sectionHealth('scope', { brief: { ok: true }, scope: { enabled: true, inCount: 3 } }).state, 'ok');
  assert.equal(sectionHealth('scope', { brief: { ok: false }, scope: { enabled: true, inCount: 3 } }).text, 'Scope: no target');
  assert.equal(sectionHealth('scope', { brief: { ok: true }, scope: { enabled: false, inCount: 0 } }).text, 'Scope: no include rule');
});

test('proxy chip warns when the listener is open to the network', () => {
  const readiness = (exposure) => ({ checks: [
    { id: 'proxy', ok: true, detail: '0.0.0.0:8080' },
    { id: 'proxy_exposure', ...exposure },
  ] });
  const open = sectionHealth('proxy', { readiness: readiness({
    ok: false,
    detail: 'proxy listens on 0.0.0.0:8080 without authentication: anyone who can reach it can send requests through this machine, including to services on its localhost',
    fix: 'turn on proxy authentication in Settings → Proxy authentication, or bind the listener to 127.0.0.1',
    addrs: ['0.0.0.0:8080'],
  }) });
  assert.equal(open.state, 'warn');
  assert.equal(open.text, 'Proxy: open to the network');
  assert.match(open.detail, /anyone who can reach it/);
  assert.match(open.detail, /bind the listener to 127\.0\.0\.1/);

  // Authentication closed the same bind: the chip is back to plain listening and
  // reads the proxy row's own detail, not the exposure row's.
  assert.deepEqual(sectionHealth('proxy', { readiness: readiness({ ok: true, detail: 'proxy listens on 0.0.0.0:8080 with authentication' }) }),
    { state: 'ok', text: 'Proxy: listening', detail: '0.0.0.0:8080' });

  // The missing-password state keeps priority over the exposure wording.
  const missing = { checks: [
    { id: 'proxy', ok: true, detail: '0.0.0.0:8080' },
    { id: 'proxy_auth', ok: false, detail: 'proxy authentication is on but has no password', fix: 're-enter the password' },
    { id: 'proxy_exposure', ok: false, detail: 'proxy listens on 0.0.0.0:8080 without authentication', fix: 'turn on proxy authentication' },
  ] };
  assert.equal(sectionHealth('proxy', { readiness: missing }).text, 'Proxy: auth password missing');

  // Not listening is still the stronger statement.
  const down = { checks: [
    { id: 'proxy', ok: false, detail: '' },
    { id: 'proxy_exposure', ok: false, detail: 'proxy listens on 0.0.0.0:8080 without authentication' },
  ] };
  assert.equal(sectionHealth('proxy', { readiness: down }).text, 'Proxy: not listening');
});

test('typed confirm needs the phrase', () => {
  assert.equal(typedConfirmMatches('delete'), true);
  assert.equal(typedConfirmMatches('  DELETE '), true);
  assert.equal(typedConfirmMatches('del'), false);
  assert.equal(typedConfirmMatches('', 'wipe'), false);
  assert.equal(typedConfirmMatches('wipe', 'WIPE'), true);
});

test('system proxy switch says what it is doing while the OS call is in flight', async () => {
  const { systemProxyView } = await import('../js/settings-model.js');
  const off = { supported: true, enabled: false, proxy: '127.0.0.1:8080' };
  const on = { ...off, enabled: true };
  assert.deepEqual(systemProxyView(off, null), { label: 'System proxy is off', pressed: false, hint: '' });
  assert.deepEqual(systemProxyView(on, null), { label: 'System proxy is on', pressed: true, hint: 'Traffic routes through 127.0.0.1:8080' });
  // A click must not leave the old "off" label up while networksetup runs.
  const turningOn = systemProxyView(off, true);
  assert.equal(turningOn.label, 'Turning system proxy on…');
  assert.equal(turningOn.pressed, false, 'aria-pressed keeps the confirmed state until the OS answers');
  assert.equal(systemProxyView(on, false).label, 'Turning system proxy off…');
  // Re-requesting the current state is not a transition.
  assert.equal(systemProxyView(on, true).label, 'System proxy is on');
});

test('the upstream summary describes the saved proxy, not unsaved edits', async () => {
  const { upstreamSummaryText } = await import('../js/settings-model.js');
  const saved = { scheme: 'http', host: 'proxy.example.com', port: '8080' };
  assert.equal(upstreamSummaryText(saved, saved), 'HTTP · proxy.example.com:8080');
  assert.equal(upstreamSummaryText({ scheme: 'direct' }, { scheme: 'direct' }), 'Direct connection · no upstream proxy');
  assert.equal(upstreamSummaryText({ scheme: 'socks5h', host: 'h', port: '' }, { scheme: 'socks5h', host: 'h', port: '' }), 'SOCKS5H · h:1080 · remote DNS');
  // QA: typing an invalid port updated the summary before Save.
  const draft = { scheme: 'http', host: '127.0.0.1', port: '99999' };
  assert.equal(upstreamSummaryText(saved, draft), 'Unsaved changes · saved: HTTP · proxy.example.com:8080');
  assert.equal(upstreamSummaryText({ scheme: 'direct' }, draft), 'Unsaved changes · saved: Direct connection · no upstream proxy');
});

// QA round 3: a restored backup leaves proxy auth on with no password (every
// client gets 407). The proxy chip must not read as a healthy green.
test('proxy health warns when proxy authentication has no password', () => {
  const readiness = { checks: [
    { id: 'proxy', ok: true, detail: 'listening 127.0.0.1:8080' },
    { id: 'proxy_auth', ok: false, detail: 'proxy authentication is on but has no password', fix: 're-enter the password' },
  ] };
  const h = sectionHealth('proxy', { readiness });
  assert.equal(h.state, 'warn');
  assert.equal(h.text, 'Proxy: auth password missing');
  assert.match(h.detail, /re-enter/);
});

test('portable import summary names skipped duplicates and settings kept local', () => {
  assert.deepEqual(projectImportSummary({ importedFlows: 3, importedRules: 1, importedScope: 2 }),
    { text: 'Imported 3 flows · 1 rule · 2 scope rules', tone: '' });
  const again = projectImportSummary({ importedFlows: 0, importedRules: 0, importedScope: 0, skippedFlows: 169, skippedRules: 0, skippedScope: 2,
    keptLocalSettings: ['upstream.proxy', 'upstream.proxyCA'] });
  assert.match(again.text, /^Imported 0 flows · 0 rules · 0 scope rules · 171 duplicates skipped/);
  assert.match(again.text, /Kept this machine's upstream proxy and upstream proxy CA/);
  assert.equal(again.tone, 'warn');
});

test('portable import summary reports what happened to the notes', () => {
  assert.match(projectImportSummary({ notes: 'merged' }).text, /notes merged/);
  assert.match(projectImportSummary({ notes: 'kept' }).text, /notes kept/);
  assert.match(projectImportSummary({ notes: 'imported' }).text, /notes imported/);
  assert.doesNotMatch(projectImportSummary({}).text, /notes/);
});

test('restore notice is the server notice, or empty', () => {
  assert.equal(restoreNoticeText({ name: 'x' }), '');
  assert.equal(restoreNoticeText({ credentialsNotRestored: ['proxyAuthPassword'], notice: 'Saved passwords were not included in the backup' }),
    'Saved passwords were not included in the backup');
  assert.match(restoreNoticeText({ credentialsNotRestored: ['proxyAuthPassword'] }), /not included in the backup/);
});

test('saving the upstream proxy warns whenever the saved password was dropped', () => {
  assert.equal(upstreamPasswordDropWarning({ keep: false, url: 'http://bob@p.example:8080', passwordSaved: false }), '');
  assert.equal(upstreamPasswordDropWarning({ keep: true, url: 'http://bob@p.example:8080', passwordSaved: true }), '');
  assert.equal(upstreamPasswordDropWarning({ keep: true, url: '', passwordSaved: false }), '');
  assert.match(upstreamPasswordDropWarning({ keep: true, url: 'http://bob@q.example:8080', passwordSaved: false }), /proxy host changed/);
  assert.match(upstreamPasswordDropWarning({ keep: true, url: 'http://p.example:8080/', passwordSaved: false }), /username was cleared/);
});

test('flow drawer layout preference defaults to bottom and persists valid choices', () => {
  assert.deepEqual(FLOW_DRAWER_LAYOUT_CHOICES.map((c) => c.id), ['bottom', 'popup', 'side']);
  assert.equal(normalizeFlowDrawerLayoutChoice(null), 'bottom');
  assert.equal(normalizeFlowDrawerLayoutChoice('other'), 'bottom');
  assert.equal(normalizeFlowDrawerLayoutChoice('popup'), 'popup');
  assert.equal(normalizeFlowDrawerLayoutChoice('side'), 'side');

  const mem = memory();
  assert.equal(readFlowDrawerLayoutPref(mem), 'bottom');
  writeFlowDrawerLayoutPref('popup', mem);
  assert.equal(readFlowDrawerLayoutPref(mem), 'popup');
  writeFlowDrawerLayoutPref('invalid', mem);
  assert.equal(readFlowDrawerLayoutPref(mem), 'bottom');
});

test('hex view preference defaults to off and persists on/off choices', () => {
  assert.equal(HEX_VIEW_PREF, 'interseptor.hexView');
  const mem = memory();
  assert.equal(readHexViewPref(mem), false);

  mem.setItem(HEX_VIEW_PREF, 'maybe');
  assert.equal(readHexViewPref(mem), false);

  assert.equal(writeHexViewPref(true, mem), true);
  assert.equal(mem.getItem(HEX_VIEW_PREF), 'on');
  assert.equal(readHexViewPref(mem), true);

  assert.equal(writeHexViewPref(false, mem), true);
  assert.equal(mem.getItem(HEX_VIEW_PREF), 'off');
  assert.equal(readHexViewPref(mem), false);

  const broken = {
    getItem() { throw new Error('blocked'); },
    setItem() { throw new Error('blocked'); },
  };
  assert.equal(readHexViewPref(broken), false);
  assert.equal(writeHexViewPref(true, broken), false);
});

test('json and params view preferences default to off and persist on/off choices', () => {
  assert.equal(JSON_VIEW_PREF, 'interseptor.jsonView');
  assert.equal(PARAMS_VIEW_PREF, 'interseptor.paramsView');
  const mem = memory();
  assert.equal(readJsonViewPref(mem), false);
  assert.equal(readParamsViewPref(mem), false);

  assert.equal(writeJsonViewPref(true, mem), true);
  assert.equal(readJsonViewPref(mem), true);
  assert.equal(writeJsonViewPref(false, mem), true);
  assert.equal(readJsonViewPref(mem), false);

  assert.equal(writeParamsViewPref(true, mem), true);
  assert.equal(readParamsViewPref(mem), true);
  assert.equal(writeParamsViewPref(false, mem), true);
  assert.equal(readParamsViewPref(mem), false);
});

test('quick-decode preference defaults to on and persists on/off choices', () => {
  assert.equal(QUICK_DECODE_PREF, 'interseptor.quickDecode');
  const mem = memory();
  assert.equal(readQuickDecodePref(mem), true);

  mem.setItem(QUICK_DECODE_PREF, 'maybe');
  assert.equal(readQuickDecodePref(mem), true);

  assert.equal(writeQuickDecodePref(false, mem), true);
  assert.equal(mem.getItem(QUICK_DECODE_PREF), 'off');
  assert.equal(readQuickDecodePref(mem), false);

  assert.equal(writeQuickDecodePref(true, mem), true);
  assert.equal(mem.getItem(QUICK_DECODE_PREF), 'on');
  assert.equal(readQuickDecodePref(mem), true);

  const broken = {
    getItem() { throw new Error('blocked'); },
    setItem() { throw new Error('blocked'); },
  };
  assert.equal(readQuickDecodePref(broken), true);
  assert.equal(writeQuickDecodePref(false, broken), false);
});

test('parseDNSServer accepts blank, IPv4, IPv6 and ports, and rejects the rest', async () => {
  const { parseDNSServer } = await import('../js/settings-model.js');
  for (const ok of ['', '  ', '1.1.1.1', '1.1.1.1:5353', '2001:4860:4860::8888', '[2001:4860:4860::8888]:53', '[::1]:5353']) {
    assert.equal(parseDNSServer(ok).ok, true, ok);
  }
  assert.equal(parseDNSServer(' 8.8.8.8 ').value, '8.8.8.8');
  assert.equal(parseDNSServer('').value, '');
  for (const bad of ['dns.example.com', '1.1.1.1:0', '1.1.1.1:65536', '1.1.1.1:abc', '256.1.1.1', '::1:53x', '[::1]', '[1.1.1.1]:53', '1.1.1.1:', 'http://1.1.1.1', '[::1]:0']) {
    const r = parseDNSServer(bad);
    assert.equal(r.ok, false, bad);
    assert.match(r.error, /DNS server/);
  }
});

test('DNS help text explains blank, via-proxy and CONNECT behaviour without fallback', async () => {
  const { dnsHelpText } = await import('../js/settings-model.js');
  assert.match(dnsHelpText({ scheme: 'http', via: false, server: '' }), /normal .*defaults/i);
  assert.match(dnsHelpText({ scheme: 'socks5', via: true, server: '' }), /proxy resolves the target hostname.*SOCKS5/i);
  assert.match(dnsHelpText({ scheme: 'http', via: true, server: '' }), /proxy resolves the target hostname/i);
  assert.match(dnsHelpText({ scheme: 'http', via: true, server: '9.9.9.9' }), /over TCP.*9\.9\.9\.9/);
  assert.match(dnsHelpText({ scheme: 'https', via: false, server: '9.9.9.9' }), /CONNECT/);
  assert.match(dnsHelpText({ scheme: 'socks5', via: false, server: '9.9.9.9' }), /no fallback/i);
  assert.doesNotMatch(dnsHelpText({ scheme: 'socks5', via: false, server: '9.9.9.9' }), /CONNECT/);
});

test('upstream summary reports saved DNS and never claims proxy DNS for Direct', async () => {
  const { upstreamSummaryText } = await import('../js/settings-model.js');
  const base = { scheme: 'http', host: 'p.example.com', port: '8080' };
  assert.equal(upstreamSummaryText({ ...base, dnsServer: '9.9.9.9' }, { ...base, dnsServer: '9.9.9.9' }), 'HTTP · p.example.com:8080 · DNS 9.9.9.9');
  assert.equal(upstreamSummaryText({ ...base, dnsViaProxy: true }, { ...base, dnsViaProxy: true }), 'HTTP · p.example.com:8080 · DNS via proxy');
  assert.equal(upstreamSummaryText({ ...base, dnsViaProxy: true, dnsServer: '9.9.9.9' }, { ...base, dnsViaProxy: true, dnsServer: '9.9.9.9' }), 'HTTP · p.example.com:8080 · DNS 9.9.9.9 over proxy TCP');
  assert.equal(upstreamSummaryText({ scheme: 'direct', dnsServer: '9.9.9.9' }, { scheme: 'direct', dnsServer: '9.9.9.9' }), 'Direct connection · no upstream proxy · DNS 9.9.9.9');
  assert.equal(upstreamSummaryText({ scheme: 'direct', dnsViaProxy: true }, { scheme: 'direct' }), 'Direct connection · no upstream proxy');
  // Draft DNS edits are unsaved changes.
  assert.match(upstreamSummaryText(base, { ...base, dnsServer: '9.9.9.9' }), /^Unsaved changes/);
});

test('DNS summary/help tolerate missing input and cover via+custom and Direct', async () => {
  const { upstreamSummaryText, dnsHelpText } = await import('../js/settings-model.js');
  assert.equal(upstreamSummaryText(undefined, undefined), 'Direct connection · no upstream proxy');
  assert.match(dnsHelpText({ scheme: 'https', via: true, server: '9.9.9.9' }), /CONNECT/);
  assert.doesNotMatch(dnsHelpText({ scheme: 'socks5h', via: true, server: '9.9.9.9' }), /CONNECT/);
  assert.match(dnsHelpText({ scheme: 'direct', via: false, server: '9.9.9.9' }), /no fallback/i);
});
