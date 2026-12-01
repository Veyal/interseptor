import test from 'node:test';
import assert from 'node:assert/strict';
import {
  defaultRepeaterOptions,
  normalizeRepeaterOptions,
  repeaterOptionBadges,
  repeaterSendOptionsPayload,
} from '../js/repeater-options-model.js';

test('defaultRepeaterOptions returns expected clean baseline', () => {
  assert.deepEqual(defaultRepeaterOptions(), {
    identity: '',
    http2: false,
    followRedirects: false,
    maxRedirects: 10,
    verifyTls: false,
    serverName: '',
    timeoutMs: 0,
    rawHeaders: false,
  });
});

test('normalizeRepeaterOptions clamps bounds, trims strings, and rejects invalid shapes', () => {
  assert.deepEqual(normalizeRepeaterOptions(null), defaultRepeaterOptions());
  assert.deepEqual(normalizeRepeaterOptions(['bad']), defaultRepeaterOptions());
  assert.deepEqual(normalizeRepeaterOptions({
    identity: '  admin  ',
    http2: true,
    followRedirects: 'yes',
    maxRedirects: 999,
    verifyTls: 1,
    serverName: '  api.internal.example  ',
    timeoutMs: -50,
  }), {
    identity: 'admin',
    http2: true,
    followRedirects: false,
    maxRedirects: 20,
    verifyTls: false,
    serverName: 'api.internal.example',
    timeoutMs: 0,
    rawHeaders: false,
  });
  assert.equal(normalizeRepeaterOptions({ maxRedirects: 0 }).maxRedirects, 1);
  assert.equal(normalizeRepeaterOptions({ maxRedirects: '7' }).maxRedirects, 7);
  assert.equal(normalizeRepeaterOptions({ timeoutMs: 999999 }).timeoutMs, 600000);
  assert.equal(normalizeRepeaterOptions({ timeoutMs: '1500.4' }).timeoutMs, 1500);
});

test('repeaterOptionBadges returns compact non-default pills', () => {
  assert.deepEqual(repeaterOptionBadges(defaultRepeaterOptions()), []);
  assert.deepEqual(repeaterOptionBadges({ maxRedirects: 4 }), []);
  const badges = repeaterOptionBadges({
    identity: 'admin',
    http2: true,
    followRedirects: true,
    maxRedirects: 5,
    verifyTls: true,
    serverName: 'sni.example',
    timeoutMs: 10000,
  });
  assert.deepEqual(badges.map((b) => b.label), ['@admin', 'H2', '30x·5', 'TLS', 'SNI', '10s']);
  assert.deepEqual(repeaterOptionBadges({ rawHeaders: true }).map((b) => b.label), ['typed']);
  assert.deepEqual(
    repeaterOptionBadges({ followRedirects: true, maxRedirects: 10, timeoutMs: 1500 }).map((b) => b.label),
    ['30x', '1500ms'],
  );
});

test('repeaterSendOptionsPayload preserves byte-identical defaults and merges only active overrides', () => {
  const base = { method: 'GET', url: 'https://example.com/', headers: '', body: '' };
  const bare = repeaterSendOptionsPayload(defaultRepeaterOptions(), base);
  assert.deepEqual(bare, base);
  assert.deepEqual(Object.keys(bare), Object.keys(base));

  const custom = repeaterSendOptionsPayload({
    identity: '  user  ',
    http2: true,
    followRedirects: true,
    maxRedirects: 3,
    verifyTls: true,
    serverName: 'override.example',
    timeoutMs: 12000,
  }, base);
  assert.deepEqual(custom, {
    ...base,
    identity: 'user',
    http2: true,
    followRedirects: true,
    maxRedirects: 3,
    verifyTls: true,
    serverName: 'override.example',
    timeoutMs: 12000,
  });

  // Headers as typed is an explicit opt-in per tab: it is absent from a bare send
  // and travels as rawHeaders=true when the switch is on.
  assert.equal(repeaterSendOptionsPayload({ rawHeaders: 'yes' }, base).rawHeaders, undefined);
  assert.equal(repeaterSendOptionsPayload({ rawHeaders: true }, base).rawHeaders, true);

  // Follow redirects with default maxRedirects=10 does not need extra maxRedirects noise.
  const redirDefault = repeaterSendOptionsPayload({ followRedirects: true, maxRedirects: 10 }, base);
  assert.deepEqual(redirDefault, { ...base, followRedirects: true });
});
