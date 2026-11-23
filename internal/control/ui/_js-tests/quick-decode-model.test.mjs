import test from 'node:test';
import assert from 'node:assert/strict';
import {
  QUICK_DECODE_PREF,
  readQuickDecodePref,
  writeQuickDecodePref,
  analyzeSelection,
  quickEncode,
} from '../js/quick-decode-model.js';

const b64url = (obj) =>
  Buffer.from(JSON.stringify(obj), 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

const memory = () => {
  const m = new Map();
  return {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => m.set(k, v),
    m,
  };
};

test('quick-decode preference defaults to true and turns off only on "off"', () => {
  assert.equal(QUICK_DECODE_PREF, 'interseptor.quickDecode');
  const mem = memory();
  assert.equal(readQuickDecodePref(mem), true);

  mem.setItem(QUICK_DECODE_PREF, 'unexpected');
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

test('analyzeSelection enforces trimmed length bounds 2..8192 and suppresses non-decoded text', () => {
  assert.equal(analyzeSelection(null), null);
  assert.equal(analyzeSelection(12345), null);
  assert.equal(analyzeSelection(''), null);
  assert.equal(analyzeSelection('   a   '), null);
  assert.equal(analyzeSelection('plain English sentence with spaces'), null);
  assert.equal(analyzeSelection('findings'), null);
  assert.equal(analyzeSelection('password'), null);
  assert.equal(analyzeSelection('authorization'), null);
  assert.equal(analyzeSelection('answer'), null);
  assert.equal(analyzeSelection('also'), null);
  assert.equal(analyzeSelection('content-type'), null);
  assert.equal(analyzeSelection('user_id'), null);
  assert.equal(analyzeSelection('1 + 2'), null);
  assert.equal(analyzeSelection('C++'), null);
  assert.equal(analyzeSelection('100%'), null);

  const huge = 'aGVsbG8=' + 'A'.repeat(8192);
  assert.ok(huge.length > 8192);
  assert.equal(analyzeSelection(huge), null);

  const maxValid = Buffer.from('x'.repeat(6144), 'utf8').toString('base64');
  assert.equal(maxValid.length, 8192);
  const res = analyzeSelection(maxValid);
  assert.equal(res?.kind, 'base64');
  assert.equal(res?.decoded.length, 6144);
});

test('analyzeSelection decodes valid JWTs with alg, alg=none warning, and relative exp/iat/nbf timestamps', () => {
  const nowSec = 1763883342; // 2025-11-23T07:35:42Z
  const nowMs = nowSec * 1000;

  // Future expiry (+2h 10m = 7800s), issued 14m ago (-840s), valid since 10m ago (-600s)
  const validJwt = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({
    sub: 'user-42',
    role: 'analyst',
    iat: nowSec - 840,
    nbf: nowSec - 600,
    exp: nowSec + 7800,
  })}.sig_part`;

  const res = analyzeSelection(`  ${validJwt}  `, { nowMs, editable: true });
  assert.ok(res);
  assert.equal(res.kind, 'jwt');
  assert.equal(res.label, 'JWT');
  assert.equal(res.alg, 'HS256');
  assert.equal(res.algNoneWarning, false);
  assert.equal(res.editable, true);
  assert.equal(res.header.typ, 'JWT');
  assert.equal(res.payload.sub, 'user-42');
  assert.match(res.headerPretty, /"alg": "HS256"/);
  assert.match(res.payloadPretty, /"role": "analyst"/);
  assert.equal(res.timestamps.exp.expired, false);
  assert.equal(res.timestamps.exp.relative, 'expires in 2h 10m');
  assert.equal(res.timestamps.exp.iso, new Date((nowSec + 7800) * 1000).toISOString());
  assert.match(res.timestamps.iat.relative, /14m ago/);
  assert.match(res.timestamps.nbf.relative, /10m ago/);

  // Expired JWT with alg: none
  const expiredNoneJwt = `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url({
    sub: 'admin',
    exp: nowSec - 840,
  })}.`;
  const noneRes = analyzeSelection(expiredNoneJwt, { nowMs });
  assert.ok(noneRes);
  assert.equal(noneRes.kind, 'jwt');
  assert.equal(noneRes.alg, 'none');
  assert.equal(noneRes.algNoneWarning, true);
  assert.equal(noneRes.timestamps.exp.expired, true);
  assert.equal(noneRes.timestamps.exp.relative, 'expired 14m ago');

  // Case-insensitive alg: None
  const mixedNoneJwt = `${b64url({ alg: 'None' })}.${b64url({ sub: '1' })}.`;
  assert.equal(analyzeSelection(mixedNoneJwt, { nowMs })?.algNoneWarning, true);

  // Invalid JWTs (non-object JSON, corrupt base64, wrong segment count)
  assert.equal(analyzeSelection(`${b64url(['arr'])}.${b64url({ a: 1 })}.sig`), null);
  assert.equal(analyzeSelection(`${b64url({ alg: 'HS256' })}.${b64url('str')}.sig`), null);
  assert.equal(analyzeSelection('not.valid.jwt!'), null);
  assert.equal(analyzeSelection(`${b64url({ alg: 'HS256' })}.${b64url({ a: 1 })}`), null);
});

test('analyzeSelection decodes URL-encoded strings and query-like pluses without false positives', () => {
  const pct = analyzeSelection('hello%20world%21%26next%3D%2Fhome');
  assert.equal(pct?.kind, 'url');
  assert.equal(pct?.label, 'URL');
  assert.equal(pct?.decoded, 'hello world!&next=/home');

  const utf8 = analyzeSelection('caf%C3%A9%20r%C3%A9sum%C3%A9');
  assert.equal(utf8?.kind, 'url');
  assert.equal(utf8?.decoded, 'café résumé');

  const queryPlus = analyzeSelection('q=hello+world&role=super+admin');
  assert.equal(queryPlus?.kind, 'url');
  assert.equal(queryPlus?.decoded, 'q=hello world&role=super admin');

  const queryMixed = analyzeSelection('expr=1%2B2+equals+three');
  assert.equal(queryMixed?.kind, 'url');
  assert.equal(queryMixed?.decoded, 'expr=1+2 equals three');

  // Malformed percent encoding or non-query pluses must not trigger
  assert.equal(analyzeSelection('bad%ZZescape'), null);
  assert.equal(analyzeSelection('incomplete%E0%A4'), null);
  assert.equal(analyzeSelection('foo+bar'), null);
  assert.equal(analyzeSelection('1+2'), null);
  assert.equal(analyzeSelection('a + b = c'), null);
});

test('analyzeSelection decodes Base64 and Base64URL and pretty-prints JSON payloads', () => {
  const std = analyzeSelection('aGVsbG8gd29ybGQ=');
  assert.equal(std?.kind, 'base64');
  assert.equal(std?.subkind, 'text');
  assert.equal(std?.label, 'Base64');
  assert.equal(std?.decoded, 'hello world');

  const utf8 = analyzeSelection('aMOpbGxv');
  assert.equal(utf8?.kind, 'base64');
  assert.equal(utf8?.decoded, 'héllo');

  const shortUnpadded = analyzeSelection('YWJj');
  assert.equal(shortUnpadded?.kind, 'base64');
  assert.equal(shortUnpadded?.decoded, 'abc');

  const b64Json = analyzeSelection('eyJhIjoxLCJiIjpbMiwzXX0=');
  assert.equal(b64Json?.kind, 'base64');
  assert.equal(b64Json?.subkind, 'json');
  assert.equal(b64Json?.label, 'Base64 → JSON');
  assert.equal(b64Json?.decoded, '{\n  "a": 1,\n  "b": [\n    2,\n    3\n  ]\n}');

  const urlJson = analyzeSelection(b64url({ ok: true, nested: { id: 7 } }));
  assert.equal(urlJson?.kind, 'base64');
  assert.equal(urlJson?.subkind, 'json');
  assert.equal(urlJson?.label, 'Base64 → JSON');
  assert.match(urlJson?.decoded, /"nested": \{\n\s+"id": 7\n\s+\}/);

  const urlText = analyzeSelection('aHR0cHM6Ly9leGFtcGxlLmNvbS9hP2I9MSZjPTI');
  assert.equal(urlText?.kind, 'base64');
  // Encodings using only the shared alphabet are indistinguishable; label by
  // the observed alphabet, not by the encoder that happened to create them.
  assert.equal(urlText?.label, 'Base64');

  const urlAlphabet = analyzeSelection(b64url({ url: 'https://example.com/a?b=1&c=2#fragment/with/long/path' }));
  assert.equal(urlAlphabet?.kind, 'base64');
  assert.equal(urlAlphabet?.label, 'Base64URL → JSON');
  assert.equal(urlText?.decoded, 'https://example.com/a?b=1&c=2');

  // Binary / control bytes / invalid UTF-8 / invalid length / mixed alphabets rejected
  assert.equal(analyzeSelection('AAAA'), null);
  assert.equal(analyzeSelection('AP//'), null);
  assert.equal(analyzeSelection('YQ'), null);
  assert.equal(analyzeSelection('a+b_c='), null);
  assert.equal(analyzeSelection('aGVsbG9='), null); // non-zero unused bits
});

test('analyzeSelection decodes Hex strings and rejects invalid or binary hex', () => {
  const lower = analyzeSelection('68656c6c6f20776f726c64');
  assert.equal(lower?.kind, 'hex');
  assert.equal(lower?.label, 'Hex');
  assert.equal(lower?.decoded, 'hello world');

  const prefixed = analyzeSelection('0x61646d696e');
  assert.equal(prefixed?.kind, 'hex');
  assert.equal(prefixed?.decoded, 'admin');

  const upperPrefixed = analyzeSelection('0X48454C4C4F');
  assert.equal(upperPrefixed?.kind, 'hex');
  assert.equal(upperPrefixed?.decoded, 'HELLO');

  // Too short, odd length, binary control bytes, invalid UTF-8
  assert.equal(analyzeSelection('6865'), null);
  assert.equal(analyzeSelection('68656c6'), null);
  assert.equal(analyzeSelection('00010203'), null);
  assert.equal(analyzeSelection('deadbeef'), null);
  assert.equal(analyzeSelection('0xdeadbeef'), null);
});

test('analyzeSelection decodes HTML entities safely without DOM', () => {
  const named = analyzeSelection('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
  assert.equal(named?.kind, 'html');
  assert.equal(named?.label, 'HTML');
  assert.equal(named?.decoded, '<script>alert("xss")</script>');

  const numeric = analyzeSelection('&#60;img src=&#x27;x&#x27;&#62;&amp;ok=1');
  assert.equal(numeric?.kind, 'html');
  assert.equal(numeric?.decoded, "<img src='x'>&ok=1");

  assert.equal(analyzeSelection('&unknownentity;'), null);
  assert.equal(analyzeSelection('no entities here'), null);
});

test('analyzeSelection decodes 10-digit and 13-digit Unix timestamps between 2000 and 2100', () => {
  const nowMs = 1700000840 * 1000; // 14m after 1700000000
  const sec = analyzeSelection('1700000000', { nowMs });
  assert.equal(sec?.kind, 'timestamp');
  assert.equal(sec?.label, 'Timestamp');
  assert.equal(sec?.unit, 'seconds');
  assert.equal(sec?.iso, '2023-11-14T22:13:20.000Z');
  assert.equal(sec?.relative, '14m ago');
  assert.match(sec?.decoded, /2023-11-14T22:13:20\.000Z/);
  assert.match(sec?.decoded, /14m ago/);

  const ms = analyzeSelection('1700007800123', { nowMs: 1700000000123 });
  assert.equal(ms?.kind, 'timestamp');
  assert.equal(ms?.unit, 'milliseconds');
  assert.equal(ms?.iso, '2023-11-15T00:23:20.123Z');
  assert.equal(ms?.relative, 'in 2h 10m');

  // Out of year 2000..2100 bounds or wrong digit counts
  assert.equal(analyzeSelection('0900000000', { nowMs }), null);
  assert.equal(analyzeSelection('5000000000', { nowMs }), null);
  assert.equal(analyzeSelection('9999999999999', { nowMs }), null);
  assert.equal(analyzeSelection('123456789', { nowMs }), null);
  assert.equal(analyzeSelection('12345678901', { nowMs }), null);
});

test('quickEncode supports urlencode and base64encode on UTF-8 plaintext', () => {
  assert.equal(quickEncode('hello world&a=1', 'urlencode'), 'hello%20world%26a%3D1');
  assert.equal(quickEncode('café', 'urlencode'), 'caf%C3%A9');
  assert.equal(quickEncode('hello world', 'base64encode'), 'aGVsbG8gd29ybGQ=');
  assert.equal(quickEncode('héllo', 'base64encode'), 'aMOpbGxv');
  assert.equal(quickEncode('', 'urlencode'), null);
  assert.equal(quickEncode('abc', 'hexencode'), null);
  assert.equal(quickEncode(null, 'base64encode'), null);
  assert.equal(quickEncode('a'.repeat(8193), 'urlencode'), null);
});
