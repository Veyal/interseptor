// Node tests for js/repeater-wire-model.js — the notice that tells a tester what
// a normal Repeater send changes about the request they typed. Every expectation
// here mirrors an assertion proved against a raw-socket origin in
// internal/sender/raw_headers_verbatim_test.go.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  canonicalHeaderName,
  parseTypedHeaderLines,
  looksChunkFramed,
  bodyByteLength,
  repeaterWireDifferences,
} from '../js/repeater-wire-model.js';

const ids = (result) => result.items.map((item) => item.id);
const byId = (result, id) => result.items.find((item) => item.id === id);

// The mixed-case, deliberately ordered block used in the Go wire test.
const TYPED = 'x-request-Id: abc\nZeta: last\nAlpha: first\nx-dup: one\nx-dup: two';

test('canonicalHeaderName matches Go CanonicalHeaderKey', () => {
  assert.equal(canonicalHeaderName('x-mixed-Case'), 'X-Mixed-Case');
  assert.equal(canonicalHeaderName('x_request'), 'X_request'); // underscore is a token byte, not a dash
  assert.equal(canonicalHeaderName('a-b-c'), 'A-B-C');
  assert.equal(canonicalHeaderName('X-Already'), 'X-Already');
  // Go leaves a name with a non-token byte exactly as it is.
  assert.equal(canonicalHeaderName('x req'), 'x req');
  assert.equal(canonicalHeaderName('x:req'), 'x:req');
});

test('parseTypedHeaderLines keeps order, case and duplicates', () => {
  const parsed = parseTypedHeaderLines('a: 1\r\nB: 2\n\n  \nc: 3');
  assert.deepEqual(parsed, [
    { line: 1, name: 'a', value: '1' },
    { line: 2, name: 'B', value: '2' },
    { line: 5, name: 'c', value: '3' },
  ]);
  const bad = parseTypedHeaderLines('only-one-line\nA: 1');
  assert.equal(bad[0].malformed, true);
  assert.equal(bad[0].line, 1);
});

test('bodyByteLength counts UTF-8 bytes, as Content-Length must', () => {
  assert.equal(bodyByteLength(''), 0);
  assert.equal(bodyByteLength('hi'), 2);
  assert.equal(bodyByteLength('é'), 2);
});

test('a typed request with nothing to change reports nothing', () => {
  const result = repeaterWireDifferences({
    method: 'POST',
    headers: 'Alpha: a\nContent-Length: 7\nUser-Agent: probe/1\nZeta: z',
    body: '{"a":1}',
  });
  assert.deepEqual(result.items, []);
  assert.equal(result.canSendAsTyped, true);
});

test('mixed case and typed order are the two main rewrites', () => {
  const result = repeaterWireDifferences({ method: 'POST', headers: TYPED, body: '{"a":1}' });
  assert.deepEqual(ids(result), ['header-case', 'header-case', 'header-case', 'header-order', 'user-agent', 'content-length']);
  assert.match(byId(result, 'header-case').text, /x-request-Id → X-Request-Id/);
  assert.match(byId(result, 'header-order').text, /sorted, not as typed: Alpha, X-Dup ×2, X-Request-Id, Zeta\./);
  assert.equal(result.canSendAsTyped, true);
});

test('a missing User-Agent names the value Go adds', () => {
  const result = repeaterWireDifferences({ method: 'GET', headers: 'A: 1', body: '' });
  assert.match(byId(result, 'user-agent').text, /User-Agent: Go-http-client\/1\.1/);
});

test('a typed User-Agent of any case suppresses the rewrite', () => {
  const result = repeaterWireDifferences({ method: 'GET', headers: 'user-agent: mine/1', body: '' });
  assert.equal(byId(result, 'user-agent'), undefined);
});

test('Content-Length mismatches are reported with the real length', () => {
  const short = repeaterWireDifferences({ method: 'POST', headers: 'Content-Length: 3', body: '{"a":1}' });
  const item = byId(short, 'content-length');
  assert.match(item.text, /Content-Length: 3 does not match the 7-byte body: Go sends 7\./);

  const missing = repeaterWireDifferences({ method: 'POST', headers: 'A: 1', body: '{"a":1}' });
  assert.match(byId(missing, 'content-length').text, /No Content-Length typed: Go adds 7\./);

  const exact = repeaterWireDifferences({ method: 'POST', headers: 'Content-Length: 7', body: '{"a":1}' });
  assert.equal(byId(exact, 'content-length'), undefined);
});

test('an empty body: GET drops a typed Content-Length, POST sends 0', () => {
  const get = repeaterWireDifferences({ method: 'GET', headers: 'Content-Length: 5', body: '' });
  assert.match(byId(get, 'content-length').text, /dropped: a 0-byte body carries no Content-Length/);

  const post = repeaterWireDifferences({ method: 'POST', headers: 'Content-Length: 5', body: '' });
  assert.match(byId(post, 'content-length').text, /dropped: a 0-byte body carries Content-Length: 0/);

  const postNoLength = repeaterWireDifferences({ method: 'POST', headers: 'A: 1', body: '' });
  assert.match(byId(postNoLength, 'content-length').text, /POST with an empty body: Go adds Content-Length: 0\./);

  const getNoLength = repeaterWireDifferences({ method: 'GET', headers: 'A: 1', body: '' });
  assert.equal(byId(getNoLength, 'content-length'), undefined);
});

test('an unknown body length (codec re-encodes on send) skips the length claim', () => {
  const result = repeaterWireDifferences({ method: 'POST', headers: 'Content-Length: 3', body: null });
  assert.equal(byId(result, 'content-length'), undefined);
});

test('Transfer-Encoding is dropped for a plain body', () => {
  const result = repeaterWireDifferences({ method: 'POST', headers: 'Transfer-Encoding: chunked', body: 'hello' });
  assert.match(byId(result, 'transfer-encoding').text, /dropped: a normal send frames the body by Content-Length/);
});

test('a body that already carries chunked framing keeps its Transfer-Encoding', () => {
  const chunked = '5\r\nhello\r\n0\r\n\r\n';
  assert.equal(looksChunkFramed(chunked), true);
  assert.equal(looksChunkFramed('hello'), false);
  assert.equal(looksChunkFramed('5\r\nhello\r\n'), false);
  const result = repeaterWireDifferences({ method: 'POST', headers: 'Transfer-Encoding: chunked', body: chunked });
  assert.equal(byId(result, 'transfer-encoding'), undefined);
  assert.equal(byId(result, 'content-length'), undefined);
});

test('duplicate spellings merge into one header', () => {
  const result = repeaterWireDifferences({ method: 'GET', headers: 'x-dup: one\nX-Dup: two', body: '' });
  assert.match(byId(result, 'duplicate-merge').text, /x-dup, X-Dup merge into one header \(X-Dup\); their value order is not kept\./);
});

test('a repeated name with the same spelling is not a merge', () => {
  const result = repeaterWireDifferences({ method: 'GET', headers: 'Accept: a\nAccept: b', body: '' });
  assert.equal(byId(result, 'duplicate-merge'), undefined);
});

test('a NUL byte and an invalid header name are refused by the normal send only', () => {
  const nul = repeaterWireDifferences({ method: 'GET', headers: 'X-Probe: a\u0000b', body: '' });
  const nulItem = byId(nul, 'nul');
  assert.equal(nulItem.verdict, 'refused');
  assert.match(nulItem.text, /a normal send is refused, headers-as-typed sends it/);
  assert.equal(nul.canSendAsTyped, true);

  const name = repeaterWireDifferences({ method: 'GET', headers: 'X Y: 1', body: '' });
  const nameItem = byId(name, 'header-name');
  assert.equal(nameItem.verdict, 'refused');
  assert.match(nameItem.text, /Header name "X Y" is not a valid field name/);
});

test('a line without a colon is dropped normally and refused as typed', () => {
  const result = repeaterWireDifferences({ method: 'GET', headers: 'A: 1\nnot-a-header', body: '' });
  const item = byId(result, 'malformed-line');
  assert.match(item.text, /Line 2 has no colon: a normal send drops it, headers-as-typed refuses the send\./);
  assert.equal(result.canSendAsTyped, true);
});

test('a method with a space is refused by both modes', () => {
  const result = repeaterWireDifferences({ method: 'GE T', headers: 'A: 1', body: '' });
  const item = byId(result, 'method');
  assert.equal(item.verdict, 'blocked');
  assert.match(item.text, /both modes refuse it/);
  assert.equal(result.canSendAsTyped, false);
});

test('an identity blocks headers-as-typed and rewrites the auth headers', () => {
  const result = repeaterWireDifferences({ method: 'GET', headers: 'Authorization: Bearer typed', body: '', identity: 'alice' });
  const item = byId(result, 'identity');
  assert.equal(item.verdict, 'no-verbatim');
  assert.match(item.text, /Identity @alice replaces the typed Authorization\/Cookie headers/);
  assert.equal(result.canSendAsTyped, false);
});

test('the header list form (API/MCP) is analysed the same way', () => {
  const result = repeaterWireDifferences({
    method: 'GET',
    headers: [{ name: 'b', value: '1' }, { name: 'A', value: '2' }],
    body: '',
  });
  assert.deepEqual(ids(result), ['header-case', 'header-order', 'user-agent']);
  assert.match(byId(result, 'header-order').text, /sorted, not as typed: A, B\./);
});

test('nothing typed at all is not a difference', () => {
  const result = repeaterWireDifferences({ method: 'GET', headers: '', body: '' });
  assert.deepEqual(result.items, []);
});
