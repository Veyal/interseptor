import test from 'node:test';
import assert from 'node:assert/strict';
import { toggleGetPost } from '../js/repeater-transform-model.js';

test('GET to POST moves query string to body, adds form Content-Type if absent, strips Content-Length', () => {
  const out = toggleGetPost({
    method: 'GET',
    url: 'https://example.com/search?q=hello%20world&page=2',
    headers: 'Host: example.com\ncontent-length: 0\nAccept: */*',
    body: '',
  });
  assert.equal(out.ok, true);
  assert.equal(out.method, 'POST');
  assert.equal(out.url, 'https://example.com/search');
  assert.equal(out.body, 'q=hello%20world&page=2');
  assert.equal(out.headers, 'Host: example.com\nAccept: */*\nContent-Type: application/x-www-form-urlencoded');
});

test('GET to POST preserves existing Content-Type and handles no query', () => {
  const out = toggleGetPost({
    method: 'get',
    url: 'https://example.com/submit',
    headers: 'Content-Type: application/x-www-form-urlencoded; charset=utf-8',
    body: '',
  });
  assert.equal(out.ok, true);
  assert.equal(out.method, 'POST');
  assert.equal(out.url, 'https://example.com/submit');
  assert.equal(out.body, '');
  assert.equal(out.headers, 'Content-Type: application/x-www-form-urlencoded; charset=utf-8');
});

test('POST form body to GET appends query cleanly and strips Content-Type and Content-Length', () => {
  const out = toggleGetPost({
    method: 'POST',
    url: 'https://example.com/items?view=list',
    headers: 'Host: example.com\nContent-Type: application/x-www-form-urlencoded; charset=UTF-8\nContent-Length: 14\nX-Custom: 1',
    body: 'page=2&sort=asc',
  });
  assert.equal(out.ok, true);
  assert.equal(out.method, 'GET');
  assert.equal(out.url, 'https://example.com/items?view=list&page=2&sort=asc');
  assert.equal(out.body, '');
  assert.equal(out.headers, 'Host: example.com\nX-Custom: 1');
});

test('POST without Content-Type but form-looking body converts to GET cleanly', () => {
  const out = toggleGetPost({
    method: 'POST',
    url: 'https://example.com/login',
    headers: 'Host: example.com',
    body: 'user=alice&next=%2Fhome',
  });
  assert.equal(out.ok, true);
  assert.equal(out.method, 'GET');
  assert.equal(out.url, 'https://example.com/login?user=alice&next=%2Fhome');
  assert.equal(out.body, '');
});

test('POST with empty body converts to GET without trailing question mark', () => {
  const out = toggleGetPost({
    method: 'POST',
    url: 'https://example.com/ping',
    headers: 'Content-Type: application/x-www-form-urlencoded\nContent-Length: 0',
    body: '',
  });
  assert.equal(out.ok, true);
  assert.equal(out.method, 'GET');
  assert.equal(out.url, 'https://example.com/ping');
  assert.equal(out.headers, '');
});

test('POST refuses JSON, multipart, binary, and non-form bodies without corruption', () => {
  for (const tc of [
    { method: 'POST', url: 'https://example.com/api', headers: 'Content-Type: application/json', body: '{"a":1}' },
    { method: 'POST', url: 'https://example.com/api', headers: '', body: '{"a":1}' },
    { method: 'POST', url: 'https://example.com/api', headers: 'Content-Type: application/vnd.api+json', body: '{"data":{}}' },
    { method: 'POST', url: 'https://example.com/up', headers: 'Content-Type: multipart/form-data; boundary=abc', body: '--abc\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n--abc--' },
    { method: 'POST', url: 'https://example.com/up', headers: '', body: '--abc\r\nContent-Disposition: form-data; name="a"\r\n\r\n1' },
    { method: 'POST', url: 'https://example.com/bin', headers: '', body: 'abc\x00def' },
    { method: 'POST', url: 'https://example.com/txt', headers: 'Content-Type: text/plain', body: 'hello world' },
    { method: 'PUT', url: 'https://example.com/x', headers: '', body: 'a=1' },
  ]) {
    const out = toggleGetPost(tc);
    assert.equal(out.ok, false, `expected failure for ${JSON.stringify(tc)}`);
    assert.ok(out.reason && out.reason.length > 0);
  }
});
