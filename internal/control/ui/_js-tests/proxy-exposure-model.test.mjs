import test from 'node:test';
import assert from 'node:assert/strict';
import { proxyExposureModel, proxyExposureWarningText } from '../js/proxy-exposure-model.js';

const report = (...checks) => ({ ready: true, checks, blockers: [] });
const exposure = (ok, extra = {}) => ({
  id: 'proxy_exposure',
  ok,
  detail: ok ? 'proxy listens on 127.0.0.1:8080' : 'proxy listens on 0.0.0.0:8080 without authentication: anyone who can reach it can send requests through this machine, including to services on its localhost',
  fix: ok ? undefined : 'turn on proxy authentication in Settings → Proxy authentication, or bind the listener to 127.0.0.1',
  ...extra,
});

test('a failed proxy_exposure check is the open state', () => {
  const m = proxyExposureModel(report({ id: 'proxy', ok: true }, exposure(false, { addrs: ['0.0.0.0:8080'] })));
  assert.equal(m.open, true);
  assert.equal(m.text, 'open to the network');
  assert.match(m.detail, /without authentication/);
  assert.match(m.fix, /proxy authentication/);
  assert.deepEqual(m.addrs, ['0.0.0.0:8080']);
});

test('an ok proxy_exposure check is closed and carries no warning text', () => {
  const m = proxyExposureModel(report(exposure(true)));
  assert.equal(m.open, false);
  assert.equal(m.text, '');
  assert.deepEqual(m.addrs, []);
  assert.equal(m.detail, 'proxy listens on 127.0.0.1:8080');
});

test('a report without the check never warns', () => {
  for (const r of [null, undefined, {}, { checks: [] }, { checks: [{ id: 'proxy', ok: true }] }, { checks: [{ ok: false }] }]) {
    const m = proxyExposureModel(r);
    assert.equal(m.open, false);
    assert.equal(m.text, '');
    assert.deepEqual(m.addrs, []);
  }
});

test('the model keeps only usable listener strings', () => {
  const m = proxyExposureModel(report(exposure(false, { addrs: ['0.0.0.0:8080', '', null, 42, '   ', '192.168.1.10:8080'] })));
  assert.deepEqual(m.addrs, ['0.0.0.0:8080', '192.168.1.10:8080']);
});

test('the warning sentence names the reachable listener', () => {
  assert.equal(
    proxyExposureWarningText(['0.0.0.0:8080']),
    'This listener is reachable from the network without authentication. Anyone who can reach 0.0.0.0:8080 can send requests through this machine.',
  );
});

test('the warning sentence lists several listeners', () => {
  assert.equal(
    proxyExposureWarningText(['0.0.0.0:8080', ':9090']),
    'This listener is reachable from the network without authentication. Anyone who can reach 0.0.0.0:8080, :9090 can send requests through this machine.',
  );
});

test('the warning sentence still reads without an address', () => {
  for (const addrs of [undefined, null, [], ['', null]]) {
    assert.equal(
      proxyExposureWarningText(addrs),
      'This listener is reachable from the network without authentication. Anyone who can reach this listener can send requests through this machine.',
    );
  }
});
