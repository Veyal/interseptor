import test from 'node:test';
import assert from 'node:assert/strict';
import { createCaWatcher, CA_POLL_MS, CA_ERROR_MS, CA_READINESS_EVERY } from '../js/setup-ca-watch.js';

const settle = () => new Promise(r => setImmediate(r));
const quiet = () => ({ flows: { flows: [] }, diagnosis: { verdict: 'no_traffic', httpsOkCount: 0, recentFailures: [] }, readiness: null });
const decrypted = (id) => ({ id, scheme: 'https', host: 'example.com', method: 'GET', path: '/', status: 200, flags: 0 });

// A watcher wired to fake timers, a fake visibility source and a scripted API.
function harness(respond = quiet) {
  const h = {
    timers: new Map(), seq: 0, listeners: new Set(), calls: [], renders: [], proven: [],
    visible: true, active: true, respond,
  };
  h.watcher = createCaWatcher({
    fetchFacts: (o) => { h.calls.push(o); const n = h.calls.length; return Promise.resolve().then(() => h.respond(n, o)); },
    render: (v) => h.renders.push(v),
    isActive: () => h.active,
    isVisible: () => h.visible,
    onVisible: (cb) => { h.listeners.add(cb); return () => h.listeners.delete(cb); },
    setTimer: (fn, ms) => { const id = ++h.seq; h.timers.set(id, { fn, ms }); return id; },
    clearTimer: (id) => { h.timers.delete(id); },
    onProven: (flow) => h.proven.push(flow),
  });
  h.fire = async () => { const [id, t] = [...h.timers][0]; h.timers.delete(id); t.fn(); await settle(); };
  h.show = async (visible) => { h.visible = visible; for (const cb of [...h.listeners]) cb(); await settle(); };
  h.idle = () => h.timers.size === 0 && h.listeners.size === 0;
  h.last = () => h.renders[h.renders.length - 1];
  return h;
}

test('the interval is between 1.5 and 2 seconds', () => {
  assert.ok(CA_POLL_MS >= 1500 && CA_POLL_MS <= 2000, String(CA_POLL_MS));
  assert.ok(CA_ERROR_MS > CA_POLL_MS, 'a failing API is asked less often');
});

test('start polls at once, renders, and schedules exactly one next poll', async () => {
  const h = harness();
  h.watcher.start();
  assert.equal(h.renders[0].state, 'checking', 'something is shown before the first answer');
  await settle();
  assert.equal(h.calls.length, 1);
  assert.equal(h.last().state, 'waiting');
  assert.equal(h.timers.size, 1);
  assert.equal([...h.timers.values()][0].ms, CA_POLL_MS);
  assert.equal(h.listeners.size, 1);
  await h.fire();
  assert.equal(h.calls.length, 2);
  assert.equal(h.timers.size, 1, 'never more than one pending timer');
});

test('stop leaves no timer and no listener', async () => {
  const h = harness();
  h.watcher.start();
  await settle();
  h.watcher.stop();
  assert.ok(h.idle(), 'timer and visibility listener are released');
  await settle();
  assert.equal(h.calls.length, 1, 'no further request after stop');
  h.watcher.stop();
  assert.ok(h.idle(), 'stopping twice is harmless');
});

test('an answer that arrives after stop is dropped: no render, no new timer', async () => {
  let release;
  const h = harness(() => new Promise(r => { release = () => r(quiet()); }));
  h.watcher.start();
  await settle();
  const painted = h.renders.length;
  h.watcher.stop();
  release();
  await settle();
  assert.equal(h.renders.length, painted);
  assert.ok(h.idle());
});

test('a hidden tab sends nothing and holds no timer; showing it resumes at once', async () => {
  const h = harness();
  h.watcher.start();
  await settle();
  await h.show(false);
  await h.fire();
  assert.equal(h.calls.length, 1, 'the due poll is skipped while hidden');
  assert.equal(h.timers.size, 0, 'and nothing is rescheduled, so a hidden tab stays silent');
  await h.show(true);
  assert.equal(h.calls.length, 2);
  assert.equal(h.timers.size, 1);
});

test('becoming visible does not double up a poll that is already scheduled or running', async () => {
  const h = harness();
  h.watcher.start();
  await h.show(true);
  await h.show(true);
  assert.equal(h.calls.length, 1);
  assert.equal(h.timers.size, 1);
});

test('the watcher stops itself when its step is no longer on screen', async () => {
  const h = harness();
  h.watcher.start();
  await settle();
  h.active = false;
  await h.fire();
  assert.equal(h.calls.length, 1);
  assert.ok(h.idle());
});

test('success ends the polling and is reported once', async () => {
  const h = harness((n) => n === 1 ? quiet() : { ...quiet(), flows: { flows: [decrypted(4)] } });
  h.watcher.start();
  await settle();
  assert.equal(h.last().state, 'waiting');
  await h.fire();
  assert.equal(h.last().state, 'success');
  assert.equal(h.last().host, 'example.com');
  assert.deepEqual(h.proven.map(f => f.id), [4]);
  assert.ok(h.idle(), 'a proven step asks nothing more');
  assert.equal(h.watcher.current().state, 'success');
});

test('traffic that was there on the first poll is the baseline, not proof', async () => {
  const before = { flows: { flows: [decrypted(9)] }, diagnosis: { verdict: 'ok', httpsOkCount: 1, recentFailures: [] }, readiness: null };
  const h = harness(() => before);
  h.watcher.start();
  await settle();
  assert.equal(h.last().state, 'already');
  await h.fire();
  assert.equal(h.last().state, 'already');
  assert.equal(h.proven.length, 0);
  assert.equal(h.timers.size, 1, 'it keeps watching for a new flow');
});

test('an unchanged answer is not rendered again, so it is not announced again', async () => {
  const h = harness();
  h.watcher.start();
  await settle();
  const painted = h.renders.length;
  await h.fire();
  await h.fire();
  assert.equal(h.renders.length, painted);
});

test('an API error is shown, retried more slowly, and recovers', async () => {
  const h = harness((n) => { if (n === 2) throw new Error('HTTP 500'); return quiet(); });
  h.watcher.start();
  await settle();
  await h.fire();
  assert.equal(h.last().state, 'error');
  assert.equal(h.last().canContinue, true);
  assert.equal([...h.timers.values()][0].ms, CA_ERROR_MS);
  await h.fire();
  assert.equal(h.last().state, 'waiting');
  assert.equal([...h.timers.values()][0].ms, CA_POLL_MS);
});

test('readiness is asked for on the first poll and then only every few polls', async () => {
  const h = harness();
  h.watcher.start();
  await settle();
  for (let i = 0; i < CA_READINESS_EVERY; i++) await h.fire();
  const asked = h.calls.map(c => !!c.withReadiness);
  assert.equal(asked[0], true);
  assert.equal(asked.slice(1, CA_READINESS_EVERY).some(Boolean), false);
  assert.equal(asked[CA_READINESS_EVERY], true);
  h.watcher.stop();
  assert.ok(h.idle());
});

test('start is idempotent and a stopped watcher can be asked for its last view', async () => {
  const h = harness();
  h.watcher.start();
  h.watcher.start();
  await settle();
  assert.equal(h.calls.length, 1);
  assert.equal(h.listeners.size, 1);
  h.watcher.stop();
  assert.equal(h.watcher.current().state, 'waiting');
});
