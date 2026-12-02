// setup-ca-watch.js — lifecycle-safe polling watcher for the setup wizard's
// live CA verification step. Timers and visibility listeners are injected so
// every transition runs deterministically under node --test.

import { caBaseline, caCheckView } from './setup-ca-model.js';

export const CA_POLL_MS = 1800;
export const CA_ERROR_MS = 4000;
export const CA_READINESS_EVERY = 5;

export function createCaWatcher({
  fetchFacts,
  render,
  isActive = () => true,
  isVisible = () => true,
  onVisible = () => () => {},
  setTimer = (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimer = (id) => globalThis.clearTimeout(id),
  onProven,
} = {}) {
  let running = false;
  let epoch = 0;
  let timerId = null;
  let unsubVisible = null;
  let inflight = false;
  let pollCount = 0;
  let baseline = null;
  let proven = null;
  let lastView = caCheckView({});
  let lastKey = null;

  function emit(view) {
    lastView = view;
    if (view.key !== lastKey) {
      lastKey = view.key;
      render(view);
    }
  }

  function clearPending() {
    if (timerId !== null) {
      clearTimer(timerId);
      timerId = null;
    }
  }

  function stop() {
    epoch++;
    clearPending();
    if (unsubVisible) {
      const unsub = unsubVisible;
      unsubVisible = null;
      unsub();
    }
    running = false;
  }

  function scheduleNext(ms) {
    clearPending();
    if (!running || proven || !isActive() || !isVisible()) return;
    timerId = setTimer(() => {
      timerId = null;
      poll();
    }, ms);
  }

  async function poll() {
    if (!running || inflight || proven) return;
    if (!isActive()) {
      stop();
      return;
    }
    if (!isVisible()) {
      clearPending();
      return;
    }
    const myEpoch = epoch;
    const withReadiness = (pollCount % CA_READINESS_EVERY) === 0;
    pollCount++;
    inflight = true;
    try {
      const facts = await fetchFacts({ withReadiness });
      inflight = false;
      if (!running || myEpoch !== epoch) return;
      if (!isActive()) {
        stop();
        return;
      }
      if (!baseline) baseline = caBaseline(facts);
      const view = caCheckView({
        baseline,
        flows: facts && facts.flows,
        diagnosis: facts && facts.diagnosis,
        readiness: facts && facts.readiness,
        proven,
      });
      if (view.state === 'success' && !proven) {
        proven = view.flow || { id: 0 };
        emit(view);
        if (onProven && view.flow) onProven(view.flow);
        stop();
        return;
      }
      emit(view);
      scheduleNext(CA_POLL_MS);
    } catch (err) {
      inflight = false;
      if (!running || myEpoch !== epoch) return;
      if (!isActive()) {
        stop();
        return;
      }
      emit(caCheckView({ baseline, error: err, proven }));
      scheduleNext(CA_ERROR_MS);
    }
  }

  function start() {
    if (running) return;
    running = true;
    epoch++;
    pollCount = 0;
    baseline = null;
    proven = null;
    lastKey = null;
    emit(caCheckView({}));
    unsubVisible = onVisible(() => {
      if (!running || proven || !isVisible()) return;
      if (!inflight && timerId === null) poll();
    });
    poll();
  }

  return {
    start,
    stop,
    current: () => lastView,
  };
}
