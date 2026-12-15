import test from 'node:test';
import assert from 'node:assert/strict';
import { KINDS, familyKinds, renderRequest, downloadName, attachRequest, toolbarState, hasTiming, decodeHeader, DEFAULT_OPTS, optionControls, chainPreview, waterfallPreview, diffPreview, comparePreview, COMPARE_LABEL_MAX, authzPreview } from '../js/evidence-render.js';

test('intruder kinds map to the attack render endpoint and keep tab order', () => {
  assert.deepEqual(familyKinds('intruder-race'), ['intruder-timeline', 'intruder-distribution', 'intruder-race', 'intruder-strip']);
  const r = renderRequest('intruder-timeline', { runId: 'r_1' });
  assert.equal(r.url, '/api/intruder/attacks/r_1/render.png?kind=timeline');
  assert.equal(renderRequest('intruder-strip', { runId: 'a b/c' }).url, '/api/intruder/attacks/a%20b%2Fc/render.png?kind=strip');
});

test('unknown kinds and missing run ids are rejected, not guessed', () => {
  assert.throws(() => renderRequest('nope', {}), /unknown render kind/);
  assert.throws(() => renderRequest('intruder-race', {}), /run id/);
  assert.throws(() => renderRequest('flow-diff', {}), /url/);
  assert.equal(renderRequest('flow-diff', { url: '/api/x.png' }).url, '/api/x.png');
});

test('download name follows interseptor-intruder-<runId>-<kind>.png and is sanitised', () => {
  assert.equal(downloadName('intruder-race', { runId: 'abc123' }), 'interseptor-intruder-abc123-race.png');
  assert.equal(downloadName('intruder-timeline', { runId: '../x y' }), 'interseptor-intruder-x-y-timeline.png');
  assert.equal(downloadName('authz-matrix', { id: 7 }), 'interseptor-authz-matrix-7.png');
});

test('attach request posts the kind and run to the finding evidence-render endpoint', () => {
  const r = attachRequest(12, 'intruder-race', { runId: 'r9' }, 'Race window');
  assert.equal(r.path, '/api/findings/12/evidence-render');
  assert.equal(r.method, 'POST');
  assert.deepEqual(r.body, { kind: 'intruder-race', runId: 'r9', caption: 'Race window', role: 'result' });
  assert.throws(() => attachRequest(0, 'intruder-race', { runId: 'r9' }, 'x'), /finding/);
});

test('toolbar is disabled with a reason until a finished run with an id exists', () => {
  const rows = [{ status: 200, startUs: 10, endUs: 900 }];
  assert.equal(toolbarState({ runId: '', running: false, total: 3, results: rows }).enabled, false);
  assert.match(toolbarState({ runId: '', running: false, total: 3, results: rows }).reason, /run ID/);
  assert.match(toolbarState({ runId: 'r1', running: true, total: 3, results: rows }).reason, /finish/);
  assert.match(toolbarState({ runId: 'r1', running: false, total: 0, results: [] }).reason, /No results/);
  const ok = toolbarState({ runId: 'r1', running: false, total: 3, results: rows });
  assert.equal(ok.enabled, true);
  assert.equal(ok.timingRecorded, true);
  assert.equal(ok.reason, '');
});

test('legacy runs without timing stay enabled but say timing was not recorded', () => {
  const legacy = toolbarState({ runId: 'r1', running: false, total: 2, results: [{ status: 200, timeMs: 12 }] });
  assert.equal(legacy.enabled, true);
  assert.equal(legacy.timingRecorded, false);
  assert.match(legacy.note, /timing not recorded/);
  assert.equal(hasTiming([{ startUs: 0, endUs: 0 }]), false);
  assert.equal(hasTiming([{ startUs: 0, endUs: 5 }]), true);
});

test('decodeHeader tolerates percent-encoding and bad input', () => {
  assert.equal(decodeHeader('a%20b'), 'a b');
  assert.equal(decodeHeader('100% sure'), '100% sure');
  assert.equal(decodeHeader(null), '');
});

test('every kind has a label and a family', () => {
  for (const [k, m] of Object.entries(KINDS)) { assert.ok(m.label, k); assert.ok(m.family, k); }
});

test('masking is on by default and unmasking is an explicit opt-in for the kinds that show values', () => {
  assert.equal(DEFAULT_OPTS.mask, true);
  assert.equal(DEFAULT_OPTS.includeBody, false);
  assert.equal(DEFAULT_OPTS.ignoreVolatile, true);
  assert.equal(DEFAULT_OPTS.side, 'both');
  assert.equal(renderRequest('intruder-strip', { runId: 'r1' }).url, '/api/intruder/attacks/r1/render.png?kind=strip');
  assert.equal(renderRequest('intruder-strip', { runId: 'r1' }, { mask: false }).url, '/api/intruder/attacks/r1/render.png?kind=strip&unmask=1');
  assert.equal(renderRequest('intruder-race', { runId: 'r1' }, { mask: false }).url.endsWith('&unmask=1'), true);
  // timeline and distribution never show payloads, so the option is not sent
  assert.equal(renderRequest('intruder-timeline', { runId: 'r1' }, { mask: false }).url, '/api/intruder/attacks/r1/render.png?kind=timeline');
  assert.deepEqual(optionControls('intruder-strip'), { mask: true, body: false, focus: false, compare: false });
  assert.deepEqual(optionControls('flow-diff'), { mask: false, body: true, focus: false, compare: false });
  assert.deepEqual(optionControls('finding-chain'), { mask: false, body: false, focus: false, compare: false });
  assert.deepEqual(optionControls('flow-focus'), { mask: false, body: false, focus: true, compare: false });
  assert.deepEqual(optionControls('flow-compare'), { mask: false, body: false, focus: false, compare: true });
});

test('flow diff body lines are opt-in on both the GET and the attach body', () => {
  const p = diffPreview(4, 9).params;
  assert.equal(renderRequest('flow-diff', p).url, '/api/render/flow-diff.png?a=4&b=9');
  assert.equal(renderRequest('flow-diff', p, { includeBody: true }).url, '/api/render/flow-diff.png?a=4&b=9&includeBody=1');
  assert.equal(attachRequest(3, 'flow-diff', p, 'c').body.includeBody, undefined);
  assert.equal(attachRequest(3, 'flow-diff', p, 'c', { includeBody: true }).body.includeBody, true);
  assert.equal(attachRequest(3, 'intruder-strip', { runId: 'r' }, 'c', { mask: false }).body.unmask, true);
  assert.equal(attachRequest(3, 'intruder-strip', { runId: 'r' }, 'c').body.unmask, undefined);
});

test('entry points for chain, waterfall and diff build the REST urls and attach bodies', () => {
  const c = chainPreview(12);
  assert.equal(c.kind, 'finding-chain');
  assert.equal(c.params.url, '/api/evidence-render?kind=finding_chain&findingId=12');
  assert.deepEqual(attachRequest(12, c.kind, c.params, 'x').body, { findingId: 12, kind: 'finding-chain', caption: 'x', role: 'result' });
  const w = waterfallPreview([5, '6', 5, 0, -1, 'x']);
  assert.equal(w.params.url, '/api/evidence-render?kind=flow_waterfall&flowIds=5,6');
  assert.deepEqual(w.params.attach.flowIds, [5, 6]);
  assert.equal(waterfallPreview(Array.from({ length: 80 }, (_, i) => i + 1)).params.attach.flowIds.length, 50);
  assert.throws(() => waterfallPreview([]), /at least one/);
  assert.throws(() => diffPreview(3, 3), /two different/);
  assert.throws(() => chainPreview(0), /finding id/);
  for (const k of [c.kind, w.kind, diffPreview(1, 2).kind]) assert.ok(KINDS[k], k + ' is a defined kind');
});

test('authz runs render through the captured run id', () => {
  const a = authzPreview('abc123def4567890');
  assert.equal(a.kind, 'authz-matrix');
  assert.equal(a.params.url, '/api/render/authz/abc123def4567890.png');
  assert.equal(attachRequest(5, a.kind, a.params, 'm').body.runId, 'abc123def4567890');
  assert.throws(() => authzPreview(''), /no id/);
});

test('flow compare renders the 2x2 grid for two different flows', () => {
  const p = comparePreview(4, 9).params;
  assert.deepEqual(p, { id: '4-9', a: 4, b: 9, url: '/api/render/flow-compare.png?a=4&b=9', attach: { flowIdA: 4, flowIdB: 9 } });
  assert.equal(KINDS['flow-compare'].label, 'Compare');
  assert.equal(KINDS['flow-compare'].family, 'flow-compare');
  assert.deepEqual(familyKinds('flow-compare'), ['flow-compare']);
  assert.equal(downloadName('flow-compare', p), 'interseptor-flow-compare-4-9.png');
  // Two different positive ids are required; anything else is refused, not guessed.
  assert.throws(() => comparePreview(3, 3), /two different/);
  assert.throws(() => comparePreview(0, 3), /two different/);
  assert.throws(() => comparePreview(3, -1), /two different/);
  assert.throws(() => comparePreview(3), /two different/);
  assert.throws(() => comparePreview('x', 3), /two different/);
  assert.throws(() => renderRequest('flow-compare', { a: 3, b: 3 }), /two different/);
  assert.throws(() => renderRequest('flow-compare', {}), /two different/);
});

test('flow compare URL encodes the labels and only sends the options that differ from the defaults', () => {
  const p = comparePreview(4, 9, { labelA: 'User A (owner)', labelB: 'B & <x>' }).params;
  assert.equal(p.labelA, 'User A (owner)');
  assert.equal(p.url, '/api/render/flow-compare.png?a=4&b=9&labelA=User%20A%20(owner)&labelB=B%20%26%20%3Cx%3E');
  // Ignoring volatile values and "both" sides are the server defaults: no query.
  assert.equal(renderRequest('flow-compare', p).url, p.url);
  assert.equal(renderRequest('flow-compare', p, { ignoreVolatile: true, side: 'both' }).url, p.url);
  assert.equal(renderRequest('flow-compare', p, { ignoreVolatile: false }).url, p.url + '&ignore=0');
  assert.equal(renderRequest('flow-compare', p, { side: 'req' }).url, p.url + '&side=req');
  assert.equal(renderRequest('flow-compare', p, { side: 'res' }).url, p.url + '&side=res');
  assert.equal(renderRequest('flow-compare', p, { side: 'bogus' }).url, p.url);
  assert.equal(renderRequest('flow-compare', p, { ignoreVolatile: false, side: 'res' }).url, p.url + '&ignore=0&side=res');
  // Labels are drawn on one line and capped at the server's 60 characters.
  const long = comparePreview(1, 2, { labelA: 'x'.repeat(90), labelB: 'a  b' }).params;
  assert.equal(long.labelA.length, COMPARE_LABEL_MAX);
  assert.equal(long.labelB, 'a b');
  assert.equal(comparePreview(1, 2, { labelA: '   ' }).params.labelA, undefined);
  // params carries the same pair the URL names, so a stale url cannot render another pair.
  assert.equal(renderRequest('flow-compare', { ...p, url: '/api/render/flow-compare.png?a=1&b=2' }).url, p.url);
});

test('flow compare attaches the pair, the labels, the volatile switch and the side', () => {
  const p = comparePreview(4, 9, { labelA: 'User A', labelB: 'User B' }).params;
  const r = attachRequest(3, 'flow-compare', p, 'IDOR: same response');
  assert.equal(r.path, '/api/findings/3/evidence-render');
  assert.equal(r.method, 'POST');
  assert.deepEqual(r.body, {
    flowIdA: 4, flowIdB: 9, kind: 'flow-compare', caption: 'IDOR: same response', role: 'result',
    labelA: 'User A', labelB: 'User B', ignoreVolatile: true, side: 'both',
  });
  const off = attachRequest(3, 'flow-compare', p, 'c', { ignoreVolatile: false, side: 'res' }).body;
  assert.equal(off.ignoreVolatile, false);
  assert.equal(off.side, 'res');
  // A fresh pair sends the defaults explicitly and omits labels the operator did not set.
  const bare = attachRequest(3, 'flow-compare', comparePreview(1, 2).params, '').body;
  assert.equal(bare.ignoreVolatile, true);
  assert.equal(bare.side, 'both');
  assert.equal(bare.labelA, undefined);
  assert.equal(bare.labelB, undefined);
  assert.throws(() => attachRequest(0, 'flow-compare', p, 'c'), /finding/);
});
