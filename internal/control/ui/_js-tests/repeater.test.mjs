import test from 'node:test';
import assert from 'node:assert/strict';
import { diffModel, diffButtonModel } from '../js/repeater.js';

test('diffModel uses pinnedBaselineId when present in tab history and distinct from resId', () => {
  const tab = {
    resId: 30,
    pinnedBaselineId: 10,
    history: [{ id: 30 }, { id: 20 }, { id: 10 }],
  };
  assert.deepEqual(diffModel(tab), {
    ok: true,
    currentId: 30,
    previousId: 10,
    pinned: true,
  });
});

test('diffModel works even when pinnedBaselineId is newer than loaded resId (arbitrary two sends)', () => {
  const tab = {
    resId: 10,
    pinnedBaselineId: 30,
    history: [{ id: 30 }, { id: 20 }, { id: 10 }],
  };
  assert.deepEqual(diffModel(tab), {
    ok: true,
    currentId: 10,
    previousId: 30,
    pinned: true,
  });
});

test('diffModel falls back to previous send when pinnedBaselineId equals resId or is absent from history', () => {
  const sameAsCurrent = diffModel({
    resId: 20,
    pinnedBaselineId: 20,
    history: [{ id: 30 }, { id: 20 }, { id: 10 }],
  });
  assert.deepEqual(sameAsCurrent, {
    ok: true,
    currentId: 20,
    previousId: 10,
    pinned: false,
  });

  const stalePinned = diffModel({
    resId: 20,
    pinnedBaselineId: 999,
    history: [{ id: 20 }, { id: 10 }],
  });
  assert.deepEqual(stalePinned, {
    ok: true,
    currentId: 20,
    previousId: 10,
    pinned: false,
  });

  const onlyOne = diffModel({
    resId: 20,
    pinnedBaselineId: 20,
    history: [{ id: 20 }],
  });
  assert.equal(onlyOne.ok, false);
  assert.match(onlyOne.reason, /baseline|earlier|previous/i);
});

test('diffButtonModel formats web and desktop labels for pinned and unpinned states', () => {
  assert.deepEqual(diffButtonModel({ resId: 30, pinnedBaselineId: 10, history: [{ id: 30 }, { id: 10 }] }), {
    disabled: false,
    text: 'Diff vs #10',
    title: 'Compare this response with pinned baseline #10',
    pinned: true,
  });
  assert.deepEqual(diffButtonModel({ resId: 30, pinnedBaselineId: 0, history: [{ id: 30 }, { id: 20 }] }), {
    disabled: false,
    text: 'Diff vs previous',
    title: 'Compare this response with the previous send in this tab',
    pinned: false,
  });
  assert.deepEqual(diffButtonModel({ resId: 30, pinnedBaselineId: 0, history: [{ id: 30 }, { id: 20 }] }, { desktop: true }), {
    disabled: false,
    text: 'Diff',
    title: 'Compare this response with the previous send in this tab',
    pinned: false,
  });
  assert.deepEqual(diffButtonModel({ resId: 30, pinnedBaselineId: 99, history: [{ id: 30 }] }), {
    disabled: true,
    text: 'Compare responses',
    title: 'Pinned baseline is unavailable and there is no earlier send to compare with',
    pinned: false,
  });
});
