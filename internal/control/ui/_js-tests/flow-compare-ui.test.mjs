import test from 'node:test';
import assert from 'node:assert/strict';
import { COMPARE_LABEL_MAX, createCompareControls, mountCompareOptions } from '../js/flow-compare.js';

// The DOM half of flow-compare.js under a minimal element stub: no browser, but
// enough of one to prove the ids, the labels and the wiring the shared
// evidence-render modal relies on.
class FakeEl {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.attrs = {};
    this.listeners = {};
    this.className = '';
    this.hidden = false;
    this.value = '';
    this.checked = false;
  }
  set id(v) { this.attrs.id = String(v); }
  get id() { return this.attrs.id || ''; }
  setAttribute(name, value) { this.attrs[name] = String(value); }
  getAttribute(name) { return this.attrs[name] == null ? null : this.attrs[name]; }
  append(...nodes) { this.children.push(...nodes); }
  addEventListener(type, fn) { (this.listeners[type] || (this.listeners[type] = [])).push(fn); }
  fire(type) { for (const fn of this.listeners[type] || []) fn({ type, target: this }); }
  text() {
    return this.children.map((c) => (typeof c === 'string' ? c : c.children.map((x) => (typeof x === 'string' ? x : x.textContent || '')).join(''))).join('');
  }
}

const fakeDoc = () => ({ createElement: (tag) => new FakeEl(tag) });

test('the compare option row names both flows and offers both/requests/responses', () => {
  const refs = createCompareControls(fakeDoc());
  assert.equal(refs.el.id, 'evRenderCompare');
  assert.equal(refs.el.className, 'evr-compare');
  assert.equal(refs.el.hidden, true);
  assert.equal(refs.el.children.length, 4);
  assert.equal(refs.el.children[0].className, 'evr-option');
  assert.equal(refs.ignore.id, 'evRenderIgnore');
  assert.equal(refs.ignore.type, 'checkbox');
  assert.match(refs.el.children[0].text(), /Ignore volatile values/);
  assert.equal(refs.side.id, 'evRenderSide');
  assert.deepEqual(refs.side.children.map((o) => o.value), ['both', 'req', 'res']);
  assert.equal(refs.side.getAttribute('aria-label'), 'Show requests, responses, or both');
  assert.equal(refs.labelA.id, 'evRenderLabelA');
  assert.equal(refs.labelB.id, 'evRenderLabelB');
  assert.equal(refs.labelA.maxLength, COMPARE_LABEL_MAX);
  assert.equal(refs.labelA.placeholder, 'User A (owner)');
  assert.equal(refs.labelB.placeholder, 'User B (other user)');
  assert.equal(refs.labelA.getAttribute('aria-label'), 'Label drawn beside flow A');
});

test('the controller mirrors the session once and reports option and label changes', async () => {
  const doc = fakeDoc();
  const host = doc.createElement('div');
  const changes = [];
  const ctl = mountCompareOptions({ doc, host, onChange: (patch) => changes.push(patch) });
  assert.equal(host.children[0], ctl.el);

  ctl.sync({ labelA: 'User A', labelB: 'User B' }, { ignoreVolatile: false, side: 'res' });
  assert.equal(ctl.refs.labelA.value, 'User A');
  assert.equal(ctl.refs.labelB.value, 'User B');
  assert.equal(ctl.refs.ignore.checked, false);
  assert.equal(ctl.refs.side.value, 'res');

  ctl.refs.ignore.checked = true;
  ctl.refs.ignore.fire('change');
  ctl.refs.side.value = 'req';
  ctl.refs.side.fire('change');
  assert.deepEqual(changes, [{ opts: { ignoreVolatile: true } }, { opts: { side: 'req' } }]);

  // A blur with nothing typed since the last apply must not re-render.
  ctl.refs.labelA.fire('change');
  assert.equal(changes.length, 2);

  // Typing is debounced, then applies the pair it read from the form.
  ctl.refs.labelA.value = 'User A (owner)';
  ctl.refs.labelA.fire('input');
  ctl.refs.labelB.value = 'User B (other)';
  ctl.refs.labelB.fire('input');
  assert.equal(changes.length, 2);
  await new Promise((resolve) => setTimeout(resolve, 380));
  assert.deepEqual(changes[2], { params: { labelA: 'User A (owner)', labelB: 'User B (other)' } });

  // dispose cancels a pending debounce.
  ctl.refs.labelB.value = 'late';
  ctl.refs.labelB.fire('input');
  ctl.dispose();
  await new Promise((resolve) => setTimeout(resolve, 380));
  assert.equal(changes.length, 3);
});
