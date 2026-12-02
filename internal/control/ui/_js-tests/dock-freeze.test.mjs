import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DOCK_DESTINATIONS, PANEL_LABELS, destinationForPanel } from '../js/dock-model.js';

const dockSrc = fs.readFileSync(new URL('../js/dock.js', import.meta.url), 'utf8');
const proxySrc = fs.readFileSync(new URL('../js/proxy.js', import.meta.url), 'utf8');

function extractFn(src, sig) {
  const idx = src.indexOf(sig);
  assert.ok(idx >= 0, `expected ${sig}`);
  const start = src.indexOf('{', idx);
  let depth = 0;
  for (let i = start; i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}' && --depth === 0) return src.slice(idx, i + 1);
  }
  throw new Error(`unterminated ${sig}`);
}

function makeFakeElement(tag, id = '') {
  const children = [];
  const dataset = {};
  const attrs = {};
  const el = {
    tagName: tag.toUpperCase(),
    id,
    className: '',
    hidden: false,
    dataset,
    children,
    parentNode: null,
    isConnected: true,
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return attrs[k] ?? null; },
    addEventListener() {},
    querySelector() { return null; },
    querySelectorAll(sel) {
      if (sel === 'button') return children.filter((c) => c.tagName === 'BUTTON');
      return children.filter((c) => c.tagName === 'BUTTON' && c.className.includes('dock-seg-tab'));
    },
    appendChild(child) {
      if (child.parentNode && child.parentNode !== el) child.parentNode.removeChild(child);
      if (!children.includes(child)) children.push(child);
      child.parentNode = el;
      return child;
    },
    insertBefore(child, ref) {
      if (child.parentNode && child.parentNode !== el) child.parentNode.removeChild(child);
      const oldIdx = children.indexOf(child);
      if (oldIdx >= 0) children.splice(oldIdx, 1);
      const idx = ref ? children.indexOf(ref) : -1;
      if (idx >= 0) children.splice(idx, 0, child);
      else children.push(child);
      child.parentNode = el;
      return child;
    },
    removeChild(child) {
      const i = children.indexOf(child);
      if (i >= 0) {
        children.splice(i, 1);
        child.parentNode = null;
      }
      return child;
    },
    remove() {
      if (el.parentNode) el.parentNode.removeChild(el);
    },
    get textContent() { return ''; },
    set textContent(_v) {
      for (const c of [...children]) c.parentNode = null;
      children.length = 0;
    },
  };
  return el;
}

test('dock renderSeg preserves #freezeBtn across capture -> findings -> map -> proxy switches', () => {
  const toolbar = makeFakeElement('div');
  const seg = makeFakeElement('div', 'dockSeg');
  const freezeBtn = makeFakeElement('button', 'freezeBtn');
  freezeBtn.className = 'btn';
  const dispatched = [];
  const doc = {
    getElementById(id) { return id === 'freezeBtn' ? freezeBtn : id === 'dockSeg' ? seg : null; },
    querySelector(sel) { return sel.includes('proxy') ? toolbar : null; },
    dispatchEvent(ev) { dispatched.push(ev); },
  };
  const clearSegNavSrc = extractFn(dockSrc, 'function clearSegNav(');
  const renderSegSrc = extractFn(dockSrc, 'function renderSeg(');
  const mk = (tag, cls, text) => {
    const b = makeFakeElement(tag);
    b.className = cls || '';
    b._label = text;
    return b;
  };
  const renderSeg = new Function(
    'DOCK_DESTINATIONS', 'PANEL_LABELS', 'destinationForPanel', 'seg', 'mk', 'goTo', 'document', '$', 'CustomEvent',
    `${clearSegNavSrc}; ${renderSegSrc}; return renderSeg;`
  )(DOCK_DESTINATIONS, PANEL_LABELS, destinationForPanel, seg, mk, () => {}, doc, (id) => doc.getElementById(id), class CE { constructor(t, o) { this.type = t; this.detail = o?.detail; } });

  renderSeg('proxy');
  seg.appendChild(freezeBtn);
  assert.equal(freezeBtn.parentNode, seg);

  // Switch to single-panel Findings (!multi) and back via Explore (multi) to Proxy.
  renderSeg('findings');
  assert.ok(freezeBtn.parentNode !== null, '#freezeBtn must not be detached when leaving capture for a single-panel destination');
  renderSeg('map');
  assert.ok(freezeBtn.parentNode !== null, '#freezeBtn must remain attached across multi-panel destination switch');
  renderSeg('proxy');
  assert.ok(freezeBtn.parentNode !== null, '#freezeBtn must remain alive when returning to proxy');
  assert.match(proxySrc, /TAB_CHANGE_EVENT|interseptor:dock-seg/, 'proxy.js must re-sync #freezeBtn placement on tab changes');
});
