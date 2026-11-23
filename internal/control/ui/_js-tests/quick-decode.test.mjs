import test from 'node:test';
import assert from 'node:assert/strict';

const makeStyle = () => {
  const map = new Map();
  return {
    display: '',
    left: '',
    top: '',
    width: '',
    maxHeight: '',
    visibility: '',
    getPropertyValue: (k) => map.get(k) || '',
    getPropertyPriority: () => '',
    setProperty(k, v) { map.set(k, String(v)); },
    removeProperty(k) { map.delete(k); },
  };
};

const makeClassList = () => {
  const set = new Set();
  return {
    add(...c) { c.forEach((x) => set.add(x)); },
    remove(...c) { c.forEach((x) => set.delete(x)); },
    toggle(c, on) {
      if (on === undefined) { if (set.has(c)) set.delete(c); else set.add(c); }
      else if (on) set.add(c);
      else set.delete(c);
    },
    contains: (c) => set.has(c),
  };
};

function makeNode(tag = 'div', id = '') {
  const el = {
    tagName: tag.toUpperCase(),
    id,
    children: [],
    parentElement: null,
    parentNode: null,
    dataset: {},
    style: makeStyle(),
    textContent: '',
    className: '',
    hidden: false,
    disabled: false,
    readOnly: false,
    tabIndex: 0,
    value: '',
    selectionStart: 0,
    selectionEnd: 0,
    isConnected: true,
    attrs: {},
    listeners: {},
    classList: makeClassList(),
    addEventListener(ev, fn, opts) { (el.listeners[ev] ||= []).push({ fn, capture: opts === true || !!(opts && opts.capture) }); },
    removeEventListener(ev, fn, opts) {
      const cap = opts === true || !!(opts && opts.capture);
      el.listeners[ev] = (el.listeners[ev] || []).filter((x) => x.fn !== fn || x.capture !== cap);
    },
    dispatchEvent(ev) {
      for (const h of [...(el.listeners[ev.type] || [])]) h.fn(ev);
      return true;
    },
    setAttribute(k, v) { el.attrs[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(el.attrs, k) ? el.attrs[k] : null; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(el.attrs, k); },
    removeAttribute(k) { delete el.attrs[k]; },
    append(...items) {
      for (const it of items) {
        if (typeof it === 'string') el.children.push({ textContent: it, parentNode: el });
        else if (it) { it.parentNode = el; it.parentElement = el; el.children.push(it); }
      }
    },
    appendChild(c) { el.append(c); return c; },
    replaceChildren(...items) { el.children = []; el.append(...items); },
    remove() { el.parentNode = null; el.parentElement = null; },
    focus() { globalThis.document.activeElement = el; },
    contains(target) {
      let cur = target;
      while (cur) {
        if (cur === el) return true;
        cur = cur.parentNode || cur.parentElement || null;
      }
      return false;
    },
    closest(sel) {
      const ids = sel.split(',').map((s) => s.trim()).filter((s) => s.startsWith('#')).map((s) => s.slice(1));
      const classes = sel.split(',').map((s) => s.trim()).filter((s) => s.startsWith('.')).map((s) => s.slice(1));
      const tags = sel.split(',').map((s) => s.trim().toUpperCase()).filter((s) => /^[A-Z]+$/.test(s));
      let cur = el;
      while (cur) {
        if (ids.includes(cur.id)) return cur;
        if (classes.some((c) => cur.classList?.contains(c))) return cur;
        if (tags.includes(cur.tagName)) return cur;
        cur = cur.parentElement || cur.parentNode || null;
      }
      return null;
    },
    matches(sel) { return el.closest(sel) === el; },
    querySelector(sel) {
      const q = sel.startsWith('.') ? (n) => n.classList?.contains(sel.slice(1)) : (n) => ('#' + n.id) === sel;
      for (const c of el.children) {
        if (q(c)) return c;
        const nested = c.querySelector?.(sel);
        if (nested) return nested;
      }
      return null;
    },
    querySelectorAll: () => [],
    getBoundingClientRect: () => ({ left: 40, top: 80, right: 260, bottom: 100, width: 220, height: 20 }),
    getClientRects: () => [{ left: 40, top: 80, right: 260, bottom: 100, width: 220, height: 20 }],
  };
  return el;
}

function collectText(node) {
  if (!node) return '';
  if (node.textContent && (!node.children || node.children.length === 0)) return node.textContent;
  return (node.textContent || '') + (node.children || []).map(collectText).join(' ');
}

function findButtons(node, out = []) {
  if (!node) return out;
  if (node.tagName === 'BUTTON') out.push(node);
  for (const c of node.children || []) findButtons(c, out);
  return out;
}

class Obs { observe() {} disconnect() {} unobserve() {} }
const body = makeNode('body');
const inspect = makeNode('div', 'inspect');
const reqView = makeNode('pre', 'reqView');
inspect.appendChild(reqView);
const flowDrawer = makeNode('div', 'flowDrawer');
const fdBody = makeNode('div', 'fdBody');
flowDrawer.appendChild(fdBody);
const panelRepeater = makeNode('div', 'panel-repeater');
const repBody = makeNode('textarea', 'repBody');
panelRepeater.appendChild(repBody);
const panelIntercept = makeNode('div', 'panel-intercept');
const heldRaw = makeNode('textarea', 'heldRaw');
panelIntercept.appendChild(heldRaw);
const panelSettings = makeNode('div', 'panel-settings');
const decModal = makeNode('div', 'decModal');
decModal.style.display = 'none';
const decIn = makeNode('textarea', 'decIn');
const decOut = makeNode('textarea', 'decOut');
const decOps = makeNode('div', 'decOps');
const decErr = makeNode('div', 'decErr');
const decInMeta = makeNode('span', 'decInMeta');
const decOutMeta = makeNode('span', 'decOutMeta');
const decChain = makeNode('div', 'decChain');
const toast = makeNode('div', 'toast');
const ctxmenu = makeNode('div', 'ctxmenu');
const decDialog = makeNode('div');
decModal.querySelector = (sel) => (sel === '[role="dialog"]' ? decDialog : null);
body.append(inspect, flowDrawer, panelRepeater, panelIntercept, panelSettings, decModal, toast, ctxmenu);

const els = {
  '#inspect': inspect,
  '#reqView': reqView,
  '#flowDrawer': flowDrawer,
  '#fdBody': fdBody,
  '#panel-repeater': panelRepeater,
  '#repBody': repBody,
  '#panel-intercept': panelIntercept,
  '#heldRaw': heldRaw,
  '#panel-settings': panelSettings,
  '#decModal': decModal,
  '#decIn': decIn,
  '#decOut': decOut,
  '#decOps': decOps,
  '#decErr': decErr,
  '#decInMeta': decInMeta,
  '#decOutMeta': decOutMeta,
  '#decChain': decChain,
  '#toast': toast,
  '#ctxmenu': ctxmenu,
};

let domSelection = null;
const storageMap = new Map();
const winListeners = {};
const docListeners = {};
const timers = [];

globalThis.MutationObserver = Obs;
globalThis.ResizeObserver = Obs;
globalThis.IntersectionObserver = Obs;
globalThis.Event = class Event { constructor(type, init) { this.type = type; this.bubbles = !!init?.bubbles; this.defaultPrevented = false; } preventDefault() { this.defaultPrevented = true; } stopPropagation() {} };
globalThis.CustomEvent = class CustomEvent extends globalThis.Event { constructor(type, init) { super(type, init); this.detail = init?.detail; } };
globalThis.Element = function Element() {};
globalThis.getComputedStyle = () => ({ display: 'block', visibility: 'visible', fontSize: '12px', fontFamily: 'monospace', paddingLeft: '0px', paddingRight: '0px', paddingTop: '0px', paddingBottom: '0px' });
globalThis.requestAnimationFrame = (f) => f();
globalThis.localStorage = {
  getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
  setItem: (k, v) => storageMap.set(k, String(v)),
  removeItem: (k) => storageMap.delete(k),
};
globalThis.sessionStorage = globalThis.localStorage;
globalThis.location = { hash: '', search: '', pathname: '/' };
globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, addListener() {} });
globalThis.innerWidth = 1280;
globalThis.innerHeight = 800;
Object.defineProperty(globalThis, 'navigator', {
  value: { clipboard: { writeText: async (t) => { copied.push(t); } } },
  configurable: true,
});

const copied = [];
const doc = Object.assign(makeNode('document'), {
  createElement: (tag) => makeNode(tag),
  createElementNS: (_ns, tag) => makeNode(tag),
  createTextNode: (t) => ({ textContent: t }),
  getElementById: (id) => els['#' + id] || body.querySelector('#' + id) || null,
  querySelector: (sel) => els[sel] || body.querySelector(sel) || null,
  querySelectorAll: (sel) => (sel.includes('.modal-overlay') ? [decModal] : []),
  documentElement: makeNode('html'),
  body,
  activeElement: null,
  readyState: 'complete',
  addEventListener(ev, fn, opts) { (docListeners[ev] ||= []).push({ fn, capture: opts === true || !!(opts && opts.capture) }); },
  removeEventListener(ev, fn, opts) {
    const cap = opts === true || !!(opts && opts.capture);
    docListeners[ev] = (docListeners[ev] || []).filter((x) => x.fn !== fn || x.capture !== cap);
  },
  getSelection: () => domSelection,
});
globalThis.document = doc;
globalThis.window = Object.assign(globalThis, {
  getSelection: () => domSelection,
  addEventListener(ev, fn, opts) { (winListeners[ev] ||= []).push({ fn, capture: opts === true || !!(opts && opts.capture) }); },
  removeEventListener(ev, fn, opts) {
    const cap = opts === true || !!(opts && opts.capture);
    winListeners[ev] = (winListeners[ev] || []).filter((x) => x.fn !== fn || x.capture !== cap);
  },
  dispatchEvent(ev) {
    for (const h of [...(winListeners[ev.type] || [])]) h.fn(ev);
    return true;
  },
});

const fireDoc = (type, ev = {}) => {
  const e = Object.assign(new globalThis.Event(type), ev);
  for (const h of [...(docListeners[type] || [])]) h.fn(e);
  return e;
};
const fireWin = (type, ev = {}) => {
  const e = Object.assign(new globalThis.Event(type), ev);
  for (const h of [...(winListeners[type] || [])]) h.fn(e);
  return e;
};

const { initQuickDecode } = await import('../js/quick-decode.js');

const waitDebounce = () => new Promise((r) => setTimeout(r, 175));

test('quick-decode triggers in scoped containers, opens Decoder, copies XSS-safe text, and replaces in editable textareas', async () => {
  initQuickDecode();
  const pop = () => body.querySelector('#quickDecodePop');

  // 1. Selection outside the 4 containers must NOT trigger
  const outsideNode = makeNode('pre');
  panelSettings.appendChild(outsideNode);
  domSelection = {
    rangeCount: 1,
    isCollapsed: false,
    anchorNode: outsideNode,
    focusNode: outsideNode,
    toString: () => 'aGVsbG8gd29ybGQ=',
    getRangeAt: () => ({ toString: () => 'aGVsbG8gd29ybGQ=', getBoundingClientRect: () => ({ left: 20, top: 20, right: 120, bottom: 40, width: 100, height: 20 }) }),
  };
  fireDoc('selectionchange');
  await waitDebounce();
  assert.equal(pop()?.hidden ?? true, true);

  // 2. Selection in #inspect (#reqView) decodes XSS payload safely via textContent (no Replace button)
  const xssB64 = Buffer.from('<img src=x onerror=alert(1)>', 'utf8').toString('base64');
  domSelection = {
    rangeCount: 1,
    isCollapsed: false,
    anchorNode: reqView,
    focusNode: reqView,
    toString: () => xssB64,
    getRangeAt: () => ({ toString: () => xssB64, getBoundingClientRect: () => ({ left: 50, top: 100, right: 180, bottom: 120, width: 130, height: 20 }) }),
  };
  inspect.dispatchEvent(new globalThis.Event('mouseup'));
  await waitDebounce();
  assert.equal(pop().hidden, false);
  assert.match(collectText(pop()), /Base64/);
  assert.match(collectText(pop()), /<img src=x onerror=alert\(1\)>/);
  const btnsInspect = findButtons(pop());
  assert.equal(btnsInspect.some((b) => collectText(b).includes('Replace')), false);

  // Copy copies decoded text
  copied.length = 0;
  btnsInspect.find((b) => collectText(b).includes('Copy')).dispatchEvent(new globalThis.Event('click'));
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(copied[0], '<img src=x onerror=alert(1)>');

  // Escape dismisses cleanly and stops propagation
  const escEv = fireWin('keydown', { key: 'Escape' });
  assert.equal(escEv.defaultPrevented, true);
  assert.equal(pop().hidden, true);

  // 3. Selection inside #flowDrawer works even when #flowDrawer is open
  flowDrawer.style.display = 'flex';
  domSelection = {
    rangeCount: 1,
    isCollapsed: false,
    anchorNode: fdBody,
    focusNode: fdBody,
    toString: () => 'hello%20drawer',
    getRangeAt: () => ({ toString: () => 'hello%20drawer', getBoundingClientRect: () => ({ left: 60, top: 140, right: 160, bottom: 160, width: 100, height: 20 }) }),
  };
  flowDrawer.dispatchEvent(new globalThis.Event('mouseup'));
  await waitDebounce();
  assert.equal(pop().hidden, false);
  assert.match(collectText(pop()), /hello drawer/);

  // Clicking Decoder opens #decModal prefilled with the selected text
  findButtons(pop()).find((b) => collectText(b).includes('Decoder')).dispatchEvent(new globalThis.Event('click'));
  assert.equal(decModal.style.display, 'flex');
  assert.equal(decIn.value, 'hello%20drawer');
  assert.equal(pop().hidden, true);

  // While a blocking modal (#decModal) is open, #inspect selection must NOT trigger
  domSelection.anchorNode = reqView;
  domSelection.focusNode = reqView;
  inspect.dispatchEvent(new globalThis.Event('mouseup'));
  await waitDebounce();
  assert.equal(pop().hidden, true);
  decModal.style.display = 'none';

  // 4. Editable textarea preserves surrounding whitespace in encode preview/copy/replace.
  domSelection = null;
  repBody.value = 'token=aGVsbG8=&next=1';
  repBody.selectionStart = 6;
  repBody.selectionEnd = 14;
  repBody.focus();
  let inputEvents = 0;
  repBody.addEventListener('input', () => { inputEvents++; });
  panelRepeater.dispatchEvent(new globalThis.Event('mouseup'));
  await waitDebounce();
  assert.equal(pop().hidden, false);
  const replaceBtn = findButtons(pop()).find((b) => collectText(b).includes('Replace'));
  assert.ok(replaceBtn, 'Replace button must be present for editable textarea');
  replaceBtn.dispatchEvent(new globalThis.Event('click'));
  assert.equal(repBody.value, 'token=hello&next=1');
  assert.equal(inputEvents, 1);
  assert.equal(pop().hidden, true);

  repBody.value = '  hello world  ';
  repBody.selectionStart = 0;
  repBody.selectionEnd = repBody.value.length;
  repBody.focus();
  panelRepeater.dispatchEvent(new globalThis.Event('mouseup'));
  await waitDebounce();
  const encodeBtn = findButtons(pop()).find((b) => collectText(b).includes('URL ↑'));
  encodeBtn.dispatchEvent(new globalThis.Event('click'));
  assert.equal(pop().children[1].children[0].textContent, '%20%20hello%20world%20%20');
  copied.length = 0;
  findButtons(pop()).find((b) => collectText(b).includes('Copy')).dispatchEvent(new globalThis.Event('click'));
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(copied[0], '%20%20hello%20world%20%20');
  findButtons(pop()).find((b) => collectText(b).includes('Replace')).dispatchEvent(new globalThis.Event('click'));
  assert.equal(repBody.value, '%20%20hello%20world%20%20');

  // 5. Scroll dismisses popover; quickdecodechange off dismisses popover
  repBody.value = 'v=68656c6c6f';
  repBody.selectionStart = 2;
  repBody.selectionEnd = 12;
  repBody.focus();
  panelRepeater.dispatchEvent(new globalThis.Event('mouseup'));
  await waitDebounce();
  assert.equal(pop().hidden, false);
  fireDoc('scroll', { target: repBody });
  assert.equal(pop().hidden, true);

  // Preference off suppresses triggering
  storageMap.set('interseptor.quickDecode', 'off');
  fireWin('quickdecodechange', { detail: false });
  panelRepeater.dispatchEvent(new globalThis.Event('mouseup'));
  await waitDebounce();
  assert.equal(pop().hidden, true);
});
