// quick-decode.js — zero-modal floating selection inspector for encoded values
// inside #inspect, #flowDrawer, #panel-repeater, and #panel-intercept.
import { $, copyText, MODAL_IDS } from './core.js';
import { openDecoder } from './decoder.js';
import { placeFloatingSurface } from './surface-position.js';
import { analyzeSelection, quickEncode, readQuickDecodePref } from './quick-decode-model.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const DEBOUNCE_MS = 140;
const CONTAINER_SELECTORS = ['#inspect', '#flowDrawer', '#panel-repeater', '#panel-intercept'];
const EDITABLE_CONTAINERS = new Set(['panel-repeater', 'panel-intercept']);
const IGNORE_KEYS = new Set(['Escape', 'Shift', 'Control', 'Meta', 'Alt', 'CapsLock', 'Tab']);

let initialized = false;
let popEl = null;
let timer = null;
let activeState = null; // { sel, result, mode: 'decode'|'urlencode'|'base64encode', sig }
let dismissedSig = '';

function iconNode(name) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const use = document.createElementNS(SVG_NS, 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.appendChild(use);
  return svg;
}

function hasBlockingModalOpen() {
  for (const id of MODAL_IDS) {
    if (id === 'flowDrawer') continue;
    const m = $('#' + id);
    if (m && m.style.display === 'flex') return true;
  }
  const cmdk = $('#cmdk');
  if (cmdk && cmdk.style.display === 'flex') return true;
  for (const el of document.querySelectorAll('.modal-overlay, .sheet-root')) {
    if (el.id !== 'flowDrawer' && el.style.display === 'flex') return true;
  }
  return false;
}

function findContainer(node) {
  const el = node && node.nodeType === 3 ? node.parentElement : node;
  if (!el || typeof el.closest !== 'function') return null;
  for (const sel of CONTAINER_SELECTORS) {
    const match = el.closest(sel);
    if (match) return match;
  }
  return null;
}

function isElementVisible(el) {
  if (!el || el.hidden) return false;
  if (typeof getComputedStyle === 'function') {
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') return false;
  }
  return true;
}

function readContainerSelection() {
  if (!readQuickDecodePref()) return null;
  if (hasBlockingModalOpen()) return null;
  const ctx = $('#ctxmenu');
  if (ctx && ctx.classList.contains('show')) return null;

  const active = document.activeElement;
  if (active && active.tagName === 'TEXTAREA') {
    const container = findContainer(active);
    if (!container || !isElementVisible(active)) return null;
    const selStart = active.selectionStart;
    const selEnd = active.selectionEnd;
    if (selStart == null || selEnd == null || selStart === selEnd) return null;
    const rawText = String(active.value || '').slice(selStart, selEnd);
    const editable = !active.readOnly && !active.disabled && EDITABLE_CONTAINERS.has(container.id);
    return { kind: 'textarea', container, textarea: active, selStart, selEnd, rawText, editable };
  }

  const sel = (window.getSelection && window.getSelection()) || (document.getSelection && document.getSelection());
  if (!sel || !sel.rangeCount || sel.isCollapsed) return null;
  if (popEl && !popEl.hidden && sel.anchorNode && popEl.contains(sel.anchorNode)) {
    return { keepExisting: true };
  }
  const anchorEl = sel.anchorNode?.nodeType === 3 ? sel.anchorNode.parentElement : sel.anchorNode;
  if (anchorEl && typeof anchorEl.closest === 'function') {
    if (anchorEl.closest('input, select, button, .finder')) return null;
  }
  const container = findContainer(sel.anchorNode);
  if (!container) return null;
  if (sel.focusNode && findContainer(sel.focusNode) !== container) return null;
  const range = sel.getRangeAt(0);
  const rawText = String(sel) || range.toString();
  if (!rawText || !rawText.trim()) return null;
  return { kind: 'dom', container, range, rawText, editable: false };
}

function selectionSignature(sel) {
  if (!sel || sel.keepExisting) return '';
  const trimmed = sel.rawText.trim();
  if (sel.kind === 'textarea') {
    return `ta:${sel.container.id}:${sel.textarea.id || ''}:${sel.selStart}:${sel.selEnd}:${trimmed}`;
  }
  return `dom:${sel.container.id}:${trimmed}`;
}

function clampRect(r, bounds) {
  if (!bounds) return r;
  return {
    left: Math.max(bounds.left, Math.min(r.left, bounds.right)),
    right: Math.max(bounds.left, Math.min(r.right, bounds.right)),
    top: Math.max(bounds.top, Math.min(r.top, bounds.bottom)),
    bottom: Math.max(bounds.top, Math.min(r.bottom, bounds.bottom)),
  };
}

function measureTextareaSelectionRect(ta, selStart, selEnd) {
  const taRect = ta.getBoundingClientRect ? ta.getBoundingClientRect() : null;
  if (!taRect || !taRect.width || !taRect.height || typeof getComputedStyle !== 'function') {
    return taRect || { left: 16, top: 16, right: 16, bottom: 32 };
  }
  let mirror = null;
  try {
    const cs = getComputedStyle(ta);
    mirror = document.createElement('div');
    const props = [
      'boxSizing', 'width', 'paddingTop', 'paddingRight', 'paddingBottom', 'paddingLeft',
      'borderTopWidth', 'borderRightWidth', 'borderBottomWidth', 'borderLeftWidth',
      'fontFamily', 'fontSize', 'fontWeight', 'fontStyle', 'letterSpacing', 'lineHeight',
      'tabSize', 'wordBreak', 'overflowWrap',
    ];
    mirror.style.position = 'fixed';
    mirror.style.left = '-9999px';
    mirror.style.top = '0px';
    mirror.style.visibility = 'hidden';
    mirror.style.whiteSpace = 'pre-wrap';
    mirror.style.pointerEvents = 'none';
    for (const p of props) {
      if (cs[p]) mirror.style[p] = cs[p];
    }
    const before = document.createTextNode(ta.value.slice(0, selStart));
    const span = document.createElement('span');
    span.textContent = ta.value.slice(selStart, selEnd) || '\u200b';
    mirror.append(before, span);
    document.body.appendChild(mirror);
    const mRect = mirror.getBoundingClientRect();
    const sRect = span.getBoundingClientRect();
    if (!mRect || !sRect || (!sRect.width && !sRect.height)) return taRect;
    const rawAnchor = {
      left: taRect.left + (sRect.left - mRect.left) - (ta.scrollLeft || 0),
      right: taRect.left + (sRect.right - mRect.left) - (ta.scrollLeft || 0),
      top: taRect.top + (sRect.top - mRect.top) - (ta.scrollTop || 0),
      bottom: taRect.top + (sRect.bottom - mRect.top) - (ta.scrollTop || 0),
    };
    return clampRect(rawAnchor, taRect);
  } catch (e) {
    return taRect;
  } finally {
    if (mirror && mirror.parentNode) mirror.remove();
  }
}

function getSelectionAnchorRect(sel) {
  if (sel.kind === 'textarea') {
    return measureTextareaSelectionRect(sel.textarea, sel.selStart, sel.selEnd);
  }
  const rect = sel.range.getBoundingClientRect?.();
  if (rect && (rect.width > 0 || rect.height > 0)) return rect;
  const rects = sel.range.getClientRects?.();
  if (rects && rects.length > 0) return rects[0];
  return sel.container.getBoundingClientRect?.() || { left: 16, top: 16, right: 16, bottom: 32 };
}

function activePreviewValue(state) {
  if (!state) return '';
  if (state.mode === 'urlencode' || state.mode === 'base64encode') {
    return quickEncode(state.sel.rawText, state.mode) || '';
  }
  if (state.mode !== 'decode') return '';
  return state.result.decoded || '';
}

function activeReplaceValue(state) {
  if (!state) return '';
  if (state.mode === 'urlencode' || state.mode === 'base64encode') {
    return quickEncode(state.sel.rawText, state.mode) || '';
  }
  if (state.mode !== 'decode') return '';
  const r = state.result;
  if (r.kind === 'jwt') return r.payloadPretty;
  if (r.kind === 'timestamp') return r.iso;
  return r.decoded;
}

function activeBadgeLabel(state) {
  if (state.mode === 'urlencode') return 'URL ↑';
  if (state.mode === 'base64encode') return 'Base64 ↑';
  return state.result.label || 'Decoded';
}

function ensurePopover() {
  if (popEl && popEl.isConnected) return popEl;
  popEl = document.createElement('div');
  popEl.id = 'quickDecodePop';
  popEl.className = 'qd-pop';
  popEl.setAttribute('role', 'region');
  popEl.setAttribute('aria-label', 'Quick decode');
  popEl.hidden = true;
  const keepSelection = (e) => {
    e.stopPropagation();
    const target = e.target?.closest ? e.target.closest('button') : null;
    if (target) e.preventDefault();
  };
  popEl.addEventListener('pointerdown', keepSelection);
  popEl.addEventListener('mousedown', keepSelection);
  popEl.addEventListener('mouseup', (e) => e.stopPropagation());
  document.body.appendChild(popEl);
  return popEl;
}

function renderBody(state) {
  const body = document.createElement('div');
  body.className = 'qd-body';
  const r = state.result;

  if (state.mode === 'decode' && r.kind === 'jwt') {
    if (r.claims && r.claims.length) {
      const claims = document.createElement('div');
      claims.className = 'qd-claims';
      for (const c of r.claims) {
        const row = document.createElement('div');
        row.className = 'qd-claim';
        const k = document.createElement('span');
        k.className = 'qd-claim-key';
        k.textContent = c.key;
        const rel = document.createElement('span');
        rel.className = 'qd-claim-rel' + (c.expired ? ' is-expired' : '');
        rel.textContent = c.relative;
        const iso = document.createElement('span');
        iso.className = 'qd-claim-iso';
        iso.textContent = c.iso;
        row.append(k, rel, iso);
        claims.appendChild(row);
      }
      body.appendChild(claims);
    }
    const hLab = document.createElement('div');
    hLab.className = 'qd-sec-label';
    hLab.textContent = 'Header';
    const hPre = document.createElement('pre');
    hPre.className = 'qd-pre';
    hPre.textContent = r.headerPretty;

    const pLab = document.createElement('div');
    pLab.className = 'qd-sec-label';
    pLab.textContent = 'Payload';
    const pPre = document.createElement('pre');
    pPre.className = 'qd-pre';
    pPre.textContent = r.payloadPretty;

    const wrap = document.createElement('div');
    wrap.className = 'qd-preview';
    wrap.append(hLab, hPre, pLab, pPre);
    body.appendChild(wrap);
    return body;
  }

  if (state.mode === 'decode' && r.kind === 'timestamp') {
    const wrap = document.createElement('div');
    wrap.className = 'qd-preview qd-ts';
    const iso = document.createElement('div');
    iso.className = 'qd-ts-iso';
    iso.textContent = r.iso;
    const meta = document.createElement('div');
    meta.className = 'qd-ts-meta';
    meta.textContent = `${r.relative} · Unix ${r.unit}`;
    wrap.append(iso, meta);
    body.appendChild(wrap);
    return body;
  }

  const pre = document.createElement('pre');
  pre.className = 'qd-pre qd-preview';
  pre.textContent = activePreviewValue(state);
  body.appendChild(pre);
  return body;
}

function applyReplace() {
  if (!activeState) return;
  const { sel } = activeState;
  if (sel.kind !== 'textarea' || !sel.editable) return;
  const ta = sel.textarea;
  if (!ta.isConnected || ta.readOnly || ta.disabled) {
    dismissQuickDecode();
    return;
  }
  if (ta.value.slice(sel.selStart, sel.selEnd) !== sel.rawText) {
    dismissQuickDecode();
    return;
  }
  const leadLen = sel.rawText.length - sel.rawText.trimStart().length;
  const trailLen = sel.rawText.length - sel.rawText.trimEnd().length;
  const replacement = activeReplaceValue(activeState);
  if (replacement === '') return;

  const insertVal = (activeState.mode === 'decode')
    ? sel.rawText.slice(0, leadLen) + replacement + sel.rawText.slice(sel.rawText.length - trailLen)
    : replacement;
  const nextVal = ta.value.slice(0, sel.selStart) + insertVal + ta.value.slice(sel.selEnd);
  ta.value = nextVal;
  ta.selectionStart = sel.selStart + (activeState.mode === 'decode' ? leadLen : 0);
  ta.selectionEnd = sel.selStart + insertVal.length - (activeState.mode === 'decode' ? trailLen : 0);
  if (typeof ta.focus === 'function') ta.focus({ preventScroll: true });
  ta.dispatchEvent(new Event('input', { bubbles: true }));
  dismissQuickDecode();
}

function renderPopover() {
  const el = ensurePopover();
  const st = activeState;
  if (!st) return;

  const head = document.createElement('div');
  head.className = 'qd-head';
  const badge = document.createElement('span');
  badge.className = 'qd-kind';
  badge.textContent = activeBadgeLabel(st);
  head.appendChild(badge);

  if (st.mode === 'decode' && st.result.kind === 'jwt') {
    if (st.result.alg) {
      const alg = document.createElement('span');
      alg.className = 'qd-chip';
      alg.textContent = `alg: ${st.result.alg}`;
      head.appendChild(alg);
    }
    if (st.result.algNoneWarning) {
      const warn = document.createElement('span');
      warn.className = 'qd-warn';
      warn.append(iconNode('alert'), 'alg=none');
      head.appendChild(warn);
    }
  }

  const spacer = document.createElement('span');
  spacer.className = 'qd-spacer';
  head.appendChild(spacer);

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'btn xs qd-close';
  closeBtn.setAttribute('aria-label', 'Dismiss quick decode');
  closeBtn.title = 'Dismiss (Esc)';
  closeBtn.appendChild(iconNode('close'));
  closeBtn.addEventListener('click', () => dismissQuickDecode({ suppressCurrent: true }));
  head.appendChild(closeBtn);

  const body = renderBody(st);

  const foot = document.createElement('div');
  foot.className = 'qd-actions';

  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'btn xs qd-copy';
  copyBtn.append(iconNode('copy'), 'Copy');
  copyBtn.addEventListener('click', () => {
    copyText(st.mode === 'urlencode' || st.mode === 'base64encode' ? activeReplaceValue(st) : activePreviewValue(st), st.mode === 'decode' ? 'decoded copied' : 'encoded copied');
  });
  foot.appendChild(copyBtn);

  const decBtn = document.createElement('button');
  decBtn.type = 'button';
  decBtn.className = 'btn xs qd-decoder';
  decBtn.append(iconNode('decode'), 'Decoder');
  decBtn.addEventListener('click', () => {
    const input = st.result.input;
    dismissQuickDecode({ suppressCurrent: true });
    openDecoder(input);
  });
  foot.appendChild(decBtn);

  if (st.sel.editable && st.sel.kind === 'textarea') {
    const repBtn = document.createElement('button');
    repBtn.type = 'button';
    repBtn.className = 'btn xs btn-primary qd-replace';
    repBtn.textContent = 'Replace';
    repBtn.addEventListener('click', applyReplace);
    foot.appendChild(repBtn);

    const encWrap = document.createElement('div');
    encWrap.className = 'qd-encode-group';
    for (const [op, label] of [['urlencode', 'URL ↑'], ['base64encode', 'B64 ↑']]) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn xs qd-encode-btn' + (st.mode === op ? ' is-active' : '');
      btn.setAttribute('aria-pressed', st.mode === op ? 'true' : 'false');
      btn.textContent = label;
      btn.addEventListener('click', () => {
        if (!activeState) return;
        activeState.mode = activeState.mode === op ? 'decode' : op;
        renderPopover();
      });
      encWrap.appendChild(btn);
    }
    foot.appendChild(encWrap);
  }

  el.replaceChildren(head, body, foot);
  positionPopover(el, st.sel);
}

function positionPopover(el, sel) {
  el.style.left = '0px';
  el.style.top = '0px';
  el.style.maxHeight = '';
  el.hidden = false;

  const box = el.getBoundingClientRect ? el.getBoundingClientRect() : { width: 320, height: 180 };
  const desiredW = Math.max(220, Math.min(440, box.width || 320));
  const desiredH = Math.max(96, Math.min(340, box.height || 180));
  const anchor = getSelectionAnchorRect(sel);
  const vv = window.visualViewport;
  const viewport = {
    left: vv?.offsetLeft || 0,
    top: vv?.offsetTop || 0,
    width: vv?.width || window.innerWidth || 1280,
    height: vv?.height || window.innerHeight || 800,
  };
  const pos = placeFloatingSurface(anchor, desiredW, desiredH, viewport);
  el.style.left = `${Math.round(pos.left)}px`;
  el.style.top = `${Math.round(pos.top)}px`;
  el.style.maxHeight = `${Math.round(pos.maxHeight)}px`;
  el.dataset.qdSide = pos.side;
}

export function dismissQuickDecode({ suppressCurrent = false } = {}) {
  clearTimeout(timer);
  timer = null;
  if (suppressCurrent && activeState) {
    dismissedSig = activeState.sig;
  }
  activeState = null;
  if (popEl) {
    popEl.hidden = true;
    delete popEl.dataset.qdSide;
  }
}

function evaluateSelection() {
  timer = null;
  const sel = readContainerSelection();
  if (!sel) {
    dismissedSig = '';
    dismissQuickDecode();
    return;
  }
  if (sel.keepExisting) return;
  const sig = selectionSignature(sel);
  if (sig === dismissedSig) return;
  if (activeState && activeState.sig === sig && popEl && !popEl.hidden) return;

  const result = analyzeSelection(sel.rawText, { editable: sel.editable });
  if (!result && sel.editable && sel.kind === 'textarea' && sel.rawText.length > 0 && sel.rawText.length <= 8192) {
    // Editable selections may still be encoded as plaintext; expose the encode
    // preview actions even when there is no decode candidate.
    activeState = { sel, result: { kind: 'plain', label: 'Plain text', input: sel.rawText }, mode: 'decode', sig };
    renderPopover();
    return;
  }
  if (!result) {
    dismissQuickDecode();
    return;
  }
  dismissedSig = '';
  activeState = { sel, result, mode: 'decode', sig };
  renderPopover();
}

function scheduleEvaluation() {
  clearTimeout(timer);
  timer = setTimeout(evaluateSelection, DEBOUNCE_MS);
}

export function initQuickDecode() {
  if (initialized) return;
  initialized = true;

  for (const selector of CONTAINER_SELECTORS) {
    const el = $(selector);
    if (!el) continue;
    el.addEventListener('mousedown', () => { dismissedSig = ''; });
    el.addEventListener('mouseup', scheduleEvaluation);
    el.addEventListener('keyup', (e) => {
      if (e && IGNORE_KEYS.has(e.key)) return;
      scheduleEvaluation();
    });
  }

  document.addEventListener('selectionchange', () => {
    const sel = readContainerSelection();
    if (!sel) {
      dismissedSig = '';
      if (popEl && !popEl.hidden) dismissQuickDecode();
      return;
    }
    if (sel.keepExisting) return;
    scheduleEvaluation();
  });

  document.addEventListener('scroll', (e) => {
    if (!popEl || popEl.hidden) return;
    if (e.target && popEl.contains(e.target)) return;
    dismissQuickDecode();
  }, true);

  const onOutsidePointer = (e) => {
    if (!popEl || popEl.hidden) return;
    if (e.target && popEl.contains(e.target)) return;
    dismissQuickDecode();
  };
  document.addEventListener('pointerdown', onOutsidePointer, true);

  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && popEl && !popEl.hidden) {
      e.preventDefault();
      e.stopPropagation();
      dismissQuickDecode({ suppressCurrent: true });
    }
  }, true);

  window.addEventListener('resize', () => {
    if (popEl && !popEl.hidden) dismissQuickDecode();
  });

  window.addEventListener('quickdecodechange', (e) => {
    if (!e?.detail) dismissQuickDecode();
  });
}
