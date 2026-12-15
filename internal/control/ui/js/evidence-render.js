// evidence-render.js — shared "evidence render" preview. Interseptor draws
// deterministic, light-canvas PNGs from recorded data only (Intruder timeline,
// distribution, race window and payload strip, plus the authz matrix, flow
// diff, flow compare, flow waterfall and finding chain). This module is the one
// UI for all of them:
//
//   EvidenceRender.open(kind, params, {opener?})
//
// opens a modal that fetches the PNG, shows it with the server-generated alt
// text as the img alt and a visible caption, and offers kind tabs, "Download
// PNG" and "+ Finding" (pick a finding, then POST /api/findings/{id}/evidence-render).
//
// Server contract used here:
//   GET  /api/intruder/attacks/{runId}/render.png?kind=timeline|distribution|race|strip
//        -> image/png; X-Render-Alt and X-Render-Summary carry the alt text and
//           a one-line summary (percent-encoded UTF-8).
//   POST /api/findings/{id}/evidence-render  {kind, runId, caption, role}
// Other families pass `params.url` (the PNG GET) and optional `params.attach`
// (extra POST fields) from their own entry points.
//
// The flow-focus kind ("image around text") renders GET /api/flows/{id}/preview.png
// with focus parameters, reads the X-Interseptor-Focus-* headers into a visible
// result line and attaches through POST /api/findings/{id}/flow-preview.
//
// Nothing is drawn client-side and nothing untrusted reaches innerHTML: every
// string is set through textContent / attributes. The pure helpers at the top
// import only pure modules and run under `node --test`; DOM code loads core.js lazily.

import { flowPreviewPngURL } from './copy-image.js';
import { focusOptions, focusFormValues, focusAttachBody, readFocusHeaders, focusResultText, decodedBodyText, selectionToFocus, attachErrorText, CONTEXT_DEFAULT } from './flow-focus-model.js';
import { compareRequestURL, compareAttachFields, mountCompareOptions } from './flow-compare.js';
export { comparePreview, COMPARE_LABEL_MAX } from './flow-compare.js';

export const KINDS = {
  'intruder-timeline': { family: 'intruder', short: 'timeline', label: 'Timeline', hint: 'Waterfall lanes: did the target throttle or lock out, and when?' },
  'intruder-distribution': { family: 'intruder', short: 'distribution', label: 'Distribution', hint: 'Status, length and latency clusters with outliers.' },
  'intruder-race': { family: 'intruder', short: 'race', label: 'Race', hint: 'Launch window and duplicated responses for a race / repeat run.' },
  'intruder-strip': { family: 'intruder', short: 'strip', label: 'Strip', hint: 'One cell per payload in dispatch order; outliers labelled.' },
  'authz-matrix': { family: 'authz-matrix', short: 'matrix', label: 'Authz matrix', hint: 'Identities by endpoints with differences from the baseline.' },
  'flow-diff': { family: 'flow-diff', short: 'diff', label: 'Flow diff', hint: 'What changed between two flows.' },
  'flow-compare': { family: 'flow-compare', short: 'compare', label: 'Compare', hint: 'Prove a changed request still gets the same response: requests and responses side by side, changes highlighted, verdict on top.' },
  'flow-waterfall': { family: 'flow-waterfall', short: 'waterfall', label: 'Flow waterfall', hint: 'Order and total duration of a flow sequence.' },
  'finding-chain': { family: 'finding-chain', short: 'chain', label: 'Finding chain', hint: 'How findings connect into an attack path.' },
  'flow-focus': { family: 'flow-focus', short: 'focus', label: 'Flow image', hint: 'Centers a long request or response on the text or lines you choose and highlights them. Leave Focus empty for the first 80 lines.' },
};

const kindOrder = Object.keys(KINDS);
const meta = (kind) => {
  const m = KINDS[kind];
  if (!m) throw new Error('unknown render kind: ' + kind);
  return m;
};

// familyKinds returns the sibling kinds shown as tabs, in a stable order.
export function familyKinds(kind) {
  const fam = meta(kind).family;
  return kindOrder.filter((k) => KINDS[k].family === fam);
}

const safeId = (v) => String(v == null ? '' : v).replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');

// Render options. Payloads and extracted values are masked unless the reader
// explicitly unmasks them (they are often credentials); flow-diff body lines
// are left out unless asked for (bodies can carry personal data); flow-compare
// ignores volatile values (dates, request ids, CSRF) unless asked not to.
export const DEFAULT_OPTS = Object.freeze({ mask: true, includeBody: false, ignoreVolatile: true, side: 'both' });

// optionControls says which option controls apply to a kind.
export function optionControls(kind) {
  return { mask: kind === 'intruder-strip' || kind === 'intruder-race', body: kind === 'flow-diff', focus: kind === 'flow-focus', compare: kind === 'flow-compare' };
}

const withQuery = (url, extra) => url + (url.includes('?') ? '&' : '?') + extra;

// renderRequest builds the GET for a kind. Intruder kinds need params.runId;
// every other family brings its own params.url.
export function renderRequest(kind, params = {}, opts = DEFAULT_OPTS) {
  const m = meta(kind);
  const on = optionControls(kind);
  if (m.family === 'intruder') {
    const runId = String(params.runId || '');
    if (!runId) throw new Error('an Intruder render needs a run id');
    let url = '/api/intruder/attacks/' + encodeURIComponent(runId) + '/render.png?kind=' + m.short;
    if (on.mask && opts.mask === false) url += '&unmask=1';
    return { url };
  }
  if (m.family === 'flow-focus') {
    const id = Number(params.flowId);
    if (!Number.isSafeInteger(id) || id <= 0) throw new Error('a flow id is required');
    return { url: flowPreviewPngURL(id, { side: params.side, theme: 'light', ...((opts && opts.focus) || {}) }) };
  }
  if (m.family === 'flow-compare') return { url: compareRequestURL(params, opts) };
  if (!params.url) throw new Error('this render needs a url');
  let url = String(params.url);
  if (on.body && opts.includeBody) url = withQuery(url, 'includeBody=1');
  return { url };
}

// Entry points outside the Intruder toolbar pass these params to open().
export const chainPreview = (findingId) => {
  const id = Number(findingId);
  if (!Number.isSafeInteger(id) || id <= 0) throw new Error('a finding id is required');
  return { kind: 'finding-chain', params: { id, url: '/api/evidence-render?kind=finding_chain&findingId=' + id, attach: { findingId: id } } };
};
export const authzPreview = (runId) => {
  const id = String(runId || '');
  if (!id) throw new Error('this authz run has no id to render');
  return { kind: 'authz-matrix', params: { id, runId: id, url: '/api/render/authz/' + encodeURIComponent(id) + '.png' } };
};
export const WATERFALL_MAX = 50;
export const waterfallPreview = (flowIds) => {
  const ids = [...new Set((flowIds || []).map(Number).filter((n) => Number.isSafeInteger(n) && n > 0))].slice(0, WATERFALL_MAX);
  if (!ids.length) throw new Error('select at least one flow');
  return { kind: 'flow-waterfall', params: { id: ids[0], url: '/api/evidence-render?kind=flow_waterfall&flowIds=' + ids.join(','), attach: { flowIds: ids } } };
};
export const diffPreview = (a, b) => {
  const x = Number(a), y = Number(b);
  if (![x, y].every((n) => Number.isSafeInteger(n) && n > 0) || x === y) throw new Error('choose two different flows');
  return { kind: 'flow-diff', params: { id: x + '-' + y, url: '/api/render/flow-diff.png?a=' + x + '&b=' + y, attach: { flowIdA: x, flowIdB: y } } };
};

// flowFocusPreview opens the focused flow image, optionally seeded with a
// selection (first line, ≤200 chars) searched on one side.
export const flowFocusPreview = (flowId, { side = 'both', selection = '', focusSide = 'both' } = {}) => {
  const id = Number(flowId);
  if (!Number.isSafeInteger(id) || id <= 0) throw new Error('a flow id is required');
  const text = selectionToFocus(selection);
  // A selection is always literal text, never a /regex/.
  const seed = focusOptions({ text, literal: true, side: focusSide, context: CONTEXT_DEFAULT });
  return { kind: 'flow-focus', params: { id, flowId: id, side: ['req', 'res'].includes(side) ? side : 'both', seed: { text, literal: true, side: seed.opts.focusSide, context: CONTEXT_DEFAULT, lines: '', caption: '', regexToggle: false, decode: 'auto' }, focus: seed.opts } };
};

export function downloadName(kind, params = {}) {
  const m = meta(kind);
  if (m.family === 'intruder') return 'interseptor-intruder-' + (safeId(params.runId) || 'run') + '-' + m.short + '.png';
  const id = safeId(params.id != null ? params.id : params.runId);
  return 'interseptor-' + kind + (id ? '-' + id : '') + '.png';
}

export function attachRequest(findingId, kind, params = {}, caption = '', opts = DEFAULT_OPTS) {
  const id = Number(findingId);
  if (!Number.isSafeInteger(id) || id <= 0) throw new Error('choose a finding first');
  if (meta(kind).family === 'flow-focus') {
    const f = (opts && opts.focus) || {};
    return { path: '/api/findings/' + id + '/flow-preview', method: 'POST', body: focusAttachBody(params.flowId, { ...f, side: params.side }) };
  }
  const on = optionControls(kind);
  const o = opts || DEFAULT_OPTS;
  const body = Object.assign({}, params.attach || {}, { kind });
  if (params.runId) body.runId = String(params.runId);
  body.caption = String(caption || '');
  body.role = 'result';
  if (on.mask && opts.mask === false) body.unmask = true;
  if (on.body && opts.includeBody) body.includeBody = true;
  if (on.compare) Object.assign(body, compareAttachFields(params, o));
  return { path: '/api/findings/' + id + '/evidence-render', method: 'POST', body };
}

export const hasTiming = (rows) => Array.isArray(rows) && rows.some((r) => r && (Number(r.startUs) > 0 || Number(r.endUs) > 0));

// toolbarState decides whether the Intruder "Preview image" control is usable.
export function toolbarState({ runId, running, total, results } = {}) {
  const rows = Array.isArray(results) ? results : [];
  const base = { enabled: false, reason: '', note: '', timingRecorded: hasTiming(rows) };
  if (!runId) return { ...base, reason: 'Preview needs a run ID. Start an attack; runs recorded before this feature have none.' };
  if (running) return { ...base, reason: 'Wait for the attack to finish before rendering a preview.' };
  if (!total || !rows.length) return { ...base, reason: 'No results to render yet.' };
  return { ...base, enabled: true, note: base.timingRecorded ? '' : 'timing not recorded for this run: Timeline and Race fall back to a completion-ordered strip' };
}

// findingPickerList bounds the "+ Finding" picker to FINDING_CAP rows and says
// how many it left out. The list used to be sliced silently and then reported as
// "200 findings", so on a larger project an operator could not attach a render
// to an older finding and nothing on screen explained why.
export function findingPickerList(findings, cap = FINDING_CAP) {
  const all = (Array.isArray(findings) ? findings : []).filter((f) => f && Number(f.id) > 0);
  const limit = Math.max(0, Number(cap) || 0);
  const list = all.slice(0, limit);
  const label = (f) => '#' + f.id + ' ' + (f.title || 'Untitled') + (f.severity ? ' (' + f.severity + ')' : '');
  return {
    rows: list.map((f) => ({ id: Number(f.id), label: label(f) })),
    hidden: all.length - list.length,
    status: all.length > list.length
      ? 'Showing the first ' + list.length + ' of ' + all.length + ' findings; older findings are not listed here.'
      : list.length ? list.length + (list.length === 1 ? ' finding' : ' findings') : 'No findings yet. Create one from Findings first.',
  };
}

export function decodeHeader(v) {
  if (v == null) return '';
  const s = String(v);
  try { return decodeURIComponent(s); } catch (e) { return s; }
}

/* ---- DOM ---- */

let corePromise = null;
const loadCore = () => corePromise || (corePromise = import('./core.js'));
const $id = (id) => document.getElementById(id);

const FINDING_CAP = 200;
let session = null; // the open preview: {kind, params, opts, ctrl, blobUrl, blob, alt, opener}
let epoch = 0;

function setStatus(text) {
  const s = $id('evRenderStatus');
  if (s) s.textContent = text;
}

function revoke() {
  if (session && session.blobUrl) { try { URL.revokeObjectURL(session.blobUrl); } catch (e) { /* ignore */ } }
  if (session) { session.blobUrl = ''; session.blob = null; }
}

function setBusy(on) {
  const stage = $id('evRenderStage');
  if (stage) stage.setAttribute('aria-busy', on ? 'true' : 'false');
  for (const id of ['evRenderAttach', 'evRenderDownload']) {
    const b = $id(id);
    if (b) b.disabled = on || !session || !session.blob;
  }
  const load = $id('evRenderLoading');
  if (load) load.hidden = !on;
}

function showError(msg) {
  const img = $id('evRenderImg');
  const err = $id('evRenderError');
  if (img) { img.hidden = true; img.removeAttribute('src'); img.alt = ''; }
  if (err) { err.hidden = false; err.textContent = msg; }
  $id('evRenderCaption').textContent = '';
  $id('evRenderSummary').textContent = '';
  setStatus('Preview failed: ' + msg);
}

function renderTabs(kind) {
  const tabs = $id('evRenderTabs');
  const kinds = familyKinds(kind);
  const same = tabs.children.length === kinds.length && kinds.every((k, i) => tabs.children[i].dataset.kind === k);
  if (!same) {
    tabs.textContent = '';
    kinds.forEach((k) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'evr-tab';
      b.id = 'evRenderTab-' + k;
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-controls', 'evRenderStage');
      b.dataset.kind = k;
      b.textContent = KINDS[k].label;
      tabs.appendChild(b);
    });
  }
  tabs.hidden = kinds.length < 2;
  for (const b of tabs.children) {
    const on = b.dataset.kind === kind;
    b.setAttribute('aria-selected', on ? 'true' : 'false');
    b.tabIndex = on ? 0 : -1;
  }
  $id('evRenderStage').setAttribute('aria-labelledby', 'evRenderTab-' + kind);
}

// syncOptions shows only the option checkboxes that apply to the kind and
// mirrors the session choice into them.
function syncOptions(kind) {
  const on = optionControls(kind);
  const box = $id('evRenderOptions');
  if (!box) return;
  $id('evRenderMaskRow').hidden = !on.mask;
  $id('evRenderBodyRow').hidden = !on.body;
  if (on.compare) {
    const controls = compareControls();
    if (controls) controls.el.hidden = false;
    syncCompareFields();
  } else if (compareOptions) compareOptions.el.hidden = true;
  const focusBox = $id('evRenderFocus');
  if (focusBox) {
    focusBox.hidden = !on.focus;
    if (on.focus) syncFocusFields(session.params.seed || {});
  }
  box.hidden = !(on.mask || on.body || on.focus || on.compare);
  $id('evRenderMask').checked = session.opts.mask !== false;
  $id('evRenderBody').checked = !!session.opts.includeBody;
}

// compareControls mounts this kind's option row in the shared modal the first
// time it is needed. The controller owns its own debounce and wiring; nothing
// in the shell markup belongs to one render kind.
let compareOptions = null;
function compareControls() {
  const box = $id('evRenderOptions');
  if (!compareOptions && box) compareOptions = mountCompareOptions({ doc: document, host: box, onChange: applyCompareChange });
  return compareOptions;
}

// applyCompareChange folds an option or label change into the open session and
// re-renders; the controller never touches session state itself.
function applyCompareChange(patch = {}) {
  if (!session || session.kind !== 'flow-compare') return;
  if (patch.params) session.params = { ...session.params, ...patch.params };
  if (patch.opts) session.opts = { ...session.opts, ...patch.opts };
  load(session.kind);
}

// syncCompareFields mirrors the session into the form once per open, so a
// re-render cannot overwrite what the operator is typing.
function syncCompareFields() {
  if (!session || session.compareSynced || !compareControls()) return;
  session.compareSynced = true;
  compareOptions.sync(session.params, session.opts);
  loadCore().then((core) => { if (core.refreshUiSelect) core.refreshUiSelect(compareOptions.refs.side); }).catch(() => {});
}

// syncFocusFields mirrors the last applied focus into the form fields.
function syncFocusFields(seed) {
  if (!session || session.focusSynced) return;
  session.focusSynced = true;
  $id('evRenderFocusText').value = seed.text || '';
  $id('evRenderFocusRegex').checked = !!seed.regexToggle;
  $id('evRenderFocusContext').value = String(seed.context == null ? CONTEXT_DEFAULT : seed.context);
  $id('evRenderFocusLines').value = seed.lines || '';
  $id('evRenderFocusCaption').value = seed.caption || '';
  const sideSel = $id('evRenderFocusSide');
  sideSel.value = seed.side || 'both';
  const decodeSel = $id('evRenderFocusDecode');
  decodeSel.value = seed.decode === 'raw' ? 'raw' : 'auto';
  loadCore().then((core) => { if (core.refreshUiSelect) { core.refreshUiSelect(sideSel); core.refreshUiSelect(decodeSel); } }).catch(() => {});
  $id('evRenderFocusError').textContent = '';
  $id('evRenderFocusResult').textContent = '';
}

// applyFocus validates the form and re-renders with it.
function applyFocus() {
  if (!session || session.kind !== 'flow-focus') return;
  const values = focusFormValues({
    text: $id('evRenderFocusText').value,
    regexToggle: $id('evRenderFocusRegex').checked,
    side: $id('evRenderFocusSide').value,
    context: $id('evRenderFocusContext').value,
    lines: $id('evRenderFocusLines').value,
    caption: $id('evRenderFocusCaption').value,
    decode: $id('evRenderFocusDecode').value,
  }, session.params.seed);
  const { error, opts } = focusOptions(values);
  const err = $id('evRenderFocusError');
  err.textContent = error;
  if (error) { setStatus('Focus not applied: ' + error); return; }
  session.params = { ...session.params, seed: values };
  session.opts = { ...session.opts, focus: opts };
  load(session.kind);
}

function renderNote(kind, params) {
  const notes = [];
  if (kind === 'intruder-race') notes.push('Separate connections launched together, not single-packet synchronisation.');
  if (params && params.timingRecorded === false && (kind === 'intruder-timeline' || kind === 'intruder-race')) notes.push('Timing not recorded for this run; the render falls back to a completion-ordered strip.');
  if (kind === 'flow-compare' && session && session.opts && session.opts.ignoreVolatile === false) notes.push('Volatile values are compared literally: a changed Date, request id or CSRF token turns the verdict into DIFFERENT RESPONSE even when nothing else moved.');
  $id('evRenderNote').textContent = notes.join(' ');
}

async function load(kind) {
  const my = ++epoch;
  if (session && session.ctrl) session.ctrl.abort();
  revoke();
  session.kind = kind;
  session.alt = '';
  const m = KINDS[kind];
  $id('evRenderTitle').textContent = 'Evidence render: ' + m.label;
  $id('evRenderHint').textContent = m.hint;
  renderTabs(kind);
  renderNote(kind, session.params);
  syncOptions(kind);
  hidePicker(false);
  const err = $id('evRenderError');
  err.hidden = true;
  err.textContent = '';
  const img = $id('evRenderImg');
  img.hidden = true;
  img.removeAttribute('src');
  $id('evRenderCaption').textContent = '';
  $id('evRenderSummary').textContent = '';
  setBusy(true);
  setStatus('Rendering ' + m.label + ' preview');
  let req;
  try { req = renderRequest(kind, session.params, session.opts); } catch (e) { setBusy(false); showError(e.message); return; }
  const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
  session.ctrl = ctrl;
  try {
    const res = await fetch(req.url, ctrl ? { signal: ctrl.signal } : undefined);
    if (my !== epoch) return;
    if (res.status === 401 && location.pathname !== '/login') { location.href = '/login'; return; }
    if (!res.ok) {
      let msg = 'HTTP ' + res.status;
      try { const t = (await res.text()).trim(); if (t) msg = t.slice(0, 200); } catch (e) { /* keep status */ }
      if (my === epoch) { setBusy(false); showError(msg); }
      return;
    }
    const blob = await res.blob();
    if (my !== epoch) return;
    const alt = decodeHeader(res.headers.get('X-Render-Alt')) || m.label + ' evidence render generated from recorded data';
    const summary = decodeHeader(res.headers.get('X-Render-Summary'));
    const focusText = kind === 'flow-focus'
      ? [focusResultText(readFocusHeaders((h) => res.headers.get(h))), decodedBodyText(res.headers.get('X-Interseptor-Decoded-Body'))].filter(Boolean).join(' ')
      : '';
    if (kind === 'flow-focus') $id('evRenderFocusResult').textContent = focusText;
    session.blob = blob;
    session.blobUrl = URL.createObjectURL(blob);
    session.alt = alt;
    // The image's own alt is the short summary; the full description is the
    // visible figcaption, so a screen reader does not hear the same text twice.
    img.alt = summary || alt;
    img.src = session.blobUrl;
    img.hidden = false;
    $id('evRenderCaption').textContent = alt;
    $id('evRenderSummary').textContent = summary;
    setBusy(false);
    setStatus(m.label + ' preview ready. ' + (focusText || summary || alt));
  } catch (e) {
    if (my !== epoch || (e && e.name === 'AbortError')) return;
    setBusy(false);
    showError((e && e.message) || 'request failed');
  }
}

/* ---- finding picker (+ Finding) ---- */

let findingsLoaded = false;

function hidePicker(refocus) {
  const pick = $id('evRenderPick');
  if (!pick || pick.hidden) return;
  pick.hidden = true;
  const b = $id('evRenderAttach');
  if (b) b.setAttribute('aria-expanded', 'false');
  if (refocus && b) b.focus();
}

async function fillFindings(core) {
  const sel = $id('evRenderFinding');
  const st = $id('evRenderPickStatus');
  if (findingsLoaded) return;
  st.textContent = 'Loading findings…';
  try {
    const d = await core.api('/api/findings');
    const picker = findingPickerList(d && d.findings);
    sel.textContent = '';
    picker.rows.forEach((row) => {
      const o = document.createElement('option');
      o.value = String(row.id);
      o.textContent = row.label;
      sel.appendChild(o);
    });
    findingsLoaded = true;
    st.textContent = picker.status;
    $id('evRenderPickGo').disabled = !picker.rows.length;
  } catch (e) {
    st.textContent = 'Could not load findings: ' + ((e && e.message) || 'request failed');
    $id('evRenderPickGo').disabled = true;
  }
}

async function togglePicker() {
  const pick = $id('evRenderPick');
  if (!session || !session.blob) return;
  if (!pick.hidden) { hidePicker(true); return; }
  try {
    const core = await loadCore();
    pick.hidden = false;
    $id('evRenderAttach').setAttribute('aria-expanded', 'true');
    await fillFindings(core);
    (findingsLoaded && $id('evRenderFinding').options.length ? $id('evRenderFinding') : $id('evRenderPickCancel')).focus();
  } catch (e) {
    setStatus('Could not open the finding picker: ' + ((e && e.message) || 'request failed'));
  }
}

async function attach() {
  if (!session || !session.blob) return;
  const core = await loadCore();
  if (!core.requireFindingsEditing()) return;
  const go = $id('evRenderPickGo');
  const sel = $id('evRenderFinding');
  let req;
  try { req = attachRequest(sel.value, session.kind, session.params, session.alt, session.opts); } catch (e) { setStatus(e.message); core.toast(e.message, 'warn'); return; }
  go.disabled = true;
  go.setAttribute('aria-busy', 'true');
  try {
    await core.api(req.path, { method: req.method, headers: { 'content-type': 'application/json' }, body: JSON.stringify(req.body) });
    const msg = 'Attached ' + KINDS[session.kind].label + ' render to finding #' + sel.value + ' as a generated evidence render.';
    setStatus(msg);
    core.toast(msg, 'success');
    findingsLoaded = false;
    hidePicker(true);
    try { const ps = (await import('./project-state.js')).projectState; await ps.refresh({ reason: 'attach' }); } catch (e) { /* counters only */ }
  } catch (e) {
    // 422: a focused image matched nothing drawable, so nothing was stored.
    const msg = attachErrorText(e);
    setStatus('Attach failed: ' + msg);
    if (e && e.status === 422) core.toast(msg, 'error');
    else core.toastError('Attach failed', e);
  } finally {
    go.disabled = false;
    go.removeAttribute('aria-busy');
  }
}

async function download() {
  if (!session || !session.blob) return;
  const name = downloadName(session.kind, session.params);
  try {
    const core = await loadCore();
    await core.saveFile(session.blob, name, 'image/png');
    setStatus('Downloaded ' + name);
  } catch (e) {
    if (e && e.name === 'AbortError') { setStatus('Download cancelled'); return; } // the user dismissed the save picker
    const msg = (e && e.message) || 'save failed';
    setStatus('Download failed: ' + msg);
    try { (await loadCore()).toastError('Download failed', e); } catch (e2) { /* the live region already says it */ }
  }
}

/* ---- modal wiring ---- */

let wired = false;
function wire(core) {
  if (wired) return;
  wired = true;
  const modal = $id('evRenderDialog');
  const tabs = $id('evRenderTabs');
  tabs.addEventListener('click', (e) => {
    const b = e.target.closest && e.target.closest('button[data-kind]');
    if (b && session && b.dataset.kind !== session.kind) { load(b.dataset.kind); }
  });
  tabs.addEventListener('keydown', (e) => {
    const list = [...tabs.querySelectorAll('button[data-kind]')];
    const i = list.indexOf(document.activeElement);
    const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
    if (i < 0 || !(d || e.key === 'Home' || e.key === 'End')) return;
    e.preventDefault();
    const n = e.key === 'Home' ? 0 : e.key === 'End' ? list.length - 1 : (i + d + list.length) % list.length;
    list[n].focus();
    load(list[n].dataset.kind);
  });
  $id('evRenderClose').addEventListener('click', close);
  $id('evRenderAttach').addEventListener('click', togglePicker);
  $id('evRenderPickGo').addEventListener('click', attach);
  $id('evRenderPickCancel').addEventListener('click', () => hidePicker(true));
  $id('evRenderDownload').addEventListener('click', download);
  $id('evRenderMask').addEventListener('change', (e) => { if (session) { session.opts = { ...session.opts, mask: e.target.checked }; load(session.kind); } });
  $id('evRenderBody').addEventListener('change', (e) => { if (session) { session.opts = { ...session.opts, includeBody: e.target.checked }; load(session.kind); } });
  $id('evRenderFocus').addEventListener('submit', (e) => { e.preventDefault(); applyFocus(); });
  // Esc inside the picker only closes the picker; core's handler closes the modal otherwise.
  modal.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !$id('evRenderPick').hidden) { e.preventDefault(); e.stopImmediatePropagation(); hidePicker(true); }
  }, true);
}

export async function open(kind, params = {}, opts = {}) {
  meta(kind);
  const core = await loadCore();
  const modal = $id('evRenderDialog');
  if (!modal) { core.toast('Evidence render preview is unavailable in this build', 'error'); return; }
  wire(core);
  if (session) { if (session.ctrl) session.ctrl.abort(); revoke(); }
  const p = params || {};
  session = { kind, params: p, opts: { ...DEFAULT_OPTS, ...(p.focus ? { focus: p.focus } : {}) }, ctrl: null, blobUrl: '', blob: null, alt: '', compareSynced: false, opener: opts.opener || document.activeElement };
  findingsLoaded = false;
  const initialFocus = kind === 'flow-focus' && !opts.pick ? '#evRenderFocusText' : '#evRenderClose';
  core.openModal(modal, { onEscape: close, onDismiss: close, initialFocus });
  await load(kind);
  // "Attach image around selection to finding…" lands on the finding picker.
  if (opts.pick && session && session.blob) await togglePicker();
}

export function close() {
  const modal = $id('evRenderDialog');
  epoch++;
  if (session && session.ctrl) session.ctrl.abort();
  revoke();
  const opener = session && session.opener;
  if (compareOptions) compareOptions.dispose();
  session = null;
  const img = $id('evRenderImg');
  if (img) { img.hidden = true; img.removeAttribute('src'); }
  hidePicker(false);
  if (modal) loadCore().then((core) => { core.closeModal(modal); if (opener && opener.isConnected && typeof opener.focus === 'function') opener.focus(); });
}

/* ---- Intruder toolbar: "Preview image" split button ---- */

const INTRUDER_KINDS = ['intruder-timeline', 'intruder-distribution', 'intruder-race', 'intruder-strip'];

// wireIntruderPreview binds the toolbar markup in index.html. Returns
// {update({runId, running, total, results})}, called by tools.js on each render.
export function wireIntruderPreview() {
  const main = $id('intrRenderBtn');
  const caret = $id('intrRenderMenuBtn');
  const menu = $id('intrRenderMenu');
  const status = $id('intrRenderStatus');
  if (!main || !caret || !menu || main.dataset.wired) return null;
  main.dataset.wired = '1';
  let state = toolbarState({});
  let last = 'intruder-timeline';
  let runId = '';
  let lastSpoken = '';

  INTRUDER_KINDS.forEach((k) => {
    const li = document.createElement('button');
    li.type = 'button';
    li.setAttribute('role', 'menuitem');
    li.className = 'evr-menuitem';
    li.dataset.kind = k;
    const t = document.createElement('span');
    t.className = 'evr-menuitem-title';
    t.textContent = KINDS[k].label;
    const h = document.createElement('span');
    h.className = 'evr-menuitem-hint';
    h.textContent = KINDS[k].hint;
    h.dataset.hint = '1';
    li.append(t, h);
    menu.appendChild(li);
  });
  const items = () => [...menu.querySelectorAll('[role="menuitem"]')];

  function say(text) {
    if (!status || text === lastSpoken) return;
    lastSpoken = text;
    status.textContent = text;
  }
  function closeMenu(refocus) {
    if (menu.hidden) return;
    menu.hidden = true;
    caret.setAttribute('aria-expanded', 'false');
    if (refocus) caret.focus();
  }
  function openMenu() {
    if (!state.enabled) { say(state.reason); return; }
    menu.hidden = false;
    caret.setAttribute('aria-expanded', 'true');
    const first = items().find((i) => i.dataset.kind === last) || items()[0];
    if (first) first.focus();
  }
  function launch(kind, opener) {
    if (!state.enabled) { say(state.reason); return; }
    last = kind;
    closeMenu(false);
    open(kind, { runId, timingRecorded: state.timingRecorded }, { opener });
  }
  function apply() {
    const dis = !state.enabled;
    for (const b of [main, caret]) {
      b.setAttribute('aria-disabled', dis ? 'true' : 'false');
      b.title = dis ? state.reason : (state.note || b.dataset.title || '');
    }
    main.title = dis ? state.reason : (state.note ? 'Preview image: ' + state.note : 'Preview image of this run, drawn from recorded data');
    for (const it of items()) {
      const note = !state.timingRecorded && (it.dataset.kind === 'intruder-timeline' || it.dataset.kind === 'intruder-race');
      it.querySelector('[data-hint]').textContent = note ? 'Timing not recorded for this run' : KINDS[it.dataset.kind].hint;
    }
    if (dis) closeMenu(false);
    say(dis ? '' : 'Preview image available' + (state.note ? ': ' + state.note : ''));
  }

  main.addEventListener('click', () => launch(last, main));
  caret.addEventListener('click', () => (menu.hidden ? openMenu() : closeMenu(true)));
  caret.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); openMenu(); }
  });
  menu.addEventListener('click', (e) => { const b = e.target.closest && e.target.closest('[data-kind]'); if (b) launch(b.dataset.kind, caret); });
  menu.addEventListener('keydown', (e) => {
    const list = items();
    const i = list.indexOf(document.activeElement);
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closeMenu(true); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); list[(i + 1) % list.length].focus(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); list[(i - 1 + list.length) % list.length].focus(); }
    else if (e.key === 'Home') { e.preventDefault(); list[0].focus(); }
    else if (e.key === 'End') { e.preventDefault(); list[list.length - 1].focus(); }
    else if (e.key === 'Tab') closeMenu(false);
  });
  document.addEventListener('pointerdown', (e) => { if (!menu.hidden && !menu.contains(e.target) && !caret.contains(e.target)) closeMenu(false); }, true);
  // A disabled-looking control stays focusable (aria-disabled) so its reason is reachable.
  for (const b of [main, caret]) b.addEventListener('click', (e) => { if (!state.enabled) { e.stopImmediatePropagation(); say(state.reason); } }, true);

  apply();
  return {
    update(info) {
      runId = info && info.runId ? String(info.runId) : '';
      state = toolbarState({ ...info, runId });
      apply();
    },
  };
}

if (typeof window !== 'undefined') window.EvidenceRender = { open, close, KINDS, wireIntruderPreview };
