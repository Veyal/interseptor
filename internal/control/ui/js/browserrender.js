// browserrender.js — the Flow Drawer's "Browser render" panel.
//
// The action appears in the response view (flowbody.js) when the selected flow
// has a response body. Opening it fetches GET /api/flows/{id}/browser-render and
// shows what a real headless Chrome did with the captured response: the
// screenshot, the dialogs the page opened (the XSS proof), console output,
// uncaught exceptions, warnings, blocked HTTP requests, the rendered DOM, and — when
// UI finding editing is on — an "Attach to finding" control that posts
// POST /api/findings/{id}/browser-render (source=browser_screenshot).
//
// Renders are serialized server-side and take 2-5 s, so the panel says what it
// is doing instead of looking hung, and a 503 explains install-chrome or a
// timeout. Every string from the page is set with textContent: the evidence is
// hostile data, never markup. Pure logic lives in browserrender-model.js.

import {
  BROWSER_RENDER_DEFAULTS, browserRenderURL, browserRenderPNGURL, browserRenderAttachBody,
  normalizeEvidence, evidenceSummary, dataURL, defaultCaption, screenshotAlt, domBytes,
  failureText, oneLine,
} from './browserrender-model.js';

let corePromise = null;
const loadCore = () => corePromise || (corePromise = import('./core.js'));

const id = (name) => document.getElementById(name);
let ui = null;
let findingsCache = null; // [{ id, title, severity }] — fetched once, re-picked per panel
const session = { flowId: 0, evidence: null, epoch: 0, loading: false, controller: null };

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text != null) node.textContent = String(text);
  return node;
}

function button(label, cls, onClick) {
  const b = el('button', 'btn ' + (cls || ''), label);
  b.type = 'button';
  if (onClick) b.addEventListener('click', onClick);
  return b;
}

/* ---- markup (built once, on first open) ---- */

function build() {
  if (ui) return ui;
  const overlay = el('div', 'modal-overlay br-overlay');
  overlay.id = 'brDialog';
  const shell = el('div', 'modal-shell br-shell');
  shell.setAttribute('role', 'dialog');
  shell.setAttribute('aria-modal', 'true');
  shell.setAttribute('aria-labelledby', 'brTitle');

  const head = el('div', 'row modal-shell-head');
  const title = el('span', 'modal-shell-title', 'Browser render');
  title.id = 'brTitle';
  const meta = el('span', 'br-meta');
  meta.id = 'brMeta';
  const close = el('button', 'btn br-close');
  close.id = 'brClose';
  close.type = 'button';
  close.setAttribute('aria-label', 'Close browser render');
  close.innerHTML = '<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-close"/></svg>';
  head.append(title, meta, el('div', 'spacer'), close);

  const status = el('p', 'br-status');
  status.id = 'brStatus';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');

  const body = el('div', 'modal-shell-body br-body');
  body.id = 'brBody';

  const foot = el('div', 'modal-shell-foot br-foot');
  const download = button('Download PNG', '');
  download.id = 'brDownload';
  download.disabled = true;
  const reload = button('Render again', '');
  reload.id = 'brReload';
  foot.append(download, reload, el('div', 'spacer'), button('Close', '', () => closePanel()));

  shell.append(head, status, body, foot);
  overlay.append(shell);
  document.body.append(overlay);

  ui = { overlay, meta, status, body, download, reload };
  close.addEventListener('click', () => closePanel());
  download.addEventListener('click', () => void downloadPNG());
  reload.addEventListener('click', () => void load(true));
  return ui;
}

/* ---- panel lifecycle ---- */

export function openBrowserRender(flowId, opts = {}) {
  const n = Number(flowId);
  if (!Number.isSafeInteger(n) || n <= 0) return;
  const u = build();
  session.flowId = n;
  session.evidence = null;
  session.epoch++;
  void loadCore().then((core) => {
    core.openModal(u.overlay, { initialFocus: '#brClose', onEscape: closePanel, onDismiss: closePanel });
    void load(false, opts);
  });
}

function closePanel() {
  if (!ui) return;
  session.epoch++;
  if (session.controller) { session.controller.abort(); session.controller = null; }
  void loadCore().then((core) => core.closeModal(ui.overlay));
}

/* ---- loading / error / evidence ---- */

function setStatus(text) {
  if (ui) ui.status.textContent = text || '';
}

function clearBody() {
  if (ui) ui.body.textContent = '';
}

function showLoading() {
  const u = build();
  clearBody();
  u.meta.textContent = 'flow ' + session.flowId;
  u.status.textContent = 'Rendering in headless Chrome…';
  const box = el('div', 'br-loading');
  box.append(
    el('p', 'br-loading-title', 'Rendering in headless Chrome…'),
    el('p', 'br-note', 'A render takes a few seconds and runs one at a time server-side. The render is network-contained: the only bytes the browser can receive are the stored response; every HTTP request is served from the stored bytes or failed, and every other connection attempt — WebSocket, preconnect, DNS, WebRTC — is broken at the network layer by a dead loopback proxy. Connection attempts surface as console errors, not in the blocked tally.'),
  );
  u.body.append(box);
  u.download.disabled = true;
}

function showError(err) {
  const u = build();
  clearBody();
  u.status.textContent = '';
  u.download.disabled = true;
  const box = el('div', 'br-error');
  box.setAttribute('role', 'alert');
  box.append(el('p', 'br-error-text', failureText(err)));
  const retry = button('Retry render', 'accent', () => void load(true));
  box.append(retry);
  u.body.append(box);
}

async function load(force, opts = {}) {
  const flowId = session.flowId;
  if (!flowId) return;
  const epoch = ++session.epoch;
  if (session.controller) session.controller.abort();
  showLoading();
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  session.controller = controller;
  const want = {
    timeoutMs: opts.timeoutMs || BROWSER_RENDER_DEFAULTS.timeoutMs,
    width: opts.width,
    height: opts.height,
    fullPage: opts.fullPage,
    dom: opts.dom,
    console: opts.console,
  };
  try {
    const core = await loadCore();
    const raw = await core.api(browserRenderURL(flowId, want), controller ? { signal: controller.signal } : {});
    if (epoch !== session.epoch) return;
    session.evidence = normalizeEvidence(raw);
    render(flowId, session.evidence);
    if (force) setStatus('Re-rendered in headless Chrome.');
  } catch (e) {
    if (epoch !== session.epoch || (e && e.name === 'AbortError')) return;
    session.evidence = null;
    showError(e);
  } finally {
    if (session.controller === controller) session.controller = null;
  }
}

function render(flowId, ev) {
  const u = build();
  clearBody();
  const image = dataURL(ev.png);
  u.download.disabled = !image;
  u.status.textContent = '';
  u.meta.textContent = 'flow ' + flowId + ' · ' + evidenceSummary(ev) + (ev.renderMs ? ' · ' + ev.renderMs + ' ms' : '');

  /* screenshot */
  const figure = el('figure', 'br-shot');
  if (image) {
    const img = el('img', 'br-img');
    img.src = image;
    img.alt = screenshotAlt(flowId, ev);
    img.decoding = 'async';
    img.tabIndex = 0;
    img.setAttribute('role', 'button');
    img.setAttribute('aria-label', 'Zoom the screenshot to its full width');
    const zoom = () => figure.classList.toggle('is-zoomed');
    img.addEventListener('click', zoom);
    img.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      e.preventDefault();
      zoom();
    });
    figure.append(img, el('figcaption', 'br-shot-cap',
      'Click or press Enter on the screenshot to zoom to its full width. A real browser screenshot cannot be masked: it shows what the page showed.'));
  } else {
    const pngURL = browserRenderPNGURL(flowId, {});
    const note = ev.pngOmitted
      ? 'The screenshot is over the 1 MiB JSON cap, so it is not inlined here. '
      : 'The browser produced no screenshot. ';
    const line = el('p', 'br-noshot', note);
    if (ev.pngOmitted) {
      const a = el('a', 'br-png-link', 'Open the PNG image');
      a.href = pngURL;
      a.target = '_blank';
      a.rel = 'noopener';
      line.append(a);
    }
    figure.append(line);
  }
  u.body.append(figure);

  /* dialogs: the execution proof comes first */
  if (ev.dialogs.length) {
    const sec = section('Dialogs — execution proof', ev.dialogs.length + (ev.dialogs.length === 1 ? ' dialog' : ' dialogs'));
    sec.classList.add('br-dialogs');
    const list = el('ol', 'br-dialog-list');
    for (const d of ev.dialogs) {
      const item = el('li', 'br-dialog');
      const kind = el('code', 'br-dialog-kind', d.type + '()');
      const msg = el('span', 'br-dialog-msg', d.message || '(empty message)');
      item.append(kind, msg);
      list.append(item);
    }
    sec.append(list);
    u.body.append(sec);
  }

  /* console */
  if (ev.console.length) {
    const sec = section('Console', ev.console.length + (ev.console.length === 1 ? ' entry' : ' entries'));
    const list = el('ol', 'br-console-list');
    for (const c of ev.console) {
      const item = el('li', 'br-console ' + c.cls);
      item.append(el('span', 'br-console-level', c.level), el('span', 'br-console-text', c.text));
      if (c.source === 'browser') item.append(el('span', 'br-console-source', 'browser log'));
      list.append(item);
    }
    sec.append(list);
    u.body.append(sec);
  }

  /* exceptions */
  if (ev.exceptions.length) {
    const sec = section('Uncaught exceptions', ev.exceptions.length + (ev.exceptions.length === 1 ? ' exception' : ' exceptions'));
    const list = el('ul', 'br-exc-list');
    for (const x of ev.exceptions) {
      const item = el('li', 'br-exc');
      item.append(el('span', 'br-exc-text', x.text));
      const where = x.url ? x.url + (x.line ? ':' + x.line : '') : '';
      if (where) item.append(el('span', 'br-exc-where', where));
      list.append(item);
    }
    sec.append(list);
    u.body.append(sec);
  }

  /* warnings: load-bearing evidence, never decoration */
  if (ev.warnings.length) {
    const sec = section('Warnings', ev.warnings.length + (ev.warnings.length === 1 ? ' warning' : ' warnings'));
    sec.classList.add('br-warnings');
    const list = el('ul', 'br-warn-list');
    for (const w of ev.warnings) list.append(el('li', 'br-warn', w));
    sec.append(list, el('p', 'br-note', 'Include these in the finding write-up: they say how the rendered evidence differs from the wire bytes.'));
    u.body.append(sec);
  }

  /* blocked HTTP requests: only what the interception saw */
  if (ev.blocked.length) {
    const sec = section('Blocked HTTP requests', '');
    const parts = ev.blocked.map((b) => b.host + ' ×' + b.count);
    sec.append(el('p', 'br-blocked', parts.join(', ')));
    sec.append(el('p', 'br-note', 'blocked lists only the HTTP requests the interception saw: the hosts above were served from the stored bytes or failed. Other connection attempts (WebSocket, preconnect, DNS, WebRTC) are broken at the network layer by a dead loopback proxy and appear as console errors instead.'));
    u.body.append(sec);
  }

  /* meta */
  const dl = el('dl', 'br-meta-list');
  metaRow(dl, 'Title', ev.title || '(none)');
  metaRow(dl, 'Final URL', ev.finalUrl || '(none)');
  metaRow(dl, 'Render time', ev.renderMs ? ev.renderMs + ' ms' : 'not recorded');
  if (ev.navigationError) metaRow(dl, 'Navigation error', ev.navigationError);
  u.body.append(dl);

  /* rendered DOM */
  if (ev.renderedDom) {
    const details = el('details', 'br-section br-dom');
    details.append(el('summary', 'br-dom-summary', 'Rendered DOM (' + domBytes(ev) + ' characters)'));
    details.append(el('pre', 'br-dom-pre', ev.renderedDom));
    u.body.append(details);
  }

  u.body.append(attachSection(flowId, ev));
}

function section(heading, hint) {
  const sec = el('section', 'br-section');
  const h = el('h3', 'br-section-title', heading);
  if (hint) h.append(el('span', 'br-section-hint', hint));
  sec.append(h);
  return sec;
}

function metaRow(dl, label, value) {
  dl.append(el('dt', 'br-meta-key', label), el('dd', 'br-meta-value', value));
}

/* ---- attach to finding ---- */

function attachSection(flowId, ev) {
  const sec = el('section', 'br-section br-attach');
  sec.append(el('h3', 'br-section-title', 'Attach to finding'));
  const note = el('p', 'br-note',
    'Attaches this screenshot as source=browser_screenshot (real browser proof) plus a text summary of the dialogs, console, exceptions and warnings.');
  const row = el('div', 'br-attach-row');
  const select = el('select', 'br-attach-select');
  select.id = 'brFinding';
  select.setAttribute('aria-label', 'Finding to attach the browser render to');
  const caption = el('input', 'br-attach-caption');
  caption.id = 'brCaption';
  caption.type = 'text';
  caption.maxLength = 300;
  caption.placeholder = defaultCaption(flowId, ev);
  caption.setAttribute('aria-label', 'Evidence caption');
  const go = button('Attach', 'accent', () => void attach(go, select, caption, status));
  go.id = 'brAttachGo';
  const status = el('span', 'br-attach-status');
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  row.append(select, caption, go);
  sec.append(note, row, status);

  void loadCore().then(() => fillFindings(select, go, status));
  return sec;
}

// fillFindings populates a freshly built picker from the cached list, fetching it
// once. Each render() builds new controls, so this must never early-return on a
// module flag without populating the select it was given.
async function fillFindings(select, go, status) {
  if (!findingsCache) {
    status.textContent = 'Loading findings…';
    try {
      const core = await loadCore();
      const data = await core.api('/api/findings');
      const list = Array.isArray(data && data.findings) ? data.findings.filter((f) => f && Number(f.id) > 0) : [];
      findingsCache = list.map((f) => ({ id: Number(f.id), title: oneLine(f.title || 'Untitled'), severity: oneLine(f.severity || '') }));
    } catch (e) {
      status.textContent = 'Could not load findings: ' + failureText(e);
      go.disabled = true;
      return;
    }
  }
  const list = findingsCache;
  select.textContent = '';
  const placeholder = el('option', '', list.length ? 'Choose a finding…' : 'No findings yet');
  placeholder.value = '';
  select.append(placeholder);
  for (const f of list.slice(0, 200)) {
    const o = el('option', '', '#' + f.id + ' ' + f.title + (f.severity ? ' (' + f.severity + ')' : ''));
    o.value = String(f.id);
    select.append(o);
  }
  go.disabled = !list.length;
  status.textContent = list.length > 200
    ? 'Showing the first 200 findings; older findings are attached from the MCP/API path.'
    : '';
}

async function attach(go, select, caption, status) {
  const core = await loadCore();
  if (!core.requireFindingsEditing()) return;
  const findingId = Number(select.value);
  if (!Number.isSafeInteger(findingId) || findingId <= 0) {
    status.textContent = 'Choose a finding first.';
    select.focus();
    return;
  }
  const body = browserRenderAttachBody(session.flowId, { caption: caption.value, role: 'result' });
  go.disabled = true;
  go.setAttribute('aria-busy', 'true');
  try {
    await core.api('/api/findings/' + findingId + '/browser-render', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    });
    status.textContent = 'Attached to finding #' + findingId + ' as source=browser_screenshot.';
    core.toast('Browser render attached to finding #' + findingId, 'success');
    findingsCache = null; // a new finding may be attachable on the next open
    try {
      const ps = (await import('./project-state.js')).projectState;
      await ps.refresh({ reason: 'attach' });
    } catch (e) { /* counters only */ }
  } catch (e) {
    status.textContent = 'Attach failed: ' + failureText(e);
    core.toastError('Attach failed', e);
  } finally {
    go.disabled = false;
    go.removeAttribute('aria-busy');
  }
}

/* ---- download ---- */

async function downloadPNG() {
  const ev = session.evidence;
  if (!ev || !ev.png) return;
  try {
    const core = await loadCore();
    const bin = atob(ev.png);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    await core.saveFile(new Blob([bytes], { type: 'image/png' }), 'flow-' + session.flowId + '-browser.png', 'image/png');
  } catch (e) {
    const core = await loadCore();
    core.toastError('Download failed', e);
  }
}
