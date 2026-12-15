// browserrender-model.js — pure logic for the flow inspector's "Browser render"
// panel: the render request, the evidence normalizer the panel renders from, the
// captions, and the status-aware failure guidance. No DOM and no imports, so
// every function runs under `node --test`.

// Defaults mirror GET /api/flows/{id}/browser-render.
export const BROWSER_RENDER_DEFAULTS = Object.freeze({
  timeoutMs: 20000,
  width: 1280,
  height: 900,
  fullPage: true,
  dom: true,
  console: true,
});

const MIN_TIMEOUT = 1000;
const MAX_TIMEOUT = 60000;
const MIN_VIEWPORT = 200;
const MAX_VIEWPORT = 4000;

// positiveFlowId returns a flow id or 0, so a NaN never reaches a URL.
export function positiveFlowId(flowId) {
  const id = Number(flowId);
  return Number.isSafeInteger(id) && id > 0 ? id : 0;
}

// intIn clamps an option to its documented range; an unset or non-numeric
// value falls back to the default rather than sending garbage to a 5s render.
export function intIn(value, def, min, max) {
  const n = Number(value);
  if (!Number.isInteger(n)) return def;
  return Math.min(max, Math.max(min, n));
}

// boolOr keeps an explicit boolean and falls back otherwise.
export function boolOr(value, def) {
  return typeof value === 'boolean' ? value : def;
}

// renderOptions validates a caller's options and fills the defaults.
export function renderOptions(opts = {}) {
  return {
    timeoutMs: intIn(opts.timeoutMs, BROWSER_RENDER_DEFAULTS.timeoutMs, MIN_TIMEOUT, MAX_TIMEOUT),
    width: intIn(opts.width, BROWSER_RENDER_DEFAULTS.width, MIN_VIEWPORT, MAX_VIEWPORT),
    height: intIn(opts.height, BROWSER_RENDER_DEFAULTS.height, MIN_VIEWPORT, MAX_VIEWPORT),
    fullPage: boolOr(opts.fullPage, BROWSER_RENDER_DEFAULTS.fullPage),
    dom: boolOr(opts.dom, BROWSER_RENDER_DEFAULTS.dom),
    console: boolOr(opts.console, BROWSER_RENDER_DEFAULTS.console),
  };
}

// browserRenderURL builds the GET the panel calls. The panel always asks for the
// JSON evidence (not the PNG format) because it needs the dialogs and console.
export function browserRenderURL(flowId, opts = {}) {
  const id = positiveFlowId(flowId);
  if (!id) throw new Error('a flow id is required');
  const o = renderOptions(opts);
  const q = new URLSearchParams();
  q.set('format', 'json');
  q.set('timeoutMs', String(o.timeoutMs));
  q.set('width', String(o.width));
  q.set('height', String(o.height));
  q.set('fullPage', o.fullPage ? '1' : '0');
  q.set('dom', o.dom ? '1' : '0');
  q.set('console', o.console ? '1' : '0');
  return '/api/flows/' + id + '/browser-render?' + q.toString();
}

// browserRenderPNGURL is the image representation, used when a screenshot is too
// large to inline in the JSON answer (the panel links to it instead).
export function browserRenderPNGURL(flowId, opts = {}) {
  return browserRenderURL(flowId, opts).replace('format=json', 'format=png');
}

// browserRenderAttachBody is the POST body for "attach to finding".
export function browserRenderAttachBody(flowId, opts = {}) {
  const id = positiveFlowId(flowId);
  if (!id) throw new Error('a flow id is required');
  const o = renderOptions(opts);
  const body = {
    flowId: id,
    timeoutMs: o.timeoutMs,
    width: o.width,
    height: o.height,
    fullPage: o.fullPage,
    dom: o.dom,
    console: o.console,
  };
  if (typeof opts.caption === 'string' && opts.caption.trim()) body.caption = opts.caption.trim().slice(0, 300);
  if (typeof opts.role === 'string' && opts.role.trim()) body.role = opts.role.trim();
  if (typeof opts.proof === 'string' && opts.proof.trim()) body.proof = opts.proof.trim();
  return body;
}

// oneLine flattens hostile page text for a single UI line.
export function oneLine(value) {
  return String(value == null ? '' : value)
    .replace(/[\r\n\t]+/g, ' ')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .trim();
}

// clip cuts a string to n characters with an ellipsis.
export function clip(value, n) {
  const s = String(value == null ? '' : value);
  if (!Number.isFinite(n) || n <= 0 || s.length <= n) return s;
  return s.slice(0, n) + '…';
}

// dialogRows normalizes dialogs. `type` is constrained to the documented set so
// a hostile page cannot style itself as something else.
export function dialogRows(evidence) {
  const list = Array.isArray(evidence && evidence.dialogs) ? evidence.dialogs : [];
  const known = { alert: true, confirm: true, prompt: true, beforeunload: true };
  return list
    .filter((d) => d && typeof d === 'object')
    .map((d) => {
      const type = String(d.type || 'alert').toLowerCase();
      return { type: known[type] ? type : 'dialog', message: oneLine(d.message), url: oneLine(d.url) };
    });
}

// consoleLevelClass maps a console level to the styling class the panel uses.
export function consoleLevelClass(level) {
  const l = String(level || '').toLowerCase();
  if (l === 'error' || l === 'assert') return 'br-level-error';
  if (l === 'warning' || l === 'warn') return 'br-level-warn';
  if (l === 'info') return 'br-level-info';
  if (l === 'debug' || l === 'verbose') return 'br-level-debug';
  return 'br-level-log';
}

// consoleRows normalizes console entries, marking browser-log entries (CSP and
// network errors arrive there, not through console.*).
export function consoleRows(evidence) {
  const list = Array.isArray(evidence && evidence.console) ? evidence.console : [];
  return list
    .filter((c) => c && typeof c === 'object')
    .map((c) => ({
      level: oneLine(c.level) || 'log',
      text: oneLine(c.text),
      source: oneLine(c.source) || 'console',
      cls: consoleLevelClass(c.level),
    }));
}

// exceptionRows normalizes uncaught exceptions.
export function exceptionRows(evidence) {
  const list = Array.isArray(evidence && evidence.exceptions) ? evidence.exceptions : [];
  return list
    .filter((e) => e && typeof e === 'object')
    .map((e) => ({
      text: oneLine(e.text),
      url: oneLine(e.url),
      line: Number.isFinite(Number(e.lineNumber)) ? Number(e.lineNumber) : 0,
    }));
}

// blockedRows normalizes the blocked-request tally.
export function blockedRows(evidence) {
  const list = Array.isArray(evidence && evidence.blocked) ? evidence.blocked : [];
  return list
    .filter((b) => b && typeof b === 'object')
    .map((b) => ({ host: oneLine(b.host), count: Number.isFinite(Number(b.count)) ? Number(b.count) : 0 }));
}

// warningsOf keeps the render warnings, which are load-bearing evidence.
export function warningsOf(evidence) {
  const list = Array.isArray(evidence && evidence.warnings) ? evidence.warnings : [];
  return list.map(oneLine).filter(Boolean);
}

// normalizeEvidence turns the JSON answer into the flat shape the panel renders,
// defaulting every field so a sparse reply cannot produce "undefined" in the UI.
export function normalizeEvidence(raw) {
  const ev = raw && typeof raw === 'object' ? raw : {};
  return {
    png: typeof ev.png === 'string' ? ev.png : '',
    pngOmitted: ev.pngOmitted === true,
    bytes: Number.isFinite(Number(ev.bytes)) ? Number(ev.bytes) : 0,
    dialogs: dialogRows(ev),
    console: consoleRows(ev),
    exceptions: exceptionRows(ev),
    blocked: blockedRows(ev),
    warnings: warningsOf(ev),
    renderedDom: typeof ev.renderedDom === 'string' ? ev.renderedDom : '',
    title: oneLine(ev.title),
    finalUrl: oneLine(ev.finalUrl),
    navigationError: oneLine(ev.navigationError),
    renderMs: Number.isFinite(Number(ev.timings && ev.timings.renderMs)) ? Number(ev.timings.renderMs) : 0,
  };
}

// evidenceSummary is the one-line headline above the panel.
export function evidenceSummary(evidence) {
  const e = evidence || {};
  const d = (e.dialogs || []).length;
  const c = (e.console || []).length;
  const x = (e.exceptions || []).length;
  const parts = [
    d + (d === 1 ? ' dialog' : ' dialogs'),
    c + (c === 1 ? ' console entry' : ' console entries'),
    x + (x === 1 ? ' exception' : ' exceptions'),
  ];
  return parts.join(' · ');
}

// dataURL turns the base64 PNG into a data URL, or '' when there is no image.
export function dataURL(png) {
  return typeof png === 'string' && png ? 'data:image/png;base64,' + png : '';
}

// defaultCaption mirrors the server's default caption so an operator can see it
// before attaching.
export function defaultCaption(flowId, evidence) {
  const id = positiveFlowId(flowId);
  let caption = 'Browser render of flow ' + id;
  const dialogs = dialogRows(evidence);
  if (dialogs.length) caption += ' — ' + dialogs[0].type + '(): ' + clip(dialogs[0].message, 80);
  return caption;
}

// screenshotAlt describes the image for a screen reader without repeating the
// whole evidence.
export function screenshotAlt(flowId, evidence) {
  const id = positiveFlowId(flowId);
  const shot = evidence && evidence.bytes ? 'Browser screenshot of flow ' + id : 'No browser screenshot for flow ' + id;
  const dialogs = dialogRows(evidence);
  return dialogs.length ? shot + ', with ' + dialogs.length + ' dialog(s) fired' : shot;
}

// domBytes reports the DOM size for the collapsible header.
export function domBytes(evidence) {
  return evidence && typeof evidence.renderedDom === 'string' ? evidence.renderedDom.length : 0;
}

// failureText turns a failed render into what the operator should do next. The
// 503-no-browser case carries the install hint from the server, which is the
// only place that knows the platform-specific wording.
export function failureText(err) {
  const status = Number(err && err.status) || 0;
  const message = oneLine((err && err.message) || 'request failed');
  if (status === 503) {
    if (/time(s|d)? ?out|timed out|deadline/i.test(message)) {
      return 'The render timed out before the page settled. Retry, or raise timeoutMs (the limit is 60000).';
    }
    return message + (/install-chrome|INTERSEPTOR_CHROME/i.test(message)
      ? ''
      : ' Run interseptor install-chrome or set INTERSEPTOR_CHROME.');
  }
  if (status === 413) return 'This response body is over the 24 MiB render cap: it is too large to read as evidence.';
  if (status === 404) return 'This flow has no stored response body to render.';
  if (status === 422) return message;
  return message;
}
