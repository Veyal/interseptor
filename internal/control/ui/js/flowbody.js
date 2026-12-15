// flowbody.js — pure rendering for the Flow Drawer body. Extracted (copied) from
// the History inspector and the legacy flow popup so Proxy's bottom inspector
// and the drawer can share one renderer. No imports and no DOM access: the
// caller injects syntax highlighting and download links, which keeps every
// function runnable under `node --test` and keeps untrusted flow data escaped
// in exactly one place.
//
// flow shape: {id, detail, raw:{req,res}, ws:{frames}, timeline, auth}
// where timeline is GET /api/flows/session-inspect and auth is
// GET /api/flows/{id}/auth-timeline.

export const MAX_RENDER_BYTES = 1024 * 1024;
export const WS_FRAME_CAP = 500;
export const FLAG_WS = 32;
export const DRAWER_WIDTH = { min: 320, max: 640, def: 420 };
export const DRAWER_HEIGHT = { min: 200, max: 720, def: 380 };
export const FLOW_DRAWER_LAYOUTS = ['bottom', 'popup', 'side'];
export const DEFAULT_FLOW_DRAWER_LAYOUT = 'bottom';

export const FLOW_TABS = [
  { id: 'request', label: 'Request' },
  { id: 'response', label: 'Response' },
  { id: 'timeline', label: 'Timeline' },
  { id: 'auth', label: 'Auth' },
  { id: 'ws', label: 'WS' },
];

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const escapeHTML = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ESC[c]);

export const isWebSocketFlow = (detail) => !!detail && ((detail.flags | 0) & FLAG_WS) !== 0;

// The WS tab exists only for WebSocket flows.
export function tabsForFlow(detail) {
  return FLOW_TABS.filter((t) => t.id !== 'ws' || isWebSocketFlow(detail));
}

// Roving tabindex: arrows wrap, Home/End jump, any other key keeps the tab.
export function nextTab(tabs, current, key) {
  const ids = tabs.map((t) => t.id);
  const i = ids.indexOf(current);
  if (i < 0 || !ids.length) return ids[0] || current;
  if (key === 'ArrowRight') return ids[(i + 1) % ids.length];
  if (key === 'ArrowLeft') return ids[(i - 1 + ids.length) % ids.length];
  if (key === 'Home') return ids[0];
  if (key === 'End') return ids[ids.length - 1];
  return current;
}

export function clampDrawerWidth(w, { min = DRAWER_WIDTH.min, max = DRAWER_WIDTH.max } = {}) {
  const n = Number(w);
  if (!Number.isFinite(n)) return Math.min(max, Math.max(min, DRAWER_WIDTH.def));
  return Math.min(max, Math.max(min, Math.round(n)));
}

export function clampDrawerHeight(h, { min = DRAWER_HEIGHT.min, max = DRAWER_HEIGHT.max } = {}) {
  const n = Number(h);
  if (!Number.isFinite(n)) return Math.min(max, Math.max(min, DRAWER_HEIGHT.def));
  return Math.min(max, Math.max(min, Math.round(n)));
}

export function normalizeFlowDrawerLayout(layout) {
  return layout === 'popup' || layout === 'side' ? layout : 'bottom';
}

// stepSibling returns the neighbouring id in the opener's list, or null at the
// ends (no wrap) so j/k never silently jumps across the list.
export function stepSibling(ids, current, delta) {
  if (!Array.isArray(ids)) return null;
  const i = ids.findIndex((x) => Number(x) === Number(current));
  if (i < 0) return null;
  const j = i + delta;
  return j >= 0 && j < ids.length ? ids[j] : null;
}

export function flowUrl(d) {
  if (!d || !d.host) return '';
  const def = (d.scheme === 'https' && d.port === 443) || (d.scheme === 'http' && d.port === 80);
  // A captured IPv6 host is net/url's unbracketed Hostname() ("::1"); rebuild
  // the authority with brackets or the URL shown and copied is invalid.
  const raw = String(d.host);
  // More than one colon means an IPv6 literal, not host:port.
  const host = raw.includes(':') && !raw.startsWith('[') && raw.split(':').length > 2 ? '[' + raw + ']' : raw;
  return (d.scheme || 'http') + '://' + host + (d.port && !def ? ':' + d.port : '') + (d.path || '/');
}

const WS_OPCODES = { 0: 'cont', 1: 'text', 2: 'bin', 8: 'close', 9: 'ping', 10: 'pong' };
export const wsOpcodeName = (o) => WS_OPCODES[o] || '0x' + Number(o).toString(16);

export function wsFramesHTML(frames, limit = WS_FRAME_CAP) {
  if (!Array.isArray(frames) || !frames.length) return '<p class="flow-note">No frames captured yet. Frames appear as the socket exchanges messages.</p>';
  const shown = frames.slice(0, limit);
  const rows = shown.map((f) => {
    const send = f.dir === 'send';
    return `<li class="flow-ws-frame"><span class="flow-ws-dir">${send ? '&#9650; send' : '&#9660; recv'}</span><span class="flow-ws-op">${escapeHTML(wsOpcodeName(f.opcode))}</span><span class="flow-ws-len">${escapeHTML(f.length)} B</span><span class="flow-ws-text">${escapeHTML(f.preview)}</span></li>`;
  }).join('');
  const more = frames.length > shown.length ? `<p class="flow-note">Showing ${shown.length} of ${frames.length} frames.</p>` : '';
  return `<ul class="flow-ws-list">${rows}</ul>${more}`;
}

export function timelineHTML(data) {
  const flows = data && Array.isArray(data.flows) ? data.flows : [];
  const transitions = data && Array.isArray(data.transitions) ? data.transitions : [];
  if (!flows.length && !transitions.length) return '<p class="flow-note">No timeline data for this flow.</p>';
  const chain = flows.map((f) => `<li class="flow-tl-step"><span class="flow-tl-id">#${escapeHTML(f.id)}</span> <span class="flow-tl-req">${escapeHTML(f.method)} ${escapeHTML(f.path)}</span> <span class="flow-tl-status">${escapeHTML(f.status || '-')}</span>${f.redirect ? ` <span class="flow-tl-redirect">&rarr; ${escapeHTML(f.redirect)}</span>` : ''}</li>`).join('');
  const trans = transitions.map((t) => `<li class="flow-tl-trans">${t.confidence === 'hypothesis' ? '<span class="flow-chip">hypothesis</span> ' : ''}<b>${escapeHTML(t.kind)}</b>${t.name ? ' ' + escapeHTML(t.name) : ''}: ${escapeHTML(t.message)}</li>`).join('');
  return `<ol class="flow-tl">${chain}</ol>${trans ? `<ul class="flow-tl-transitions">${trans}</ul>` : ''}`;
}

export function authHTML(data) {
  const steps = data && Array.isArray(data.steps) ? data.steps : [];
  if (!steps.length) return '<p class="flow-note">No captured flows in this login chain.</p>';
  const lost = data.lostAt ? `<p class="flow-note" role="status">Authenticated state appears lost at flow #${escapeHTML(data.lostAt.flowId)} (${escapeHTML(data.lostAt.confidence)}): ${escapeHTML(data.lostAt.reason)}</p>` : '';
  const mfa = data.mfaState ? `<p class="flow-note">MFA: ${escapeHTML(data.mfaState)} (${escapeHTML(data.mfaConfidence)})</p>` : '';
  const rows = steps.map((s) => {
    const events = (s.events || []).map((e) => `<li>${e.confidence === 'hypothesis' ? '<span class="flow-chip">hypothesis</span> ' : ''}<b>${escapeHTML(e.kind)}</b>${e.name ? ' ' + escapeHTML(e.name) : ''}: ${escapeHTML(e.detail)}</li>`).join('');
    return `<li class="flow-tl-step"><span class="flow-tl-id">#${escapeHTML(s.flowId)}</span> <span class="flow-tl-req">${escapeHTML(s.method)} ${escapeHTML(s.path)}</span> <span class="flow-tl-status">${escapeHTML(s.status || '-')}</span>${s.redirect ? ` <span class="flow-tl-redirect">&rarr; ${escapeHTML(s.redirect)}</span>` : ''}${events ? `<ul class="flow-tl-transitions">${events}</ul>` : ''}</li>`;
  }).join('');
  return `${lost}${mfa}<ol class="flow-tl">${rows}</ol>`;
}

const sideKey = (side) => (side === 'req' ? 'req' : 'res');
export const normalizeFlowVariant = (variant) => (variant === 'original' ? 'original' : 'modified');
export function hasOriginalSide(detail, side) {
  if (!detail) return false;
  if (side === 'res') return Boolean(detail.originalResBodyHash || detail.originalResHeaders || detail.originalStatus);
  return Boolean(detail.originalReqBodyHash || detail.originalReqHeaders || detail.originalMethod || detail.originalPath);
}
export function hasOriginalFlow(detail) {
  return hasOriginalSide(detail, 'req') || hasOriginalSide(detail, 'res');
}
export function flowSideMethod(detail, variant = 'modified') {
  if (!detail) return '';
  return normalizeFlowVariant(variant) === 'original' && detail.originalMethod ? detail.originalMethod : (detail.method || '');
}
export function flowSidePath(detail, variant = 'modified') {
  if (!detail) return '';
  return normalizeFlowVariant(variant) === 'original' && detail.originalPath ? detail.originalPath : (detail.path || '');
}
export function flowSideStatus(detail, variant = 'modified') {
  if (!detail) return 0;
  return normalizeFlowVariant(variant) === 'original' && detail.originalStatus ? detail.originalStatus : (detail.status || 0);
}
export function flowSideHeaders(detail, side, variant = 'modified') {
  if (!detail) return null;
  if (normalizeFlowVariant(variant) === 'original') {
    return side === 'res' ? (detail.originalResHeaders || detail.resHeaders || null) : (detail.originalReqHeaders || detail.reqHeaders || null);
  }
  return side === 'res' ? (detail.resHeaders || null) : (detail.reqHeaders || null);
}
export function flowSideLen(detail, side, variant = 'modified') {
  if (!detail) return 0;
  if (normalizeFlowVariant(variant) === 'original') {
    if (side === 'res') return detail.originalResLen != null ? detail.originalResLen : (detail.originalResBodyHash ? 0 : (detail.resLen || 0));
    if (detail.originalReqLen != null) return detail.originalReqLen;
    if (detail.originalReqHeaders || detail.originalMethod || detail.originalPath) return 0;
  }
  return (side === 'req' ? detail.reqLen : detail.resLen) || 0;
}
const activeVariant = (deps, explicit) => normalizeFlowVariant(explicit || (typeof deps?.variant === 'function' ? deps.variant() : deps?.variant));
const lenOf = (detail, side, variant = 'modified') => flowSideLen(detail, side, variant);
const sizeText = (n) => (n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B');

function downloadLink(deps, id, side, variant) {
  const href = deps.downloadHref ? deps.downloadHref(id, side, variant) : '';
  return href ? ` <a class="btn flow-download" href="${escapeHTML(href)}" download>Download body</a>` : '';
}

// rawState tells the drawer whether raw text is worth fetching: never for
// binary bodies or bodies above the render cap.
export function rawState(detail, side, deps = {}, explicitVariant) {
  if (!detail) return 'none';
  const variant = activeVariant(deps, explicitVariant);
  const mime = deps.mimeOf ? deps.mimeOf(detail, side, variant) : '';
  if (deps.isBinaryMime && mime && deps.isBinaryMime(mime)) return 'binary';
  if (lenOf(detail, side, variant) > MAX_RENDER_BYTES) return 'huge';
  return 'text';
}

// browserRenderButton is the "Browser render" action: that captured response is
// served to a real headless Chrome. Only the drawer passes deps.browserRender,
// and only a response with body has something to render.
function browserRenderButton(flow, side, deps, variant) {
  if (side !== 'res' || !deps.browserRender) return '';
  if (!(lenOf(flow.detail, 'res', variant) > 0)) return '';
  return '<button type="button" class="btn flow-browser-render" data-fd-browser-render title="Serve this response to a real headless Chrome and keep what the page does">Browser render</button>';
}

// toolRow lays the response view toggle and the browser-render action out on
// one line above the body.
function toolRow(seg, extra) {
  if (!seg && !extra) return '';
  return '<div class="flow-res-tools">' + seg + extra + '</div>';
}

function rawHTML(flow, side, deps) {
  const detail = flow.detail;
  const variant = activeVariant(deps, flow.variant);
  const state = rawState(detail, side, deps, variant);
  const label = side === 'req' ? 'Request' : 'Response';
  if (state === 'binary') {
    const mime = deps.mimeOf(detail, side, variant);
    const headRaw = deps.headerText ? deps.headerText(detail, side, variant) : '';
    const head = deps.headerText ? `<pre class="flow-raw">${deps.highlight ? deps.highlight(headRaw, side, variant) : escapeHTML(headRaw)}</pre>` : '';
    return `${head}<p class="flow-note">${label} body is ${escapeHTML(mime)} (${sizeText(lenOf(detail, side, variant))}): binary, not rendered.${downloadLink(deps, flow.id, side, variant)}</p>`;
  }
  if (state === 'huge') {
    const tools = toolRow('', browserRenderButton(flow, side, deps, variant));
    return `${tools}<p class="flow-note">${label} body is ${sizeText(lenOf(detail, side, variant))}: not rendered to keep the browser responsive.${downloadLink(deps, flow.id, side, variant)}</p>`;
  }
  const raw = flow.raw && flow.raw[sideKey(side)];
  if (typeof raw !== 'string') return '<p class="flow-note" role="status">Loading ' + label.toLowerCase() + '...</p>';
  const cut = raw.length > MAX_RENDER_BYTES;
  const text = cut ? raw.slice(0, MAX_RENDER_BYTES) : raw;
  const mime = deps.mimeOf ? deps.mimeOf(detail, side, variant) : '';
  const notice = cut ? `<p class="flow-note" role="status">Truncated at 1 MB.${downloadLink(deps, flow.id, side, variant)}</p>` : '';
  if (side === 'res' && deps.renderHTML && mime && /html/i.test(mime)) {
    const view = flow.resView === 'render' ? 'render' : 'raw';
    const seg = '<div class="seg fd-res-seg" role="group" aria-label="Response view">' +
      [['raw', 'Raw'], ['render', 'Render']].map(([v, l]) => `<button type="button" data-fd-res-view="${v}" aria-pressed="${v === view}"${v === view ? ' class="on"' : ''}>${l}</button>`).join('') + '</div>';
    const tools = toolRow(seg, browserRenderButton(flow, side, deps, variant));
    // The page shown in Render is cut at the same 1 MB, so it carries the same
    // notice: a partial document must never look like the whole response.
    const baseUrl = flowUrl({ ...detail, path: flowSidePath(detail, variant) || detail.path });
    if (view === 'render') return tools + deps.renderHTML(text, baseUrl) + notice;
    return tools + `<pre class="flow-raw">${deps.highlight ? deps.highlight(text, side, variant) : escapeHTML(text)}</pre>` + notice;
  }
  const body = deps.highlight ? deps.highlight(text, side, variant) : escapeHTML(text);
  return toolRow('', browserRenderButton(flow, side, deps, variant)) + `<pre class="flow-raw">${body}</pre>${notice}`;
}

// renderFlowBody(flow, tab, deps) -> HTML string. deps: highlight(raw, side),
// downloadHref(id, side), mimeOf(detail, side), isBinaryMime(mime),
// headerText(detail, side), renderHTML(raw, url) (enables the HTML Response
// Raw/Render toggle; flow.resView selects the view), browserRender (enables the
// "Browser render" action in the response view; the drawer wires its click).
// Unknown tabs and missing flows render nothing.
export function renderFlowBody(flow, tab, deps = {}) {
  if (!flow || !flow.detail) return '';
  switch (tab) {
    case 'request': return rawHTML(flow, 'req', deps);
    case 'response': return rawHTML(flow, 'res', deps);
    case 'timeline': return timelineHTML(flow.timeline);
    case 'auth': return authHTML(flow.auth);
    case 'ws': return wsFramesHTML(flow.ws && flow.ws.frames);
    default: return '';
  }
}

// linkedFindings lists the findings that already reference a flow, either as an
// evidence block or in the legacy flow list.
export function linkedFindings(findings, flowId) {
  const id = Number(flowId);
  if (!Array.isArray(findings) || !Number.isFinite(id)) return [];
  return findings
    .filter((f) => f && ((Array.isArray(f.blocks) && f.blocks.some((b) => b && b.type === 'flow' && Number(b.flowId) === id)) || (Array.isArray(f.flows) && f.flows.some((x) => Number(x && x.id != null ? x.id : x) === id))))
    .map((f) => ({ id: f.id, title: String(f.title || ''), severity: f.severity || '' }));
}
