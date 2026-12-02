import { renderFindingRevisions, bindFindingRevisions, openDeletedFindings } from './finding-revisions.js';
import { $, icon, findingsEditable, enableFindingsEditing, toggleFindingsEditing, requireFindingsEditing, assertFindingsWritable, FINDINGS_EDITING_OFF, registerProjectSwitchGuard, copyImageButton, esc, escAttr, state, toast, api, openModal, closeModal, renderMD, uiPrompt, uiConfirm, methodColor, statusColor, renderLoadError, projectStorageKey, toastError, copyText, openCtxMenu, highlightHTTP, prettify, RENDER_CAP, initUiSelects, closeAllUiSelects, bodyMime, isBinaryMime, headerBlockText, flowBodyDownloadHref, saveFile } from './core.js';
import { FORMAT_CHOICES, TRACKER_CHOICES, findingReportURL, findingReportName, findingExportURL, findingExportName } from './report-preflight-model.js';
registerProjectSwitchGuard(()=>findingDrafts.hasAny()||cvssPreviewDrafts.hasAny()||bodySaveTimers.size||bodySavesInFlight||findingWritesInFlight||findingAttachPending.size||findingDeletesPending.size||findingEvidenceWrites.size?'Save or retry Findings before switching projects.':'');
import { filterFindingRecords, parseFindingRoute, findingSectionForGap, createFindingDraftStore } from './finding-workspace.js';
import { findingRouteTarget, ANCHOR_IDS, buildReproductionSteps, timelineHTML, readDocumentHTML, readPropertiesHTML, stepElementId } from './finding-document.js';
import { renderAffectedTargets, renderProofReview, bindFindingAssessment, renderEvidenceCapabilities } from './finding-assessment.js';
import { evidenceSourceLabel } from './evidence-attach.js';
// Flow evidence opens in the one unified inspector (the Flow Drawer) through
// core's openFlow/closeFlow hooks; the separate centered flowmodal.js is gone.
import { openFlow, closeFlow } from './core.js';
import { sendToRepeater } from './tools.js';
import { renderCvssEditor, bindCvssEditor } from './cvss.js';
import { titleLimitMessage, carryToFullForm } from './finding-title-model.js';
import { readinessMeterHTML } from './readiness-meter.js';
import { evidenceTrayHTML, wireEvidenceTray, showUndoToast } from './evidence-tray.js';
import { createSplitPane } from './split.js';
import { projectState } from './project-state.js';
import { createWindowedList } from './windowed-list.js';
import { buildRows, stepIndex, stickyState } from './list-rows-model.js';

// Generated (never real visual proof) image sources, including evidence_render.
const GENERATED_SOURCES = ['flow_preview', 'generated_image', 'evidence_render'];
const isGeneratedSource = source => GENERATED_SOURCES.includes(source);
const sourceLabel = evidenceSourceLabel;

// Findings tab: the human reviews/curates the project's vulnerability findings.
// Each finding has a narrative body — an ordered sequence of text blocks (markdown)
// and flow-reference blocks (PoC request/response) interleaved freely, like a report.

const STATUSES = ['open', 'needs_verification', 'verified', 'false_positive', 'wont_fix', 'ignored', 'fixed'];
const STATUS_ORDER = ['needs_verification', 'open', 'verified', 'fixed', 'wont_fix', 'false_positive', 'ignored'];
const IGNORE_REASONS = [
  "Low impact / Client won't care",
  "Accepted risk / Compensating controls",
  "Out of scope / Third-party",
  "Informational / Best practice only",
  "Duplicate finding",
];
let findings = [], selFinding = null, findTagFilter = '', findTagCounts = [];
let findingsLoadStateEl = null;
let findingsLoadEpoch=0;
let findingPickEpoch=0;
const findingAttachPending=new Set();
const findingDeletesPending = new Set();
const findingEvidenceWrites = new Map();

function findingsLoadState() {
  if (findingsLoadStateEl?.isConnected) return findingsLoadStateEl;
  const list = $('#findList');
  if (!list) return null;
  findingsLoadStateEl = document.createElement('div');
  findingsLoadStateEl.id = 'findingsLoadState';
  findingsLoadStateEl.className = 'tls-diag-banner';
  findingsLoadStateEl.setAttribute('role', 'status');
  findingsLoadStateEl.setAttribute('aria-live', 'polite');
  list.parentNode?.insertBefore(findingsLoadStateEl, list);
  return findingsLoadStateEl;
}
// Default Read/report view; Edit toggles the block editor.
let findEditMode = false;
// Findings are editable by default; the UI writes only when findings.uiEditing is on.
// The gate (findingsEditable / requireFindingsEditing) lives in core.js.
function syncFindEditingToggleBusy() {
  const src = $('#findingsUIEditingToggle');
  const btn = $('#findEditingToggle');
  if (!btn) return;
  const busy = !!(src && (src.getAttribute('aria-busy') === 'true' || src.disabled));
  if (busy) btn.setAttribute('aria-busy', 'true');
  else btn.removeAttribute('aria-busy');
}
function syncFindingsEditChrome(){
  const on = findingsEditable();
  // CSS hides every static control that only exists to write a finding.
  document.documentElement.dataset.findingsEditing = on ? 'on' : 'off';
  for (const id of ['findNew', 'findEmptyNew']) { const b = $('#' + id); if (b) b.hidden = !on; }
  const toggle = $('#findEditingToggle');
  if (toggle) {
    toggle.classList.toggle('on', on);
    toggle.setAttribute('aria-pressed', on ? 'true' : 'false');
    toggle.setAttribute('aria-label', on
      ? 'Findings editing is on. Switch to agent-only lock.'
      : 'Agent-only lock is active. Switch to editing on.');
    toggle.title = on
      ? 'Findings editing is on — click to lock for agent-only mode'
      : 'Agent-only lock — click to enable UI editing';
    toggle.innerHTML = `${icon(on ? 'lock-open' : 'lock')}<span class="lbl-long">${on ? 'Editing on' : 'Agent-only lock'}</span><span class="lbl-short">${on ? 'Editing' : 'Locked'}</span>`;
  }
  syncFindEditingToggleBusy();
}
let findSection = 'overview';
let findSearch = '', findSeverityFilter = '', findStatusFilter = '';
const FIND_GROUP_KEY = () => projectStorageKey('findings.groupBySeverity');
const FIND_SORT_KEY = () => projectStorageKey('findings.sortBy');
let findGroupBySeverity = true, findGroupKeyLoaded = '', findSortKeyLoaded = '';
function readFindGroupBySeverity() { try { return localStorage.getItem(FIND_GROUP_KEY()) !== '0'; } catch { return true; } }
function setFindGroupBySeverity(on) {
  findGroupBySeverity = !!on;
  try { localStorage.setItem(FIND_GROUP_KEY(), findGroupBySeverity ? '1' : '0'); } catch { /* not persisted */ }
  syncFindFilterButton();
  renderFindings();
}
function readFindSortBy() { try { return localStorage.getItem(FIND_SORT_KEY()) || 'status'; } catch { return 'status'; } }
let findSortBy = readFindSortBy();
export function setFindSortBy(s) {
  findSortBy = s || 'status';
  try { localStorage.setItem(FIND_SORT_KEY(), findSortBy); } catch { /* not persisted */ }
  renderFindings();
}
let renderedFindingKey = '';
let findingNavigationEpoch = 0;
const findingEvidenceReads = new Set();

function findingHref(id, section = findSection) { return `#finding-${id}/${section}`; }
function rememberFindingRoute(id, section = findSection) {
  const hash = findingHref(id, section);
  if (location.hash !== hash) history.pushState(null, '', hash);
}

// The four old panels are anchors in one scrolling document. Report prep (the
// old Remediation and Review panels) is a fold in the properties rail; below the
// rail's container breakpoint the rail itself is a disclosure.
let findRailOpen = false;
function setFindRailOpen(box, open) {
  findRailOpen = !!open;
  const rail = box?.querySelector('#findRail');
  rail?.classList.toggle('is-open', findRailOpen);
  rail?.querySelector('.find-rail-toggle')?.setAttribute('aria-expanded', String(findRailOpen));
}
function revealInRail(box, el) {
  if (!el || !box?.querySelector('#findRail')?.contains(el)) return;
  setFindRailOpen(box, true);
  const prep = el.closest('details');
  if (prep) prep.open = true;
}

function activateFindingSection(section, { navigate = true, focus = false } = {}) {
  const route = findingRouteTarget({ section });
  if (!route) return;
  closeAllUiSelects();
  findSection = section;
  const box = $('#findDetail');
  if (navigate && selFinding) rememberFindingRoute(selFinding);
  const scroller = box?.querySelector('.find-workspace-content');
  if (route.openPrep) {
    const prep = box?.querySelector('#' + ANCHOR_IDS['report-prep']);
    revealInRail(box, prep);
  }
  const target = box?.querySelector('#' + ANCHOR_IDS[route.anchor]);
  if (route.anchor === 'claim' || !target) { if (scroller) scroller.scrollTop = 0; }
  else target.scrollIntoView({ block: 'start' });
  if (focus) (target || scroller)?.focus({ preventScroll: true });
}

// Body editor state for the active finding.
let bodyBlocks = [];
let bodyFindingId = null;
// The updatedTs each open editor rendered from. A body save names it, so a
// finding an agent changed meanwhile (a new evidence block, say) is refused with
// 409 instead of being silently overwritten by the whole-block autosave.
const findingEditBases = new Map();
export function findingEditBase(id) { return findingEditBases.get(Number(id)) || 0; }
let bodySaveTimers = new Map();
let bodySaveSnapshots = new Map();
// Debounced autosave of the single-field editors (impact, root cause, ...):
// `${finding}:${key}` -> { timer, commit }. Flushed when the window closes.
const fieldCommitPending = new Map();
let bodySavesInFlight = 0;
let findingWritesInFlight = 0;
// PATCH requests for one finding are serialized. The API applies a PATCH as a
// whole document, so allowing an older body snapshot or blur value to finish
// after a newer one can silently restore stale operator intent. Pending writes
// coalesce by field while the current request is in flight.
const findingWriteQueues = new Map();
const findingDrafts = createFindingDraftStore();
const cvssPreviewDrafts = createFindingDraftStore();
const cvssApplyDraftTokens = new Map();
let findingDetailRefreshDeferred = false;
let findingDetailPointerActive = false;
bindFindingPointerGuard($('#findDetail'));
// True while a text-block textarea has focus. An SSE findings.update (e.g. a body
// save round-tripping, or the AI recording) would otherwise rebuild the detail
// pane mid-edit and discard the focused textarea + any unsaved keystrokes.
let bodyEditing = false;

const sevClass = s => 'sev-' + (['critical', 'high', 'medium', 'low', 'info'].includes(String(s).toLowerCase()) ? String(s).toLowerCase() : 'info');
const statusLabel = s => ({ needs_verification: 'needs verification', wont_fix: "won't fix", false_positive: 'false positive', ignored: 'ignored' }[s] || (s || '').replace(/_/g, ' '));
const statusBadgeClass = s => 'find-st-' + (['verified', 'fixed', 'needs_verification', 'false_positive', 'wont_fix', 'ignored'].includes(s) ? s : 'other');

function textChainLabel(md) {
  return (md || '').replace(/```[\s\S]*?```/g, ' ').replace(/[#*_`~\[\]()]/g, '').replace(/\s+/g, ' ').trim();
}
const FINDING_ROLES = ['context','setup','baseline','action','result','control','retest','observation'];
function findingRoleOptions(selected) { return `<option value=""${selected ? '' : ' selected'}>Choose role…</option>` + FINDING_ROLES.map(r => `<option value="${r}"${r === selected ? ' selected' : ''}>${r}</option>`).join(''); }
function blockMetaEditor(b, i) {
  const evidence = b.type === 'flow' || b.type === 'image';
  return `<div class="find-block-meta"><label>Role <select class="find-block-role btn btn-field" data-i="${i}" aria-label="${evidence ? 'Evidence' : 'Reproduction step'} role">${findingRoleOptions(b.role)}</select></label>${evidence ? `<label class="find-proof-label">What this proves <input class="find-block-proof" data-i="${i}" aria-label="What this evidence proves" value="${escAttr(b.proof || '')}" placeholder="State the exact claim this evidence supports"></label>` : ''}${b.type === 'image' && !isGeneratedSource(b.source) ? `<label>Image origin <select class="find-block-source" data-i="${i}" aria-label="Image origin">${['operator_upload','browser_screenshot','device_screenshot','tool_output','generated_image','other'].map(source=>`<option value="${source}"${source === (b.source || 'operator_upload') ? ' selected' : ''}>${esc(evidenceSourceLabel(source))}</option>`).join('')}</select></label>${b.provenance ? `<span class="find-provenance" title="${escAttr(`Original source: ${b.provenance.originalSource}. ${b.provenance.classifiedBy ? `Classified by ${b.provenance.classifiedBy} at ${new Date(b.provenance.classifiedTs).toLocaleString()}.` : ''}`)}">Ingested: ${esc(b.provenance.ingestion)}</span>` : ''}` : ''}${b.source && (b.type !== 'image' || isGeneratedSource(b.source)) ? `<span class="find-provenance">${esc(sourceLabel(b.source))}${b.sourceFlowId ? ' · flow #' + esc(String(b.sourceFlowId)) : ''}</span>` : ''}</div>`;
}

const FINDING_OUTLINES = {
  'Report proof': ['baseline', 'action', 'result'],
  'Differential proof': ['baseline', 'action', 'result'],
  'Input → Result': ['setup', 'action', 'result'],
  'Exposure proof': ['setup', 'result'],
  'Control failure': ['control', 'action', 'result'],
};

function flowPreviewURL(id) {
  return '/api/flows/' + id + '/preview.png?side=both&pretty=1&layout=vertical&theme=light';
}

function copyImageWhat(b, fallback) {
  const proof = (b.proof || b.caption || '').trim().slice(0, 60);
  return [b.role ? b.role + ' evidence' : fallback, proof].filter(Boolean).join(' — ');
}

function wireFindingFlowOpens(root) {
  if (!root) return;
  root.querySelectorAll('.find-open-flow').forEach(btn => {
    btn.onclick = event => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      event.stopPropagation();
      const id = Number(btn.dataset.flow);
      if (id) openFindingFlow(id);
    };
  });
}

function findingStepPlaceholder(role) {
  return ({
    baseline: 'What does the application normally do here for an ordinary user?',
    setup: 'What state or account did we need before the change?',
    action: 'What did we change or send to trigger the issue?',
    result: 'What was different in the response, and what does that let someone do?',
    control: 'Describe the observed negative or control case and how its result differs…',
    retest: 'Describe the fixed behavior to verify…',
    context: 'Add context needed to understand the reproduction…',
    observation: 'Add a concise reproduction step…',
  })[role] || 'Add a concise reproduction step…';
}

function inferFindingOutline(blocks) {
  const roles = new Set((blocks || []).map(b => b.role).filter(Boolean));
  for (const name of ['Control failure', 'Differential proof', 'Input → Result', 'Exposure proof']) {
    if (FINDING_OUTLINES[name].every(role => roles.has(role))) return name;
  }
  return 'Custom';
}

function findingReadiness(f) {
  const structured = f?.readiness;
  if (structured && typeof structured.stage === 'string') {
    return { ...structured, gaps: Array.isArray(structured.gaps) ? structured.gaps : [], ready: structured.stage === 'report_ready' };
  }
  const legacy = (f?.missing || []).filter(gap => gap !== 'poc_before_after').map(gap => gap === 'poc' ? 'evidence' : gap);
  return { stage: f?.ready ? 'report_ready' : 'draft', gaps: [...new Set(legacy)], ready: !!f?.ready, visualProofRecommended: true };
}

function findingReadinessLabel(stage) {
  return ({ report_ready: 'Report ready', reproducible: 'Reproducible', evidence_attached: 'Evidence attached', draft: 'Draft' })[stage] || 'Draft';
}

function findingGapLabel(gap) {
 if(gap.startsWith('capability:'))return ({browser_execution:'Browser execution proof',authenticated_without_required_factor:'Session without required factor',account_control:'Account-control proof',state_change:'State-change proof'})[gap.slice(11)] || 'Claim evidence';
  return ({ title: 'Title', summary: 'Claim', target: 'Target', target_evidence:'Evidence per target', action:'Triggering action', result:'Observed result', control:'Negative / control case', execution:'Impact verification', execution_reason:'Verification reason', visual:'Real browser capture', cvss:'CVSS v4.0 vector', severity:'Severity matches score', impact: 'Impact', why: 'Why', evidence: 'Screenshot or flow', proof: 'Evidence proof statement', reproduction: 'Reproduction roles', fix: 'Remediation', retest: 'Retest', confidence: 'Confidence' })[gap] || gap;
}

function findingGapTarget(gap) {
 if(gap.startsWith('capability:'))return 'findCapabilityClaims';
  return ({ title: 'findTitleText', summary: 'find-sec-summary', target: 'find-sec-target', target_evidence:'find-sec-target', action:'find-sec-poc', result:'find-sec-poc', control:'find-sec-poc', visual:'find-sec-poc', execution:'find-sec-proof-review', execution_reason:'find-sec-proof-review', cvss:'findCvss', severity:'findCvss', impact: 'find-sec-impact', why: 'find-sec-why', evidence: 'find-sec-poc', proof: 'find-sec-poc', reproduction: 'find-sec-poc', fix: 'find-sec-fix', retest: 'find-sec-retest', confidence: 'find-sec-review' })[gap] || 'find-sec-poc';
}

function findingPocCount(f) {
  return (f.blocks || []).filter(b => b.type === 'flow' || b.type === 'image').length || (f.flows || []).length || 0;
}

function findingStepCount(f) {
  const blocks = f.blocks || [];
  if (blocks.length) {
    return blocks.filter(b => (b.type === 'text' && textChainLabel(b.md)) || b.type === 'flow' || b.type === 'image').length;
  }
  let n = 0;
  if (f.detail) n++;
  if (f.evidence && f.evidence !== f.detail) n++;
  return n + findingPocCount(f);
}

function findingIsEmpty(f) {
  return !findingStepCount(f) && !textChainLabel(f.impact);
}

// Row furniture. Severity is the stripe and group header, readiness lives in Report;
// a row shows what a tester scans for: the claim, where it is, and whether it is backed up.
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const severityKey = s => (SEVERITY_ORDER.includes(String(s).toLowerCase()) ? String(s).toLowerCase() : 'info');
const findingStatusIcon = s => ({ verified: 'status-done', fixed: 'status-done', needs_verification: 'alert', false_positive: 'close', wont_fix: 'close', ignored: 'close' }[s] || 'status-todo');

function findingHost(f) {
  const raw = String(f.target || '').trim().replace(/^[A-Z]+\s+/, '');
  if (!raw) return '';
  try { return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : 'http://' + raw.replace(/^\/\//, '')).host || raw; } catch { return raw; }
}

function findingRowMeta(f) {
  const parts = [`<span>#${f.id}</span>`,
    `<span class="find-st ${statusBadgeClass(f.status)}">${icon(findingStatusIcon(f.status))}${esc(statusLabel(f.status))}</span>`];
  const host = findingHost(f);
  if (host) parts.push(`<span class="find-meta-host" title="${escAttr(f.target || host)}">${esc(host)}</span>`);
  if (f.cwe) parts.push(`<span>${esc(f.cwe)}</span>`);
  return parts.join('<span class="sep" aria-hidden="true">&middot;</span>');
}

const findingHasScreenshot = f => (f.blocks || []).some(b => b.type === 'image');

function findingRowHTML(f, tab) {
  const n = findingPocCount(f);
  return `<a href="${findingHref(f.id,'overview')}" class="find-row find-row-sev-${severityKey(f.severity)}${f.id === selFinding ? ' sel' : ''}${f.status === 'needs_verification' ? ' find-row-needs-verif' : ''}${f.status === 'ignored' ? ' find-row-ignored' : ''}" data-id="${f.id}"${findingsEditable() ? ' data-evidence-drop' : ''} data-finding-id="${f.id}" tabindex="${tab ? '0' : '-1'}" aria-current="${f.id === selFinding ? 'true' : 'false'}">
    <span class="find-title" title="${escAttr(f.title)}">${esc(f.title)}</span>
    <span class="find-meta">${findingRowMeta(f)}</span>
    <span class="find-ev${n ? '' : ' is-none'}" title="${n ? n + ' evidence' : 'No evidence attached'}">${icon(findingHasScreenshot(f) ? 'image' : 'attach')}${n}<span class="u-sr"> evidence</span></span>
  </a>`;
}

// Critical to Info, then id. A flat list keeps the server order.
function orderFindings(list) {
  return [...list].sort((a, b) => {
    const aIgnored = a.status === 'ignored';
    const bIgnored = b.status === 'ignored';
    if (aIgnored !== bIgnored) return aIgnored ? 1 : -1;

    const statusDiff = () => {
      const sa = STATUS_ORDER.indexOf(a.status || 'open');
      const sb = STATUS_ORDER.indexOf(b.status || 'open');
      return (sa < 0 ? 99 : sa) - (sb < 0 ? 99 : sb);
    };
    const sevDiff = () => SEVERITY_ORDER.indexOf(severityKey(a.severity)) - SEVERITY_ORDER.indexOf(severityKey(b.severity));

    // When grouped by severity, severity stays the primary key so headings never split
    // or render a lower severity (e.g. MEDIUM needs_verification) ahead of HIGH (open).
    if (findGroupBySeverity) {
      const d = sevDiff();
      if (d !== 0) return d;
      if (findSortBy === 'id') return (b.id || 0) - (a.id || 0);
      return statusDiff() || (a.id || 0) - (b.id || 0);
    }
    if (findSortBy === 'status') {
      return statusDiff() || sevDiff() || (a.id || 0) - (b.id || 0);
    }
    if (findSortBy === 'severity') {
      return sevDiff() || statusDiff() || (a.id || 0) - (b.id || 0);
    }
    return (b.id || 0) - (a.id || 0);
  });
}

function findingGroupHeaderHTML(severity, count) {
  const isSev = ['critical', 'high', 'medium', 'low', 'info'].includes(String(severity).toLowerCase());
  const key = isSev ? severityKey(severity) : '';
  const cls = key ? `find-row-sev-${key}` : (String(severity).toLowerCase() === 'ignored' ? 'find-row-st-ignored' : 'find-row-status');
  return `<div class="find-group ${cls}"><span class="bar" aria-hidden="true"></span>${esc(severity)}<span class="n">${count}</span></div>`;
}

function parseFindTags(s) {
  return String(s || '').split(/[,;\s]+/).map(x => x.trim()).filter(Boolean);
}

function visibleFindings() {
  return filterFindingRecords(findings, {query:findSearch,severity:findSeverityFilter,status:findStatusFilter,tag:findTagFilter});
}

function resetFindingFilters() {
  findSearch = ''; findSeverityFilter = ''; findStatusFilter = ''; findTagFilter = '';
  for (const id of ['findSearch','findFilterSeverity','findFilterStatus']) { const el = $('#' + id); if (el) el.value = ''; }
  renderFindTagFilter();
}

$('#findSearch')?.addEventListener('input', e => { findSearch = e.target.value; renderFindings(); });
$('#findFilterSeverity')?.addEventListener('change', e => { findSeverityFilter = e.target.value; renderFindings(); });
$('#findFilterStatus')?.addEventListener('change', e => { findStatusFilter = e.target.value; renderFindings(); });
$('#findSortBy')?.addEventListener('change', e => { setFindSortBy(e.target.value); });

// Filters that narrow the list (the search box is visible on its own, so it is not a chip).
function activeFindFilters() {
  const out = [];
  if (findSeverityFilter) out.push({ key: 'severity', label: 'Severity: ' + findSeverityFilter });
  if (findStatusFilter) out.push({ key: 'status', label: 'Status: ' + statusLabel(findStatusFilter) });
  if (findTagFilter) out.push({ key: 'tag', label: 'Tag: ' + findTagFilter });
  return out;
}

function syncFindFilterButton() {
  const n = activeFindFilters().length;
  const badge = $('#findFilterCount');
  if (badge) { badge.hidden = n === 0; badge.textContent = String(n); }
  $('#findFilterBtn')?.setAttribute('aria-label', n ? `Filter findings, ${n} active` : 'Filter findings');
  $('#findGroupToggle')?.setAttribute('aria-pressed', findGroupBySeverity ? 'true' : 'false');
}

function renderFindFilterChips() {
  const box = $('#findFilterChips'); if (!box) return;
  const active = activeFindFilters();
  syncFindFilterButton();
  const chipKey = active.map(f => f.label).join('|');
  if (box.dataset.chipKey === chipKey) return;
  box.dataset.chipKey = chipKey;
  box.hidden = !active.length;
  if (!active.length) { box.innerHTML = ''; return; }
  box.innerHTML = active.map(f => `<span class="find-chip">${esc(f.label)}<button type="button" data-remove-filter="${f.key}" aria-label="Remove ${escAttr(f.label)} filter">${icon('close')}</button></span>`).join('') +
    (active.length > 1 ? '<button type="button" class="find-chip-clear" data-remove-filter="all">Clear all</button>' : '');
}

function clearFindFilter(key) {
  if (key === 'severity' || key === 'all') findSeverityFilter = '';
  if (key === 'status' || key === 'all') findStatusFilter = '';
  if (key === 'tag' || key === 'all') findTagFilter = '';
  for (const [id, v] of [['findFilterSeverity', findSeverityFilter], ['findFilterStatus', findStatusFilter]]) {
    const el = $('#' + id);
    if (el) el.value = v;
  }
  renderFindTagFilter();
  renderFindings();
}
$('#findFilterChips')?.addEventListener('click', e => {
  const b = e.target.closest('[data-remove-filter]'); if (!b) return;
  clearFindFilter(b.dataset.removeFilter);
});

function setFindFiltersOpen(open, { restoreFocus = false } = {}) {
  const pop = $('#findFilters'), btn = $('#findFilterBtn');
  if (!pop || !btn) return;
  pop.hidden = !open;
  btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  if (open) pop.querySelector('button,input,select')?.focus();
  else if (restoreFocus) btn.focus();
}
$('#findFilterBtn')?.addEventListener('click', e => { e.stopPropagation(); const pop = $('#findFilters'); setFindFiltersOpen(!!pop && pop.hidden); });
$('#findGroupToggle')?.addEventListener('click', () => setFindGroupBySeverity(!findGroupBySeverity));
// Esc closes the popover first and returns focus to its button; a click elsewhere
// closes it too. The custom select menus are portaled to <body>, so they count as inside.
document.addEventListener('keydown', e => {
  const pop = $('#findFilters');
  if (e.key !== 'Escape' || !pop || pop.hidden || document.querySelector('.ui-select-menu:not([hidden])')) return;
  e.preventDefault(); e.stopImmediatePropagation(); setFindFiltersOpen(false, { restoreFocus: true });
}, true);
document.addEventListener('pointerdown', e => {
  const pop = $('#findFilters');
  if (pop && !pop.hidden && !e.target.closest('#findFilters,#findFilterBtn,.ui-select-menu')) setFindFiltersOpen(false);
});
// The square "+" beside the search field duplicated the toolbar primary: same
// accessible name ("New finding"), same action. The primary is the one create
// control, so the duplicate leaves the DOM (its markup stays in index.html for
// the contract tests that pin it).
$('#findListNew')?.remove();

function renderFindTagFilter() {
  const box = $('#findTagFilter'); if (!box) return;
  const tags = findTagCounts.length ? findTagCounts : (() => {
    const m = {};
    for (const f of findings) for (const t of (f.tags || [])) m[t] = (m[t] || 0) + 1;
    return Object.keys(m).sort().map(tag => ({ tag, count: m[tag] }));
  })();
  const field = $('#findTagField'); if (field) field.hidden = !tags.length && !findTagFilter;
  renderFindFilterChips();
  if (!tags.length && !findTagFilter) { box.innerHTML = ''; return; }
  box.innerHTML = `<button type="button" class="btn xs find-tag-chip${!findTagFilter ? ' on' : ''}" data-tag="">All</button>` +
    tags.map(t => `<button type="button" class="btn xs find-tag-chip${findTagFilter === t.tag ? ' on' : ''}" data-tag="${escAttr(t.tag)}" aria-pressed="${findTagFilter === t.tag}">${esc(t.tag)} <span class="hint">${t.count}</span></button>`).join('');
  box.querySelectorAll('[data-tag]').forEach(b => {
    b.onclick = () => {
      findTagFilter = b.dataset.tag || '';
      renderFindTagFilter();
      renderFindings();
    };
  });
}

export async function loadFindings() {
  const epoch=++findingsLoadEpoch;
  try {
    const q = findTagFilter ? '?tag=' + encodeURIComponent(findTagFilter) : '';
    // Always load the full set for the sidebar filter counts; filter client-side
    // so switching chips is instant. Server ?tag= still used by MCP/API.
    const [d, tags] = await Promise.all([
      api('/api/findings'),
      api('/api/findings/tags').catch(() => ({ tags: [] })),
    ]);
    if(epoch!==findingsLoadEpoch)return false;
    findings = d.findings || [];
    findTagCounts = tags.tags || [];
    renderFindTagFilter();
    renderFindings();
    const loadState = findingsLoadState();
    if (loadState) { loadState.style.display = 'none'; loadState.textContent = ''; }
    void q;
    return true;
  } catch (e) {
    if(epoch!==findingsLoadEpoch)return false;
    // Keep the last report visible. A toast alone disappears before a user can
    // diagnose a transient SSE/API failure, and an empty report is misleading.
    const loadState = findingsLoadState();
    if (loadState) {
      renderLoadError(loadState, 'Findings', e, loadFindings, findings.length > 0);
      const retry = loadState.querySelector('[data-load-retry]');
      if (retry) retry.setAttribute('data-findings-retry', '');
    } else toast(e.message);
    return false;
  }
}

function findingsEmptyHTML() {
  return `<div class="state-empty find-empty">
    <div class="state-empty-icon"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-search"/></svg></div>
    <div class="state-empty-title">No findings yet</div>
    <p class="state-empty-hint">${findingsEditable()
      ? 'File a vulnerability manually with PoC evidence, or attach captured flows from History.'
      : 'Findings are locked in agent-only mode. Agents write findings over MCP; unlock editing to file or attach flows here.'}</p>
    <div class="find-empty-actions">
      ${findingsEditable() ? '<button type="button" class="btn btn-primary" id="findEmptyNew">New finding</button>' : '<button type="button" class="btn btn-primary" id="findEmptyEnable">Enable findings editing</button>'}
       </div>
  </div>`;
}

function wireFindingsEmptyActions(root) {
  const box = root || $('#findList');
  if (!box) return;
  const neu = box.querySelector('#findEmptyNew');

  if (neu && findingsEditable()) neu.onclick = openFindCreate;
  const enable = box.querySelector('#findEmptyEnable');
  if (enable) enable.onclick = () => { enableFindingsEditing(); };

}

function setFindingsViewEmpty(empty) {
  const view = $('#scanFindingsView');
  if (view) view.classList.toggle('is-empty', !!empty);
}

function bindFindingPointerGuard(detail) {
  if (!detail) return;
  let pointer = null, generation = 0;
  detail.addEventListener('pointerdown', event => {
    if (event.isPrimary === false) return;
    pointer = event.pointerId;
    generation++;
    findingDetailPointerActive = true;
  }, {capture:true});
  const release = event => {
    if (pointer !== event.pointerId) return;
    const owner = generation;
    // A field's blur may queue a remount before the following click. Keep
    // the pressed control alive through click dispatch, including in WebKit.
    setTimeout(() => {
      if (owner !== generation) return;
      pointer = null;
      findingDetailPointerActive = false;
      refreshDeferredFindingDetail();
    }, 0);
  };
  window.addEventListener('pointerup', release);
  window.addEventListener('pointercancel', release);
  window.addEventListener('blur', () => {
    generation++;
    pointer = null;
    findingDetailPointerActive = false;
    refreshDeferredFindingDetail();
  });
}

function findingDetailEditPending() {
  const detail = $('#findDetail');
  const active = document.activeElement;
  // With editing off there is no editor to protect: a pending draft must not
  // hold the read view (or the editor itself) in place.
  if (!findingsEditable()) return findingDetailPointerActive;
  return findingDetailPointerActive || bodyEditing || findingDrafts.has(selFinding) || bodySaveTimers.has(selFinding) || bodySavesInFlight > 0 || findingWritesInFlight > 0 ||
    !!(findEditMode && detail && (detail.querySelector('[role="combobox"][aria-expanded="true"]') ||
      (active && detail.contains(active) && active.matches('input,textarea,select,[contenteditable="true"],[role="combobox"]'))));
}

function refreshDeferredFindingDetail() {
  if (!findingDetailRefreshDeferred || findingDetailEditPending()) return;
  const focus = captureFindingFocus();
  findingDetailRefreshDeferred = false;
  renderFindingDetail();
  restoreFindingFocus(focus);
}

function captureFindingFocus() {
  const detail = $('#findDetail');
  const active = document.activeElement;
  if (!detail || !active || active === detail || !detail.contains(active) || active.tabIndex < 0) return null;
  if (!active.matches('button,a,input,textarea,select,[tabindex]')) return null;
  const attrs = {};
  for (const attr of active.attributes) {
    if (attr.name === 'id' || attr.name.startsWith('data-')) attrs[attr.name] = attr.value;
  }
  return {
    tag: active.tagName.toLowerCase(),
    className: typeof active.className === 'string' ? active.className : '',
    attrs,
  };
}

function restoreFindingFocus(focus) {
  if (!focus) return;
  const detail = $('#findDetail');
  if (!detail) return;
  const controls = detail.querySelectorAll('button,a,input,textarea,select,[tabindex]');
  for (const control of controls) {
    if (control.tagName.toLowerCase() !== focus.tag) continue;
    if (focus.className && control.className !== focus.className) continue;
    if (Object.entries(focus.attrs).some(([name, value]) => control.getAttribute(name) !== value)) continue;
    control.focus({ preventScroll: true });
    return;
  }
}

// findingRowKey lists every field a list row shows, so an SSE nudge that changed
// nothing visible leaves the 500-row list untouched (no rebuild, no lost focus).
function findingRowKey(f) {
  const r = f.readiness;
  return [f.id, f.title, f.severity, f.status, f.target || '', f.cwe || '', f.targets?.length || f.targetCount || 0, findingPocCount(f), findingHasScreenshot(f) ? 'img' : '', r ? r.stage : '', r && Array.isArray(r.gaps) ? r.gaps.join(',') : '', findingsEditable() ? 'rw' : 'ro'].join('\u0001');
}

/* ---- The list is windowed. createListView (via windowed-list.js) mounts only the rows near
   the viewport, so a project with thousands of findings keeps a handful of rows in the DOM.
   Severity group headers are folded into the one flat row list as rows of the same height; a
   copy of the current header is drawn pinned over the top (the headers themselves scroll away
   with their window, so position:sticky cannot do it). Click, right-click and keys are three
   delegated listeners on #findList; a row carries no handler of its own. Below FIND_VIRT_MIN
   rows everything is mounted and the headers are plain sticky elements. ---- */
const FIND_VIRT_MIN = 150;
let findListWin = null;
let findRowModel = { rows: [], itemRow: [], groupRows: [] };
let findOrder = [];                // the visible findings, in display order
let findOrderIndex = new Map();    // finding id → position in findOrder
let findTabId = null;              // the row that carries the roving tab stop
let findRevealedId = null;         // the open finding the list was last scrolled to
let findRevealPending = false;
let findSticky = null;             // the pinned header drawn over a virtualized, grouped list

function setFindingRows(list) {
  findOrder = list;
  findOrderIndex = new Map(list.map((f, i) => [f.id, i]));
  findRowModel = buildRows(list, findGroupBySeverity ? f => severityKey(f.severity) : null);
}
const findRowHTML = row => row.kind === 'group'
  ? findingGroupHeaderHTML(row.key, row.count)
  : findingRowHTML(row.item, row.item.id === findTabId);

function ensureFindListWin(box) {
  if (findListWin && findListWin.container === box) return findListWin;
  if (findListWin) findListWin.destroy();
  findListWin = createWindowedList({
    container: box, rowHeight: 50, threshold: FIND_VIRT_MIN, buffer: 8,
    rowSelector: '.find-row', getItems: () => findRowModel.rows, renderRow: findRowHTML,
    keyOf: row => row.dataset.id, findRow: id => box.querySelector(`.find-row[data-id="${id}"]`),
    // Where the one tab stop goes when the open row is not mounted: the first row in the viewport.
    indexOf: row => { const k = findOrderIndex.get(Number(row.dataset.id)); return k === undefined ? -1 : findRowModel.itemRow[k]; },
    topInset: () => (findGroupBySeverity && findListWin ? findListWin.rowHeight() : 0),
    onWindow: (win, scrollTop) => { syncFindStickyHeader(win, scrollTop); flushFindReveal(); },
    onContainerKey: event => moveFindingByKey(event, selFinding),
    on: {
      click: (row, event) => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        selectFindingRow(Number(row.dataset.id), true);
      },
      contextmenu: (row, event) => { event.preventDefault(); showFindingRowCtx(event, Number(row.dataset.id)); },
      keydown: (row, event) => onFindingRowKey(row, event),
    },
  });
  return findListWin;
}

function selectFindingRow(id, moveToDetail) {
  findingNavigationEpoch++;
  if (id !== selFinding) { findEditMode = false; findSection = 'overview'; }
  selFinding = id;
  findRevealedId = id; // it was just clicked or entered, so it is already in view
  rememberFindingRoute(id);
  $('#findList')?.classList.remove('find-mobile-list-visible');
  $('#findDetail')?.classList.add('find-mobile-detail-visible');
  renderFindings();
  if (moveToDetail) setTimeout(() => {
    const target = window.matchMedia('(max-width:600px)').matches ? $('#findBackToList') : $('#findTitleText');
    target?.focus({ preventScroll: true });
  }, 0);
}

function onFindingRowKey(row, event) {
  if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  const id = Number(row.dataset.id);
  if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); selectFindingRow(id, true); return; }
  moveFindingByKey(event, id);
}

// Arrows, Home/End and Page keys move the open finding. The next row may be outside the
// mounted window, so the list is scrolled to it before it is rendered and focused.
function moveFindingByKey(event, fromId) {
  if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  const rowH = findListWin ? findListWin.rowHeight() : 50;
  const page = Math.max(1, Math.floor(($('#findList')?.clientHeight || 0) / rowH) - 1);
  const next = stepIndex({ current: findOrderIndex.has(fromId) ? findOrderIndex.get(fromId) : -1, count: findOrder.length, key: event.key, page });
  if (next < 0) return;
  event.preventDefault();
  selFinding = findOrder[next].id;
  findRevealedId = selFinding;
  findingNavigationEpoch++;
  findEditMode = false;
  findSection = 'overview';
  rememberFindingRoute(selFinding);
  revealFinding(selFinding, 'nearest');
  renderFindings();
  // Focus the new row now, not on a later tick: the render rebuilt the old row's DOM, and a key
  // repeating faster than the timer would otherwise land on it and step from the wrong place.
  focusFindingRow(selFinding);
  setTimeout(() => $('#findList')?.querySelector(`.find-row[data-id="${selFinding}"]`)?.focus({ preventScroll: true }), 0);
}

// revealFinding scrolls #findList so a finding's row is visible (it is not mounted until it is).
// Grouped, the pinned header covers the first row of the viewport, so that row is not "visible".
function revealFinding(id, align) {
  const win = findListWin;
  const k = findOrderIndex.get(id);
  if (!win || k === undefined) return false;
  return win.reveal(findRowModel.itemRow[k], { align, inset: findStickyInset(win) });
}
// The height of the header that covers the top of the viewport: one row when virtualized (the
// pinned copy), otherwise the natural height of the first sticky header.
function findStickyInset(win) {
  if (!findGroupBySeverity) return 0;
  return win.isVirtual() ? win.rowHeight() : (win.container.querySelector('.find-group')?.offsetHeight || 0);
}

function flushFindReveal() {
  // A filter can hide the open finding (a deep link opened under one). The reveal waits until it is
  // in the list; this check is a Map lookup because it runs on every scroll frame while pending.
  if (!findRevealPending || !findOrderIndex.has(selFinding)) return;
  const win = findListWin;
  if (!win || !win.container.clientHeight) return; // hidden: retried when the list is shown
  findRevealPending = false;
  if (revealFinding(selFinding, 'center')) win.refresh();
}

// focusFindingRow focuses a finding's row, scrolling it into the window first if need be.
function focusFindingRow(id) {
  // Re-window even when nothing scrolled: the list may only just have been shown again (the phone's
  // Back button), when its mounted rows can still be the ones for a different viewport.
  revealFinding(id, 'center');
  if (findListWin) findListWin.refresh();
  const box = $('#findList');
  // A filter can hide the open finding, leaving no row for it: land on the list's tab stop (or the
  // list itself) rather than on a control that is about to disappear.
  (box?.querySelector(`.find-row[data-id="${id}"]`) || box?.querySelector('.find-row[tabindex="0"]') || box)?.focus({ preventScroll: true });
}

function buildFindSticky(box) {
  const root = document.createElement('div');
  root.className = 'find-sticky';
  root.setAttribute('aria-hidden', 'true');
  root.hidden = true;
  const head = document.createElement('div');
  const bar = document.createElement('span');
  bar.className = 'bar';
  const label = document.createElement('span');
  const count = document.createElement('span');
  count.className = 'n';
  head.append(bar, label, count);
  root.append(head);
  box.insertBefore(root, box.firstChild);
  return { root, head, label, count, stamp: '' };
}

// syncFindStickyHeader draws (or hides) the pinned copy of the current severity header. The
// real headers are ordinary rows; this one is a single element updated from the scroll offset.
function syncFindStickyHeader(win, scrollTop) {
  const on = win.isVirtual() && findGroupBySeverity && findRowModel.groupRows.length > 0;
  if (!on) { if (findSticky) findSticky.root.hidden = true; return; }
  if (!findSticky || findSticky.root.parentNode !== win.container) findSticky = buildFindSticky(win.container);
  const h = win.rowHeight();
  const state = stickyState({ groupRows: findRowModel.groupRows, scrollTop, rowH: h, stickyH: h });
  if (!state) { findSticky.root.hidden = true; return; }
  const group = findRowModel.rows[state.group];
  const stamp = group.key + ':' + group.count;
  if (findSticky.stamp !== stamp) {
    findSticky.stamp = stamp;
    findSticky.head.className = 'find-group find-row-sev-' + group.key;
    findSticky.label.textContent = group.key;
    findSticky.count.textContent = String(group.count);
  }
  findSticky.head.style.transform = state.offset ? 'translateY(' + state.offset + 'px)' : '';
  findSticky.root.hidden = false;
}

function renderFindings() {
  syncFindingsEditChrome();
  const box = $('#findList'); if (!box) return;
  const groupKey = FIND_GROUP_KEY();
  if (groupKey !== findGroupKeyLoaded) { findGroupKeyLoaded = groupKey; findGroupBySeverity = readFindGroupBySeverity(); }
  const sortKey = FIND_SORT_KEY();
  if (sortKey !== findSortKeyLoaded) { findSortKeyLoaded = sortKey; findSortBy = readFindSortBy(); }
  const sortEl = $('#findSortBy');
  if (sortEl && sortEl.value !== findSortBy) sortEl.value = findSortBy;
  syncFindFilterButton();
  renderFindFilterChips();
  const list = orderFindings(visibleFindings());
  const excluded = selFinding && findings.some(f=>f.id===selFinding) && !list.some(f=>f.id===selFinding);
  const outside = $('#findOutsideFilter');
  if(outside){outside.hidden=!excluded;outside.querySelector('button').onclick=()=>{resetFindingFilters();renderFindings();};}
  const c = $('#findCount');
  if (c) {
    const n = list.length;
    const total = findings.length;
    c.textContent = total
      ? (n !== total ? `${n} of ${total}` : `${total}`)
      : '';
  }
  if (!findings.length) {
    setFindingsViewEmpty(true);
    delete box.dataset.listKey;
    setFindingRows([]);
    if (findListWin) findListWin.suspend();
    box.innerHTML = findingsEmptyHTML();
    wireFindingsEmptyActions(box);
    selFinding = null;
    const detail = $('#findDetail');
    if (detail) detail.innerHTML = '';
    return;
  }
  setFindingsViewEmpty(false);
  if (!list.length) {
    delete box.dataset.listKey;
    setFindingRows([]);
    if (findListWin) findListWin.suspend();
    box.innerHTML = `<div class="state-empty find-empty"><div class="state-empty-title">No matching findings</div><p class="state-empty-hint">Try another search or clear the filters.</p><button type="button" class="btn" id="findClearTagFilter">Clear filters</button></div>`;
    const clr = box.querySelector('#findClearTagFilter');
    if (clr) clr.onclick = () => { resetFindingFilters(); renderFindings(); };
    // Filtering the list must not discard the open editor or its drafts.
    if (!selFinding) renderFindingDetail(); return;
  }
  if (!selFinding || (!findings.some(f => f.id === selFinding) && parseFindingRoute(location.hash)?.id !== selFinding)) selFinding = list[0].id;
  const listKey = list.map(findingRowKey).join('\n') + '|' + selFinding + '|' + (findGroupBySeverity ? 'g' : 'f') + '|' + findSortBy;
  const rowsChanged = box.dataset.listKey !== listKey;
  if (rowsChanged) {
    box.dataset.listKey = listKey;
    // The roving tab stop sits on the open finding, or on the first row when a filter hides it.
    findTabId = list.some(x => x.id === selFinding) ? selFinding : list[0].id;
    setFindingRows(list);
    ensureFindListWin(box).render();
  }
  // A finding opened from elsewhere (a link, a new finding, a delete) scrolls into view; one the
  // operator just clicked or arrowed to is already there. Rows that are not mounted cannot be seen.
  if (selFinding !== findRevealedId) { findRevealedId = selFinding; findRevealPending = true; }
  flushFindReveal();
  if (findingDetailEditPending() && selFinding === bodyFindingId) findingDetailRefreshDeferred = true;
  else { findingDetailRefreshDeferred = false; renderFindingDetail(); }
}

// showFindingRowCtx — the findings list used to swallow right-click entirely.
// Status and severity are the two edits a triager makes most, so they are the
// first two flyouts; everything destructive stays last and confirms.
function showFindingRowCtx(event, id) {
  const f = findings.find(x => x.id === id);
  if (!f) return;
  const write = findingsEditable();
  const setStatus = s => () => {
    if (s === 'ignored') {
      openIgnoreReasonMenu(event, event.target || { getBoundingClientRect: () => ({ left: event.clientX, bottom: event.clientY }) }, f);
      return;
    }
    patchFinding(id, { status: s })
      .then(async r => { if (r && r.latest && await statusSaved(id, s)) { toast('status: ' + statusLabel(s)); renderFindings(); } })
      .catch(err => toast(err.message, 'error'));
  };
  const setSeverity = s => () => { patchFinding(id, { severity: s }).then(r => { if (r && r.latest) { f.severity = s; toast('severity: ' + s); renderFindings(); } }).catch(err => toast(err.message, 'error')); };
  openCtxMenu(event.clientX, event.clientY, [{ head: 'FINDING #' + id, items: [
    { label: 'Open', icon: 'external', act: () => { location.hash = findingHref(id, 'overview').replace(/^#/, ''); } },
    { label: 'Set status', icon: 'status-todo', val: statusLabel(f.status),
      children: STATUSES.map(s => ({ label: statusLabel(s), icon: findingStatusIcon(s), on: f.status === s, act: setStatus(s) })) },
    f.cvss
      ? { label: 'Severity: ' + f.severity + (f.cvssScore != null ? ' (' + Number(f.cvssScore).toFixed(1) + ')' : ''), icon: 'sev-critical', disabled: true }
      : { label: 'Set severity', icon: 'sev-critical', val: f.severity || '', disabled: !write,
          children: SEVERITY_ORDER.map(s => ({ label: s, on: severityKey(f.severity) === s, act: setSeverity(s) })) },
    { label: 'Re-score CVSS v4.0', icon: 'readiness', val: f.cvss || 'not scored', disabled: !write, act: () => { location.hash = findingHref(id, 'assessment').replace(/^#/, ''); } },
    { label: 'Copy', icon: 'copy', children: [
      { label: 'Title', act: () => copyText(f.title || '', 'title copied') },
      { label: 'Link to this finding', act: () => copyText(location.origin + '/' + findingHref(id, 'overview'), 'link copied') },
      { label: 'CVSS vector', disabled: !f.cvss, act: () => copyText(f.cvss || '', 'vector copied') },
      { label: 'Summary line for a report', act: () => copyText(findingSummaryLine(f), 'summary copied') },
    ] },
    { label: 'Export this finding', icon: 'download', children: FORMAT_CHOICES.map(fmt => (
      { label: fmt.label, act: () => exportOneFinding(id, fmt.value) })) },
    { label: 'Export as ticket', icon: 'external', disabled: f.status === 'false_positive', children: TRACKER_CHOICES.map(t => (
      { label: t.label, act: () => exportOneFinding(id, t.value, true) })) },
    { sep: true },
    { label: 'Delete finding', icon: 'trash', danger: true, disabled: !write, act: () => confirmDeleteFinding(f) },
  ] }]);
}
// exportOneFinding downloads a report of just this finding, reusing the report
// endpoint's ids selector, so an operator can hand over one finding without the
// rest of the engagement.
// tracker=true shapes it for an issue tracker or bug-bounty platform instead
// (credential headers masked by the server).
async function exportOneFinding(id, format, tracker = false) {
  try {
    const url = tracker ? findingExportURL(id, format) : findingReportURL(id, format);
    if (!url) return;
    const res = await fetch(url, { credentials: 'same-origin' });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error((body && body.error) || ('Export failed (' + res.status + ')'));
    }
    const blob = await res.blob();
    await saveFile(blob, tracker ? findingExportName(id, format) : findingReportName(id, format), blob.type);
    toast(tracker ? 'ticket payload exported' : 'finding exported');
  } catch (e) {
    toastError(e && e.message ? e.message : 'Export failed');
  }
}

// findingSummaryLine is the one row a triager pastes into a ticket or a chat.
function findingSummaryLine(f) {
  return [
    '[' + severityKey(f.severity).toUpperCase() + ']',
    f.title || 'untitled finding',
    f.cvss ? '· ' + f.cvss : '',
    '· ' + statusLabel(f.status),
  ].filter(Boolean).join(' ');
}

// ---- block editor --------------------------------------------------------

function autoResizeTextarea(ta) {
  ta.style.height = 'auto';
  ta.style.height = ta.scrollHeight + 'px';
}

function startTextEdit(block, ta) {
  const i = Number(block.dataset.i);
  ta.value = bodyBlocks[i]?.md || '';
  bodyEditing = true;
  const view = block.querySelector('.find-text-view');
  block.classList.add('editing');
  const h = view.offsetHeight || 24;
  block.style.minHeight = h + 'px';
  view.style.visibility = 'hidden';
  view.style.position = 'absolute';
  ta.style.display = '';
  ta.style.minHeight = h + 'px';
  autoResizeTextarea(ta);
  ta.focus();
  ta.setSelectionRange(ta.value.length, ta.value.length);
}

// Targets, impact-verification and capability-claim inputs stage a draft on every
// keystroke; commit them after a pause (and on close) so the Unsaved indicator
// resolves without waiting for blur. Skipped while a reason the server will
// demand is still blank: that save is rejected and blur reports it.
function scheduleAssessmentCommit(id, fields) {
  if (!findingsEditable()) return;
  const pr = fields.proofReview;
  if (pr && ['prerequisite_only', 'not_executed'].includes(pr.execution) && !String(pr.reason || '').trim()) return;
  const key = id + ':assessment';
  const previous = fieldCommitPending.get(key);
  if (previous) clearTimeout(previous.timer);
  const commit = async () => {
    if (findingMutationBlocked(id)) return;
    const staged = findingDrafts.values(id), payload = {};
    for (const k of ['targets', 'proofReview']) if (staged[k] !== undefined) payload[k] = staged[k];
    if (!Object.keys(payload).length) return;
    try { await patchFinding(id, payload); } catch (err) { /* kept as a draft; Retry shows it */ }
  };
  fieldCommitPending.set(key, { commit, timer: setTimeout(() => { fieldCommitPending.delete(key); void commit().catch(() => {}); }, 700) });
}

function finishTextEdit(block, ta, fid) {
  bodyEditing = false;
  const i = Number(block.dataset.i);
  // If the user has switched to another finding since this edit began, the
  // module-level bodyBlocks now belong to a different finding — bail rather than
  // write this text into block[i] of the wrong finding.
  if (bodyFindingId !== fid || !bodyBlocks[i]) {
    return;
  }
  const md = ta.value;
  bodyBlocks[i].md = md;
  scheduleSave(fid);

  const view = block.querySelector('.find-text-view');
  block.classList.remove('editing');
  block.style.minHeight = '';
  view.style.visibility = '';
  view.style.position = '';
  ta.style.minHeight = '';

  if (md.trim()) {
    view.innerHTML = renderMD(md);
    view.style.display = '';
    ta.style.display = 'none';
    block.classList.remove('find-doc-text-empty');
  } else {
    view.innerHTML = '';
    view.style.display = 'none';
    ta.style.display = '';
    block.classList.add('find-doc-text-empty');
    autoResizeTextarea(ta);
  }
}

function renderBlockEl(b, i, total) {
  const isFirst = i === 0, isLast = i === total - 1;
  const upBtn = isFirst ? '' : `<button class="btn xs" data-mv="${i}" data-dir="-1" title="Move up" aria-label="Move evidence block ${i+1} up" style="padding:1px 5px;font-size:var(--fs-xs)">↑</button>`;
  const dnBtn = isLast ? '' : `<button class="btn xs" data-mv="${i}" data-dir="1" title="Move down" aria-label="Move evidence block ${i+1} down" style="padding:1px 5px;font-size:var(--fs-xs)">↓</button>`;
  const delBtn = `<button class="btn xs danger" data-del="${i}" title="Remove" aria-label="Remove evidence block ${i+1}" style="padding:1px 5px;font-size:var(--fs-xs)"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-close"/></svg></button>`;
  const controls = `<div class="find-block-controls">${upBtn}${dnBtn}${delBtn}</div>`;

  if (b.type === 'text') {
    const hasMd = !!(b.md && b.md.trim());
    return `<div class="find-block find-doc-text${hasMd ? '' : ' find-doc-text-empty'}" data-i="${i}">
      ${controls}<button type="button" class="btn xs find-edit-step" data-edit-step="${i}" aria-label="Edit ${escAttr(b.role || 'observation')} reproduction step ${i+1}">Edit step</button>${blockMetaEditor(b, i)}
      <div class="find-text-view md"${hasMd ? '' : ' style="display:none"'}>${hasMd ? renderMD(b.md) : ''}</div>
      <textarea class="find-text-edit block-text" data-i="${i}" rows="1" spellcheck="true" aria-label="Finding evidence step ${i+1}"
        ${hasMd ? 'style="display:none"' : ''}
        placeholder="${escAttr(findingStepPlaceholder(b.role || 'observation'))}">${esc(b.md || '')}</textarea>
    </div>`;
  }

  if (b.type === 'image') {
    if (b.missing) {
      return `<div class="find-block find-doc-image find-block-missing" data-i="${i}">
        ${controls}${blockMetaEditor(b, i)}
        <blockquote class="find-poc-callout find-poc-missing">
          <div><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-alert"/></svg> Screenshot — evidence blob missing</div>
          <span class="hint">${esc(b.hash || '')}</span>
        </blockquote>
        <input class="find-poc-note-input block-caption" data-i="${i}" aria-label="Screenshot caption" value="${escAttr(b.caption || '')}" placeholder="Caption (optional)">
      </div>`;
    }
    const src = b.url || ('/api/findings/images/' + (b.hash || ''));
    return `<div class="find-block find-doc-image" data-i="${i}">
      ${controls}${blockMetaEditor(b, i)}
      <figure class="find-doc-figure">
        <img class="md-img find-doc-img" tabindex="0" role="button" aria-label="Open screenshot: ${escAttr(b.caption || 'screenshot')}" src="${escAttr(src)}" alt="${escAttr(b.caption || 'screenshot')}" title="Click to enlarge">
        <div class="find-evidence-actions">${copyImageButton(src, copyImageWhat(b, 'screenshot'), b.caption)}</div>
        <input class="find-poc-note-input block-caption" data-i="${i}" aria-label="Screenshot caption" value="${escAttr(b.caption || '')}"
          placeholder="Caption (optional)" onclick="event.stopPropagation()">
      </figure>
    </div>`;
  }

  // flow block. A missing flow (purged from history via prune_history / GC) is
  // rendered as a dimmed, non-clickable "evidence deleted" callout — the reference
  // and any annotation are preserved so the human knows the PoC is gone.
  if (b.missing) {
    return `<div class="find-block find-doc-flow find-block-missing" data-i="${i}">
      ${controls}
      <blockquote class="find-poc-callout find-poc-missing">
        <div><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-alert"/></svg> PoC flow #${esc(String(b.flowId))} — evidence deleted from history</div>
        <span class="hint">Re-capture this endpoint to restore evidence</span>
      </blockquote>
      <input class="find-poc-note-input block-note" data-i="${i}" aria-label="Evidence annotation" value="${escAttr(b.note || '')}" placeholder="Annotation (optional)">
    </div>`;
  }
  const reqLine = b.method
    ? `<span class="m">${esc(b.method)}</span> <span class="p">${esc(b.host || '')}${esc(b.path || '')}</span>${b.status ? `<span class="sts">→ ${b.status}</span>` : ''}`
    : `<span class="hint">flow #${esc(String(b.flowId))}</span>`;
  return `<div class="find-block find-doc-flow" data-i="${i}" data-flow="${b.flowId}">
    ${controls}
     <div class="find-evidence-card">
       ${blockMetaEditor(b, i)}
       <blockquote class="find-poc-callout">${reqLine ? `<div class="find-poc-req">${reqLine}</div>` : ''}</blockquote>
       <button type="button" class="find-open-flow find-flow-shot" data-flow="${b.flowId}" aria-label="Open request and response for flow #${escAttr(String(b.flowId))}">
         <img src="${escAttr(flowPreviewURL(b.flowId))}" alt="Generated request and response preview for flow #${escAttr(String(b.flowId))}">
         <span>Open request and response</span>
       </button>
       <p class="find-preview-note">Generated request and response. Not a browser screenshot.</p>
       <div class="find-evidence-actions">
        <button type="button" class="btn xs find-flow-preview" data-flow="${b.flowId}" aria-label="Generate report image for attached flow #${escAttr(String(b.flowId))}">Generate report image</button>
         <button type="button" class="btn xs find-send-repeater" data-flow="${b.flowId}" aria-label="Send attached flow #${escAttr(String(b.flowId))} to Repeater">Send to Repeater →</button>
         ${copyImageButton(flowPreviewURL(b.flowId), 'request and response preview of flow #' + b.flowId, 'flow-' + b.flowId + '-preview')}
       </div>
     </div>
     <input class="find-poc-note-input block-note" data-i="${i}" aria-label="Evidence annotation" value="${escAttr(b.note || '')}"
       placeholder="Annotation (optional)" onclick="event.stopPropagation()">
   </div>`;
}

function wireSendToRepeaterButtons(container) {
  container.querySelectorAll('.find-send-repeater').forEach(btn => {
    btn.onclick = async event => {
      event.stopPropagation();
      const id = Number(btn.dataset.flow);
      const block = bodyBlocks.find(b => b.type === 'flow' && b.flowId === id);
      if (!(block && !block.missing && id)) return;
      const label = btn.textContent;
      btn.disabled = true;
      btn.textContent = 'Loading…';
      const ok = await sendToRepeater({ id });
      if (!ok && btn.isConnected) {
        btn.disabled = false;
        btn.textContent = label;
      }
    };
  });
}

function renderBodyEditor(container, fid) {
  if (!bodyBlocks.length) {
    container.innerHTML = '<div class="find-doc-empty">No evidence yet — add the shortest reproducible steps, prioritize a screenshot when visual state matters, and attach captured flows when traffic proves the issue.</div>';
    return;
  }
  container.innerHTML = bodyBlocks.map((b, i) => renderBlockEl(b, i, bodyBlocks.length)).join('');

  // Text blocks: rendered markdown at rest; overlay edit on click without layout jump.
  container.querySelectorAll('.find-doc-text').forEach(block => {
    const view = block.querySelector('.find-text-view');
    const ta = block.querySelector('.block-text');
    if (!view || !ta) return;

    if (ta.style.display !== 'none') autoResizeTextarea(ta);
    // Typing updates the pending body snapshot and schedules the debounced save,
    // exactly like the annotation/caption inputs, so no step text waits on blur.
    ta.addEventListener('input', () => {
      autoResizeTextarea(ta);
      const i = Number(block.dataset.i);
      if (bodyFindingId === fid && bodyBlocks[i] && bodyBlocks[i].md !== ta.value) { bodyBlocks[i].md = ta.value; scheduleSave(fid); }
    });

    view.addEventListener('click', () => startTextEdit(block, ta));
    block.querySelector('[data-edit-step]')?.addEventListener('click', () => startTextEdit(block, ta));
    ta.addEventListener('blur', () => finishTextEdit(block, ta, fid));
  });

  // Evidence metadata updates the pending body snapshot while typing. The
  // debounced save remains cheap, and Done can flush the final focused value
  // without depending on browser blur/click ordering.
  container.querySelectorAll('.block-note').forEach(inp => {
    inp.addEventListener('input', () => {
      const i = Number(inp.dataset.i);
      if (bodyBlocks[i]) { bodyBlocks[i].note = inp.value; scheduleSave(fid); }
    });
    inp.addEventListener('click', e => e.stopPropagation());
  });
  container.querySelectorAll('.block-caption').forEach(inp => {
    inp.addEventListener('input', () => {
      const i = Number(inp.dataset.i);
      if (bodyBlocks[i]) { bodyBlocks[i].caption = inp.value; scheduleSave(fid); }
    });
    inp.addEventListener('click', e => e.stopPropagation());
  });
  container.querySelectorAll('.find-block-role').forEach(inp => inp.addEventListener('change', () => { const i=Number(inp.dataset.i); if (bodyBlocks[i]) { bodyBlocks[i].role=inp.value; scheduleSave(fid); } }));
  container.querySelectorAll('.find-block-source').forEach(inp => inp.addEventListener('change', () => { const i=Number(inp.dataset.i); if (bodyBlocks[i]) { bodyBlocks[i].source=inp.value; scheduleSave(fid); } }));
  container.querySelectorAll('.find-block-proof').forEach(inp => inp.addEventListener('input', () => { const i=Number(inp.dataset.i); if (bodyBlocks[i]) { bodyBlocks[i].proof=inp.value; scheduleSave(fid); } }));

  // Move buttons.
  container.querySelectorAll('[data-mv]').forEach(btn => {
    btn.onclick = e => {
      e.stopPropagation();
      const i = Number(btn.dataset.mv), j = i + Number(btn.dataset.dir);
      if (j < 0 || j >= bodyBlocks.length) return;
      [bodyBlocks[i], bodyBlocks[j]] = [bodyBlocks[j], bodyBlocks[i]];
      renderFindBody(fid);
      scheduleSave(fid);
    };
  });

  // Delete buttons.
  container.querySelectorAll('[data-del]').forEach(btn => {
    btn.onclick = e => {
      e.stopPropagation();
      bodyBlocks.splice(Number(btn.dataset.del), 1);
      renderFindBody(fid);
      scheduleSave(fid);
    };
  });

  wireFindingFlowOpens(container);
  wireFlowPreviewButtons(container);
  wireSendToRepeaterButtons(container);
}

function wireFlowPreviewButtons(container) {
  container.querySelectorAll('.find-flow-preview').forEach(btn => {
    btn.onclick = async event => {
      event.stopPropagation();
      const id = Number(btn.dataset.flow), fid = bodyFindingId;
      if (!id || !fid || btn.disabled) return;
      btn.disabled = true; const label = btn.textContent; btn.textContent = 'Generating…';
      try {
        await withFindingEvidenceWrite(fid, async () => {
          await settleFindingBodyBeforeEvidence(fid);
          assertFindingsWritable();
          const sourceBlock = bodyBlocks.find(block => block.type === 'flow' && block.flowId === id);
          const updated = await api('/api/findings/' + fid + '/flow-preview', { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({ flowId: id, caption: 'Generated HTTP report preview for flow #' + id, role: sourceBlock?.role || 'result', proof: sourceBlock?.proof || '', source: 'flow_preview', sourceFlowId: id }) });
          applyFindingEvidenceResponse(updated);
          toast('report image attached');
        });
      } catch (err) { toast(err.message, 'error'); }
      finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = label; } }
    };
  });
}

// ---- body editor ---------------------------------------------------------

function renderFindBody(fid) {
  const docEl = $('#findBody');
  if (docEl) renderBodyEditor(docEl, fid);
  renderEvidenceTray(fid, true);
}

// The tray edits the same bodyBlocks the step editor owns and saves through the
// same debounced scheduleSave, so there is one source of truth.
function renderEvidenceTray(fid, editable) {
  const host = $('#findEvidenceTray');
  if (!host || bodyFindingId !== fid) return;
  host.innerHTML = evidenceTrayHTML(bodyBlocks, { editable, findingId: fid });
  if (!editable) return;
  wireEvidenceTray(host.querySelector('.et'), {
    getBlocks: () => bodyBlocks,
    // The Undo toast of a removed tile outlives this editor. Once another finding is
    // open, bodyBlocks are that finding's: writing them here would save them onto this one.
    setBlocks: next => {
      if (bodyFindingId !== fid) { toast('Open finding #' + fid + ' again to change its evidence.', 'error'); return; }
      bodyBlocks = next; renderFindBody(fid); scheduleSave(fid);
    },
    focusIndex: index => host.querySelector(`[data-et-index="${index}"]`)?.focus({ preventScroll: true }),
  });
}

function scheduleSave(fid) {
  if (findingMutationBlocked(fid)) return;
  const previous = bodySaveTimers.get(fid);
  if (previous) clearTimeout(previous);
  const stateEl = $('#findSaveState');
  if (stateEl && bodyFindingId === fid) stateEl.textContent = 'Unsaved changes';
  // Snapshot the blocks now: switching findings before the 700 ms debounce fires
  // would otherwise make the deferred save read a module-level bodyBlocks that now
  // belongs to a different finding and PATCH it onto this one.
  const snap = bodyBlocks.map(b => {
    const r = { type: b.type };
    if (b.md !== undefined) r.md = b.md;
    if (b.flowId) r.flowId = b.flowId;
    if (b.note) r.note = b.note;
    if (b.hash) r.hash = b.hash;
    if (b.mime) r.mime = b.mime;
    if (b.caption) r.caption = b.caption;
    if (b.role) r.role = b.role;
    if (b.proof) r.proof = b.proof;
    if (b.source) r.source = b.source;
    if (b.sourceFlowId) r.sourceFlowId = b.sourceFlowId;
    return r;
  });
  bodySaveSnapshots.set(fid, snap);
  findingDrafts.stage(fid, {blocks:snap});
  bodySaveTimers.set(fid, setTimeout(() => {
    bodySaveTimers.delete(fid);
    bodySaveSnapshots.delete(fid);
    void flushBodySave(fid, snap).catch(() => {});
  }, 700));
}

async function flushPendingBodySave(fid) {
  const timer = bodySaveTimers.get(fid);
  if (timer) { clearTimeout(timer); bodySaveTimers.delete(fid); }
  const snapshot = bodySaveSnapshots.get(fid);
  bodySaveSnapshots.delete(fid);
  if (snapshot) await flushBodySave(fid, snapshot);
}

// Paste/drop evidence can start while a reproduction textarea still owns
// focus, so its blur handler has not copied the latest text into bodyBlocks.
// Capture that focused value before an evidence endpoint returns an
// authoritative body and replaces the editor DOM.
function captureActiveFindingTextEditor(fid) {
  if (bodyFindingId !== fid) return;
  const ta = document.activeElement;
  if (!(ta instanceof HTMLTextAreaElement) || !ta.matches('#findBody .block-text')) return;
  const i = Number(ta.dataset.i);
  if (!Number.isInteger(i) || bodyBlocks[i]?.type !== 'text' || bodyBlocks[i].md === ta.value) return;
  bodyBlocks[i].md = ta.value;
  scheduleSave(fid);
}

// Evidence endpoints mutate the same ordered body as the debounced editor.
// Flush and settle older body snapshots first so a late PATCH cannot remove a
// screenshot, captured flow, or generated preview that just attached.
async function settleFindingBodyBeforeEvidence(fid) {
  captureActiveFindingTextEditor(fid);
  await flushPendingBodySave(fid);
  while (bodySavesInFlight > 0) await new Promise(resolve => setTimeout(resolve, 20));
  const stateEl = $('#findSaveState');
  if (bodyFindingId === fid && stateEl?.textContent === 'Save failed') {
    throw new Error('save pending finding changes before attaching evidence');
  }
}

function applyFindingEvidenceResponse(updated) {
  const id = Number(updated?.id);
  if (!id) return false;
  const focus = captureFindingFocus();
  const at = findings.findIndex(item => item.id === id);
  if (at >= 0) findings[at] = updated;
  else findings.unshift(updated);
  // Pre-seed the authoritative blocks before a focused editor node is replaced.
  // Any blur handler caused by that replacement will therefore snapshot the
  // attached evidence as well as the last typed value, never an older body.
  findingEditBases.set(id, Number(updated.updatedTs) || 0);
  if (bodyFindingId === id) bodyBlocks = (updated.blocks || []).map(block => ({ ...block }));
  renderFindings();
  if (findingDetailRefreshDeferred) {
    findingDetailRefreshDeferred = false;
    renderFindingDetail();
  }
  restoreFindingFocus(focus);
  return true;
}

function findingWriteQueue(id) {
  let queue = findingWriteQueues.get(id);
  if (!queue) {
    queue = { running: false, pendingFields: null, pendingWaiters: [], latest: {}, latestValues: {} };
    findingWriteQueues.set(id, queue);
  }
  return queue;
}

function findingMutationBlocked(id) {
  return findingDeletesPending.has(id) || !findings.some(finding => finding.id === id);
}

async function withFindingEvidenceWrite(id, write) {
  assertFindingsWritable();
  if (findingMutationBlocked(id)) throw new Error('Finding is being deleted or is no longer available.');
  findingEvidenceWrites.set(id, (findingEvidenceWrites.get(id) || 0) + 1);
  try { return await write(); }
  finally {
    const remaining = findingEvidenceWrites.get(id) - 1;
    if (remaining) findingEvidenceWrites.set(id, remaining);
    else findingEvidenceWrites.delete(id);
  }
}

async function deleteFinding(id) {
  assertFindingsWritable();
  if (findingMutationBlocked(id)) throw new Error('Finding is being deleted or is no longer available.');
  captureActiveFindingTextEditor(id);
  const bodySave = flushPendingBodySave(id);
  findingDeletesPending.add(id);
  const detail = $('#findDetail');
  if (selFinding === id && detail) detail.inert = true;
  try {
    await Promise.allSettled([bodySave]);
    while (findingWriteQueues.has(id) || findingAttachPending.has(id) || findingEvidenceWrites.has(id)) {
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    if (findingDrafts.has(id) || cvssPreviewDrafts.has(id)) {
      updateFindingSaveFeedback(id);
      throw new Error('Use Retry to save finding changes, or Apply/Discard the CVSS preview, before deleting.');
    }
    assertFindingsWritable();
    await api('/api/findings/' + id, { method: 'DELETE' });
    findingsLoadEpoch++;
    findings = findings.filter(finding => finding.id !== id);
    findingDrafts.acknowledge(id, findingDrafts.tokens(id));
    cvssPreviewDrafts.acknowledge(id, cvssPreviewDrafts.tokens(id));
    cvssApplyDraftTokens.delete(id);
    clearTimeout(bodySaveTimers.get(id));
    bodySaveTimers.delete(id);
    bodySaveSnapshots.delete(id);
    findingWriteQueues.delete(id);
  } finally {
    findingDeletesPending.delete(id);
    if (selFinding === id && detail) detail.inert = false;
    updateFindingSaveFeedback(id);
  }
}

async function applyCvssFinding(id, { vector, severity }) {
  const previewTokens = cvssPreviewDrafts.tokens(id);
  const result = await patchFinding(id, { cvss: vector, severity }, tokens => cvssApplyDraftTokens.set(id, tokens));
  cvssPreviewDrafts.acknowledge(id, previewTokens);
  if (result?.latest) await loadFindings();
}

function discardCvssApplyDrafts(id, tokens = cvssApplyDraftTokens.get(id)) {
  if (tokens) {
    findingDrafts.acknowledge(id, tokens);
    if (cvssApplyDraftTokens.get(id) === tokens) cvssApplyDraftTokens.delete(id);
  }
  updateFindingSaveFeedback(id);
}

function stageCvssPreview(id, vector) {
  if (findingMutationBlocked(id)) return;
  const savingVector = Object.prototype.hasOwnProperty.call(findingWriteQueues.get(id)?.latestValues || {}, 'cvss');
  if (!savingVector && vector === acknowledgedFindingValue(id, 'cvss', '')) {
    cvssPreviewDrafts.discard(id, 'vector');
    discardCvssApplyDrafts(id);
  } else cvssPreviewDrafts.stage(id, { vector });
}

async function discardCvssPreview(id) {
  const tokens = cvssPreviewDrafts.tokens(id);
  const applyTokens = cvssApplyDraftTokens.get(id);
  while (findingWriteQueues.has(id)) await new Promise(resolve => setTimeout(resolve, 20));
  cvssPreviewDrafts.acknowledge(id, tokens);
  discardCvssApplyDrafts(id, applyTokens || null);
  return acknowledgedFindingValue(id, 'cvss', '');
}

function pendingFindingValue(id, key, fallback) {
  const queue = findingWriteQueues.get(id);
  return queue && Object.prototype.hasOwnProperty.call(queue.latestValues, key)
    ? queue.latestValues[key]
    : fallback;
}

function acknowledgedFindingValue(id, key, fallback) {
  const finding = findings.find(item => item.id === id);
  return finding && Object.prototype.hasOwnProperty.call(finding, key)
    ? finding[key]
    : fallback;
}

// True while the window is closing or hidden: writes then use fetch keepalive.
let findingClosing = false;
function enqueueFindingPatch(id, fields, onStaged, extra) {
  // `extra` rides in the request body only: it is transport metadata
  // (baseUpdatedTs), not a draft field, so it must not be staged or acknowledged.
  const patchKeys = Object.keys(fields || {});
  const isStatusPatch = patchKeys.length > 0 && patchKeys.every(k => k === 'status' || k === 'ignoreReason');
  if (!findingsEditable() && !isStatusPatch) return Promise.reject(new Error(FINDINGS_EDITING_OFF));
  if (findingMutationBlocked(id)) return Promise.reject(new Error('Finding is being deleted or is no longer available.'));
  const queue = findingWriteQueue(id);
  const tokens = findingDrafts.stage(id, fields);
  onStaged?.(tokens);
  for (const key of Object.keys(fields)) {
    queue.latest[key] = tokens[key];
    queue.latestValues[key] = fields[key];
  }
  if (!queue.pendingFields) queue.pendingFields = {};
  Object.assign(queue.pendingFields, fields);
  if (extra) queue.pendingExtra = { ...(queue.pendingExtra || {}), ...extra };
  const result = new Promise((resolve, reject) => queue.pendingWaiters.push({ resolve, reject, tokens }));
  void drainFindingWrites(id);
  return result;
}

async function drainFindingWrites(id) {
  const queue = findingWriteQueues.get(id);
  if (!queue || queue.running) return;
  queue.running = true;
  try {
    while (queue.pendingFields) {
      const fields = queue.pendingFields;
      queue.pendingFields = null;
      // Coalesced writes can carry both: the server takes one or the other, so a
      // pending ignore reason rides inside the proof review it was merged with.
      if (fields.proofReview && Object.prototype.hasOwnProperty.call(fields, 'ignoreReason')) {
        fields.proofReview = { ...fields.proofReview, ignoreReason: fields.ignoreReason };
        delete fields.ignoreReason;
      }
      const waiters = queue.pendingWaiters.splice(0);
      try {
        const patchKeys = Object.keys(fields || {});
        const isStatusPatch = patchKeys.length > 0 && patchKeys.every(k => k === 'status' || k === 'ignoreReason');
        if (!isStatusPatch) {
          assertFindingsWritable(); // editing may have been switched off while this save waited
        }
        const extra = queue.pendingExtra;
        queue.pendingExtra = null;
        const payload = JSON.stringify(extra ? { ...fields, ...extra } : fields);
        // While the window is closing, keepalive lets the request outlive the page
        // (browsers cap keepalive bodies at 64 KiB, so larger writes go as usual).
        await api('/api/findings/' + id, {
          method: 'PATCH', headers: { 'content-type': 'application/json' },
          body: payload, ...(findingClosing && payload.length < 60000 ? { keepalive: true } : {}),
        });
        Object.assign(findings.find(x => x.id === id) || {}, fields);
        for (const waiter of waiters) {
          findingDrafts.acknowledge(id, waiter.tokens);
          const latest = Object.entries(waiter.tokens).every(([key, token]) => queue.latest[key] === token);
          waiter.resolve({ latest });
        }
      } catch (error) {
        for (const waiter of waiters) { findingDrafts.fail(id, waiter.tokens); waiter.reject(error); }
      }
    }
  } finally {
    queue.running = false;
    if (!queue.pendingFields && !queue.pendingWaiters.length) {
      findingWriteQueues.delete(id);
      const preview = cvssPreviewDrafts.values(id).vector;
      if (cvssPreviewDrafts.has(id) && preview === acknowledgedFindingValue(id, 'cvss', '')) stageCvssPreview(id, preview);
    } else void drainFindingWrites(id);
  }
}

async function flushBodySave(fid, snapshot) {
  if (!fid || !snapshot) return;
  bodySavesInFlight++;
  const stateEl = $('#findSaveState');
  if (stateEl && bodyFindingId === fid) stateEl.textContent = 'Saving…';
  try {
    const base = findingEditBases.get(fid) || 0;
    const result = await enqueueFindingPatch(fid, { blocks: snapshot }, null, base ? { baseUpdatedTs: base } : null);
    if (result?.latest && !bodySaveTimers.has(fid) && !bodySaveSnapshots.has(fid)) {
      const current = $('#findSaveState');
      if (current && bodyFindingId === fid) current.textContent = 'Saved';
    }
  } catch (e) {
    const s = $('#findSaveState');
    if (s && bodyFindingId === fid) s.textContent = 'Save failed';
    if (e && e.status === 409) {
      // Someone (an agent over MCP, another tab) changed this finding after this
      // editor rendered it. Keep the draft, refresh the base from the server and
      // let the operator decide: Retry overwrites, Discard reloads the server text.
      await refreshFindingEditBase(fid);
      toast('This finding changed elsewhere (an agent may have added evidence). Your edit was not saved: Retry to overwrite, or Discard to load the newer version.', 'error');
      throw e;
    }
    toast('body save: ' + e.message, 'error'); throw e;
  }
  finally { bodySavesInFlight--; updateFindingSaveFeedback(fid); setTimeout(refreshDeferredFindingDetail, 0); }
}

// refreshFindingEditBase re-reads one finding after a conflict so the next save
// names the version that is actually stored.
async function refreshFindingEditBase(id) {
  try {
    const fresh = await api('/api/findings/' + id);
    if (!fresh || typeof fresh !== 'object') return;
    findingEditBases.set(id, Number(fresh.updatedTs) || 0);
    const at = findings.findIndex(item => item.id === id);
    if (at >= 0) findings[at] = { ...findings[at], ...fresh };
    else findings.unshift(fresh);
  } catch (e) { /* the base stays as it was; the next save reports again */ }
}

// ---- detail pane ---------------------------------------------------------

function updateFindingSaveFeedback(id) {
  if (bodyFindingId !== id) return;
  const failed = findingDrafts.failed(id), pending = findingDrafts.has(id);
  const busy = findingWriteQueues.get(id)?.running || bodySaveTimers.has(id);
  const status = $('#findSaveState');
  if (status && findEditMode) status.textContent = failed ? 'Save failed' : busy ? 'Saving…' : pending ? 'Unsaved changes' : 'Saved';
  const recovery = $('#findSaveRecovery');
  if (!recovery) return;
  if (findingsEditable()) {
    recovery.hidden = !failed;
    $('#findSaveRetry') && ($('#findSaveRetry').hidden = false);
    $('#findSaveDiscard') && ($('#findSaveDiscard').hidden = true);
    $('#findSaveRecoveryMsg') && ($('#findSaveRecoveryMsg').textContent = 'Unsaved changes are kept in this tab.');
    return;
  }
  // Editing was switched off with local changes unsent. Nothing may be written,
  // so the only way out is Discard (or re-enable editing in Settings to Retry).
  recovery.hidden = !(failed || pending || cvssPreviewDrafts.has(id));
  $('#findSaveRetry') && ($('#findSaveRetry').hidden = true);
  $('#findSaveDiscard') && ($('#findSaveDiscard').hidden = false);
  $('#findSaveRecoveryMsg') && ($('#findSaveRecoveryMsg').textContent = FINDINGS_EDITING_OFF + ' Unsaved changes are kept in this tab until you discard them.');
}

// Drop every unsent local change for one finding. This performs no write; it is
// the way out when editing is switched off while a draft or failed save is
// pending (the project-switch guard stays closed until drafts are resolved).
function discardPendingFindingChanges(id) {
  clearTimeout(bodySaveTimers.get(id));
  bodySaveTimers.delete(id);
  bodySaveSnapshots.delete(id);
  for (const key of Object.keys(findingDrafts.values(id))) findingDrafts.discard(id, key);
  for (const key of Object.keys(cvssPreviewDrafts.values(id))) cvssPreviewDrafts.discard(id, key);
  cvssApplyDraftTokens.delete(id);
  renderedFindingKey = '';
  if (selFinding === id) renderFindingDetail();
  toast('Unsaved changes discarded');
}

async function retryFindingSaves(id) {
  const button = $('#findSaveRetry');
  if (button) button.disabled = true;
  try {
    await flushPendingBodySave(id);
    const fields = findingDrafts.values(id);
    const applyTokens = cvssApplyDraftTokens.get(id);
    const currentTokens = findingDrafts.tokens(id);
    if (Object.keys(fields).length) await patchFinding(id, fields, tokens => {
      if (!applyTokens || cvssApplyDraftTokens.get(id) !== applyTokens) return;
      const retained = Object.fromEntries(Object.entries(applyTokens).filter(([key, token]) => currentTokens[key] === token).map(([key]) => [key, tokens[key]]));
      cvssApplyDraftTokens.set(id, retained);
    });
    await loadFindings();
  } catch (error) { toast(error.message, 'error'); }
  finally { if(button?.isConnected)button.disabled=false; updateFindingSaveFeedback(id); }
}

async function patchFinding(id, fields, onStaged) {
  findingWritesInFlight++;
  const stateEl = $('#findSaveState');
  if (stateEl && bodyFindingId === id) stateEl.textContent = 'Saving…';
  try {
    const result = await enqueueFindingPatch(id, fields, onStaged);
    if (result?.latest) {
      const current = $('#findSaveState');
      if (current && bodyFindingId === id) current.textContent = 'Saved';
    }
    return result;
  } catch (error) {
    const current = $('#findSaveState');
    if (current && bodyFindingId === id) current.textContent = 'Save failed';
    throw error;
  } finally {
    findingWritesInFlight--;
    updateFindingSaveFeedback(id);
    setTimeout(refreshDeferredFindingDetail, 0);
  }
}

function findingContext(f) {
  const t = Array.isArray(f.targets) ? f.targets[0] : null;
  const url = (t && t.url) || f.target || '';
  const method = t ? ((t.methods && t.methods[0]) || t.method || '') : '';
  return { url, method };
}
// Secondary header actions live in the More menu so the header stays three rows.
async function confirmDeleteFinding(f) {
  if (!findingsEditable()) return;
  const visible = visibleFindings();
  const at = visible.findIndex(x => x.id === f.id);
  const next = visible[at + 1] || visible[at - 1] || null;
  if (!await uiConfirm('Delete finding', `Delete <b>${esc(f.title)}</b>? You can recover it from Deleted findings.`, 'Delete', 'btn danger', 'var(--red)')) return;
  try {
    await deleteFinding(f.id);
    if (selFinding === f.id) selFinding = next?.id || null;
    renderFindings();
    toast('finding deleted');
    await loadFindings();
  } catch (err) {
    toast(err.message);
  }
}
function findingMoreSections(f) {
  const related = (f.relatedFindings || []).length > 0;
  return [{ items: [
    { label: 'Copy link', icon: 'link', act: () => copyText(location.origin + location.pathname + findingHref(f.id), 'Finding link copied') },
    { label: 'Preview chain', icon: 'image', act: () => {
      if (!related) { toast('Link related findings first to preview a chain'); return; }
      return import('./evidence-render.js').then(m => { const p = m.chainPreview(f.id); return m.open(p.kind, p.params, { opener: $('#findMore') }); }).catch(e => toastError('Preview failed', e));
    } },
    findingsEditable() ? { sep: true } : null,
    findingsEditable() ? { label: 'Delete', icon: 'trash', danger: true, act: () => confirmDeleteFinding(f) } : null,
  ] }];
}
function openFindingMore(e, trigger, f) {
  // The app-wide click-to-close listener fires later in this same bubbling
  // click and would hide the menu before it paints (see commit caae4e3).
  if (e && e.stopPropagation) e.stopPropagation();
  const r = trigger.getBoundingClientRect();
  openCtxMenu(r.left, r.bottom + 2, findingMoreSections(f), trigger);
}
function openIgnoreReasonMenu(e, trigger, f) {
  if (e && e.stopPropagation) e.stopPropagation();
  const applyReason = (reason) => {
    patchFinding(f.id, { status: 'ignored', ignoreReason: reason }).then(async r => {
      if (r && r.latest && await statusSaved(f.id, 'ignored')) {
        toast('finding marked as ignored');
        renderFindings();
        if (selFinding === f.id) renderFindingDetail();
      }
    }).catch(err => toast(err.message, 'error'));
  };
  const items = IGNORE_REASONS.map(reason => ({
    label: reason,
    on: f.status === 'ignored' && f.proofReview?.ignoreReason === reason,
    act: () => applyReason(reason),
  }));
  items.push({ sep: true });
  items.push({
    label: 'Custom reason…',
    icon: 'edit',
    act: async () => {
      const custom = await uiPrompt({
        title: 'Ignore reason',
        placeholder: "Why is this finding ignored? (e.g. client won't care)",
        value: (f.status === 'ignored' && f.proofReview?.ignoreReason) || ''
      });
      if (custom != null && custom.trim() !== '') {
        applyReason(custom.trim());
      }
    }
  });
  const r = (trigger && trigger.getBoundingClientRect) ? trigger.getBoundingClientRect() : { left: e?.clientX || 100, bottom: (e?.clientY || 100) - 2 };
  openCtxMenu(r.left, r.bottom + 2, [{ head: 'REASON FOR IGNORING', items }], trigger);
}

// statusSaved re-reads the findings and reports whether the server kept the
// requested status; a server rule can keep another one, so the success toast
// must follow what was saved, not that the request returned 200.
async function statusSaved(id, want) {
  await loadFindings();
  const now = findings.find(x => x.id === id);
  if (now && now.status !== want) {
    toast('Status not changed: the server kept ' + statusLabel(now.status), 'error');
    return false;
  }
  return true;
}

function openFindingStatusMenu(e, trigger, f) {
  if (e && e.stopPropagation) e.stopPropagation();
  const applyStatus = async (s) => {
    if (s === 'ignored') {
      openIgnoreReasonMenu(e, trigger, f);
      return;
    }
    if (f.status === s) return;
    try {
      const res = await patchFinding(f.id, { status: s });
      if (res && res.latest) {
        if (await statusSaved(f.id, s)) toast('status: ' + statusLabel(s));
        renderFindingDetail();
      }
    } catch (err) {
      toast(err.message, 'error');
    }
  };
  const items = STATUSES.map(s => ({
    label: statusLabel(s),
    icon: findingStatusIcon(s),
    on: f.status === s,
    act: () => applyStatus(s),
  }));
  const r = (trigger && trigger.getBoundingClientRect) ? trigger.getBoundingClientRect() : { left: e?.clientX || 100, bottom: (e?.clientY || 100) - 2 };
  openCtxMenu(r.left, r.bottom + 2, [{ head: 'SET STATUS', items }], trigger);
}

function renderTriageBar(f) {
  const isIgnored = f.status === 'ignored';
  const ignoreText = isIgnored && f.proofReview?.ignoreReason ? 'Ignored: ' + esc(f.proofReview.ignoreReason) : 'Ignore…';
  return `<div class="find-triage-bar" id="findTriageBar" role="toolbar" aria-label="Finding triage">
    <span class="find-triage-label">Triage:</span>
    <button type="button" class="btn xs find-triage-btn find-triage-valid${f.status === 'verified' ? ' is-active' : ''}" id="findTriageValid" title="Confirm this finding is valid and verified">
      <svg class="icon" aria-hidden="true" focusable="false"><use href="#i-checks"/></svg><span>Confirm Valid</span>
    </button>
    <button type="button" class="btn xs find-triage-btn find-triage-invalid${f.status === 'false_positive' ? ' is-active' : ''}" id="findTriageInvalid" title="Mark as false positive / invalid">
      <svg class="icon" aria-hidden="true" focusable="false"><use href="#i-close"/></svg><span>False Positive</span>
    </button>
    <button type="button" class="btn xs find-triage-btn find-triage-ignore${isIgnored ? ' is-active' : ''}" id="findTriageIgnore" aria-haspopup="menu" aria-expanded="false" title="Mark as valid but ignored (e.g. low impact, client won't care)">
      <svg class="icon" aria-hidden="true" focusable="false"><use href="#i-archive"/></svg><span>${ignoreText}</span>
    </button>
  </div>`;
}
function renderFindingDetail() {
  const box = $('#findDetail'); if (!box) return;
  box.inert = findingDeletesPending.has(selFinding);
  findingDetailRefreshDeferred = false;
  const savedFinding = findings.find(x => x.id === selFinding);
  if (!savedFinding) {
    box.innerHTML = `<div class="state-empty"><div class="state-empty-title">${selFinding ? 'Finding not found' : 'No finding selected'}</div><p class="state-empty-hint">${selFinding ? 'This finding may have been deleted or belong to another project.' : 'Select a finding to read its evidence.'}</p></div>`;
    return;
  }
  // With editing off, unsaved local drafts are not merged into the read view; the
  // recovery banner offers Discard (or turn editing back on to Retry).
  const f = findingsEditable() ? {...savedFinding, ...findingDrafts.values(selFinding)} : {...savedFinding};
  if(!findingsEditable())findEditMode=false;
  if(findingsEditable()&&(findingDrafts.has(selFinding)||cvssPreviewDrafts.has(selFinding)))findEditMode=true;
  const cvssPreview = cvssPreviewDrafts.values(f.id).vector ?? f.cvss ?? '';
  const edit = findEditMode && findingsEditable();
  const key = JSON.stringify([f, edit, cvssPreview, findingsEditable()]);
  if (box.dataset.findingId === String(f.id) && renderedFindingKey === key && box.querySelector('.find-workspace')) return;
  const sameFinding = box.dataset.findingId === String(f.id);
  const previousFocus = sameFinding ? captureFindingFocus() : null;
  const scrollTop = sameFinding ? box.querySelector('.find-workspace-content')?.scrollTop || 0 : 0;
  const expanded = new Set(sameFinding ? [...box.querySelectorAll('details[open][id]')].map(el => el.id) : []);
  box.dataset.findingId = String(f.id);
  renderedFindingKey = key;
  for(const controller of findingEvidenceReads)controller.abort();
  findingEvidenceReads.clear();
  const narrativePresets = Object.keys(FINDING_OUTLINES);
  const readiness = findingReadiness(f);
  const ctx = findingContext(f);

  const statusSel = STATUSES.map(s => `<option value="${s}"${s === f.status ? ' selected' : ''}>${esc(statusLabel(s))}</option>`).join('');
  const envOpts = [...new Set(['', 'production', 'staging', 'development', 'testing', 'local', 'prod', f.environment || ''])].map(e => `<option value="${escAttr(e)}"${(f.environment || '') === e ? ' selected' : ''}>${esc(e || 'Not set')}</option>`).join('');
  const missBanner = (() => {
    const missFlow = (f.blocks || []).filter(b => b.type === 'flow' && b.missing).length;
    const missImg = (f.blocks || []).filter(b => b.type === 'image' && b.missing).length;
    const badType = (f.blocks || []).filter(b => b.type && !['text', 'flow', 'image'].includes(b.type)).length;
    const parts = [];
    if (missFlow) parts.push(`${missFlow} PoC flow${missFlow === 1 ? '' : 's'} deleted from history`);
    if (missImg) parts.push(`${missImg} screenshot${missImg === 1 ? '' : 's'} missing`);
    if (badType) parts.push(`${badType} unknown block type${badType === 1 ? '' : 's'} (edit & re-save to fix)`);
    return parts.length ? `<div class="find-missing-banner"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-alert"/></svg> ${parts.join(' · ')} — restore evidence if needed.</div>` : '';
  })();
  const completeBar = readiness.ready
    ? `<div class="find-complete find-complete-ready" role="status"><span class="find-ready">Report ready</span> — claim, evidence, remediation, retest, and review are complete.</div>`
    : `<div class="find-complete find-complete-draft"><span class="find-draft">${esc(findingReadinessLabel(readiness.stage))}</span><div class="find-review-gaps">${readiness.gaps.map(g => `<a href="${findingHref(f.id,findingSectionForGap(g))}" data-gap="${escAttr(g)}" class="find-gap-link"><span>${esc(findingGapLabel(g))}</span><small>${esc((f.readiness?.checks || []).find(check => check.code === g)?.message || '')}</small><span aria-hidden="true">→</span></a>`).join('') || '<span>Add finding content to continue.</span>'}</div>${renderEvidenceCapabilities(f.readiness)}</div>`;
  const verifBanner = f.status === 'needs_verification'
    ? `<div class="find-verif-banner" role="status">
        <div class="find-verif-title"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-alert"/></svg> Needs human verification</div>
        ${edit
          ? `<textarea id="findVerifInstr" class="find-verif-text" rows="3" aria-label="Human verification instructions" placeholder="What should the human check? Exact steps…">${esc(f.verificationInstructions || '')}</textarea>`
          : `<div class="find-verif-read">${f.verificationInstructions ? esc(f.verificationInstructions) : '<span class="hint">No verification instructions recorded.</span>'}</div>`}
      </div>` : '';
  const machineProof = (() => {
    const v = f.verification;
    if (!v) return '';
    let gates = {};
    try { gates = typeof v.gates === 'string' ? JSON.parse(v.gates || '{}') : (v.gates || {}); } catch { gates = {}; }
    const gateKeys = Object.keys(gates);
    const gateRows = gateKeys.length
      ? gateKeys.map(k => {
          const g = gates[k] || {};
          let ok = false, detail = '';
          if (k === 'differential') { ok = !!g.reproduced; detail = g.detail || (g.reproN != null ? 'repro ×' + g.reproN : ''); }
          else if (k === 'agent') { ok = g.verdict === 'real'; detail = g.reasoning || g.verdict || ''; }
          else if (k === 'oob') { ok = !!g.confirmed; detail = g.detail || (g.token ? 'token present' : ''); }
          else if (k === 'human') { ok = !!g.confirmed; detail = g.note || g.answeredBy || ''; }
          else { ok = g.ok === true || g.passed === true || g.confirmed === true || g.verdict === 'real'; detail = g.detail || g.reasoning || g.note || ''; }
          return `<div class="find-gate-row"><span class="find-gate-name">${esc(k)}</span><span class="find-gate-ok ${ok ? 'is-pass' : 'is-fail'}">${ok ? 'pass' : 'fail'}</span>${detail ? `<span class="hint">${esc(String(detail).slice(0, 160))}</span>` : ''}</div>`;
        }).join('')
      : '<span class="hint">Gate detail unavailable</span>';
    return `<section class="find-machine-proof" aria-label="External-agent verification">
      <div class="find-machine-title"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-agent"/></svg> External-agent verification · confidence <b>${esc(String(v.confidence ?? 0))}%</b></div>
      <div class="hint">Class <b>${esc(v.vulnClass || '—')}</b>${v.runId ? ' · run #' + esc(String(v.runId)) : ''}${v.reproCount ? ' · repro ×' + esc(String(v.reproCount)) : ''}${v.oobToken ? ' · OOB' : ''}</div>
      <div class="find-gate-list">${gateRows}</div>
      ${(v.baselineFlow || v.payloadFlow) ? `<div class="hint">PoC flows: ${[v.baselineFlow && ('#' + v.baselineFlow), v.payloadFlow && ('#' + v.payloadFlow)].filter(Boolean).join(' · ')}</div>` : ''}
    </section>`;
  })();

  const timeLabel = readiness.ready ? 'ready' : (readiness.gaps.length ? readiness.gaps.length + (readiness.gaps.length === 1 ? ' gap' : ' gaps') : '');
  const claimEdit = `<section class="find-sec find-sec-claim" id="find-sec-summary" tabindex="-1" aria-label="Claim">
      <label class="find-field-label" for="findSummary">Claim</label>
      <textarea id="findSummary" class="find-field-text find-claim-summary" rows="2" aria-label="Finding summary" placeholder="One sentence: who can do what, to which asset, and why it matters…">${esc(f.summary || '')}</textarea>
    </section>
    <section class="find-sec" id="find-sec-impact">
      <label class="find-field-label" for="findImpact">Impact</label>
      <textarea id="findImpact" class="find-field-text" rows="2" aria-label="Finding impact" placeholder="What an attacker gains…">${esc(f.impact || '')}</textarea>
    </section>
    <section class="find-sec" id="find-sec-why">
      <label class="find-field-label" for="findWhy">Root cause</label>
      <textarea id="findWhy" class="find-field-text" rows="2" aria-label="Why this is a finding">${esc(f.why || '')}</textarea>
    </section>
    ${renderAffectedTargets(f, true)}
    <section class="find-sec" id="find-sec-poc" tabindex="-1" aria-label="Reproduction">
      <div class="find-sec-hd"><h3>Reproduction</h3>${findingsEditable() ? `<div class="find-preset-label"><label for="findNarrativePreset">Step outline</label><select id="findNarrativePreset" class="btn btn-field" aria-label="Reproduction step outline"><option value="">Choose outline…</option>${narrativePresets.map(p => `<option value="${escAttr(p)}">${esc(p)}</option>`).join('')}</select><button type="button" class="btn xs" id="findApplyPreset" disabled>Add outline</button></div>` : ''}</div>
      <div id="findEvidenceTray" class="find-evidence-tray"></div>
      <div class="find-evidence-rail" id="findEvidenceRail">
        <div class="find-doc" id="findBody"></div>
        ${findingsEditable() ? `<div class="find-doc-actions" id="findDocActions">
          <button class="btn btn-primary find-evidence-screenshot" id="findAddImage">Screenshot</button>
          <button class="btn find-attach-flow" id="findAddFlow">Attach flow<span id="findPocReady" class="hint"></span></button>
          <button class="btn" id="findAddText">Add step</button>
          <input type="file" id="findImageFile" accept="image/png,image/jpeg,image/gif,image/webp,image/bmp,image/avif" hidden>
          <span class="hint find-evidence-help">Paste or drop an image here. Flows can generate a report preview.</span>
        </div>` : ''}
      </div>
    </section>`;
  const propsEdit = `<div class="find-properties">
        <label for="findStatus">Status</label><select id="findStatus" aria-label="Finding status">${statusSel}</select>
        ${f.status === 'ignored' ? `<label for="findIgnoreReason">Ignore reason</label><input id="findIgnoreReason" class="find-field-text" type="text" placeholder="e.g. Low impact / Client won't care" value="${escAttr(f.proofReview?.ignoreReason || '')}">` : ''}
        <label for="findConfidence">Confidence</label><select id="findConfidence" aria-label="Finding confidence"><option value="">Not set</option><option value="tentative"${f.confidence === 'tentative' ? ' selected' : ''}>Tentative</option><option value="firm"${f.confidence === 'firm' ? ' selected' : ''}>Firm</option><option value="certain"${f.confidence === 'certain' ? ' selected' : ''}>Certain</option></select>
        <label for="findEnv">Environment</label><select id="findEnv" aria-label="Environment">${envOpts}</select>
        <label for="findCwe">CWE</label><input id="findCwe" class="find-field-text" type="text" value="${escAttr(f.cwe || '')}">
        <div id="findCvssEditor" class="cvss-editor">${renderCvssEditor(cvssPreview)}</div>
        <label for="findCvssV3">CVSS v3.1 <span class="hint">(optional, for v3.1 platforms)</span></label><input id="findCvssV3" class="find-field-text" type="text" spellcheck="false" autocomplete="off" placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" value="${escAttr(f.cvssV3 || '')}">
        <div class="find-tags-bar"><div class="find-tag-chips">${(f.tags || []).map(t => `<span class="find-tag-chip">${esc(t)}</span>`).join('') || '<span class="hint">no tags</span>'}</div><button class="btn xs" id="findEditTags"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-edit"/></svg> Tags</button></div>
      </div>`;
  const fixBlock = edit
    ? `<section class="find-sec" id="find-sec-fix"><h4 class="find-prep-h">Remediation</h4><textarea id="findFix" class="find-field-text" rows="2" aria-label="Finding remediation">${esc(f.fix || '')}</textarea></section>`
    : (f.fix ? `<section class="find-sec" id="find-sec-fix"><h4 class="find-prep-h">Remediation</h4><div class="md">${renderMD(f.fix)}</div></section>` : '');
  const retestBlock = edit
    ? `<section class="find-sec find-retest" id="find-sec-retest"><h4 class="find-prep-h">Retest</h4><textarea id="findRetest" class="find-field-text" rows="2" aria-label="Expected secure behavior and retest" placeholder="After the fix, what should the tester observe?…">${esc(f.retest || '')}</textarea></section>`
    : (f.retest ? `<section class="find-sec find-retest" id="find-sec-retest"><h4 class="find-prep-h">Retest</h4><p>${esc(f.retest)}</p></section>` : '');

  box.innerHTML = `<article class="find-article find-workspace${edit ? ' find-editing' : ' find-reading'}">
    <header class="find-header find-header-sticky">
      <div class="find-header-top">
        <button class="btn find-mobile-back" id="findBackToList" type="button" aria-label="Back to findings"><svg class="icon icon-back" aria-hidden="true" focusable="false"><use href="#i-chevron"/></svg><span class="lbl-long"> Findings</span></button>
        <span class="find-id-badge">#${f.id}</span>
        <span class="sev find-sev-chip ${sevClass(f.severity)}" id="findSeverityChip" data-severity="${escAttr(f.severity)}">${esc(f.severity)}${f.cvssScore != null ? `<span class="find-sev-score">${esc(Number(f.cvssScore).toFixed(1))}</span>` : ''}</span>
        <button type="button" class="sev find-status-badge find-status-trigger ${statusBadgeClass(f.status)}" id="findStatusBadge" aria-haspopup="menu" aria-expanded="false" title="Change status: ${escAttr(statusLabel(f.status))}">${esc(statusLabel(f.status))}<svg class="icon icon-chevron-sm" aria-hidden="true" focusable="false"><use href="#i-chevron"/></svg></button>
        <div class="spacer"></div>
        <span id="findSaveState" class="find-save-state" role="status" aria-live="polite">${edit ? 'Saved' : ''}</span>
        ${findingsEditable() ? `<button class="btn ${edit ? '' : 'btn-primary'}" id="findToggleEdit">${edit ? 'Done' : 'Edit'}</button>` : ''}
        <button type="button" class="btn find-more-btn" id="findMore" aria-label="More finding actions" aria-haspopup="menu" aria-expanded="false"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-more"/></svg></button>
      </div>
      <div class="find-title-row">
        <h2 class="find-title-text" id="findTitleText" tabindex="-1">${esc(f.title)}</h2>
        ${edit ? `<button class="btn xs" id="findRename" aria-label="Rename finding" title="Rename finding"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-edit"/></svg></button>` : ''}
      </div>
      <div class="find-context-line">${ctx.url ? `<span class="find-target"><span class="find-ctx-method">${esc(ctx.method)}</span> ${esc(ctx.url)}</span>` : `<span class="find-target">Target not recorded</span>`}${f.environment ? `<span>${esc(f.environment)}</span>` : ''}${f.cwe ? `<span>${esc(f.cwe)}</span>` : ''}</div>
      ${renderTriageBar(f)}
      <div id="findSaveRecovery" class="find-save-recovery" hidden><span id="findSaveRecoveryMsg">Unsaved changes are kept in this tab.</span><button type="button" class="btn xs" id="findSaveRetry">Retry save</button><button type="button" class="btn xs" id="findSaveDiscard" hidden>Discard changes</button></div>
    </header>
    <div class="find-workspace-content find-workspace-panel" tabindex="-1" role="region" aria-label="Finding document">
    <div class="find-rail${findRailOpen ? ' is-open' : ''}" id="findRail" role="group" aria-label="Finding properties">
      <button type="button" class="btn find-rail-toggle" aria-expanded="${findRailOpen}" aria-controls="findRailBody"><svg class="icon find-rail-caret" aria-hidden="true" focusable="false"><use href="#i-chevron"/></svg><span>Properties</span><span class="find-rail-sum">${esc(f.severity)} · ${esc(statusLabel(f.status))}</span></button>
      <div class="find-rail-body" id="findRailBody">
      <section class="find-railsec" aria-label="Properties">${edit ? propsEdit : readPropertiesHTML(f)}</section>
      <details class="find-prep" id="findReportPrep">
        <summary class="find-prep-sum"><svg class="icon find-prep-caret" aria-hidden="true" focusable="false"><use href="#i-chevron"/></svg><span>Report prep</span><span class="find-prep-badge${readiness.ready ? '' : ' is-warn'}">${esc(timeLabel)}</span></summary>
        <div class="find-prep-body">
          <section class="find-sec" id="find-sec-review"><h4 class="find-prep-h">Readiness</h4>${f.readiness ? readinessMeterHTML(f.readiness, { size: 'full', hrefFor: section => findingHref(f.id, section), labelFor: findingGapLabel, id: 'findMeter' }) : ''}${completeBar}</section>
          ${fixBlock}${retestBlock}
          ${renderProofReview(f, edit)}
          ${verifBanner}${machineProof}
          ${renderFindingRevisions()}
        </div>
      </details>
      </div>
    </div>
    <div class="find-doc-col" id="findDocument">
      <div class="find-doc-in">
      ${missBanner}
      ${f.status === 'ignored' ? `<div class="find-ignored-banner" role="status"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-archive"/></svg><span><b>Ignored:</b> ${esc(f.proofReview?.ignoreReason || "Marked as ignored / low impact")}</span></div>` : ''}
      ${edit ? claimEdit : readDocumentHTML(f, { renderMD })}
      </div>
    </div>
    </div>
  </article>`;
  initUiSelects(box);
  const cvssEditor = box.querySelector('#findCvssEditor');
  if (edit && cvssEditor) bindCvssEditor(cvssEditor, fields => applyCvssFinding(f.id, fields), vector => stageCvssPreview(f.id, vector), () => discardCvssPreview(f.id));
  box.querySelectorAll('[data-find-section]').forEach(link => link.addEventListener('click', event => {
    if(event.metaKey||event.ctrlKey||event.shiftKey||event.altKey)return;
    event.preventDefault(); activateFindingSection(link.dataset.findSection, {focus:true});
  }));
  box.querySelectorAll('.find-gap-link').forEach(link => link.addEventListener('click', event => {
    event.preventDefault();
    if(!findEditMode&&findingsEditable()){findEditMode=true;findSection=findingSectionForGap(link.dataset.gap);renderFindingDetail();}
    const target = box.querySelector('#' + findingGapTarget(link.dataset.gap));
    activateFindingSection(findingSectionForGap(link.dataset.gap),{focus:true});
    const details=target?.closest('details');if(details)details.open=true;
    revealInRail(box, target);
    target?.scrollIntoView({block:'nearest'});
    const controls={title:'findRename',summary:'findSummary',target:'findTarget',target_evidence:'findAddTarget',execution:'findExecution',execution_reason:'findExecutionReason',cvss:'findCvss',severity:'findCvss',action:'findAddFlow',result:'findAddFlow',control:'findAddFlow',visual:'findAddImage',impact:'findImpact',why:'findWhy',evidence:'findAddFlow',proof:'findAddFlow',reproduction:'findAddText',fix:'findFix',retest:'findRetest',confidence:'findConfidence'};
    const control=box.querySelector('#'+controls[link.dataset.gap]);
    const focusTarget=control?._uiSelect?.trigger||control||target;
    focusTarget?.scrollIntoView({block:'nearest'});
    focusTarget?.focus({preventScroll:true});
  }));
  const statusBadge = box.querySelector('#findStatusBadge');
  if (statusBadge) statusBadge.onclick = e => openFindingStatusMenu(e, statusBadge, f);
  const moreBtn = $('#findMore');
  if (moreBtn) moreBtn.onclick = e => openFindingMore(e, moreBtn, f);
  const triageValid = box.querySelector('#findTriageValid');
  if (triageValid) {
    triageValid.onclick = async () => {
      if (findingMutationBlocked(f.id)) return;
      try {
        const res = await patchFinding(f.id, { status: 'verified' });
        if (res && res.latest) {
          if (await statusSaved(f.id, 'verified')) toast('finding marked as verified');
          renderFindingDetail();
        }
      } catch (err) { toast(err.message, 'error'); }
    };
  }
  const triageInvalid = box.querySelector('#findTriageInvalid');
  if (triageInvalid) {
    triageInvalid.onclick = async () => {
      if (findingMutationBlocked(f.id)) return;
      try {
        const res = await patchFinding(f.id, { status: 'false_positive' });
        if (res && res.latest) {
          if (await statusSaved(f.id, 'false_positive')) toast('finding marked as false positive');
          renderFindingDetail();
        }
      } catch (err) { toast(err.message, 'error'); }
    };
  }
  const triageIgnore = box.querySelector('#findTriageIgnore');
  if (triageIgnore) {
    triageIgnore.onclick = e => {
      if (findingMutationBlocked(f.id)) return;
      openIgnoreReasonMenu(e, triageIgnore, f);
    };
  }
  for (const id of expanded) { const el = box.querySelector('#' + id); if(el?.tagName==='DETAILS')el.open=true; }
  box.querySelector('.find-rail-toggle')?.addEventListener('click', () => setFindRailOpen(box, !findRailOpen));
  if (sameFinding) box.querySelector('.find-workspace-content').scrollTop = scrollTop;
  else activateFindingSection(findSection, {navigate:false});
  box.onfocusout = () => setTimeout(refreshDeferredFindingDetail, 0);
  $('#findBackToList')?.addEventListener('click', () => {
    $('#findList')?.classList.add('find-mobile-list-visible');
    box.classList.remove('find-mobile-detail-visible');
    if(location.hash!=='#findings')history.pushState(null,'','#findings');
    setTimeout(() => focusFindingRow(selFinding), 0);
  });

  bodyFindingId = f.id;
  if (!findingEditBases.has(f.id)) findingEditBases.set(f.id, Number(f.updatedTs) || 0);
  bodyBlocks = (f.blocks || []).map(b => ({ ...b }));
  updateFindingSaveFeedback(f.id);
  $('#findSaveRetry').onclick=()=>retryFindingSaves(f.id);
  $('#findSaveDiscard').onclick=()=>discardPendingFindingChanges(f.id);
  if (edit) renderFindBody(f.id);
  else renderFindReportBody(f.id);
  bindFindingRevisions(box, f.id, {
    canRestore: () => findingsEditable() && !cvssPreviewDrafts.hasAny() && !findingDrafts.hasAny() && !bodySaveTimers.size && !bodySavesInFlight && !findingWritesInFlight && !findingAttachPending.size && !findingDeletesPending.size && !findingEvidenceWrites.size,
    // A restored revision can be far shorter than the one on screen: render it as a fresh
    // finding (scroll to the top) instead of replaying the old scroll offset.
    restored: async () => { renderedFindingKey=''; box.dataset.findingId=''; await loadFindings(); renderFindingDetail(); },
  });
  bindFindingAssessment(box, f, {
    stage: fields => {
      if (findingMutationBlocked(f.id)) return;
      findingDrafts.stage(f.id, fields);
      updateFindingSaveFeedback(f.id);
      scheduleAssessmentCommit(f.id, fields);
    },
    save: fields => patchFinding(f.id, fields),
    refresh: async ({ targetsChanged = false } = {}) => {
      await loadFindings();
      // Structural edits must rebind card indices even if another field has a
      // retained draft. renderFindingDetail overlays those finding-owned drafts.
      if (targetsChanged && selFinding === f.id && box.isConnected) renderFindingDetail();
    },
    openFlow: openFindingFlow,
  });
  if(previousFocus)restoreFindingFocus(previousFocus);

  const te = $('#findToggleEdit');
  if (te) te.onclick = async () => {
    if (edit) {
      te.disabled = true; te.textContent = 'Saving…';
      try {
        await flushPendingBodySave(f.id);
        while (findingWritesInFlight || bodySavesInFlight) await new Promise(resolve => setTimeout(resolve, 20));
        if(findingDrafts.has(f.id)){
          updateFindingSaveFeedback(f.id);
          $('#findSaveRetry')?.focus({preventScroll:true});
          return;
        }
        if(cvssPreviewDrafts.has(f.id)){toast('Apply the CVSS preview before finishing edits.', 'error');return;}
        if(selFinding===f.id){findEditMode = false;renderFindingDetail();}
      } catch (err) { toast(err.message, 'error'); }
      finally {if(te.isConnected){te.disabled=false;te.textContent='Done';}updateFindingSaveFeedback(f.id);}
    }
    else { if(!findingsEditable())return; findEditMode = true; renderFindingDetail(); $('#findDocument textarea')?.focus({preventScroll:true}); }
  };

  const blurPatch = (id, key, getVal) => {
    const el = $(id); if (!el) return;
    const commit = async () => {
      if (findingMutationBlocked(f.id)) return;
      const v = getVal(el);
      const previous = acknowledgedFindingValue(f.id, key, f[key] || '');
      const expected = pendingFindingValue(f.id, key, previous);
      if (v === expected) {
        if(!findingWriteQueues.get(f.id)?.latest[key])findingDrafts.discard(f.id,key);
        updateFindingSaveFeedback(f.id);return;
      }
      try {
        const result = await patchFinding(f.id, { [key]: v });
        // A newer edit for this same field may have been coalesced while the
        // request was in flight. Its completion owns the local model and reload.
        if (!result?.latest) return;
        f[key] = v;
      } catch (err) {
        // The queue retains the newest failed value for Retry and navigation.
        // Never replace an operator's typed draft with the old server value.
        if(el.isConnected&&el.value===v)el.setAttribute('aria-invalid','true');
        toast(err.message); return;
      }
      el.removeAttribute('aria-invalid');
      // Typing continued while this autosave was in flight: its own save will
      // reload, and a reload now would replace the field under the cursor.
      if (el.isConnected && getVal(el) !== v) return;
      await loadFindings();
    };
    el.addEventListener('blur', () => {
      const pending = fieldCommitPending.get(f.id + ':' + key);
      if (pending) { clearTimeout(pending.timer); fieldCommitPending.delete(f.id + ':' + key); }
      return commit();
    });
    if(el.tagName==='SELECT')el.addEventListener('change',commit);
    else el.addEventListener('input', () => {
      // Typing marks the field unsaved and saves it after a pause, like the
      // block editors do, instead of waiting for blur.
      if (findingMutationBlocked(f.id) || !findingsEditable()) return;
      const pendingKey = f.id + ':' + key;
      const previous = fieldCommitPending.get(pendingKey);
      if (previous) clearTimeout(previous.timer);
      findingDrafts.stage(f.id, { [key]: getVal(el) });
      updateFindingSaveFeedback(f.id);
      const entry = { commit, timer: setTimeout(() => { fieldCommitPending.delete(pendingKey); void commit().catch(() => {}); }, 700) };
      fieldCommitPending.set(pendingKey, entry);
    });
  };
  if (edit) {
    blurPatch('#findStatus', 'status', el => el.value);
    blurPatch('#findEnv', 'environment', el => el.value);
    blurPatch('#findImpact', 'impact', el => el.value);
    blurPatch('#findWhy', 'why', el => el.value);
    blurPatch('#findCwe', 'cwe', el => el.value);
    blurPatch('#findCvssV3', 'cvssV3', el => el.value.trim());
    blurPatch('#findConfidence', 'confidence', el => el.value);
    blurPatch('#findFix', 'fix', el => el.value);
    blurPatch('#findSummary', 'summary', el => el.value);
    blurPatch('#findRetest', 'retest', el => el.value);
    const ignoreEl = $('#findIgnoreReason');
    if (ignoreEl) {
      ignoreEl.addEventListener('blur', async () => {
        const reason = ignoreEl.value.trim();
        if ((f.proofReview?.ignoreReason || '') === reason) return;
        try {
          const res = await patchFinding(f.id, { ignoreReason: reason });
          if (res && res.latest) {
            f.proofReview = { ...(f.proofReview || {}), ignoreReason: reason };
            await loadFindings();
          }
        } catch (err) { toast(err.message, 'error'); }
      });
      ignoreEl.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.isComposing && e.keyCode !== 229) ignoreEl.blur(); });
    }
    const statusSelect = $('#findStatus');
    if (statusSelect) {
      statusSelect.addEventListener('change', () => {
        if (statusSelect.value === 'ignored' && !f.proofReview?.ignoreReason) {
          setTimeout(() => {
            const btn = box.querySelector('#findTriageIgnore') || statusSelect;
            openIgnoreReasonMenu(null, btn, f);
          }, 60);
        }
      });
    }
  }
  if (edit) blurPatch('#findVerifInstr', 'verificationInstructions', el => el.value);
  const presetEl = $('#findNarrativePreset');
  const applyPreset = $('#findApplyPreset');
  if (presetEl && applyPreset) {
    presetEl.onchange = () => { applyPreset.disabled = !presetEl.value; };
    applyPreset.onclick = () => {
      const roles = FINDING_OUTLINES[presetEl.value];
      if (!roles) return;
      const start = bodyBlocks.length;
      bodyBlocks.push(...roles.map(role => ({ type: 'text', md: '', role })));
      renderFindBody(f.id);
      scheduleSave(f.id);
      presetEl.value = '';
      applyPreset.disabled = true;
      document.querySelector(`#findBody .find-block[data-i="${start}"] .block-text`)?.focus();
    };
  }

  const renameBtn = $('#findRename');
  if (renameBtn) renameBtn.onclick = async () => {
    const t = await uiPrompt({ title: 'Rename finding', value: f.title, placeholder: 'Finding title' });
    if (t == null || t === pendingFindingValue(f.id, 'title', f.title)) return;
    try { const result = await patchFinding(f.id, { title: t }); if (!result?.latest) return; f.title = t; const el = $('#findTitleText'); if (el) el.textContent = t; toast('finding renamed'); renderFindings(); }
    catch (err) { toast(err.message); if(selFinding===f.id)renderFindingDetail(); }
  };
  $('#findEditTags') && ($('#findEditTags').onclick = async () => {
    const cur = (f.tags || []).join(' ');
    const v = await uiPrompt({ title: 'Finding tags (report scope)', value: cur, placeholder: 'cms website app api out-of-scope' });
    if (v == null) return;
    const tags = parseFindTags(v);
    try {
      const result = await patchFinding(f.id, { tags });
      if (!result?.latest) return;
      f.tags = tags;
      toast(tags.length ? 'tags: ' + tags.join(', ') : 'tags cleared');
      await loadFindings();
    } catch (err) { toast(err.message); if(selFinding===f.id)renderFindingDetail(); }
  });
  if (edit && findingsEditable()) {
    $('#findAddText').onclick = () => {
      bodyBlocks.push({ type: 'text', md: '', role: 'observation' });
      renderFindBody(f.id);
      const tas = document.querySelectorAll('#findBody .block-text');
      if (tas.length) tas[tas.length - 1].focus();
    };
    $('#findAddFlow').onclick = () => addPoCFlowsToFinding(f.id);
    $('#findAddImage').onclick = () => $('#findImageFile')?.click();
    const attachScreenshot = async file => {
      if (!file || !file.type?.startsWith('image/')) { toast('choose an image file', 'error'); return; }
      try {
        await withFindingEvidenceWrite(f.id, async () => {
          const dataUrl = await new Promise((resolve, reject) => { const r = new FileReader(); r.onload = () => resolve(r.result); r.onerror = () => reject(new Error('failed to read image')); r.readAsDataURL(file); });
          await settleFindingBodyBeforeEvidence(f.id);
          assertFindingsWritable();
          const updated = await api('/api/findings/' + f.id + '/images', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ data: dataUrl, mime: file.type, caption: file.name || 'Screenshot evidence', role: 'result', source: 'operator_upload' }) });
          applyFindingEvidenceResponse(updated);
          toast('screenshot attached');
        });
      } catch (err) { toast(err.message, 'error'); }
    };
    $('#findImageFile').onchange = async e => { const file = e.target.files?.[0]; e.target.value = ''; await attachScreenshot(file); };
    const rail = $('#findEvidenceRail');
    if (rail) {
      rail.addEventListener('paste', e => { const file = [...(e.clipboardData?.files || [])].find(x => x.type.startsWith('image/')); if (file) { e.preventDefault(); void attachScreenshot(file); } });
      rail.addEventListener('dragover', e => { if ([...(e.dataTransfer?.items || [])].some(x => x.type.startsWith('image/'))) { e.preventDefault(); rail.classList.add('is-drop-target'); } });
      rail.addEventListener('dragleave', () => rail.classList.remove('is-drop-target'));
      rail.addEventListener('drop', e => { rail.classList.remove('is-drop-target'); const file = [...(e.dataTransfer?.files || [])].find(x => x.type.startsWith('image/')); if (file) { e.preventDefault(); void attachScreenshot(file); } });
    }
    updateFindPocBtn();
  }
}

// Read view of the Reproduction section: a timeline whose steps carry their own
// evidence. Flows are collapsible request/response pairs loaded on first open;
// screenshots are thumbnails that open the shared lightbox.
function renderFindReportBody(fid) {
  const container = $('#findBody');
  if (!container) return;
  const steps = buildReproductionSteps(bodyBlocks);
  container.innerHTML = timelineHTML(steps, { renderMD, evidenceHTML: (b, step, opts) => renderStepEvidence(b, fid, opts) });
  wireFindingFlowOpens(container);
  wireStepExchanges(container);
  wireEvidenceRefs($('#findDetail'));
}

function renderStepEvidence(b, findingId, { skipProof = false } = {}) {
  const proof = !skipProof && b.proof ? `<p class="find-ev-proof">${esc(b.proof)}</p>` : '';
  if (b.type === 'image') {
    if (b.missing) return '<p class="find-ev-missing">Screenshot missing.</p>';
    const src = b.url || ('/api/findings/images/' + (b.hash || ''));
    const origin = b.source ? `<span class="find-provenance">${esc(sourceLabel(b.source))}${b.sourceFlowId ? ' · flow #' + esc(String(b.sourceFlowId)) : ''}</span>` : '';
    const need = b.proof ? '' : '<div class="find-proof-needed">Proof annotation needed.</div>';
    return `<figure class="find-shot"><img class="md-img find-doc-img" tabindex="0" role="button" aria-label="Open screenshot: ${escAttr(b.caption || 'screenshot')}" src="${escAttr(src)}" alt="${escAttr(b.caption || 'screenshot')}" loading="lazy"><figcaption><span class="find-shot-cap">${esc(b.caption || 'Screenshot')}</span>${origin}${copyImageButton(src, copyImageWhat(b, 'screenshot'), b.caption)}</figcaption></figure>${need}${proof}`;
  }
  if (b.type === 'flow') {
    if (b.missing || !b.flowId) return '';
    const id = escAttr(String(b.flowId));
    const status = Number(b.status) || 0;
    const pane = (side, label) => `<div class="find-pane"><div class="find-panehd"><span>${label}</span><button type="button" class="find-cp" data-copy-pane="${side}" aria-label="Copy ${label.toLowerCase()} of flow #${id}"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-copy"/></svg></button></div><pre class="find-wire" data-xch-pane="${side}" tabindex="0" role="region" aria-label="${label} of flow #${id}">Open to load.</pre></div>`;
    return `<details class="find-xch" data-flow="${id}"><summary class="find-xchhd"><svg class="icon find-xch-caret" aria-hidden="true" focusable="false"><use href="#i-chevron"/></svg><span class="find-xch-m">${esc(b.method || 'FLOW')}</span><span class="find-xch-p">${esc((b.host || '') + (b.path || ''))}</span><span class="find-xch-sp"></span>${status ? `<span class="find-xch-code s${Math.floor(status / 100)}">${status}</span>` : ''}<span class="find-xch-id">#${id}</span></summary><div class="find-xchbd">${pane('req', 'Request')}${pane('res', 'Response')}</div><div class="find-xch-foot"><a class="find-open-flow find-xch-open" href="#finding-${escAttr(String(findingId))}/flow-${id}" data-flow="${id}">Open flow</a></div></details>${proof}`;
  }
  return '';
}

// Shown when the raw message cannot be read (binary or purged body): the
// generated request/response image is the evidence instead.
function exchangeFallbackHTML(flowId, findingId, note) {
  const line = 'Flow #' + flowId;
  return `<p class="find-xch-err">${esc(note)}</p><a class="find-report-flow find-open-flow find-flow-shot" href="#finding-${findingId}/flow-${flowId}" data-flow="${flowId}" aria-label="Open request and response for ${escAttr(line)}"><img src="${escAttr(flowPreviewURL(flowId))}" alt="Generated request and response preview for flow #${escAttr(String(flowId))}" loading="lazy"><span>${esc(line)}</span></a><p class="find-preview-note">Generated request and response. Not a browser screenshot.</p><div class="find-evidence-actions">${copyImageButton(flowPreviewURL(flowId), 'request and response preview of flow #' + flowId, 'flow-' + flowId + '-preview')}</div>`;
}

const EXCHANGE_LIMIT = 60000;
const exchangeRaw = new WeakMap();

function wireStepExchanges(container) {
  container.querySelectorAll('details.find-xch').forEach(d => d.addEventListener('toggle', () => { if (d.open) void loadExchange(d); }));
  container.querySelectorAll('[data-copy-pane]').forEach(btn => btn.addEventListener('click', () => {
    const pre = btn.closest('.find-pane')?.querySelector('pre');
    const text = pre && (exchangeRaw.get(pre) ?? '');
    if (text) copyText(text, btn.dataset.copyPane === 'req' ? 'Request copied' : 'Response copied');
    else toast('Open the exchange first', 'error');
  }));
}

async function loadExchange(d) {
  if (d.dataset.loaded || d.dataset.loading) return;
  const flowId = Number(d.dataset.flow), findingId = selFinding;
  d.dataset.loading = '1';
  const controller = new AbortController();
  findingEvidenceReads.add(controller);
  try {
    const [req, res] = await Promise.all(['req', 'res'].map(side => api('/api/flows/' + flowId + '/raw?side=' + side, { signal: controller.signal })));
    if (!d.isConnected) return;
    const fill = (side, raw) => {
      const pre = d.querySelector(`[data-xch-pane="${side}"]`); if (!pre) return;
      const text = typeof raw === 'string' ? raw : JSON.stringify(raw, null, 2);
      exchangeRaw.set(pre, text);
      pre.textContent = text.length > EXCHANGE_LIMIT ? text.slice(0, EXCHANGE_LIMIT) + '\n… truncated. Open the flow for the full message.' : text;
    };
    fill('req', req); fill('res', res);
    d.dataset.loaded = '1';
  } catch (err) {
    if (controller.signal.aborted || !d.isConnected) return;
    const body = d.querySelector('.find-xchbd');
    if (body) { body.innerHTML = exchangeFallbackHTML(flowId, findingId, 'The raw message could not be shown (' + (err.message || 'unavailable') + ').'); wireFindingFlowOpens(body); }
    d.dataset.loaded = '1';
  } finally {
    delete d.dataset.loading;
    findingEvidenceReads.delete(controller);
  }
}

// Evidence chips in Affected jump to the step that proves the target and open
// its exchange. A chip with no step in the document falls through to its link,
// which opens the flow.
function wireEvidenceRefs(box) {
  box?.querySelectorAll('[data-evref-step]').forEach(link => link.addEventListener('click', event => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const step = box.querySelector('#' + stepElementId(link.dataset.evrefStep));
    if (!step) return;
    event.preventDefault();
    const exchange = link.dataset.evrefFlow ? step.querySelector(`details.find-xch[data-flow="${link.dataset.evrefFlow}"]`) : null;
    if (exchange) exchange.open = true;
    step.scrollIntoView({ block: 'start' });
    step.focus({ preventScroll: true });
  }));
}

function pocFlowIdsReady() {
  if (state.selected?.size) return [...state.selected];
  if (state.selId != null) return [state.selId];
  return [];
}

export function updateFindPocBtn() {
  const hint = $('#findPocReady');
  if (!hint) return;
  const n = pocFlowIdsReady().length;
  hint.textContent = n ? ` · ${n} ready` : '';
}

async function attachFlowsToFinding(findingId, ids) {
  if (!requireFindingsEditing()) return {attached:0,failed:(ids||[]).slice(),blocked:true};
  if (!ids.length) return {attached:0,failed:[]};
  findingId=Number(findingId);
  if(findingMutationBlocked(findingId)){toast('Finding is being deleted or is no longer available.', 'error');return {attached:0,failed:ids.slice()};}
  if(findingAttachPending.has(findingId)){toast('flow attachment already in progress');return {attached:0,failed:ids.slice(),pending:true};}
  findingAttachPending.add(findingId);
  const failed=[];
  let attached=0;
  let latest=null;
  const pendingToast=toast('attaching '+ids.length+' flow'+(ids.length===1?'':'s')+'…');
  try {
    await settleFindingBodyBeforeEvidence(findingId);
    for (const fid of ids) {
      try{
        assertFindingsWritable();
        latest = await api('/api/findings/' + findingId + '/flows', {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ flowId: fid, role: 'result', source: 'captured_flow', sourceFlowId: fid }),
        });
        attached++;
      }catch(error){failed.push({id:fid,error});}
    }
    pendingToast?.remove?.();
    if (latest) applyFindingEvidenceResponse(latest);
    let outcome;
    if(!failed.length)outcome=toast('attached '+attached+' flow'+(attached===1?'':'s'),'success');
    else if(attached)outcome=toast('attached '+attached+' of '+ids.length+' flows · '+failed.length+' failed','warn');
    else outcome=toast('could not attach flows: '+(failed[0]?.error?.message||'request failed'),'error');
    return {attached,failed,toast:outcome};
  } finally { pendingToast?.remove?.(); findingAttachPending.delete(findingId); }
}

async function addPoCFlowsToFinding(findingId) {
  const ids = pocFlowIdsReady();
  if (ids.length) await attachFlowsToFinding(findingId, ids);
  else openFlowPickForFinding(findingId);
}

let flowPickFindingId = null;
let flowPickFlows = [];
let flowPickSel = new Set();
// Flow-picker requests outlive the event that started them. These epochs keep
// a late response from a previous query or finding from repainting the active
// modal (especially across close/reopen).
let flowPickEpoch=0;
let flowPickSearchEpoch=0;

function flowPickModalOpen() {
  return $('#findFlowPickModal')?.style.display==='flex';
}

function flowPickSearchCurrent(q) {
  return flowPickModalOpen() && ($('#ffpSearch')?.value || '').trim() === String(q || '').trim();
}

function flowPickIdQuery(q) {
  const s = (q || '').trim();
  if (/^#\d+$/.test(s) || /^id:\d+$/i.test(s) || /^\d+$/.test(s)) return s;
  return '';
}

function flowPickFilter(q) {
  const s = (q || '').trim().toLowerCase();
  if (!s) return flowPickFlows;
  const idQ = flowPickIdQuery(q);
  if (idQ) {
    const raw = idQ.replace(/^#/i, '').replace(/^id:/i, '');
    const want = Number(raw);
    return flowPickFlows.filter(f => f.id === want);
  }
  return flowPickFlows.filter(f => `${f.method} ${f.host}${f.path} #${f.id}`.toLowerCase().includes(s));
}

let flowPickSearchTimer = null;

async function flowPickSearch(q) {
  const searchEpoch=++flowPickSearchEpoch;
  const ownerEpoch=flowPickEpoch;
  const ownerFindingId=flowPickFindingId;
  const idTerm = flowPickIdQuery(q);
  if (idTerm) {
    try {
      const d = await api('/api/flows?search=' + encodeURIComponent(idTerm) + '&searchScope=id&limit=20');
      if(searchEpoch!==flowPickSearchEpoch)return;
      if(ownerEpoch!==flowPickEpoch||ownerFindingId!==flowPickFindingId)return;
      if(!flowPickSearchCurrent(q))return;
      const extra = d.flows || [];
      const seen = new Set(flowPickFlows.map(f => f.id));
      for (const f of extra) {
        if (!seen.has(f.id)) { flowPickFlows.push(f); seen.add(f.id); }
      }
    } catch (e) {
      if(searchEpoch!==flowPickSearchEpoch)return;
      if(ownerEpoch!==flowPickEpoch||ownerFindingId!==flowPickFindingId)return;
      if(!flowPickSearchCurrent(q))return;
      toast(e.message);
      return;
    }
  }
  if(searchEpoch!==flowPickSearchEpoch)return;
  if(ownerEpoch!==flowPickEpoch||ownerFindingId!==flowPickFindingId)return;
  if(!flowPickSearchCurrent(q))return;
  renderFlowPickList(q);
}

function renderFlowPickList(filter = '') {
  const list = $('#findFlowPickList');
  const cnt = $('#ffpCount');
  const attach = $('#ffpAttach');
  if (!list) return;
  const rows = flowPickFilter(filter);
  if (!rows.length) {
    list.innerHTML = '<div class="state-empty"><div class="state-empty-icon"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-proxy"/></svg></div><div class="state-empty-title">No flows match</div><p class="state-empty-hint">Capture traffic through the proxy first.</p></div>';
  } else {
    list.innerHTML = rows.map(f => {
      const on = flowPickSel.has(f.id);
      return `<label class="find-flow-pick${on ? ' on' : ''}" data-id="${f.id}">
        <input type="checkbox"${on ? ' checked' : ''} aria-label="Select flow #${f.id}">
        <span class="m find-m-${['GET','POST','PUT','PATCH','DELETE'].includes(f.method) ? f.method : 'other'}">${esc(f.method)}</span>
        <span class="p">${esc(f.host)}${esc(f.path || '/')}</span>
        <span class="sts find-sts-${!f.status ? 'none' : f.status < 300 ? '2xx' : f.status < 400 ? '3xx' : f.status < 500 ? '4xx' : '5xx'}">${f.status || '—'}</span>
        <span class="hint">#${f.id}</span>
      </label>`;
    }).join('');
    list.querySelectorAll('.find-flow-pick').forEach(el => {
      const id = Number(el.dataset.id);
      const toggle = () => {
        flowPickSel.has(id) ? flowPickSel.delete(id) : flowPickSel.add(id);
        renderFlowPickList($('#ffpSearch')?.value || '');
      };
      el.querySelector('input').onchange = () => toggle();
    });
  }
  const n = flowPickSel.size;
  if (cnt) cnt.textContent = n + ' selected';
  if (attach) attach.disabled = !n;
}

async function openFlowPickForFinding(findingId) {
  const epoch=++flowPickEpoch;
  const initialSearchEpoch=++flowPickSearchEpoch;
  flowPickFindingId = findingId;
  flowPickSel = new Set();
  flowPickFlows = [];
  const list = $('#findFlowPickList');
  if (list) list.innerHTML = '<div class="hint" style="padding:12px">Loading…</div>';
  const count=$('#ffpCount');if(count)count.textContent='0 selected';
  const attach=$('#ffpAttach');if(attach)attach.disabled=true;
  const search = $('#ffpSearch');
  if (search) search.value = '';
  openModal($('#findFlowPickModal'));
  try {
    const d = await api('/api/flows?limit=200');
    if(epoch!==flowPickEpoch||flowPickFindingId!==findingId)return;
    if(!flowPickModalOpen())return;
    const incoming=d.flows||[];
    if(initialSearchEpoch===flowPickSearchEpoch)flowPickFlows=incoming;
    else{
      const seen=new Set(flowPickFlows.map(f=>f.id));
      for(const flow of incoming){if(!seen.has(flow.id)){flowPickFlows.push(flow);seen.add(flow.id);}}
    }
    renderFlowPickList(search?.value||'');
  } catch (e) {
    if(epoch!==flowPickEpoch||flowPickFindingId!==findingId)return;
    if(!flowPickModalOpen())return;
    toast(e.message);
    if (list) list.innerHTML = '';
  }
}

/* ---- create finding ---- */
let findingCreateEpoch=0;
let findingCreateBusy=false;
let findingCreateFocus=null;
function setFindingCreateStatus(message,kind='status'){
  const status=$('#fcStatus');if(!status)return;
  status.textContent=message||'';
  status.setAttribute('role',kind==='error'?'alert':'status');
  status.setAttribute('aria-live',kind==='error'?'assertive':'polite');
}
function setFindingCreateBusy(busy){
  const modal=$('#findCreateModal');
  if(busy&&!findingCreateBusy){
    const active=document.activeElement;
    findingCreateFocus=modal?.contains(active)?active:null;
  }
  const restore=!busy&&findingCreateBusy?findingCreateFocus:null;
  if(!busy)findingCreateFocus=null;
  findingCreateBusy=!!busy;
  ['#fcTitle','#fcSeverity','#fcSave','#fcClose'].forEach(sel=>{const control=$(sel);if(control)control.disabled=findingCreateBusy;});
  const button=$('#fcSave');if(!button)return;
  button.setAttribute('aria-busy',findingCreateBusy?'true':'false');
  button.textContent=findingCreateBusy?'Creating…':'Create finding';
  const status=$('#fcStatus');
  if(status)status.setAttribute('aria-busy',findingCreateBusy?'true':'false');
  if(findingCreateBusy&&findingCreateFocus&&status){
    setFindingCreateStatus('Creating finding…');
    status.focus({preventScroll:true});
  }else if(restore&&modal?.style.display==='flex'&&restore.isConnected&&!restore.disabled){
    restore.focus({preventScroll:true});
  }
}
function closeFindingCreate(){
  if(findingCreateBusy){$('#fcStatus')?.focus({preventScroll:true});return;}
  findingCreateEpoch++;
  closeModal($('#findCreateModal'));
}
function resetFindingCreateButton(){
  setFindingCreateBusy(false);
}
function openFindCreate(event) {
  if (!requireFindingsEditing()) return;
  findingCreateEpoch++;
  const trigger=event?.currentTarget;
  if(trigger?.focus)trigger.focus({preventScroll:true});
  $('#fcTitle').value = '';
  $('#fcSeverity').value = 'Medium';
  resetFindingCreateButton();
  setFindingCreateStatus('');
  openModal($('#findCreateModal'),{initialFocus:$('#fcTitle'),onEscape:closeFindingCreate,onDismiss:closeFindingCreate});
}
// "Full form" replaces the inline row: it hands over what was typed and closes
// the row, so two create surfaces are never open at once.
$('#findNewDialog') && ($('#findNewDialog').onclick = event => {
  const carried = carryToFullForm($('#findInlineTitle')?.value, $('#findInlineSeverity')?.value);
  hideInlineNewFinding({ restoreFocus: false });
  openFindCreate(event);
  if (!$('#findCreateModal') || $('#findCreateModal').style.display !== 'flex') return;
  if (carried.title) $('#fcTitle').value = carried.title;
  $('#fcSeverity').value = carried.severity;
});

// ---- inline "New finding" row (the dialog above stays as "Full form") ----
let findingInlineBusy = false;
function setInlineStatus(message, kind = 'status') {
  const el = $('#findInlineStatus');
  if (!el) return;
  el.textContent = message;
  el.dataset.kind = kind;
}
export function showInlineNewFinding(event) {
  if (!requireFindingsEditing()) return;
  const form = $('#findInlineNew'), title = $('#findInlineTitle');
  if (!form || !title) { openFindCreate(event); return; }
  form.hidden = false;
  setInlineStatus('');
  title.focus({ preventScroll: false });
}
function hideInlineNewFinding({ restoreFocus = true } = {}) {
  const form = $('#findInlineNew');
  if (!form || form.hidden) return;
  form.hidden = true;
  const title = $('#findInlineTitle');
  if (title) title.value = '';
  setInlineStatus('');
  if (restoreFocus) ($('#findNew') || $('#findSearch'))?.focus({ preventScroll: true });
}
async function submitInlineNewFinding(event) {
  event.preventDefault();
  if (!requireFindingsEditing()) return;
  if (findingInlineBusy) return;
  const title = ($('#findInlineTitle')?.value || '').trim();
  if (!title) {
    setInlineStatus('Finding title is required.', 'error');
    $('#findInlineTitle')?.setAttribute('aria-invalid', 'true');
    $('#findInlineTitle')?.focus();
    return;
  }
  $('#findInlineTitle')?.removeAttribute('aria-invalid');
  findingInlineBusy = true;
  const button = $('#findInlineCreate');
  if (button) { button.disabled = true; button.setAttribute('aria-busy', 'true'); }
  setInlineStatus('Creating…');
  try {
    const created = await api('/api/findings', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title, severity: $('#findInlineSeverity')?.value || 'Medium', source: 'human' }) });
    hideInlineNewFinding({ restoreFocus: false });
    selFinding = Number(created.id) || null;
    if(findingsEditable())findEditMode = true;
    await loadFindings();
    projectState.refresh({ reason: 'finding-create' });
    toast('finding created');
    $('#findTitleText')?.focus({ preventScroll: true });
  } catch (err) {
    setInlineStatus(err.message || 'Could not create finding.', 'error');
    toast(err.message || 'could not create finding', 'error');
  } finally {
    findingInlineBusy = false;
    if (button && button.isConnected) { button.disabled = false; button.removeAttribute('aria-busy'); }
  }
}
$('#findNew') && ($('#findNew').onclick = showInlineNewFinding);
$('#findEmptyNew') && ($('#findEmptyNew').onclick = showInlineNewFinding);
$('#findInlineNew')?.addEventListener('submit', submitInlineNewFinding);
$('#findInlineTitle')?.addEventListener('input', event => {
  const title = event.currentTarget;
  const note = titleLimitMessage(title.value.length);
  if (note) { setInlineStatus(note, 'status'); return; }
  title.removeAttribute('aria-invalid');
  setInlineStatus('');
});
$('#findInlineCancel')?.addEventListener('click', () => hideInlineNewFinding());
$('#findInlineNew')?.addEventListener('keydown', event => { if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); hideInlineNewFinding(); } });
$('#fcClose') && ($('#fcClose').onclick = closeFindingCreate);
$('#fcSave') && ($('#fcSave').onclick = async () => {
  if (!requireFindingsEditing()) return;
  const button = $('#fcSave');
  const title = ($('#fcTitle')?.value || '').trim();
  if (!title) {
    toast('finding title is required', 'error');
    setFindingCreateStatus('Finding title is required.','error');
    $('#fcTitle')?.focus();
    return;
  }
  if (findingCreateBusy) return;
  const createEpoch=++findingCreateEpoch;
  const modal=$('#findCreateModal');
  setFindingCreateBusy(true);
  try {
    const created = await api('/api/findings', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        title,
        severity: $('#fcSeverity')?.value || 'Medium',
        source: 'human',
      }),
    });
    if(createEpoch!==findingCreateEpoch||modal?.style.display!=='flex')return;
    closeModal(modal);
    selFinding = Number(created.id) || null;
    if(findingsEditable())findEditMode = true;
    await loadFindings();
    if(createEpoch!==findingCreateEpoch)return;
    toast('finding created');
  } catch (err) {
    if(createEpoch!==findingCreateEpoch||modal?.style.display!=='flex')return;
    setFindingCreateStatus(err.message || 'Could not create finding.','error');
    toast(err.message || 'could not create finding', 'error');
  } finally {
    if (createEpoch===findingCreateEpoch&&button.isConnected) {
      setFindingCreateBusy(false);
    }
  }
});
// The toolbar button is the only Writing guide entry; the guide panel sits under the toolbar,
// and the full dialog stays reachable from inside it.
$('#findGuide') && ($('#findGuide').onclick = () => {
  const aside = $('#findGuideAside');
  if (!aside) { openModal($('#findGuideModal')); return; }
  aside.hidden = !aside.hidden;
  $('#findGuide').setAttribute('aria-expanded', String(!aside.hidden));
  if (!aside.hidden) aside.querySelector('button')?.focus({ preventScroll: false });
});
$('#findGuideDialog') && ($('#findGuideDialog').onclick = () => openModal($('#findGuideModal')));
$('#findGuideClose') && ($('#findGuideClose').onclick = () => closeModal($('#findGuideModal')));

// ---- header: one primary, one overflow ---------------------------------------
// "+ New finding" is the only primary. Writing guide, Deleted and Report are the
// header's secondary actions, so they move into one overflow menu instead of a row of
// four buttons. The controls themselves stay in the DOM (#findHeaderFolded) with
// their ids, handlers and aria-controls, and every menu row delegates to one, so
// the element stays the single owner of its behaviour and the menu is the
// accessible path.
function findHeaderRow(id, iconName) {
  const el = document.getElementById(id);
  if (!el || el.disabled) return null;
  return { label: (el.getAttribute('aria-label') || el.textContent || '').trim(), icon: iconName, act: () => el.click() };
}

function wireFindingsHeaderOverflow() {
  const actions = document.querySelector('#panel-findings .findings-toolbar-actions');
  if (!actions || document.getElementById('findHeaderMore')) return;
  const folded = document.createElement('div');
  folded.id = 'findHeaderFolded';
  folded.className = 'find-header-folded';
  folded.hidden = true;
  const more = document.createElement('button');
  more.type = 'button';
  more.id = 'findHeaderMore';
  more.className = 'btn find-header-more';
  more.setAttribute('aria-haspopup', 'menu');
  more.setAttribute('aria-expanded', 'false');
  more.setAttribute('aria-label', 'More finding actions');
  more.title = 'Writing guide, Deleted, Report';
  more.innerHTML = icon('more');
  actions.append(more, folded);
  // Report is created by report-preflight.js, which may initialise before or
  // after this module: adopt it now when it is already there, and when it lands.
  const fold = () => {
    for (const id of ['findGuide', 'findDeletedOpen', 'findReportToggle']) {
      const el = document.getElementById(id);
      if (el && el.parentElement !== folded) folded.append(el);
    }
    actions.querySelector('.toolbar-divider')?.remove(); // it only separated the folded controls
  };
  fold();
  const adopt = new MutationObserver(() => {
    if (document.getElementById('findReportToggle')?.parentElement === folded) { adopt.disconnect(); return; }
    fold();
  });
  adopt.observe(actions, { childList: true });
  more.addEventListener('click', () => {
    // Rebuilt on every open, so turning editing on (which reveals Deleted) or a
    // late Report button shows up without a reload.
    const rows = [
      findHeaderRow('findGuide', 'info'),
      findingsEditable() ? findHeaderRow('findDeletedOpen', 'trash') : null,
      findHeaderRow('findReportToggle', 'report'),
    ].filter(Boolean);
    if (!rows.length) return;
    const r = more.getBoundingClientRect();
    openCtxMenu(r.left, r.bottom, [{ head: 'FINDINGS', items: rows }], more);
  });
}

wireFindingsHeaderOverflow();

export async function settleFindingsBeforeExport() {
  captureActiveFindingTextEditor(bodyFindingId);
  do {
    await Promise.allSettled([...bodySaveSnapshots.keys()].map(id => flushPendingBodySave(id)));
    if (bodySavesInFlight || findingWritesInFlight || findingWriteQueues.size || findingAttachPending.size || findingDeletesPending.size || findingEvidenceWrites.size) {
      await new Promise(resolve => setTimeout(resolve, 20));
    }
  } while (bodySaveTimers.size || bodySaveSnapshots.size || bodySavesInFlight || findingWritesInFlight || findingWriteQueues.size || findingAttachPending.size || findingDeletesPending.size || findingEvidenceWrites.size);
  if (findingDrafts.hasAny() || cvssPreviewDrafts.hasAny()) {
    throw new Error('Save or retry finding changes and Apply CVSS previews before exporting.');
  }
}

export function flowFindings(flowId) {
  return findings.filter(f => (f.blocks || []).some(b => b.type === 'flow' && b.flowId === flowId) || (f.flows || []).some(x => x.flowId === flowId)).map(f => ({ id: f.id, title: f.title, severity: f.severity }));
}

// flushFindingsOnClose sends everything still waiting on a debounce timer: the
// block body and the single-field editors. Registered once for pagehide,
// beforeunload and visibilitychange (hidden).
function flushFindingsOnClose() {
  findingClosing = true;
  captureActiveFindingTextEditor(bodyFindingId);
  for (const [key, entry] of [...fieldCommitPending]) { clearTimeout(entry.timer); fieldCommitPending.delete(key); void entry.commit().catch(() => {}); }
  for (const fid of [...bodySaveSnapshots.keys()]) void flushPendingBodySave(fid).catch(() => {});
}
window.addEventListener('pagehide', flushFindingsOnClose);
window.addEventListener('beforeunload', flushFindingsOnClose);
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') flushFindingsOnClose();
  else findingClosing = false;
});

export function openFinding(id) {
  const epoch=++findingNavigationEpoch;
  if(selFinding!==id){findEditMode=false;findSection='overview';}
  resetFindingFilters();
  selFinding = id;
  rememberFindingRoute(id);
  document.querySelector('.tab[data-tab="findings"]')?.click();
  loadFindings().then(() => {
    if(epoch!==findingNavigationEpoch||selFinding!==id)return;
    $('#findList')?.classList.remove('find-mobile-list-visible');
    $('#findDetail')?.classList.add('find-mobile-detail-visible');
  });
}

// Open a PoC flow from the current finding and keep a shareable compound hash.
function openFindingFlow(flowId) {
  if (!flowId) return;
  if (selFinding) {
    try { history.pushState(null, '', `#finding-${selFinding}/flow-${flowId}`); } catch { /* ignore */ }
  } else {
    try { history.replaceState(null, '', `#flow-${flowId}`); } catch { /* ignore */ }
  }
  openFlow(flowId, {source:'finding'});
}

// Deep-link: #finding-<id>, #finding-<id>/flow-<id>, #flow-<id>, #flow/<id>
export function handleAppHash() {
  const h = location.hash || '';
  closeFlow({updateRoute:false});
  const route = parseFindingRoute(h);
  if (route) {
    const {id:fid,section,flowId}=route;
    const epoch=++findingNavigationEpoch;
    if(selFinding!==fid)findEditMode=false;
    selFinding = fid;
    findSection = section;
    resetFindingFilters();
    document.querySelector('.tab[data-tab="findings"]')?.click();
    loadFindings().then(() => {
      if(epoch!==findingNavigationEpoch||selFinding!==fid)return;
      activateFindingSection(section,{navigate:false});
      $('#findList')?.classList.remove('find-mobile-list-visible');
      $('#findDetail')?.classList.add('find-mobile-detail-visible');
      if (flowId) openFlow(flowId, {source:'finding'});
    });
    return;
  }
  if(h==='#findings'){
    findingNavigationEpoch++;
    document.querySelector('.tab[data-tab="findings"]')?.click();
    $('#findList')?.classList.add('find-mobile-list-visible');
    $('#findDetail')?.classList.remove('find-mobile-detail-visible');
    return;
  }
  const m = h.match(/^#flow-(\d+)$/i) || h.match(/^#flow\/(\d+)$/i);
  if (m) {
    const id = Number(m[1]);
    if (id) openFlow(id, {source:'finding'});
  }
}
window.addEventListener('hashchange', handleAppHash);
window.addEventListener('popstate', handleAppHash);
export function addFlowToFinding(flowId) {
  if (!requireFindingsEditing()) return;
  if (flowId) pickFindingForFlows([flowId]);
}

/* ---- "Add to finding" from the History selection bar ---- */
export function pickFindingForSelection() {
  if (!requireFindingsEditing()) return;
  pickFindingForFlows(state.selected ? [...state.selected] : []);
}
// One set of defaults for every finding created from captured flows (History,
// Intruder, Repeater), so the paths cannot drift apart.
export function flowFindingDefaults() {
  return { severity: 'Medium', status: 'needs_verification', source: 'human' };
}
function flowOrigin(d) {
  if (!d || !d.host) return '';
  const standard = (d.scheme === 'https' && d.port === 443) || (d.scheme === 'http' && d.port === 80);
  return (d.scheme || 'http') + '://' + d.host + (d.port && !standard ? ':' + d.port : '');
}
// toastOpenFinding reports a result and adds an Open action, so the operator
// stays where they were and chooses when to jump to the finding.
export function toastOpenFinding(message, sev, findingId) {
  addOpenFindingAction(findingId, toast(message, sev));
}
// addOpenFindingAction decorates the exact toast element toast() returned, never
// "the newest toast", which another message may have replaced in the meantime.
function addOpenFindingAction(findingId, el) {
  if (!el || !findingId) return;
  const open = document.createElement('button');
  open.type = 'button'; open.className = 'btn xs toast-action'; open.textContent = 'Open';
  open.setAttribute('aria-label', 'Open finding #' + findingId);
  open.onclick = () => { el.remove(); openFinding(findingId); };
  el.append(' ', open);
}
async function createFindingFromFlows(ids, opts) {
  if (!requireFindingsEditing()) return;
  const title = await uiPrompt({ title: 'Name the new finding', placeholder: 'e.g. IDOR on /api/user/{id}', value: opts.titleHint || '' });
  if (title == null || !String(title).trim()) return;
  let target = opts.target || '';
  if (!target) { try { target = flowOrigin(await api('/api/flows/' + ids[0])); } catch { target = ''; } }
  const body = { ...flowFindingDefaults(), ...(opts.extra || {}), title, flowIds: ids };
  if (target) body.target = target;
  const f = await api('/api/findings', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }).catch(e => { toastError('Could not add to a new finding', e); return null; });
  if (!f) return;
  const warnings = Array.isArray(f.warnings) ? f.warnings : [];
  const done = 'finding #' + f.id + ' created with ' + ids.length + ' flow' + (ids.length === 1 ? '' : 's');
  loadFindings();
  toastOpenFinding(warnings.length ? done + ' · ' + warnings.length + ' PoC attachment warning' + (warnings.length === 1 ? '' : 's') + ': ' + warnings.join(' · ') : done, warnings.length ? 'warn' : 'success', f.id);
}
// pickFindingForFlows is the single "Add to finding" entry point. opts: target
// (pre-filled), note (context shown above the list), titleHint, extra (more
// finding fields). It never navigates away; results offer an Open action.
export function pickFindingForFlows(ids, opts = {}) {
  if (!requireFindingsEditing()) return;
  if (!ids.length) { toast('select flows first'); return; }
  const list = $('#findPickList'); if (!list) return;
  const pickEpoch = ++findingPickEpoch;
  const renderPick = items => renderFindingPicker(list, items, ids, opts);
  renderPick(findings);
  openModal($('#findPickModal'));
  // The cache can be stale (another client or MCP created findings), so every
  // open refetches and re-renders unless the picker was closed or reopened.
  api('/api/findings').then(d => {
    if (pickEpoch !== findingPickEpoch || $('#findPickModal')?.style.display !== 'flex') return;
    renderPick(d.findings || []);
  }).catch(e => { if (pickEpoch === findingPickEpoch) toastError('Could not refresh findings', e); });
}
function renderFindingPicker(list, items, ids, opts) {
  const pocCount = findingPocCount;
  const rows = items.map(f => `<button class="btn find-pick" data-id="${f.id}">
    <span class="sev ${sevClass(f.severity)}">${esc(f.severity)}</span> ${esc(f.title)}
    <span class="hint">${esc(statusLabel(f.status))}${pocCount(f) ? ' · ' + pocCount(f) + ' PoC' : ''}</span></button>`).join('');
  const note = opts.note ? `<div class="hint find-pick-note">${esc(opts.note)}</div>` : '';
  list.innerHTML = `<div class="hint find-pick-lead">Add ${ids.length} flow${ids.length === 1 ? '' : 's'} to:</div>${note}${rows || '<div class="hint">No findings yet.</div>'}
    <button class="btn accent find-pick-new">Add to a new finding</button>`;
  list.querySelectorAll('.find-pick').forEach(b => b.onclick = async () => {
    const id = Number(b.dataset.id);
    closeModal($('#findPickModal'));
    const result = await attachFlowsToFinding(id, ids);
    if (result && result.attached) addOpenFindingAction(id, result.toast);
  });
  list.querySelector('.find-pick-new').onclick = async () => {
    closeModal($('#findPickModal'));
    await createFindingFromFlows(ids, opts);
  };
}
$('#fpClose') && ($('#fpClose').onclick = () => closeModal($('#findPickModal')));
$('#ffpClose') && ($('#ffpClose').onclick = () => {
  flowPickEpoch++;
  flowPickSearchEpoch++;
  closeModal($('#findFlowPickModal'));
});
$('#ffpSearch') && ($('#ffpSearch').oninput = e => {
  clearTimeout(flowPickSearchTimer);
  const v = e.target.value;
  flowPickSearchTimer = setTimeout(() => flowPickSearch(v), 200);
});
$('#ffpAttach') && ($('#ffpAttach').onclick = async () => {
  const ids = [...flowPickSel];
  const fid = flowPickFindingId;
  closeModal($('#findFlowPickModal'));
  if (!fid || !ids.length) return;
  await attachFlowsToFinding(fid, ids);
});
$('#selAddFinding') && ($('#selAddFinding').onclick = pickFindingForSelection);

$('#findDeletedOpen')?.addEventListener('click', () => openDeletedFindings({
 canRestore: () => findingsEditable() && !cvssPreviewDrafts.hasAny() && !findingDrafts.hasAny() && !bodySaveTimers.size && !bodySavesInFlight && !findingWritesInFlight && !findingAttachPending.size && !findingDeletesPending.size && !findingEvidenceWrites.size,
 restored: async id => { renderedFindingKey=''; await loadFindings(); openFinding(id); },
}));

// Findings list | detail is a SplitPane on wide screens (resizable, keyboard
// operable sash, per-project size). Phones keep the existing list/detail toggle,
// so stacking is disabled (stackBelow 0) rather than doubled up.
(function initFindingsSplit() {
  const root = $('#scanFindingsView');
  const list = root?.querySelector(':scope > .find-browser');
  const detail = $('#findDetail');
  if (!root || !list || !detail || root.classList.contains('split')) return;
  try {
    createSplitPane({ root, list, detail, key: 'findings-split', scopeKey: projectStorageKey, orientation: 'right', stackBelow: 0, min: [260, 420], default: 28, label: 'Resize findings list' });
  } catch (err) { /* the fixed 300px list remains */ }
})();

let findEditingToggleWired = false;
function wireFindEditingToggle() {
  if (findEditingToggleWired) return;
  const btn = $('#findEditingToggle');
  if (!btn) return;
  findEditingToggleWired = true;
  btn.addEventListener('click', () => { toggleFindingsEditing(); });
  const settingsToggle = $('#findingsUIEditingToggle');
  if (settingsToggle && typeof MutationObserver === 'function') {
    new MutationObserver(syncFindEditingToggleBusy).observe(settingsToggle, {
      attributes: true,
      attributeFilter: ['aria-busy', 'disabled'],
    });
  }
}
wireFindEditingToggle();
syncFindingsEditChrome();
// The Settings switch flips the mode live. Never replace a detail that holds an
// unsaved draft or an in-flight save; the deferred refresh re-renders it later.
window.addEventListener('interseptor:findings-ui-editing', () => {
  syncFindingsEditChrome();
  if (!findingsEditable()) {
    // Editing was switched off. Resolve pending state instead of stranding it:
    // stop debounced saves (their drafts stay staged, marked failed, so they can
    // be discarded now or retried after editing is re-enabled), and leave the
    // editor immediately rather than deferring behind a draft that can no longer
    // be saved.
    for (const timer of bodySaveTimers.values()) clearTimeout(timer);
    bodySaveTimers.clear();
    bodySaveSnapshots.clear();
    for (const id of findingDrafts.ids()) findingDrafts.fail(id, findingDrafts.tokens(id));
    findEditMode = false;
    findingDetailRefreshDeferred = false;
    renderedFindingKey = '';
    if (!$('#panel-findings')?.classList.contains('active')) return;
    renderFindings();
    return;
  }
  if (!$('#panel-findings')?.classList.contains('active')) return;
  if (findingDrafts.hasAny() || cvssPreviewDrafts.hasAny() || findingDetailEditPending()) { findingDetailRefreshDeferred = true; return; }
  renderFindings();
});
