import { $, findingsEditable, registerProjectSwitchGuard, $$, esc, escAttr, state, toast, toastError, api, saveFile, methodColor, statusColor, statusText, mimeLabel, fmtSize, fmtBytes, fmtDur, FLAG_WS, FLAG_TLS, FLAG_AI, FLAG_DROPPED, flowPending, FLAG_COLLECTION, FLAG_DISCOVERY, RENDER_CAP, highlightHTTP, highlightBodyText, prettify, beautifyBody, PRETTY_MAX, mountHexDump, copyText, uiPrompt, uiConfirm, hasOpenModal, openModal, closeModal, isBinaryMime, bodyMime, headerBlockText, hideCtxMenu, openCtxMenu, closeAllUiSelects, flowBodyDownloadName, flowBodyDownloadHref, selectionWithin, wireSelectionDecode, wireRowKey, createFlowStore, loadFlowStore, upsertFlow as storeUpsertFlow, appendFlows, dropFlowsFrom, removeFlow, createVirtualList, diffVisibleRows, compileScopeRules, flowInScope, icon, renderLoadError, mountFlowCopyPng, flowPngMenuItems, flowSelectionImageItems, copyFlowPng, copyDecoded, DEC_OPS, ctxMenuContains, ctxMenuTrigger, registerCtxDecoder, registerCtxHistorySearch, registerWorkspaceCtxSection } from './core.js';
import { dismissOnDocumentClick } from './ctxmenu-model.js';
import { formatFlowWhen, msUntilNextMidnight } from './flow-when.js';
import { decodedShape } from './codec-view-model.js';
import { on as busOn, EVENTS } from './bus.js';
import { splitHeadBody, headerRows, filterHeaderRows, parseCookies, parseSetCookie, queryOf, parseFormEncoded, isFormUrlEncoded, multipartBoundary, parseMultipart, flattenJson, tryParseJson, detectGraphQL, subtreeVisibility, isDecodedAvailable, inspectorViewAvailability, needsBackgroundBodyProbe, fallbackInspectorView } from './inspector-structure.js';
import { highlightJSON, apiBytes } from './core.js';
registerProjectSwitchGuard(()=>noteDrafts.size||noteSaveTails.size?'Save or retry History notes before switching projects.':'');
import { flowFindings, addFlowToFinding, openFinding, updateFindPocBtn, loadFindings, pickFindingForSelection } from './findings.js';
import { tagChipStyle, renderTagBar, tagActionTargets, mutateFlowTags, openTagChipMenu } from './tags.js';
import { sendToRepeater, sendToIntruder, openNewRepeaterTab, repNewTab, renderRepTabs, repLoadEditor, repPersist, repTitle, headersToText, waitForWorkstationReady } from './tools.js';
import { retentionStats, loadRetention } from './settings.js';
import { readHexViewPref, readJsonViewPref, readParamsViewPref } from './settings-model.js';
import { openAuthz, onAuthzSelectionChanged } from './authz.js';
import { openDecoder } from './decoder.js';
import { openSessionInspector } from './session-inspection.js';
import { openAuthTimeline } from './authtimeline.js';
import { loadTrafficDiagnosis, onFlowMaybeTLS } from './tlsdiag.js';
import { animateOnce, MOTION } from './motion.js';
import { loadMapModule } from './project.js';
import { placeFloatingSurface } from './surface-position.js';
import { renderHTMLResponse, getHook, openFlow as openFlowDrawer } from './core.js';
import { applyRowClick, toggleAllIds, chunkIds, bulkProgressText, createLongPress, BULK_CHUNK, listKeyTarget, pruneSelection } from './proxy-selection.js';
import { activeFilterCount, popoverFilterCount, isBrowserNoise, emptyStateModel, attachedLabel, bulkVerbs, middleEllipsis, methodChoices, splitSearchTerms, withoutSearchTerm, onlyExcludedTerms, hasEffectiveSearch, formatSearchLiteral } from './proxy-filters.js';
import { wsOpcodeName, flowUrl, hasOriginalSide, normalizeFlowVariant, flowSideStatus, flowSidePath, flowSideHeaders, flowSideLen } from './flowbody.js';
import { renderState } from './statepanel.js';
import { copyAs, COPY_AS_KINDS, urlHost } from './copyas.js';
import { createKeyRegistry } from './keys.js';
import { openFlowDiff } from './flow-diff.js';
import { createFinder } from './finder.js';
import { getShellApi, registerSseHandler } from './shell-hooks.js';
import { openSheet, closeSheet } from './sheet.js';
import { modShortcut, hasNativeHost } from './desktop-panel-kit.js';
import { abilityFlowContextItems, abilityInspectorTabs } from './abilities.js';
const flowSearchContract="'/api/flow-searches' flowSearchScriptEditor flowSearchScriptSave flowSearchScriptError";

// map.js is dynamically imported (not statically, like the modules above) because
// it is a panel lazy-loaded on first visit (Phase 4a, UI-REDESIGN-ROADMAP.md §4) —
// a static import here would defeat that by pulling it in at boot via proxy.js's
// own always-loaded chain.
const focusMapSearch=(...args)=>loadMapModule().then(m=>m.focusMapSearch(...args));

// Authz identity cache for the "Send as" context-menu section. Loaded once at
// startup and refreshed whenever identities are saved in the authz modal.
let _authzIdsCache = [];
let _authzIdsEpoch=0;
export function refreshAuthzIds(){
  const epoch=++_authzIdsEpoch;
  api('/api/authz').then(d=>{ if(epoch===_authzIdsEpoch)_authzIdsCache=(d.identities||[]).filter(id=>id.name||id.headers); }).catch(()=>{});
}
refreshAuthzIds();

// Strip Cookie/Authorization from a raw "Key: Value\n…" headers string, then
// append the identity's auth lines — used when loading a flow "as" a role.
const _AUTH_HDR_RE=/^(cookie|authorization|x-auth-token|proxy-authorization):/i;
function applyIdentityToHeaders(hdrsText, identityHdrs){
  const filtered=(hdrsText||'').split('\n').filter(l=>!_AUTH_HDR_RE.test(l.trim())).join('\n').trimEnd();
  if(!identityHdrs||!identityHdrs.trim())return filtered;
  return filtered+'\n'+identityHdrs.trim();
}

async function sendAsIdentity(f, id){
  if(!await waitForWorkstationReady())return false;
  const t=repNewTab();
  if(!t)return false;
  document.querySelector('.tab[data-tab="repeater"]').click();
  const editEpoch=t.reqEditEpoch||0;
  const current=()=>!t._closed&&(t.reqEditEpoch||0)===editEpoch;
  try{
    const [d,raw]=await Promise.all([api('/api/flows/'+f.id),api('/api/flows/'+f.id+'/raw?side=req')]);
    if(!current()){if(!t._closed)toast('identity load skipped because the Repeater tab changed','warn');return false;}
    t.method=d.method;
    // flowURL (flowbody.flowUrl) brackets an IPv6 literal and drops the scheme's
    // default port; a hand-built authority put "http://::1:8080/…" in the editor,
    // which the Repeater cannot parse.
    t.url=flowURL(d);
    t.headers=applyIdentityToHeaders(headersToText(d.reqHeaders),id.headers||'');
    const i2=raw.indexOf('\r\n\r\n');t.body=i2>=0?raw.slice(i2+4):'';
    t.resId=null;t.status='';t.color='';
    t.title=repTitle(t)+(id.name?' ['+id.name+']':'');
    renderRepTabs();repLoadEditor();repPersist();
    toast('loaded #'+f.id+' as '+( id.name||'identity')+' · Repeater');
  }catch(e){toastError('Send as identity failed',e);}
}

const FLOW_PAGE=250;            // primary page size shown in History
const FLOW_BUFFER=50;           // extra rows prefetched ahead of scroll (reduces load-more lag)
const FLOW_FETCH=FLOW_PAGE+FLOW_BUFFER;
const ROW_H_FALLBACK=30;
const PHONE_ROW_H=56;           // phone rows are two-line cards (panel-proxy.css)
function readRowHeight(){
  if(typeof matchMedia==='function'&&matchMedia('(max-width:720px)').matches)return PHONE_ROW_H;
  try{const v=parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--row-h'));if(v>0)return v;}catch(e){}
  return ROW_H_FALLBACK;
}
let ROW_H=readRowHeight();     // virtualized row height (px), read from the --row-h CSS token
const VIRT_MIN=120;             // virtualize when more rows than this
const VIRT_BUF=40;
const MAX_LIVE_FLOWS=5000;      // cap the in-memory live list so long capture sessions don't grow unbounded (older rows stay on the server, reachable via scroll paging)
const FLOW_SIGNAL_LIMIT=6;       // one-shot arrival cues allowed per burst window
const FLOW_SIGNAL_WINDOW=800;
let flowHasMore=false;         // the server may have older flows past what's loaded
let flowSearchCursor=0;        // id a capped body search stopped at; the next page starts there
let flowSearchCursorVal=null;  // optional sort-key value for non-id cursors (e.g. stopped in-scope scan)
let loadingMore=false;         // a scroll-triggered page fetch is in flight
let flowPageInflight=null;     // that fetch, so End's sweep can wait on it
let flowSweeping=false;        // End is paging to the oldest flow
let flowEndSweep=0;            // bumped to cancel a running End sweep
const END_PAGE=2000;           // End pages in big steps (the API allows 5000)
const END_SWEEP_MAX=50000;     // End stops loading past this many rows to stay responsive
let flowRefreshing=false;
let flowPageError=null;
let flowLoadError=null;
let flowLoadEpoch=0,flowPageEpoch=0;
let flowLoadEvents=new Map();
let flowLoadOverflow=false;
const EXCLUDE_NORM=64|128; // repeater, intruder
const FLOW_COLS_KEY='proxy.cols';
const FLOW_COLS_ATTACHED_KEY='proxy.cols.attachedAdded'; // one-time: show the evidence column for saved column sets
const FLOW_COLW_KEY='proxy.colW';   // per-column pixel-width overrides (drag-to-resize)
const FLOW_COL_MIN=40;              // floor width for a resized column
const HIDE_TLS_KEY='proxy.hideTlsFailed';
const HIDE_NOISE_KEY='proxy.hideBrowserNoise';
// History source filters are intentionally client state: the backend already
// exposes the matching `manual` and `ai` query parameters, and live SSE rows
// need the same predicates before they are admitted to the in-memory window.
if(typeof state.showAI!=='boolean')state.showAI=true;
// Collection-sent flows (FlagCollection) are History traffic by default; the
// Collections chip hides them. Server: ?collection=0.
if(typeof state.showCollection!=='boolean')state.showCollection=true;
function loadProxyPrefs(){
  try{state.hideTlsFailed=localStorage.getItem(HIDE_TLS_KEY)!=='0';}catch(e){state.hideTlsFailed=true;}
  // Browser background traffic stays visible until the viewer opts in.
  try{state.hideBrowserNoise=localStorage.getItem(HIDE_NOISE_KEY)==='1';}catch(e){state.hideBrowserNoise=false;}
}
loadProxyPrefs();
function syncHideTlsFilter(){
  const btn=$('#hideTlsFilter');
  if(!btn)return;
  btn.classList.toggle('on',state.hideTlsFailed);
  btn.setAttribute('aria-pressed',state.hideTlsFailed?'true':'false');
  btn.title=state.hideTlsFailed?'TLS handshake failures hidden — click to show them':'Showing TLS handshake failures — click to hide them';
}
export function setShowTlsFailed(show){
  state.hideTlsFailed=!show;
  try{localStorage.setItem(HIDE_TLS_KEY,state.hideTlsFailed?'1':'0');}catch(e){}
  syncHideTlsFilter();
  renderChips();
}
// The Time cell can carry a short date next to the time ('2025-10-05 14:32'), so
// its default track is wider than the old time-only 60px. A saved 60px width
// (the previous default, never a deliberate choice for the new content) is
// dropped on load so existing users pick up the new default; any other saved
// width is kept.
const TIME_COL_W=124,LEGACY_TIME_COL_W=60;
const FLOW_COLUMNS=[
  {key:'id',label:'#',sort:'id',w:'44px'},
  {key:'attached',label:'Ev',sort:'',w:'32px',align:'center'},
  {key:'method',label:'Method',sort:'method',w:'64px'},
  {key:'host',label:'Host',sort:'host',w:'minmax(110px,1.2fr)'},
  {key:'path',label:'Path',sort:'path',w:'minmax(150px,2.4fr)'},
  {key:'status',label:'St',sort:'status',w:'52px',align:'center'},
  {key:'mime',label:'Type',sort:'mime',w:'70px',defaultVisible:false},
  {key:'size',label:'Size',sort:'size',w:'64px',align:'right'},
  {key:'time',label:'Time',sort:'time',w:TIME_COL_W+'px',align:'right'},
];
function defaultFlowCols(){return FLOW_COLUMNS.filter(c=>c.defaultVisible!==false).map(c=>c.key);}
function normalizeFlowCols(cols){
  const set=new Set(cols);
  return FLOW_COLUMNS.map(c=>c.key).filter(k=>set.has(k));
}
// On phones the History table keeps only the columns needed to triage a flow and
// uses compact tracks, so it fits a 375px pane instead of scrolling sideways.
// The phone layout renders each row as a two-line card (panel-proxy.css), so the
// tracks below only decide which cells exist; the card grid ignores their widths.
const PHONE_FLOW_COLS={id:'40px',attached:'28px',method:'56px',host:'minmax(64px,1fr)',path:'minmax(64px,1.6fr)',status:'44px',size:'52px',time:'52px'};
const flowPhoneQuery=typeof matchMedia==='function'?matchMedia('(max-width:720px)'):null;
function visibleFlowCols(){
  if(!flowPhoneQuery||!flowPhoneQuery.matches)return state.flowCols;
  const cols=state.flowCols.filter(k=>PHONE_FLOW_COLS[k]);
  return cols.length?cols:Object.keys(PHONE_FLOW_COLS);
}
function flowColGrid(){
  const phone=flowPhoneQuery&&flowPhoneQuery.matches;
  // Desktop rows reserve a trailing track for the row actions (More) button;
  // phone cards place it with grid-template-areas instead.
  const more=phone?[]:['var(--row-more-w)'];
  return visibleFlowCols().map(k=>{
    if(phone)return PHONE_FLOW_COLS[k];
    const w=state.flowColW&&state.flowColW[k];
    return (typeof w==='number')?w+'px':FLOW_COLUMNS.find(c=>c.key===k).w;
  }).concat(more).join(' ');
}
// Push the current column template into a CSS var the header and every row read
// (.thead / .trow both use `grid-template-columns:var(--flow-cols)`), so a live
// drag repaints all tracks with one write instead of restyling every row.
let lastFlowGrid='';
function applyFlowGrid(){
  const grid=flowColGrid();
  // Skip the write when the template is unchanged: reconcileVirtualRows/renderRows
  // call this immediately before computeWindow reads clientHeight/scrollTop, so a
  // redundant style write on every scroll tick would force a synchronous reflow.
  if(grid===lastFlowGrid)return;
  lastFlowGrid=grid;
  const h=$('#flowHead');if(h)h.style.setProperty('--flow-cols',grid);
  const box=$('#rows');if(box)box.style.setProperty('--flow-cols',grid);
}
function loadFlowCols(){
  try{
    const raw=JSON.parse(localStorage.getItem(FLOW_COLS_KEY)||'null');
    if(Array.isArray(raw)&&raw.length){
      const withNew=raw.slice();
      try{if(!localStorage.getItem(FLOW_COLS_ATTACHED_KEY)){localStorage.setItem(FLOW_COLS_ATTACHED_KEY,'1');if(!withNew.includes('attached'))withNew.push('attached');}}catch(e){}
      const valid=normalizeFlowCols(withNew.filter(k=>FLOW_COLUMNS.some(c=>c.key===k)));
      state.flowCols=valid.length?valid:defaultFlowCols();
    }else state.flowCols=defaultFlowCols();
  }catch(e){state.flowCols=defaultFlowCols();}
}
function saveFlowCols(){try{localStorage.setItem(FLOW_COLS_KEY,JSON.stringify(state.flowCols));}catch(e){}}
function loadFlowColW(){
  const out={};
  try{
    const raw=JSON.parse(localStorage.getItem(FLOW_COLW_KEY)||'null');
    if(raw&&typeof raw==='object')for(const c of FLOW_COLUMNS){
      const v=raw[c.key];
      if(c.key==='time'&&v===LEGACY_TIME_COL_W)continue;
      if(typeof v==='number'&&isFinite(v))out[c.key]=Math.max(FLOW_COL_MIN,Math.min(1200,Math.round(v)));
    }
  }catch(e){}
  state.flowColW=out;
}
function saveFlowColW(){try{localStorage.setItem(FLOW_COLW_KEY,JSON.stringify(state.flowColW));}catch(e){}}
// --- drag-to-resize a history column -------------------------------------
// The dragged column is pinned to an explicit pixel width (read from its live
// rendered width + drag delta); untouched flexible columns (Host/Path) absorb
// the slack, so the table keeps filling the pane. Double-click a grip to reset.
let colResizeState=null;
let colResizeSuppressClick=false; // swallow the click-to-sort that trails a drag
function startColResize(e){
  e.preventDefault();e.stopPropagation();
  const handle=e.currentTarget,cell=handle.parentElement;
  colResizeState={key:handle.dataset.col,startX:e.clientX,startW:cell.getBoundingClientRect().width};
  document.body.classList.add('col-resizing');
  document.addEventListener('mousemove',onColResizeMove);
  document.addEventListener('mouseup',endColResize);
}
function onColResizeMove(e){
  if(!colResizeState)return;
  const w=Math.max(FLOW_COL_MIN,Math.round(colResizeState.startW+(e.clientX-colResizeState.startX)));
  state.flowColW[colResizeState.key]=w;
  applyFlowGrid();
}
function endColResize(){
  if(!colResizeState)return;
  colResizeState=null;
  document.removeEventListener('mousemove',onColResizeMove);
  document.removeEventListener('mouseup',endColResize);
  document.body.classList.remove('col-resizing');
  saveFlowColW();
  colResizeSuppressClick=true;setTimeout(()=>{colResizeSuppressClick=false;},0);
}
function resetColWidth(e){
  e.preventDefault();e.stopPropagation();
  const key=e.currentTarget.dataset.col;
  if(state.flowColW[key]!=null){delete state.flowColW[key];applyFlowGrid();saveFlowColW();}
}
function wireFlowSort(){
  const toggle=h=>{
    const k=h.dataset.sort;
    const hadFocus=h===document.activeElement;
    if(state.sort.key===k)state.sort.dir*=-1;
    else{state.sort.key=k;state.sort.dir=k==='id'||k==='time'?-1:1;}
    renderFlowHead();
    // The header is re-rendered: keep keyboard focus on the same column, whose
    // new name announces the sort direction.
    if(hadFocus)$('#flowHead')?.querySelector(`[data-sort="${CSS.escape(k)}"]`)?.focus();
    loadFlows();
  };
  // Delegate the click across the whole header bar: each column cell is only
  // text-height (~13px) centered in the 28px #flowHead, so per-cell onclick left
  // dead strips above/below the label where clicks silently did nothing. The
  // click can land on the bar between cells (e.target = the container), so we
  // resolve the column by x-coordinate — making the full bar height sortable.
  // Cells keep role/tabIndex/keydown for keyboard users (tab to a column, Enter/Space).
  const head=$('#flowHead')||$('.thead');
  if(head)head.onclick=e=>{
    if(colResizeSuppressClick||e.target.closest('.col-resize'))return;
    const cell=[...head.children].find(c=>{const r=c.getBoundingClientRect();return e.clientX>=r.x&&e.clientX<r.x+r.width;});
    if(cell&&cell.dataset.sort)toggle(cell);
  };
  $$('.thead [data-sort]').forEach(h=>{
    h.setAttribute('role','button');
    h.tabIndex=0;
    h.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();toggle(h);}});
  });
}
function sortDirParam(){return state.sort.dir>0?'asc':'desc';}
// flowSortValue matches the server's sort key (for keyset cursors).
function flowSortValue(f){
  const k=state.sort.key;
  if(k==='size')return String(f.resLen||0);
  if(k==='time')return String(f.ts||0);
  if(k==='status')return String(f.status||0);
  if(k==='method')return f.method||'';
  if(k==='host')return (f.host||'').toLowerCase();
  if(k==='path')return (f.path||'').toLowerCase();
  if(k==='mime')return (f.mime||'').toLowerCase();
  return String(f.id);
}
function appendFlowCursor(q,flow){
  q.set('curId',String(flow.id));
  if(state.sort.key!=='id')q.set('curVal',flowSortValue(flow));
}
function sortIsLiveDefault(){return state.sort.key==='id'&&state.sort.dir===-1;}
export function renderFlowHead(){
  const head=$('#flowHead')||$('.thead');
  if(!head)return;
  head.innerHTML=visibleFlowCols().map(k=>{
    const c=FLOW_COLUMNS.find(x=>x.key===k);
    const alignCls=c.align?' u-ta-'+c.align:'';
    const accessible=c.label==='St'?'Status':c.label==='Ev'?'Evidence':c.label;
    const title=k==='id'?' title="Shift+click range · Ctrl+Shift+click toggle · Ctrl+Shift+A select all"':'';
    const sk=state.sort.key,sd=state.sort.dir;
    const sorted=c.sort===sk?` sorted${sd>0?' asc':' desc'}`:'';
    const arrow=c.sort===sk?(sd>0?' '+icon('arrow-up'):' '+icon('arrow-down')):'';
    // The header is a row of sort buttons above a listbox, not a grid, so the
    // sort state is in the button's name ("Method, sorted ascending") rather
    // than aria-sort, which is only valid on grid and table column headers.
    const name=!c.sort?accessible:c.sort===sk?`${accessible}, sorted ${sd>0?'ascending':'descending'}`:`${accessible}, sortable`;
    return `<div class="${(sorted.trim()+alignCls).trim()}"${c.sort?` data-sort="${c.sort}"`:''} aria-label="${escAttr(name)}"${title}>${esc(c.label)}${arrow}<span class="col-resize" data-col="${c.key}" title="Drag to resize · double-click to reset"></span></div>`;
  }).join('');
  head.querySelectorAll('.col-resize').forEach(h=>{
    h.addEventListener('mousedown',startColResize);
    h.addEventListener('dblclick',resetColWidth);
  });
  applyFlowGrid();
  wireFlowSort();
}
function setFlowCol(key,on){
  if(on){
    if(state.flowCols.includes(key))return;
    state.flowCols=normalizeFlowCols([...state.flowCols,key]);
  }else{
    if(state.flowCols.length<=1){toast('at least one column must stay visible');return;}
    state.flowCols=state.flowCols.filter(k=>k!==key);
  }
  saveFlowCols();
  renderFlowHead();
  renderRows();
  renderColPicker();
}
function renderColPicker(){
  const menu=$('#colPicker');
  if(!menu)return;
  const focused=menu.querySelector(':focus')?.dataset.col;
  menu.innerHTML=FLOW_COLUMNS.map(c=>`<label><input type="checkbox" data-col="${c.key}"${state.flowCols.includes(c.key)?' checked':''}> ${esc(c.label)}</label>`).join('');
  menu.querySelectorAll('input[data-col]').forEach(inp=>inp.onchange=()=>setFlowCol(inp.dataset.col,inp.checked));
  if(focused)menu.querySelector(`[data-col="${CSS.escape(focused)}"]`)?.focus({preventScroll:true});
}
function closeColPicker(restoreFocus=false){
  const menu=$('#colPicker'),btn=$('#colPickerBtn');
  if(!menu||menu.style.display!=='block')return;
  menu.style.display='none';btn?.setAttribute('aria-expanded','false');
  if(restoreFocus)btn?.focus({preventScroll:true});
}
function toggleColPicker(){
  const menu=$('#colPicker'),btn=$('#colPickerBtn');
  if(!menu||!btn)return;
  const open=menu.style.display==='none'||!menu.style.display;
  if(open){
    closeAllUiSelects();hideCtxMenu();
    renderColPicker();
    const r=btn.getBoundingClientRect();
    menu.style.display='block';
    const vv=window.visualViewport;
    const pos=placeFloatingSurface(r,168,menu.scrollHeight+2,{left:vv?.offsetLeft||0,top:vv?.offsetTop||0,width:vv?.width||innerWidth,height:vv?.height||innerHeight});
    Object.assign(menu.style,{left:pos.left+'px',top:pos.top+'px',width:pos.width+'px',maxHeight:pos.maxHeight+'px'});
    btn.setAttribute('aria-expanded','true');
    menu.querySelector('input')?.focus({preventScroll:true});
  }else closeColPicker(true);
}

function flowExcluded(f){return (f.flags&EXCLUDE_NORM)!==0&&(f.flags&FLAG_AI)===0;}
// activeScopeMatcher compiles state.scope once per rule-set identity (loadScope
// reassigns state.scope on every /api/scope read, so a fresh array is the signal
// that the rules changed) — compiling per live flow event would defeat the point.
// scopeLoaded distinguishes "no rules" from "rules unknown": until /api/scope has
// answered once, an empty state.scope must not be read as everything-in-scope.
let scopeMatcherSource=null,scopeMatcherCache=null,scopeLoaded=false;
function activeScopeMatcher(){
  const rules=state.scope||[];
  if(scopeMatcherSource!==rules){scopeMatcherSource=rules;scopeMatcherCache=compileScopeRules(rules);}
  return scopeMatcherCache;
}
// scopeDecidableHere reports whether "in scope" mode can be evaluated against the
// flow objects this client already holds, i.e. whether the rule set avoids regex
// host/path patterns (Go's regexp is RE2, JS's isn't — see compileScopeRules).
function scopeDecidableHere(){return !state.inScopeOnly||(scopeLoaded&&activeScopeMatcher().evaluable);}
// canIncremental used to unconditionally bail to a full /api/flows reload
// whenever scope-mode/search/exclude-filters were active — degrading every new
// flow event to a full reload for the common pentester workflow (scope mode on).
// It's now a narrow "is every active filter one flowMatchesFilters() can decide
// purely from the flow object the client already has" gate. Two things are NOT
// safely decidable client-side, so they still force a full reload:
//   - inScopeOnly *with a regex host/path rule*: those compile to Go RE2 on the
//     server (internal/scope/scope.go), which JS's RegExp is not — so a regex
//     rule anywhere in the set puts scope mode back on the server-only path.
//     Everything else scope supports (exact host, *.wildcard host, literal path
//     prefix, scheme, port, include/exclude precedence) is a plain field
//     comparison this client reproduces exactly — see core.js's flowInScope,
//     which is cross-checked against scope.Engine.InScope in Go tests.
//   - an active text search: the default (path) scope is SQLite FTS5
//     (unicode61 tokenizer, per-token prefix match, OR-joined —
//     internal/store/flows_fts.go) and the body scope requires reading a
//     response body the client doesn't have; neither is a simple field compare
//     a client-side check can faithfully reproduce. (id-scope search *is*
//     trivially exact — `f.id === N` — but is rare enough not to special-case.)
// Everything else the toolbar can filter by (method/host/scheme/status/tag/
// hasNote/exclude-rules) is a simple, already-duplicated field comparison — see
// flowMatchesFilters() below — so those stay incremental.
function canIncremental(){
  return scopeDecidableHere()&&!(state.filters.search&&state.filters.search.trim());
}
function flowMatchesFilters(f){
  const fl=state.filters;
  const isAI=(f.flags&FLAG_AI)!==0;
  if(!state.showManual&&!isAI)return false;
  if(!state.showAI&&isAI)return false;
  if(!state.showCollection&&(f.flags&FLAG_COLLECTION)!==0)return false;
  if(flowExcluded(f))return false;
  if(state.hideTlsFailed&&(f.flags&FLAG_TLS)&&state.filters.tag!=='tls-failed')return false;
  if(state.hideBrowserNoise&&isBrowserNoise(f.host,f.path))return false;
  // Scope mode is part of the server-side query (buildFlowParams sets inScope=1),
  // so the client-side predicate has to apply it too or an incrementally inserted
  // row could show traffic the same filter set would have excluded on a reload.
  // With a regex rule in play flowInScope() reports false, which keeps the row
  // out until the full reload canIncremental() is already forcing places it.
  if(state.inScopeOnly&&(!scopeLoaded||!flowInScope(f,activeScopeMatcher())))return false;
  if(state.filters.color&&String(f.color||'')!==state.filters.color)return false;

  if(state.notesOnly&&!(f.note&&String(f.note).trim()))return false;
  if(fl.scheme&&f.scheme!==fl.scheme)return false;
  if(fl.method&&f.method!==fl.method)return false;
  if(fl.host&&!f.host.toLowerCase().includes(fl.host.toLowerCase()))return false;
  if(fl.status&&Math.floor((f.status||0)/100)!==Number(fl.status))return false;
  if(fl.tag&&!(f.tags||[]).includes(fl.tag))return false;
  for(const e of fl.exclude||[]){
    const v=String(e.value);
    if(e.field==='method'&&f.method===v)return false;
    if(e.field==='host'&&f.host.toLowerCase().includes(v.toLowerCase()))return false;
    if(e.field==='path'&&f.path.toLowerCase().includes(v.toLowerCase()))return false;
    if(e.field==='status'&&String(f.status)===v)return false;
  }
  return true;
}
function http2Chip(f){
  const v=String(f.httpVersion||'');
  if(!/^HTTP\/2/i.test(v)&&v!=='h2')return '';
  return '<span class="ai-tag" style="background:var(--accentDim);color:var(--accent)" title="Upstream spoke '+escAttr(v)+' (MITM client leg is HTTP/1.1)">h2</span>';
}
// The visible part may be time-only (today); the title and the .u-sr copy carry
// the full local date-time + UTC offset for pointer and assistive-tech users.
function flowTimeCell(f){
  const w=formatFlowWhen(f.ts);
  if(w.kind==='none')return '<div class="tr-t" data-field="time"><span class="when-time">—</span><span class="u-sr">no timestamp</span></div>';
  return `<div class="tr-t" data-field="time" title="${escAttr(w.title)}">${w.date?`<span class="when-date" aria-hidden="true">${esc(w.date)}</span>`:''}<span class="when-time" aria-hidden="true">${esc(w.time)}</span><span class="u-sr">${esc(w.title)}</span></div>`;
}
// rowSelected is the listbox selection: the multi-selection when there is one,
// otherwise the inspected row.
function rowSelected(id){return state.selected.size?state.selected.has(id):id===state.selId;}
// setRowsListbox gives #rows its listbox role only while it holds flow rows; the
// empty and first-run cards inside it are ordinary content with buttons.
function setRowsListbox(box,on){
  if(!box)return;
  if(on){
    if(box.getAttribute('role')!=='listbox'){
      box.setAttribute('role','listbox');box.setAttribute('aria-label','Captured flows');box.setAttribute('aria-multiselectable','true');
    }
  }else if(box.hasAttribute('role')){
    box.removeAttribute('role');box.removeAttribute('aria-label');box.removeAttribute('aria-multiselectable');
  }
}
// syncRowA11y stamps position-in-set on the mounted window (outside the row
// markup, so a live insert does not invalidate every row stamp) and keeps exactly
// one row in the Tab order: the row holding focus, else the inspected row, else
// the first row in view. `start` is the window's first index in state.flows.
function syncRowA11y(box,start){
  if(!box)return;
  const rows=box.querySelectorAll('.trow');
  if(!rows.length)return;
  const total=String(flowHasMore?-1:state.flows.length);
  const active=document.activeElement;
  let stop=null,sel=null;
  rows.forEach((r,i)=>{
    r.setAttribute('aria-posinset',String(start+i+1));
    r.setAttribute('aria-setsize',total);
    if(active&&r.contains(active))stop=r;
    else if(r.classList.contains('sel'))sel=r;
  });
  if(!stop)stop=sel||rows[Math.min(rows.length-1,Math.max(0,Math.floor(box.scrollTop/ROW_H)-start))];
  moveTabStop(rows,stop);
}
function moveTabStop(rows,stop){
  rows.forEach(r=>{const want=r===stop?'0':'-1';if(r.getAttribute('tabindex')!==want)r.setAttribute('tabindex',want);});
}
// A client that hung up while its request was in flight is recorded with this
// exact error and no status (internal/proxy errClientAborted). One that hung up
// while its request or response was held gets errClientCanceledHeld; the server
// also sets FLAG_DROPPED on it, but nobody dropped it, so it reads as aborted.
const CLIENT_ABORT_ERROR='client disconnected';
const CLIENT_HELD_ABORT_ERROR='client disconnected while held';
const clientAborted=f=>!f.status&&(f.error===CLIENT_ABORT_ERROR||f.error===CLIENT_HELD_ABORT_ERROR);
function flowRowHTML(f){
  const intercepted=(f.flags&1)!==0;
  const pending=flowPending(f);
  const hasNote=!!(f.note&&String(f.note).trim());
  const stHTML=f.status?String(f.status):clientAborted(f)?`<span title="aborted: ${escAttr(f.error)}">ABRT</span>`:(f.flags&FLAG_DROPPED)?`<span title="${escAttr(f.error||'dropped by interseptor')}">DROP</span>`:(f.error?(f.flags&FLAG_TLS?'<span title="TLS MITM failed — likely SSL pinning or untrusted CA">PIN</span>':'ERR'):'<span class="blink tr-wait" title="waiting for response" aria-label="waiting for response">…</span>');
  const linked=attachedLabel(flowFindings(f.id));
  const phoneCard=!!(flowPhoneQuery&&flowPhoneQuery.matches);
  const rowTitle=[pending?'[pending]':'',hasNote?String(f.note).trim():'',f.color?'highlight: '+f.color:''].filter(Boolean).join(' · ');
  const title=rowTitle?` title="${escAttr(rowTitle)}"`:'';
  const colorClass=f.color?' flow-color-'+escAttr(f.color):'';
  const cells={
    id:`<div class="tr-id" data-field="id">${f.id}</div>`,
    attached:`<div class="tr-att" data-field="attached">${linked?`<span title="${escAttr(linked)}">${icon('attach')}<span class="u-sr">${esc(linked)}</span></span>`:''}</div>`,
    method:`<div class="tr-m" data-field="method" style="color:${methodColor(f.method)}">${esc(f.method)}</div>`,
    host:`<div class="tr-host" data-field="host">${f.scheme==='https'?icon('lock','HTTPS')+' ':''}${esc(f.host)}</div>`,
    path:`<div class="tr-path" data-field="path"${phoneCard?` title="${escAttr(f.path)}"`:''}>${esc(phoneCard?middleEllipsis(f.path,44):f.path)}${intercepted?` <span class="tr-held" title="intercepted" role="img" aria-label="intercepted">${icon('finding')}</span>`:''}${http2Chip(f)}${(f.flags&FLAG_TLS)?'<span class="ai-tag" style="background:var(--redDim);color:var(--red)" title="TLS handshake failed — SSL pinning or untrusted CA">PIN</span>':''}${(f.flags&FLAG_AI)?'<span class="ai-tag" title="sent by the AI assistant">AI</span>':''}${(f.flags&FLAG_COLLECTION)?'<span class="ai-tag coll-tag" title="sent from a collection request">COLL</span>':''}${(f.flags&FLAG_DISCOVERY)?'<span class="ai-tag" style="background:var(--violetDim);color:var(--violet)" title="legacy content-discovery engine (removed) — old project data">DSC</span>':''}${(f.tags||[]).map(t=>`<span class="flowtag" data-tagchip="${escAttr(t)}" style="${tagChipStyle(t)}" title="filter by tag ${escAttr(t)}">${esc(t)}</span>`).join('')}</div>`,
    status:`<div class="tr-st" data-field="status" style="color:${statusColor(f.status)}">${stHTML}</div>`,
    mime:`<div class="tr-mime" data-field="mime">${esc(mimeLabel(f.mime))}</div>`,
    size:`<div class="tr-len" data-field="size">${f.status?fmtSize(f.resLen):''}</div>`,
    time:flowTimeCell(f),
  };
  // History is one listbox: rows are options with one roving Tab stop (set by
  // syncRowA11y after each render, so the stamp stays index-free). An option may
  // not contain focusable content (not even a negative tab index; axe nested-interactive), so
  // the tag chips and the actions glyph are plain spans: the mouse reaches them
  // through the row's click/contextmenu handlers, the keyboard through the row's
  // context menu (Shift+F10: Tags > Filter, and every row action).
  return `<div class="trow${colorClass} ${f.id===state.selId?'sel':''}${state.selected.has(f.id)?' msel':''}${pending?' pending':''}${hasNote?' has-note':''}" data-id="${f.id}" role="option" tabindex="-1" aria-selected="${rowSelected(f.id)?'true':'false'}" aria-current="${f.id===state.selId?'true':'false'}"${title}>
      ${visibleFlowCols().map(k=>cells[k]).join('')}
      <span class="tr-more rowOverflow" data-rowmenu="${f.id}" role="img" aria-label="Actions for flow #${f.id}">${icon('chevron')}</span>
    </div>`;
}
function wireFlowRow(r){
  const id=Number(r.dataset.id);
  r.onclick=e=>flowRowClick(id,e);
  r.ondblclick=e=>{
    if(e.target.closest&&e.target.closest('.flowtag,.rowOverflow,button,a,input,select,textarea'))return;
    getHook('closeFlow')?.({updateRoute:false});
    openFlowDrawer(id,{source:'proxy'});
  };
  wireRowKey(r,()=>flowRowClick(id,{})); // Enter/Space inspects the focused row
  const flow=flowStore.byId.get(id);
  r.setAttribute('aria-label',flow
    ? `Flow #${id}: ${flow.method||'request'} ${flow.host||''}${flow.path||''}${flow.status?`, status ${flow.status} ${statusText(flow.status)}`:''}${flow.tags&&flow.tags.length?`, tags ${flow.tags.join(', ')}`:''}`
    : 'Flow #'+id);
  r.oncontextmenu=e=>{
    e.preventDefault();
    // Right-click on a tag chip: filter by or remove that tag.
    const chip=e.target.closest&&e.target.closest('.flowtag');
    if(chip){openTagChipMenu(e.clientX,e.clientY,chip.dataset.tagchip,id);return;}
    const f=flowStore.byId.get(id);
    const cell=e.target.closest('[data-field]');
    showCtx(e.clientX,e.clientY,f,cell?cell.dataset.field:'');
  };
  r.addEventListener('keydown',e=>{
    if(e.key==='ContextMenu'||(e.shiftKey&&e.key==='F10')){
      e.preventDefault();
      const f=flowStore.byId.get(id),cell=e.target.closest('[data-field]');
      const box=r.getBoundingClientRect();
      showCtx(box.left+24,box.top+Math.min(24,box.height),f,cell?cell.dataset.field:'');
    }
  });
}
let flowSignalWindowAt=0,flowSignalCount=0;
const pendingFlowSignals=new Set();
function queueFlowSignal(id){
  if(document.hidden)return;
  const now=performance.now();
  if(now-flowSignalWindowAt>FLOW_SIGNAL_WINDOW){flowSignalWindowAt=now;flowSignalCount=0;}
  flowSignalCount++;
  if(flowSignalCount<=FLOW_SIGNAL_LIMIT)pendingFlowSignals.add(id);
}
function consumeFlowSignals(){
  for(const id of pendingFlowSignals){
    pendingFlowSignals.delete(id);
    const row=document.querySelector('#rows .trow[data-id="'+id+'"]');
    if(!row)continue;
    row.classList.add('flow-new');
    animateOnce(row,[
      {backgroundColor:'var(--accentDim)',borderLeftColor:'var(--accent)'},
      {backgroundColor:'transparent',borderLeftColor:'transparent'},
    ],{duration:MOTION.slow,easing:MOTION.enter}).finally(()=>row.classList.remove('flow-new'));
  }
}
function updateTruncBanner(){
  const b=$('#flowCapBanner');
  if(!b)return;
  // No hard cap anymore — older flows stream in as you scroll. Show a compact
  // status and a retry affordance when a page request fails; the failure must
  // remain visible until the operator retries or another page succeeds.
  // `message` is the dedicated text node when the banner has one, and the banner
  // itself as a fallback — writing through it keeps a sibling retry button alive
  // instead of being wiped by a textContent assignment on the whole banner.
  const message=$('#flowCapMessage')||b.querySelector('[data-flow-cap-message]')||b.querySelector('span')||b;
  const retry=$('#flowCapRetry');
  // Paging status ends the scrolled list itself (after the last loaded row) so it
  // never sits over a row; errors and a refresh keep the persistent bar.
  const box=$('#rows');
  const hideBar=()=>{b.style.display='none';if(retry)retry.hidden=true;};
  const show=text=>{if(box)delete box.dataset.listEnd;message.textContent=text;b.style.display='flex';};
  const end=text=>{hideBar();box.dataset.listEnd=text;};
  if(flowLoadError){
    const stale=state.flows.length>0;
    show((stale?'History is stale — ':'Could not load History: ')+(flowLoadError.message||flowLoadError));
    if(retry){retry.hidden=false;retry.disabled=flowRefreshing;retry.onclick=()=>loadFlows();}
  }else if(flowPageError){
    show('Could not load older flows: '+(flowPageError.message||flowPageError));
    if(retry){retry.hidden=false;retry.disabled=loadingMore;retry.onclick=()=>loadMoreFlows();}
  }else if(flowRefreshing){
    show('Refreshing flows…');if(retry)retry.hidden=true;
  }else if(loadingMore&&box){
    end(flowSweeping?'Loading to the oldest flow…':flowSearchCursor?'Searching older flows…':'Loading older flows…');
  }else if(flowHasMore&&box){
    end('Scroll down to load older flows.');
  }else{hideBar();if(box)delete box.dataset.listEnd;}
}
// Infinite scroll: load the next older page as the History list nears its bottom.
let flowScrollSource=null,flowScrollSyncing=false;
function syncFlowHorizontalScroll(){
  const head=$('#flowHead'),box=$('#rows');
  if(!head||!box||flowScrollSyncing)return;
  flowScrollSyncing=true;
  if(flowScrollSource===head)box.scrollLeft=head.scrollLeft;
  else head.scrollLeft=box.scrollLeft;
  flowScrollSyncing=false;
}
{const head=$('#flowHead'),box=$('#rows');
  if(head)head.addEventListener('scroll',()=>{flowScrollSource=head;syncFlowHorizontalScroll();},{passive:true});
  if(box)box.addEventListener('scroll',()=>{
  flowScrollSource=box;syncFlowHorizontalScroll();
  if(box.scrollTop+box.clientHeight>=box.scrollHeight-400)loadMoreFlows();
  },{passive:true});
}
// buildFlowRowEl materializes one wired row element and stamps the exact markup
// it was built from onto the node. The stamp is what lets reconcileVirtualRows
// tell "this mounted row already renders the current state" from "this row is
// stale" without diffing attributes by hand — and therefore what makes keyed
// reconciliation produce byte-identical DOM to a full re-render.
function buildFlowRowEl(f){
  const html=flowRowHTML(f);
  const tmp=document.createElement('div');
  tmp.innerHTML=html;
  const el=tmp.firstElementChild;
  el._flowHTML=html;
  wireFlowRow(el);
  return el;
}
export function patchFlowRow(f){
  const row=document.querySelector('#rows .trow[data-id="'+f.id+'"]');
  if(row){
    const hadFocus=row===document.activeElement||row.contains(document.activeElement);
    const nr=buildFlowRowEl(f);
    copyRowA11y(row,nr);
    row.replaceWith(nr);
    // SSE response updates replace the row's DOM node. Keep keyboard users on
    // the same flow instead of dropping focus to the document body.
    if(hadFocus)nr.focus({preventScroll:true});
    return;
  }
  if(!flowMatchesFilters(f))return;
  const box=$('#rows');
  if(!box||box.querySelector('.state-empty')||box.querySelector('#gsMcp')){renderRows();return;}
  const nr=buildFlowRowEl(f);
  const sorted=state.flows;
  const idx=sorted.findIndex(x=>x.id===f.id);
  const next=sorted[idx+1];
  if(next){
    const anchor=document.querySelector('#rows .trow[data-id="'+next.id+'"]');
    if(anchor)anchor.before(nr);else box.prepend(nr);
  }else box.prepend(nr);
  setRowsListbox(box,true);
  syncRowA11y(box,0); // this path only runs below the virtualization threshold
}
// copyRowA11y carries the index-dependent attributes syncRowA11y set over to a
// row rebuilt in place (same position, same flow).
function copyRowA11y(from,to){
  for(const a of ['tabindex','aria-posinset','aria-setsize']){const v=from.getAttribute(a);if(v!=null)to.setAttribute(a,v);}
}
// upsertFlow is Proxy's live-update policy layered on the generic flowStore
// primitive from core.js: it decides *whether* a brand-new flow should be
// inserted at all (only when the live-default sort order applies — otherwise a
// full reload is needed to place it correctly), tracks newly-seen methods for
// the method filter, and enforces the MAX_LIVE_FLOWS memory cap. The actual
// Map/array bookkeeping is delegated to storeUpsertFlow/dropFlowsFrom.
export function upsertFlow(f){
  const ex=flowStore.byId.get(f.id);
  if(ex){
    storeUpsertFlow(flowStore,f); // refresh the object in place — state.flows holds `ex`
  } else if(sortIsLiveDefault()){
    storeUpsertFlow(flowStore,f);
    if(f.method && !seenMethods.has(f.method)){ seenMethods.add(f.method); methodsDirty=true; }
    // Bound memory on long live sessions: drop the oldest rows past the cap.
    // They remain on the server and reload when the user scrolls to the bottom.
    if(state.flows.length>MAX_LIVE_FLOWS){
      dropFlowsFrom(flowStore,MAX_LIVE_FLOWS).forEach(d=>{ if(state.selected)state.selected.delete(d.id); });
      flowHasMore=true;
    }
  } else { scheduleReload(); return; }
}
let liveRenderQueued=false;
function queueFullWindowRebuild(){
  // Virtualized mode, insert/removal path: a new row at the front shifts every
  // other row's window index, so the window itself has to be recomputed. That
  // recomputation is now a keyed reconcile (reconcileVirtualRows) that patches
  // only the rows the new window actually adds or drops, with renderRows() kept
  // as the fallback for windows it can't patch. Coalesce via rAF so a burst of
  // inserts in the same frame collapses to one pass (same as before).
  if(liveRenderQueued)return;
  liveRenderQueued=true;
  // A rebuild queued a frame before the operator paused must not land on the
  // frozen list: resuming reconciles the same window (renderRows/loadFlows), so
  // dropping it here loses nothing and keeps Pause honest.
  const fire=()=>{liveRenderQueued=false;if(liveFrozen)return;if(!reconcileVirtualRows())renderRows();};
  // rAF is suspended outright (not just throttled) for a backgrounded/hidden
  // tab in every major browser — Interceptor's control UI is routinely left
  // in a background tab while the operator works in the app under test, so
  // waiting on rAF here would silently freeze the visible row set (and the
  // top-of-history rows specifically) while flowStore/state.flows keeps
  // growing underneath — the flow count updates but new rows never appear
  // until something else happens to force a render. Fall back to a plain
  // timer while hidden; the visibilitychange listener below also forces one
  // definitive catch-up render the moment the tab regains visibility, as a
  // backstop against any edge case in this queuing.
  if(document.hidden)setTimeout(fire,0);else requestAnimationFrame(fire);
}
// flowRowLiveUpdate is the keyed-reconciliation entry point for a live SSE flow
// event (new or updated) once it's already been accepted into flowStore/state.flows.
// `isNew` distinguishes an insert (which can move every row's window index) from
// an in-place update (which never changes order/count — id/sort key are
// immutable, so an update can only ever change what a row *displays*, never
// where it sits). That distinction is what lets updates patch a single DOM node
// even while virtualized, instead of falling back to a full window rebuild.
function flowRowLiveUpdate(f,isNew){
  if(!flowVirt.isActive()){
    // A list that started below the threshold is still on the incremental DOM
    // patch path. The insert that crosses the threshold must rebuild once so
    // computeWindow() can activate virtualization; otherwise every later live
    // row remains mounted for the rest of the capture session.
    if(isNew&&state.flows.length>=VIRT_MIN){renderRows();return;}
    patchFlowRow(f);consumeFlowSignals();return;
  }
  if(isNew){queueFullWindowRebuild();return;}
  // Virtualized + update: the row is either currently rendered (patch it directly,
  // same surgical replace patchFlowRow already does for the non-virtualized case)
  // or it's scrolled out of the rendered window (nothing on screen needs to
  // change at all — nothing to patch, and no rebuild needed either).
  const row=document.querySelector('#rows .trow[data-id="'+f.id+'"]');
  if(row)patchFlowRow(f);
}
function rememberFlowLoadEvent(kind,flow){
  if(!flowRefreshing)return;
  const previous=flowLoadEvents.get(flow.id);
  const replayKind=kind==='new'||(previous&&previous.kind==='new')?'new':'update';
  // Keep one latest snapshot per flow. Delete first so Map iteration remains in
  // live-arrival order while a new+update pair consumes only one bounded slot.
  flowLoadEvents.delete(flow.id);
  flowLoadEvents.set(flow.id,{kind:replayKind,flow});
  if(flowLoadEvents.size>MAX_LIVE_FLOWS){
    flowLoadOverflow=true;
    flowLoadEvents.delete(flowLoadEvents.keys().next().value);
  }
}
function reconcileFlowLoadEvent(event){
  const f=event.flow;
  if(event.kind==='new'){
    if(!sortIsLiveDefault()||!canIncremental())return false;
    if(flowMatchesFilters(f))upsertFlow(f);
    return true;
  }
  if(!canIncremental())return false;
  const existing=flowStore.byId.get(f.id);
  if(existing){
    const sortValueBefore=flowSortValue(existing),sortValueAfter=flowSortValue(f);
    if(!flowMatchesFilters(f)){
      removeFlow(flowStore,f.id);
      if(state.selected)state.selected.delete(f.id);
      if(state.selId===f.id){state.selId=null;state.detail=null;onAuthzSelectionChanged();}
      return true;
    }
    storeUpsertFlow(flowStore,f);
    return sortValueBefore===sortValueAfter;
  }
  if(!flowMatchesFilters(f))return true;
  if(!sortIsLiveDefault())return false;
  upsertFlow(f);
  return true;
}
// Freeze / "Pause live stream" (#104): while frozen, new flows still land in the
// store (and on disk server-side) but the History viewport is not re-rendered or
// scrolled, so rows stop shifting under the cursor during a high-throughput
// capture. Resuming flushes everything that arrived into the list.
let liveFrozen=false,frozenNew=0;
export function isLiveFrozen(){return liveFrozen;}
const FREEZE_PAUSE_LABEL='Pause live history updates; capture continues';
const FREEZE_RESUME_LABEL='Resume live history updates; capture continues';
function updateFreezeBadge(){
  const b=$('#freezeCount');
  if(b){
    b.textContent=frozenNew>0?('+'+frozenNew):'';
    b.hidden=!(liveFrozen&&frozenNew>0);
    b.title=liveFrozen&&frozenNew>0?frozenNew+' new flow'+(frozenNew===1?'':'s')+' held while paused — Resume to show them':'';
  }
  // The accessible name follows the state: a pressed Pause button still named
  // "Pause live history updates" told assistive tech the opposite of the truth.
  const btn=$('#freezeBtn');
  if(btn)btn.setAttribute('aria-label',liveFrozen?(FREEZE_RESUME_LABEL+(frozenNew>0?' ('+frozenNew+' new)':'')):FREEZE_PAUSE_LABEL);
}
// noteFrozenArrival counts an arrival the frozen viewport is holding back, so the
// "+N" badge cannot claim the list is current while rows pile up behind it. A flow
// the client-side predicate rules out is not counted (resuming will not reveal
// it); when only the server can decide — a text search, a regex scope rule — the
// arrival is counted, because under-reporting would hide captured traffic.
function noteFrozenArrival(f){
  if(!liveFrozen)return false;
  if(canIncremental()&&!flowMatchesFilters(f))return false;
  frozenNew++;
  updateFreezeBadge();
  return true;
}
export function setLiveFrozen(on){
  const next=!!on;
  const btn=$('#freezeBtn');
  if(next===liveFrozen){updateFreezeBadge();return;}
  liveFrozen=next;
  if(btn){
    btn.setAttribute('aria-pressed',liveFrozen?'true':'false');
    btn.classList.toggle('on',liveFrozen);
    if(btn.firstChild&&btn.firstChild.nodeType===3)btn.firstChild.textContent=liveFrozen?'Resume':'Pause';
    btn.title=liveFrozen?'Resume live history updates (Ctrl+Alt+P or Space)':'Pause live history updates (Ctrl+Alt+P or Space) — capture to disk continues';
  }
  if(!liveFrozen){
    frozenNew=0;
    // Resume: a reload trigger (or an already armed debounce) that the freeze held
    // back runs now, so the list is the latest state immediately rather than one
    // trigger late.
    const deferred=takeDeferredReload();
    updateFreezeBadge();
    if(deferred)loadFlows();else renderRows();
  }else{
    // Freezing also has to stop a reload that is already debouncing: it would
    // otherwise repaint the list a few milliseconds after the pause.
    suspendReload();
    updateFreezeBadge();
  }
}
export function toggleLiveFreeze(){setLiveFrozen(!liveFrozen);}
{const fb=$('#freezeBtn');if(fb)fb.onclick=()=>toggleLiveFreeze();}

export function handleFlowNew(f){
  if(!f)return;
  rememberFlowLoadEvent('new',f);
  onFlowMaybeTLS(f);
  const proxy=document.querySelector('.panel[data-panel="proxy"]');
  const active=proxy&&proxy.classList.contains('active');
  if(!sortIsLiveDefault()||!canIncremental()){
    // Placing this row correctly needs a reload (not the live-default sort, or a
    // filter only the server can evaluate). While frozen scheduleReload holds that
    // reload back instead of re-sorting the list the operator pinned — but the
    // arrival is still counted, so "+N" keeps matching what resuming reveals.
    if(active)noteFrozenArrival(f);
    scheduleReload();
    return;
  }
  if(!flowMatchesFilters(f))return; // doesn't match the active filters — nothing to show, no reload needed
  upsertFlow(f);
  refreshMethodFilter();
  if(!active)return;
  // Frozen: keep the flow (upserted above) but hold the viewport; count arrivals.
  if(liveFrozen){frozenNew++;updateFreezeBadge();return;}
  queueFlowSignal(f.id);
  flowRowLiveUpdate(f,true);
}
export function handleFlowUpdate(f){
  if(!f)return;
  rememberFlowLoadEvent('update',f);
  onFlowMaybeTLS(f);
  const proxy=document.querySelector('.panel[data-panel="proxy"]');
  const active=proxy&&proxy.classList.contains('active');
  // A frozen viewport must not move: the store, the filters and the selection keep
  // following the data (they are the truth), but no row is inserted, removed or
  // repainted underneath the operator. Resuming reconciles the list once.
  const paint=active&&!liveFrozen;
  if(flowStore.byId.has(f.id)){
    const existing=flowStore.byId.get(f.id);
    const sortValueBefore=flowSortValue(existing);
    const sortValueAfter=flowSortValue(f);
    // Already visible in the loaded list. A previously-matching flow can stop
    // matching on update (e.g. its status now falls outside an active status
    // filter) — remove it from the list in that case rather than leaving a
    // stale row. Same ambiguous-case handling applies to a flow that newly
    // starts matching (see the else-branch below): insert/remove a single row
    // instead of a full reload either way.
    if(!canIncremental()){storeUpsertFlow(flowStore,f);if(paint)flowRowLiveUpdate(f,false);return;}
    if(!flowMatchesFilters(f)){
      const removedSelected=state.selId===f.id;
      removeFlow(flowStore,f.id);
      if(state.selected)state.selected.delete(f.id);
      if(removedSelected){closeInspector();return;}
      if(paint){const row=document.querySelector('#rows .trow[data-id="'+f.id+'"]');if(row)row.remove();else if(flowVirt.isActive())queueFullWindowRebuild();}
      return;
    }
    storeUpsertFlow(flowStore,f); // O(1) in-place refresh — no findIndex over the loaded list
    // Status, response length, and MIME are mutable after capture. If one of
    // them is the active sort key, patching in place would leave History in the
    // wrong order. Coalesced reloads keep this correct without doing a full
    // fetch for every burst event.
    if(sortValueBefore!==sortValueAfter){scheduleReload();return;}
    if(!paint)return;
    flowRowLiveUpdate(f,false);
    return;
  }
  if(canIncremental()&&flowMatchesFilters(f)){upsertFlow(f);refreshMethodFilter();if(paint)flowRowLiveUpdate(f,true);}
  else if(!canIncremental())scheduleReload();
  // else: doesn't match filters and was never in the list — nothing to do.
}

export function getStartedCard(){
  return `<div class="state-empty history-welcome">
    <div class="state-empty-icon"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-proxy"/></svg></div>
    <div class="state-empty-title">Your traffic starts here</div>
    <p class="state-empty-hint">Connect a client to <code>${esc(state.proxyAddr)}</code>. Requests appear here as they arrive.</p>
    <div class="history-welcome-actions"><button type="button" class="btn btn-primary" id="gsSettings">Connection settings</button><button type="button" class="btn" id="gsTLS">HTTPS setup</button></div>
  </div>`;
}
// The request/response inspector is only useful once a flow is picked. Until then
// it's ~40% of the screen showing two "select a flow" placeholders while the flow
// list — the thing you actually scan — is squeezed. So we hide the inspector (and
// its splitter + note bar) whenever nothing is selected, letting #rows (flex:1)
// take the full height. It reappears the instant a row is clicked — the same
// detail-on-demand pattern as Chrome DevTools' Network panel and Burp's history.
export function syncInspectorVisibility(){
  const has=!!state.selId;
  const insp=$('#inspect'),spl=$('#inspectSplitter'),nb=$('#noteBar');
  // Guard each write: this runs immediately before computeWindow reads layout on
  // every scroll tick, so setting display to its current value would needlessly
  // force a synchronous reflow. Only write when the value actually changes.
  const inspV=has?'flex':'none';
  if(insp&&insp.style.display!==inspV)insp.style.display=inspV;
  const splV=has?'':'none';
  if(spl&&spl.style.display!==splV)spl.style.display=splV;
  if(nb&&!has&&nb.style.display!=='none')nb.style.display='none';
}
// Drop the single-flow selection and collapse the request/response inspector.
// Returns whether it had anything open, so the Escape handler can chain cleanly.
export function closeInspector(){
  if(state.selId==null)return false;
  unmountInspectorAbility('req');
  unmountInspectorAbility('res');
  clearAbilityInspectButtons('req');
  clearAbilityInspectButtons('res');
  state.selId=null;state.detail=null;
  resetInspectVariants();
  setInspectorActionState(true);
  onAuthzSelectionChanged();
  renderRows();
  return true;
}
// flowVirt owns the Proxy history table's windowed-rendering bookkeeping
// (scroll binding + rAF coalescing); computeWindow() below runs the same
// windowing math the hand-rolled version used (start/end/topPad/bottomPad),
// just centralized in core.js so future panels can share it.
const flowVirt=createVirtualList({container:$('#rows'),itemHeight:()=>ROW_H,threshold:VIRT_MIN,buffer:VIRT_BUF,onScroll:()=>{if(!reconcileVirtualRows())renderRows();}});
// Backstop for queueFullWindowRebuild's hidden-tab fallback above: force one
// definitive re-render the moment the tab regains visibility, regardless of
// whether a rebuild was already queued — cheap (renderRows() just rebuilds
// from the current in-memory state.flows) and guarantees the visible window
// can never stay stale after a background period.
// A frozen list is the exception: its rows are pinned on purpose, and the flows
// that landed while the tab was hidden are already in state.flows — resuming
// renders them, so this catch-up must not shift the viewport in the meantime.
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&flowVirt.isActive()&&!liveFrozen)renderRows();});
// "Yest"/"Today" labels depend on the current day, so schedule one refresh at the
// next local midnight (re-armed each time) and re-check on focus/visibility
// (sleeping laptops skip timers). Only rows whose markup changed are patched.
let midnightTimer=0,whenDay=new Date().toDateString();
function refreshWhenIfDayChanged(){
  const day=new Date().toDateString();
  if(day===whenDay)return;
  whenDay=day;
  refreshVisibleRows();
}
function armMidnightRefresh(){
  clearTimeout(midnightTimer);
  midnightTimer=setTimeout(()=>{refreshWhenIfDayChanged();armMidnightRefresh();},msUntilNextMidnight()+50);
}
document.addEventListener('visibilitychange',()=>{if(!document.hidden){refreshWhenIfDayChanged();armMidnightRefresh();}});
window.addEventListener('focus',()=>{refreshWhenIfDayChanged();armMidnightRefresh();});
window.addEventListener('pagehide',()=>clearTimeout(midnightTimer));
window.addEventListener('pageshow',armMidnightRefresh);
armMidnightRefresh();
function refreshRowHeight(){
  const h=readRowHeight();
  if(h===ROW_H)return;
  ROW_H=h;
  if(flowVirt.isActive())renderRows();
}
window.addEventListener('resize',refreshRowHeight);
try{window.matchMedia('(pointer:coarse)').addEventListener('change',refreshRowHeight);}catch(e){}
function captureFlowListFocus(box){
  const active=document.activeElement,row=active?.closest?.('#rows .trow[data-id]');
  if(!row||!box.contains(row))return null;
  return {id:row.dataset.id};
}
function restoreFlowListFocus(box,focus){
  if(!focus)return;
  const row=box.querySelector(`.trow[data-id="${CSS.escape(focus.id)}"]`);
  if(!row){if(box.contains(document.activeElement)||document.activeElement===document.body)box.focus({preventScroll:true});return;}
  row.focus({preventScroll:true});
}
// refreshVisibleRows re-syncs the mounted History rows with current state (for
// example after a tag color change): keyed patch when the window allows it, a
// full rebuild otherwise.
export function refreshVisibleRows(){if(!reconcileVirtualRows())renderRows();}
// reconcileVirtualRows is the keyed-reconciliation counterpart to renderRows for
// the virtualized window. Instead of re-serializing and re-wiring the entire
// visible slice on every live insert/removal, it diffs the mounted row ids
// against the ids the next window should hold and touches only the difference:
// surviving rows keep their identity, so their listeners, any focus inside them,
// and the container's scroll position all survive untouched. A row whose
// rendering drifted is replaced individually (the stamp from buildFlowRowEl
// makes that comparison exact), so the resulting DOM is identical to what
// renderRows() would have produced for the same state.
// Returns false when the current DOM is not a window it may patch (empty state,
// non-virtualized list, reordered survivors) so the caller can fall back.
function reconcileVirtualRows(){
  const box=$('#rows');
  const flows=state.flows;
  if(!box||!flows.length)return false;
  const top=box.firstElementChild,bottom=box.lastElementChild;
  if(!top||!bottom||top===bottom)return false;
  if(top.dataset.vpad!=='top'||bottom.dataset.vpad!=='bottom')return false;
  // Inspector visibility changes #rows' height, so settle it before sizing the window.
  syncInspectorVisibility();
  applyFlowGrid();
  const win=flowVirt.computeWindow(flows.length);
  if(!win)return false;
  const slice=flows.slice(win.start,win.end);
  const mounted=Array.from(box.querySelectorAll('.trow'));
  const plan=diffVisibleRows(mounted.map(r=>Number(r.dataset.id)),slice.map(f=>f.id));
  if(!plan.reusable)return false;
  const byId=new Map(mounted.map(r=>[Number(r.dataset.id),r]));
  // A focused row scrolled out of the window: park focus on the list itself (not
  // <body>) so the arrow keys keep working, and do it before removing rows. The
  // focus change lays the list out; with rows gone and the old pads the content is
  // short, and Chromium clamped scrollTop (End landed ~48 rows above the oldest).
  if(plan.remove.some(id=>byId.get(id)?.contains(document.activeElement)))box.focus({preventScroll:true});
  for(const id of plan.remove){
    byId.get(id)?.remove();
    byId.delete(id);
  }
  const nextById=new Map(slice.map(f=>[f.id,f]));
  for(const ins of plan.insert){
    const el=buildFlowRowEl(nextById.get(ins.id));
    const anchor=ins.before==null?bottom:byId.get(ins.before);
    (anchor||bottom).before(el);
    byId.set(ins.id,el);
  }
  // Resize the pads before anything below can force layout (a focus() does):
  // with rows removed and the old pads, the content is briefly shorter than the
  // scroll position, and layout would clamp scrollTop and jump the list.
  top.style.height=win.topPad+'px';
  bottom.style.height=win.bottomPad+'px';
  for(const f of slice){
    const row=byId.get(f.id);
    if(!row||row._flowHTML===flowRowHTML(f))continue;
    const hadFocus=row===document.activeElement||row.contains(document.activeElement);
    const focus=hadFocus?captureFlowListFocus(box):null;
    const nr=buildFlowRowEl(f);
    row.replaceWith(nr);
    byId.set(f.id,nr);
    if(focus)restoreFlowListFocus(box,focus);
    else if(hadFocus)nr.focus({preventScroll:true});
  }
  syncRowA11y(box,win.start);
  consumeFlowSignals();
  return true;
}
let checklistHandle=null;
// renderEmptyHistory paints the guided empty state: a first-run card (proxy
// address, device setup, FirstRunChecklist) or a filtered-empty card that names
// how many filters hide everything, with one Clear filters action.
function renderEmptyHistory(box){
  if(checklistHandle){checklistHandle.destroy();checklistHandle=null;}
  const model=emptyStateModel(state,{proxyAddr:state.proxyAddr});
  if(model.kind==='empty-filtered'){
    // A search still paging through older History has not found nothing yet.
    const searching=flowSearchCursor>0&&flowHasMore;
    renderState(box,'empty-filtered',{title:searching?'No matches in recent flows yet':model.title,hint:searching?'The search continues through older History.':model.hint,filterCount:model.count,onClear:()=>{syncScopeToggle(false);clearAllFilters();}});
    return;
  }
  renderState(box,'empty-first',{title:model.title,hint:model.hint,icon:'proxy'});
  const wrap=box.querySelector('.state-panel');
  const actions=document.createElement('div');
  actions.className='history-welcome-actions';
  const settings=document.createElement('button');
  settings.type='button';settings.className='btn btn-primary';settings.id='gsSettings';settings.textContent='Connection settings';
  settings.onclick=()=>{document.querySelector('.tab[data-tab="settings"]')?.click();document.querySelector('#setNav button[data-sec="proxy"]')?.click();};
  const tls=document.createElement('button');
  tls.type='button';tls.className='btn';tls.id='gsTLS';tls.textContent='HTTPS setup';
  tls.onclick=()=>{document.querySelector('.tab[data-tab="settings"]')?.click();document.querySelector('#setNav button[data-sec="tls"]')?.click();};
  actions.append(settings,tls);
  const mount=document.createElement('div');
  mount.id='proxyChecklistMount';
  (wrap||box).append(actions,mount);
  // The checklist module is optional: a missing or failed module must not blank History.
  const mountChecklist=getHook('mountChecklist');
  if(mountChecklist){try{checklistHandle=mountChecklist(mount);}catch(e){checklistHandle=null;}}
}
export function renderRows(){
  syncInspectorVisibility();
  const box=$('#rows');
  const focus=captureFlowListFocus(box);
  applyFlowGrid();
  const flows=state.flows;
  if(!flows.length){
    setRowsListbox(box,false);
    renderEmptyHistory(box);
    return;}
  if(checklistHandle){checklistHandle.destroy();checklistHandle=null;}
  setRowsListbox(box,true);
  const win=flowVirt.computeWindow(flows.length);
  if(win){
    // The pads carry data-vpad so reconcileVirtualRows can recognize a window it
    // is allowed to patch (and resize) instead of re-serializing it.
    const html=flows.slice(win.start,win.end).map(f=>flowRowHTML(f));
    box.innerHTML=`<div data-vpad="top" style="height:${win.topPad}px" aria-hidden="true"></div>`+html.join('')+`<div data-vpad="bottom" style="height:${win.bottomPad}px" aria-hidden="true"></div>`;
    stampFlowRows(box,html);
    consumeFlowSignals();
    restoreFlowListFocus(box,focus);
    syncRowA11y(box,win.start);
    return;
  }
  const html=flows.map(f=>flowRowHTML(f));
  box.innerHTML=html.join('');
  stampFlowRows(box,html);
  consumeFlowSignals();
  restoreFlowListFocus(box,focus);
  syncRowA11y(box,0);
}
// stampFlowRows wires every freshly-serialized row and records the markup it came
// from, so the next keyed reconcile can skip rows whose rendering hasn't changed.
function stampFlowRows(box,html){
  const rows=box.querySelectorAll('.trow');
  rows.forEach((r,i)=>{r._flowHTML=html[i];wireFlowRow(r);});
}
export function flowRowClick(id,e){
  // A click on a tag chip filters History by that tag instead of inspecting the row.
  const chip=e&&e.target&&e.target.closest&&e.target.closest('.flowtag');
  if(chip){filterByTag(chip.dataset.tagchip);return;}
  const ids=state.flows.map(f=>f.id);
  if(!ids.includes(id))return;
  stepSelection(ids,id,{mod:e.ctrlKey||e.metaKey,shift:e.shiftKey});
  selectFlow(id);updateSelBar();
}
// stepSelection applies one click or keyboard step through the id-keyed model:
// ranges resolve against the current (filtered) id list, never the rendered
// window, and the anchor is an id so it survives reloads and virtualization.
function stepSelection(ids,id,mods){
  const r=applyRowClick(state.selected,ids,{id,anchorId:state.selAnchorId,currentId:state.selId,...mods});
  state.selAnchorId=r.anchorId;
  state.lastSelIdx=ids.indexOf(id);
}
export function walkFlowNav(down,e){
  const list=state.flows;
  if(!list.length)return null;
  const i=list.findIndex(f=>f.id===state.selId);
  const ni=i<0?0:(down?Math.min(i+1,list.length-1):Math.max(i-1,0));
  if(ni===i)return null;
  const id=list[ni].id;
  if(state.selAnchorId==null&&i>=0)state.selAnchorId=list[i].id;
  // Gmail-style: a plain j/k moves the cursor and keeps the rows marked with x.
  const keepMarks=(e.key==='j'||e.key==='k')&&!e.ctrlKey&&!e.metaKey&&!e.shiftKey&&state.selected.size>0;
  if(keepMarks){state.selAnchorId=id;state.lastSelIdx=ni;}
  else stepSelection(list.map(f=>f.id),id,{mod:e.ctrlKey||e.metaKey,shift:e.shiftKey});
  selectFlow(id);updateSelBar();return id;
}
// revealFlowRow scrolls the History list so the row of flow `id` is on screen,
// mounting it synchronously when the list is virtualized (a key that repeats
// faster than a frame must land on the new row, not on a stale window), and
// optionally moves keyboard focus onto it.
export function revealFlowRow(id,{focus=false,index=-1}={}){
  const box=$('#rows');if(!box)return null;
  if(flowVirt.isActive()){
    const i=state.flows[index]?.id===id?index:state.flows.findIndex(f=>f.id===id);
    if(i<0)return null;
    const top=i*ROW_H,bottom=top+ROW_H;
    if(top<box.scrollTop)box.scrollTop=top;
    else if(bottom>box.scrollTop+box.clientHeight)box.scrollTop=bottom-box.clientHeight;
    if(!reconcileVirtualRows())renderRows();
  }
  const row=box.querySelector(`.trow[data-id="${id}"]`);
  if(!row)return null;
  if(!flowVirt.isActive())row.scrollIntoView({block:'nearest'});
  if(focus){row.focus({preventScroll:true});moveTabStop(box.querySelectorAll('.trow'),row);}
  return row;
}
// focusInFlowList reports whether keyboard focus is on the History list (or
// nowhere), the only case in which a j/k walk should carry focus along.
export function focusInFlowList(){
  const a=document.activeElement,box=$('#rows');
  return !a||a===document.body||!!(box&&box.contains(a));
}
// The listbox key model: with focus on a row (or the list), Up/Down, Home/End and
// PageUp/PageDown move the selection and focus together; Shift extends the range.
{
  const box=$('#rows');
  if(box){
    box.tabIndex=-1;
    box.addEventListener('keydown',e=>{
      if(e.defaultPrevented||e.altKey||e.ctrlKey||e.metaKey)return;
      if(e.target!==box&&!(e.target.classList&&e.target.classList.contains('trow')))return;
      const list=state.flows;
      const from=e.target===box?state.selId:Number(e.target.dataset.id);
      const page=Math.max(1,Math.floor(box.clientHeight/ROW_H)-1);
      const to=listKeyTarget(e.key,list.findIndex(f=>f.id===from),list.length,page);
      if(to==null)return;
      e.preventDefault();e.stopPropagation();
      flowEndSweep++; // any move cancels an End sweep still paging
      const id=list[to].id;
      if(state.selAnchorId==null&&from!=null)state.selAnchorId=from;
      // Only a Shift range needs the id list; a plain move skips the O(n) copy.
      stepSelection(e.shiftKey?list.map(f=>f.id):[],id,{mod:false,shift:e.shiftKey});
      selectFlow(id);updateSelBar();
      revealFlowRow(id,{focus:true,index:to});
      // End means the oldest flow, not the last loaded one: page to the true end,
      // then land there (unless another key moved on meanwhile).
      if(e.key==='End'&&flowHasMore){
        const shift=e.shiftKey,sweep=flowEndSweep;
        loadToOldest().then(()=>{
          if(sweep!==flowEndSweep||state.selId!==id)return;
          const all=state.flows,last=all.length-1;
          if(last<0||all[last].id===id)return;
          stepSelection(shift?all.map(f=>f.id):[],all[last].id,{mod:false,shift});
          selectFlow(all[last].id);updateSelBar();
          revealFlowRow(all[last].id,{focus:true,index:last});
        });
      }else if(to>=list.length-1)loadMoreFlows();
    });
  }
}
// Ctrl+Shift+A: select every flow matching the current filters (the loaded,
// filtered id list), not just the rendered window; again to clear.
export function toggleSelectAllShown(){
  toggleAllIds(state.selected,state.flows.map(f=>f.id));
  updateSelBar();renderRows();
}
export function toggleSelectCurrentFlow(){
  if(state.selId==null)return;
  const id=state.selId;
  if(state.selected.has(id)){
    state.selected.delete(id);
  }else{
    state.selected.add(id);
  }
  // Going between "no multi-selection" and "some" changes aria-selected on other
  // mounted rows too; the keyed refresh patches exactly the rows that changed.
  refreshVisibleRows();
  updateSelBar();
}
// buildFlowParams encodes the active filters into a query (without limit/cursor),
// shared by the initial load and the scroll-triggered page loads.
function buildFlowParams(){
  const q=new URLSearchParams();
  const f=state.filters;
  if(f.scheme)q.set('scheme',f.scheme);
  if(hasEffectiveSearch(f)){
    q.set('search',f.search);
    if(f.searchScope==='script')q.set('savedSearch',f.search);
    else if(f.searchScope&&f.searchScope!=='anywhere')q.set('searchScope',f.searchScope);
  }
  if(state.notesOnly)q.set('hasNote','1');
  if(f.method)q.set('method',f.method);
  if(f.status)q.set('status',f.status);
  if(f.host)q.set('host',f.host);
  if(f.tag)q.set('tag',f.tag);
  if(f.color)q.set('color',f.color);
  (f.exclude||[]).forEach(e=>{const k={method:'notMethod',host:'notHost',path:'notPath',status:'notStatus'}[e.field];if(k)q.append(k,e.value);});
  if(state.inScopeOnly)q.set('inScope','1');

  if(state.hideTlsFailed&&f.tag!=='tls-failed')q.set('hideTlsFailed','1');
  if(state.hideBrowserNoise)q.set('hideBrowserNoise','1');
  q.set('manual',state.showManual?'1':'0');
  q.set('ai',state.showAI?'1':'0');
  if(!state.showCollection)q.set('collection','0');
  q.set('sort',state.sort.key);
  q.set('dir',sortDirParam());
  return q;
}
// applyPageMore reads whether older flows remain. A capped body search ends a
// page at the last flow it read (searchCursor) even when the page is short, and
// paging then continues from that id instead of from the last listed row.
function applyPageMore(d,count,pageSize=FLOW_FETCH){
  flowSearchCursor=d&&d.searchMore?Number(d.searchCursor)||0:0;
  flowSearchCursorVal=flowSearchCursor>0&&d&&d.searchCursorVal!=null?String(d.searchCursorVal):null;
  flowHasMore=count>pageSize||flowSearchCursor>0;
}
// continueShortSearch keeps a search paging (one bounded scan per request) while
// the list is too short to scroll, so a match in older History still turns up.
function continueShortSearch(){
  if(!flowSearchCursor||!flowHasMore)return;
  const box=$('#rows');
  if(box&&box.scrollHeight-box.clientHeight>400)return;
  setTimeout(()=>loadMoreFlows(),0);
}

function inspectorFilterSignature(){
  const f=state.filters;
  return JSON.stringify({
    scheme:f.scheme||'',search:f.search||'',searchScope:f.searchScope||'anywhere',
    method:f.method||'',status:f.status||'',host:f.host||'',tag:f.tag||'',
    exclude:f.exclude||[],notesOnly:!!state.notesOnly,inScopeOnly:!!state.inScopeOnly,
    hideTlsFailed:!!state.hideTlsFailed&&f.tag!=='tls-failed',hideBrowserNoise:!!state.hideBrowserNoise,
    showManual:!!state.showManual,showAI:!!state.showAI,showCollection:!!state.showCollection,
    sort:(state.sort&&state.sort.key)||'',dir:sortDirParam(),
  });
}

// pruneFlowSelection drops selected ids the active filters no longer match, so the
// bulk bar can never offer Delete/Tag/Repeater over flows the operator cannot see.
// It runs on every filter/search reload: once as the reload starts (the bar and its
// count are then right before the response lands) and once when the replacement
// page is committed, judged against the outgoing page cache as well — a selected
// flow that was paged in and now fails the filters must not stay action-able, while
// one that merely paged out (no object left to judge) keeps its place.
// `outgoingFlows` is that cache; it is spread first so the freshly loaded page wins.
function pruneFlowSelection(outgoingFlows){
  const previous=state.selected;
  if(!previous.size)return 0;
  const flows=outgoingFlows?[...outgoingFlows,...state.flows]:state.flows;
  const keep=pruneSelection(previous,flows,flowMatchesFilters);
  if(keep.size===previous.size)return 0;
  state.selected=keep;
  // The anchor only breaks when the row it pointed at is the one that went away: a
  // plain click sets an anchor that is not part of the multi-selection, and that
  // one keeps working.
  if(state.selAnchorId!=null&&previous.has(state.selAnchorId)&&!keep.has(state.selAnchorId))state.selAnchorId=null;
  if(!keep.size)state.lastSelIdx=-1;
  updateSelBar();
  return previous.size-keep.size;
}

export async function loadFlows(){
  // A filter or search change lands here: drop what the new predicate hides before
  // the request, then again against the page that replaces the cache (below).
  pruneFlowSelection();
  const filterSignature=inspectorFilterSignature();
  const signatureChanged=filterSignature!==flowFilterSignature;
  if(signatureChanged){flowFilterSignature=filterSignature;flowFilterEpoch++;}
  const filterEpoch=flowFilterEpoch;
  const previousSelected=state.selId;
  const previousFlow=previousSelected==null?null:(flowStore.byId.get(previousSelected)||state.detail);
  const epoch=++flowLoadEpoch;
  flowPageEpoch++;
  loadingMore=false;flowPageInflight=null;
  flowLoadEvents=new Map();
  flowLoadOverflow=false;
  flowRefreshing=true;
  flowPageError=null;
  flowLoadError=null;
  flowHasMore=false;
  flowSearchCursor=0;
  flowSearchCursorVal=null;
  updateTruncBanner();
  const q=buildFlowParams();
  q.set('limit',String(FLOW_FETCH+1)); // +1 row tells us whether more exist
  try{
    const d=await api('/api/flows?'+q.toString());
    if(epoch!==flowLoadEpoch)return;
    const replay=Array.from(flowLoadEvents.values());
    const replayOverflow=flowLoadOverflow;
    flowLoadEvents=new Map();
    flowLoadOverflow=false;
    // Rows remain clickable while a server-side filter request is pending.
    // Snapshot the selection at commit time, not only at request start, so a
    // user who selected a different old row during the request is reconciled
    // against the winning result too.
    const committedSelected=state.selId;
    const committedFlow=committedSelected==null?null:(flowStore.byId.get(committedSelected)||state.detail);
    let flows=d.flows||[];
    applyPageMore(d,flows.length);
    if(flows.length>FLOW_FETCH)flows=flows.slice(0,FLOW_FETCH);
    const outgoingFlows=new Map(flowStore.byId).values(); // the page cache this load replaces
    loadFlowStore(flowStore,flows);
    state.flows=flowStore.order;
    seenMethods.clear(); flows.forEach(f=>{ if(f.method) seenMethods.add(f.method); }); methodsDirty=true;
    let replayExact=!replayOverflow;
    for(const event of replay)if(!reconcileFlowLoadEvent(event))replayExact=false;
    pruneFlowSelection(outgoingFlows);
    // Reconcile against the replacement cache only after the latest response
    // wins. This preserves an older paged selection when its known flow still
    // matches, while restarting an invalidated pending detail request for a
    // flow that remains visible in the new cache.
    if(filterEpoch===flowFilterEpoch){
      const filterChanged=filterEpoch!==flowFilterReconciledEpoch;
      flowFilterReconciledEpoch=filterEpoch;
      if(state.selId===previousSelected)reconcileInspectorSelectionAfterReload(previousFlow,filterChanged);
      else if(state.selId===committedSelected)reconcileInspectorSelectionAfterReload(committedFlow,filterChanged);
    }
    state.flowSearchNote=d.searchNote||'';
    const box=$('#rows');if(signatureChanged&&box)box.scrollTop=0;
    renderRows();
    updateTruncBanner();
    refreshMethodFilter();
    loadTrafficDiagnosis();
    if(!replayExact)scheduleReload();
    continueShortSearch();
  }catch(e){
    if(epoch===flowLoadEpoch){flowHasMore=false;flowLoadError=e;}
    if(epoch===flowLoadEpoch&&filterEpoch!==flowFilterReconciledEpoch&&state.selId!=null&&!state.detail){
      selectFlowEpoch++;
      showInspectorFilterLoadError(state.selId,e);
    }
  }
  finally{if(epoch===flowLoadEpoch){flowRefreshing=false;updateTruncBanner();}}
}

// loadMoreFlows appends the next page (keyset cursor = last visible row) when the
// user scrolls near the bottom. Scroll position is preserved across the re-render.
export async function loadMoreFlows({pageSize=FLOW_FETCH}={}){
  if(loadingMore)return flowPageInflight;
  if(flowRefreshing||!flowHasMore||(!state.flows.length&&!flowSearchCursor))return;
  const loadEpoch=flowLoadEpoch,pageEpoch=++flowPageEpoch;
  loadingMore=true;
  flowPageError=null;
  updateTruncBanner();
  return (flowPageInflight=fetchFlowPage(loadEpoch,pageEpoch,pageSize));
}
async function fetchFlowPage(loadEpoch,pageEpoch,pageSize){
  try{
    const q=buildFlowParams();
    if(flowSearchCursor)q.set('curId',String(flowSearchCursor)); // only sent for the id order
    else{
      const last=state.flows[state.flows.length-1];
      if(!last){flowHasMore=false;return;}
      appendFlowCursor(q,last);
    }
    if(flowSearchCursor&&flowSearchCursorVal!==null)q.set('curVal',flowSearchCursorVal);
    q.set('limit',String(pageSize+1));
    const d=await api('/api/flows?'+q.toString());
    if(loadEpoch!==flowLoadEpoch||pageEpoch!==flowPageEpoch)return;
    let flows=d.flows||[];
    applyPageMore(d,flows.length,pageSize);
    // Still empty: repaint the empty state, whose text depends on whether the
    // search goes on.
    if(!flows.length&&!state.flows.length)renderRows();
    if(flows.length>pageSize)flows=flows.slice(0,pageSize);
    if(flows.length){
      // appendFlows drops any ids already present (a flow could arrive live between pages).
      const box=$('#rows');const keep=box?box.scrollTop:0;
      const add=appendFlows(flowStore,flows);
      if(add.length){
        renderRows();
        if(box)box.scrollTop=keep;
      }
    }
  }catch(e){
    if(loadEpoch===flowLoadEpoch&&pageEpoch===flowPageEpoch)flowPageError=e;
  }
  finally{if(pageEpoch===flowPageEpoch){loadingMore=false;flowPageInflight=null;updateTruncBanner();if(!flowPageError)continueShortSearch();}}
}
// loadToOldest pages History to its true end for End: big pages, one at a time
// (each awaits the network, so the UI keeps painting), stopping on an error, a
// reload, another key (flowEndSweep) or END_SWEEP_MAX loaded rows.
async function loadToOldest(){
  const sweep=flowEndSweep,epoch=flowLoadEpoch;
  flowSweeping=true;updateTruncBanner();
  try{
    while(flowHasMore&&!flowPageError&&sweep===flowEndSweep&&epoch===flowLoadEpoch&&state.flows.length<END_SWEEP_MAX){
      const before=state.flows.length,cursor=flowSearchCursor;
      await loadMoreFlows({pageSize:END_PAGE});
      if(state.flows.length===before&&flowSearchCursor===cursor)break;
    }
  }finally{flowSweeping=false;updateTruncBanner();}
}
function refreshMethodFilter(){
  if(state.filters.method)return; // don't shrink the list while filtering by method
  // Only rebuild when a genuinely new method has appeared — scanning all flows and
  // rebuilding the <select> on every flow event janks under heavy traffic.
  if(!methodsDirty)return;
  methodsDirty=false;
  const sel=$('#fMethod');if(!sel)return;const cur=sel.value;
  const present=methodChoices([...seenMethods],cur);
  sel.innerHTML='<option value="">All methods</option>'+present.map(m=>`<option ${m===cur?'selected':''}>${esc(m)}</option>`).join('');
}
const seenMethods=new Set();
let methodsDirty=true; // build the method filter once initially
// flowStore.byId: id -> flow object (the same reference held in state.flows, aka
// flowStore.order). Lets live flow events (new/update, which fire per captured
// request) do O(1) lookup+refresh instead of O(N) findIndex over the whole
// loaded list — essential once you've scrolled deep.
const flowStore=createFlowStore(state.flows);
let reloadTimer=null,reloadFirstAt=0,reloadPendingWhileFrozen=false;
const RELOAD_DEBOUNCE_MS=150,RELOAD_MAX_WAIT_MS=1000;
const renderSideEpoch={req:0,res:0};
let wsRenderEpoch=0,wsReplayEpoch=0;
let selectFlowEpoch=0;
// A full History reload can replace the page cache while an Inspector detail
// request is in flight. Keep that request owned by the filter generation that
// started it, so a response for a flow excluded by the newer filter cannot
// repaint the Inspector after the selection has gone stale.
let flowFilterEpoch=0;
let flowFilterSignature='';
let flowFilterReconciledEpoch=0;
const noteSaveTails=new Map();
const noteEditorGenerations=new Map();
function noteEditorGeneration(flowId){return noteEditorGenerations.get(flowId)||0;}
const noteDrafts=new Map();
function renderFlowNoteStatus(flowId,saved=false){
  if(state.selId!==flowId)return;
  const draft=noteDrafts.get(flowId),status=$('#noteSaved'),retry=$('#noteRetry');
  if(status){
    status.textContent=draft?.error?'Save failed: '+draft.error:draft?.saving?'Saving…':draft?'Unsaved':saved?'Saved':'';
    status.dataset.state=draft?.error?'error':draft?'pending':'saved';
  }
  if(retry)retry.hidden=!draft?.error;
}
function restoreFlowNoteDraft(flowId,fallback){
  $('#noteInput').value=noteDrafts.get(flowId)?.value??fallback;
  renderFlowNoteStatus(flowId);
}
// scheduleReload debounces bursts of reload triggers but never starves: once the
// first pending trigger is RELOAD_MAX_WAIT_MS old the reload fires regardless.
// While the live view is frozen it arms nothing — a reload re-sorts and re-renders
// the list the operator pinned, which is exactly what Pause promises not to do
// (#104) — so the trigger is only remembered and honoured once on resume.
export function scheduleReload(){
  if(liveFrozen){reloadPendingWhileFrozen=true;return;}
  reloadPendingWhileFrozen=false;
  armReload();
}
// armReload is the debounced reload itself; it is split out of scheduleReload so
// the freeze gate above is the one place that can start a reload timer.
function armReload(){
  const now=Date.now();
  if(!reloadFirstAt)reloadFirstAt=now;
  clearTimeout(reloadTimer);
  const wait=Math.max(0,Math.min(RELOAD_DEBOUNCE_MS,RELOAD_MAX_WAIT_MS-(now-reloadFirstAt)));
  reloadTimer=setTimeout(()=>{reloadFirstAt=0;loadFlows();},wait);
}
// suspendReload drops a reload that is already debouncing when the operator pauses:
// the flow that triggered it still lands in the store, and resuming reloads once.
function suspendReload(){
  if(reloadTimer==null)return;
  clearTimeout(reloadTimer);
  reloadTimer=null;
  reloadFirstAt=0;
  reloadPendingWhileFrozen=true;
}
// takeDeferredReload reports (and clears) a reload trigger a freeze held back — the
// one-shot bridge between the pause and the resume.
function takeDeferredReload(){
  const pending=reloadPendingWhileFrozen;
  reloadPendingWhileFrozen=false;
  return pending;
}
function reconcileInspectorSelectionAfterReload(previousFlow,filterChanged){
  if(state.selId==null)return;
  if(!state.detail&&flowStore.byId.has(state.selId)){selectFlow(state.selId);return;}
  if(!state.detail&&!flowStore.byId.has(state.selId)&&canIncremental()&&!previousFlow){selectFlow(state.selId);return;}
  if(!state.detail&&previousFlow&&canIncremental()&&flowMatchesFilters(previousFlow)){
    // If a filter refresh invalidated the first detail request, resume it
    // under the new generation even when the selected older page was evicted
    // from the replacement's first page. The retained snapshot is enough for
    // these client-decidable filters.
    selectFlow(state.selId);
    return;
  }
  // Server-only filters (text search and in-scope matching) cannot be
  // reconstructed from a retained client snapshot. If the replacement page
  // does not contain the selected flow, do not repaint retained detail as if
  // it matched; provide an explicit state instead.
  if(!canIncremental()&&!flowStore.byId.has(state.selId)){
    // Invalidate an in-flight detail response for an old row that the
    // server-only result excluded. The unavailable state must remain the
    // authoritative Inspector until the operator changes or clears filters.
    selectFlowEpoch++;
    state.detail=null;
    showInspectorSelectionUnavailable(state.selId);
    return;
  }
  if(flowStore.byId.has(state.selId)){
    if(filterChanged&&state.detail)selectFlow(state.selId);
    return;
  }
  // A page-cache replacement can legitimately evict an older selected flow;
  // preserve that selection while its known snapshot still matches filters.
  // For client-decidable filters, an explicit mismatch is authoritative and
  // should close the Inspector instead of leaving a stale loading pane.
  if(previousFlow&&canIncremental()&&!flowMatchesFilters(previousFlow))closeInspector();
  else if(previousFlow&&canIncremental()&&filterChanged&&state.detail)selectFlow(state.selId);
  else if(!state.detail)showInspectorSelectionUnavailable(state.selId);
}
function setInspectorActionState(disabled){
  mountFlowCopyPng($('#inspectCopyPng'),disabled?null:state.selId);
  ['#inspectSendRepeater','#inspectSendIntruder','#inspectMoreActions','#inspectCopyPngMore'].forEach(sel=>{
    const button=$(sel);if(!button)return;
    button.disabled=disabled;
    button.setAttribute('aria-disabled',disabled?'true':'false');
  });
}
function showInspectorLoading(id){
  unmountInspectorAbility('req');
  unmountInspectorAbility('res');
  setInspectorActionState(true);
  const req=$('#reqView'),res=$('#resView'),status=$('#resStatus'),noteBar=$('#noteBar'),reqDecode=$('#reqDecode'),resDecode=$('#resDecode');
  if(reqDecode)reqDecode.hidden=true;
  if(resDecode)resDecode.hidden=true;
  // A shown note bar keeps its room while the next flow loads: collapsing it grew
  // the list for a moment, so a row just revealed at the bottom (End, ArrowDown)
  // fell out of view when the bar came back.
  if(noteBar&&noteBar.style.display==='flex')noteBar.style.visibility='hidden';
  else if(noteBar)noteBar.style.display='none';
  if(req)req.innerHTML='<span class="inspector-state" role="status" aria-live="polite">Loading flow #'+esc(id)+'…</span>';
  if(res)res.innerHTML='<span class="inspector-state" role="status" aria-live="polite">Loading request and response…</span>';
  if(status){status.textContent='loading…';status.style.color='var(--fg3)';}
}
function showInspectorLoadError(id,error){
  setInspectorActionState(true);
  hideInspectorSeg('req');
  hideInspectorSeg('res');
  const message=error&&error.message?error.message:String(error||'unknown error');
  const retry='<button type="button" class="btn xs" data-inspector-retry>Retry</button>';
  const content='<span class="state-error-msg">Flow #'+esc(id)+' could not be loaded: '+esc(message)+'</span> '+retry;
  const req=$('#reqView'),res=$('#resView'),status=$('#resStatus'),noteBar=$('#noteBar');
  if(noteBar)noteBar.style.display='none';
  if(req)req.innerHTML='<div class="state-error" role="alert">'+content+'</div>';
  if(res)res.innerHTML='<div class="state-error" role="alert">Select Retry to request this flow again.</div>';
  if(status){status.textContent='load failed';status.style.color='var(--red)';}
  $$('#reqView [data-inspector-retry]').forEach(button=>button.onclick=()=>selectFlow(id));
}
function showInspectorFilterLoadError(id,error){
  setInspectorActionState(true);
  hideInspectorSeg('req');
  hideInspectorSeg('res');
  const message=error&&error.message?error.message:String(error||'unknown error');
  const retry='<button type="button" class="btn xs" data-inspector-filter-retry>Retry History refresh</button>';
  const req=$('#reqView'),res=$('#resView'),status=$('#resStatus'),noteBar=$('#noteBar');
  if(noteBar)noteBar.style.display='none';
  const content='History filters could not be refreshed: '+esc(message)+' — Inspector paused for flow #'+esc(id)+'. '+retry;
  if(req)req.innerHTML='<div class="state-error" role="alert">'+content+'</div>';
  if(res)res.innerHTML='<div class="state-error" role="alert">Retry the History refresh to confirm whether this flow matches the current filters.</div>';
  if(status){status.textContent='History refresh failed';status.style.color='var(--red)';}
  $$('#reqView [data-inspector-filter-retry]').forEach(button=>button.onclick=()=>loadFlows());
}
function showInspectorSelectionUnavailable(id){
  setInspectorActionState(true);
  hideInspectorSeg('req');
  hideInspectorSeg('res');
  const req=$('#reqView'),res=$('#resView'),status=$('#resStatus'),noteBar=$('#noteBar');
  if(noteBar)noteBar.style.display='none';
  if(req)req.innerHTML='<div class="state-empty" role="status"><div class="state-empty-title">Flow #'+esc(id)+' is not available under the current search or scope filters.</div><p class="state-empty-hint">Clear or adjust the History filters to inspect this flow.</p></div>';
  if(res)res.innerHTML='<div class="state-empty" role="status"><p class="state-empty-hint">No response can be shown until the selected flow matches the current filters.</p></div>';
  if(status){status.textContent='not in current filters';status.style.color='var(--fg3)';}
}
// syncSelectedRow moves the inspected-row highlight by touching only the old and
// new rows. It returns false when a multi-select is (or was) drawn, because the
// msel/aria-pressed state of arbitrary rows may then be stale and needs renderRows.
function syncSelectedRow(prevId){
  const box=$('#rows');
  if(!box||state.selected.size||box.querySelector('.trow.msel'))return false;
  const rows=new Map();
  for(const id of new Set([prevId,state.selId])){
    if(id==null)continue;
    const row=box.querySelector('.trow[data-id="'+id+'"]');
    if(!row)continue;
    if(!flowStore.byId.get(id))return false;
    rows.set(id,row);
  }
  rows.forEach((row,id)=>{
    const sel=id===state.selId;
    row.classList.toggle('sel',sel);
    row.setAttribute('aria-current',sel?'true':'false');
    row.setAttribute('aria-selected',sel?'true':'false');
    row._flowHTML=flowRowHTML(flowStore.byId.get(id));
  });
  // The Tab stop follows the selection unless focus is inside the list (the
  // keyboard path moves focus to the new row itself).
  const next=rows.get(state.selId);
  if(next&&!box.contains(document.activeElement))moveTabStop(box.querySelectorAll('.trow'),next);
  return true;
}
export async function selectFlow(id){
  const selectEpoch=++selectFlowEpoch;
  const filterEpoch=flowFilterEpoch;
  const current=()=>selectFlowEpoch===selectEpoch&&state.selId===id&&flowFilterEpoch===filterEpoch;
  const switching=state.selId!==id;
  const needsLoadingState=switching||!state.detail;
  if(switching){
    state.detail=null;
    resetInspectVariants();
    const note=$('#noteInput');if(note)note.value='';
  }
  const prevSelId=state.selId;
  state.selId=id;
  if(switching)onAuthzSelectionChanged();
  if(!syncSelectedRow(prevSelId))renderRows();
  else syncInspectorVisibility();
  // Opening the inspector shrinks the list; a row picked in its lower half
  // would end up under the pane, so bring the selected row back on screen
  // (again once the note bar below the list appears).
  const opening=prevSelId==null;
  if(opening)revealFlowRow(id);
  if(needsLoadingState)showInspectorLoading(id);
  try{
    const pendingNoteSave=noteSaveTails.get(id);
    if(pendingNoteSave){await pendingNoteSave;if(!current())return;}
    const noteGeneration=noteEditorGeneration(id);
    const preserveNoteDraft=state.selId===id&&state.detail&&$('#noteInput').value!==(state.detail.note||'');
    const d=await api('/api/flows/'+id);
    if(!current())return;
    if(canIncremental()&&!flowMatchesFilters(d)){closeInspector();return;}
    state.detail=d;
    if(!preserveNoteDraft&&noteEditorGeneration(id)===noteGeneration)restoreFlowNoteDraft(id,d.note||'');
    setInspectorActionState(false);
    $('#noteBar').style.display='flex';$('#noteBar').style.visibility='';
    if(opening)revealFlowRow(id);
    await renderSide('req');
    if(!current())return;
    if(d.flags&FLAG_WS){
      $('#resStatus').textContent='WebSocket frames';$('#resStatus').style.color='var(--accent)';
      syncWsResButtons(id,d,selectEpoch,filterEpoch);
      await renderWSFrames(id);
      if(!current())return;
    }else if(d.flags&FLAG_TLS){
      hideInspectorSeg('res');
      $('#resView').innerHTML=`<div class="tls-blocked"><strong class="u-danger">TLS MITM failed</strong> — the app reached the proxy (CONNECT) but rejected the certificate before sending any HTTP request.<br><br>Likely <strong>SSL pinning</strong> or an untrusted CA (Android 7+ ignores user CAs).<br><br><span class="u-fg3">${esc(d.error||'')}</span><br><br>Try Frida/objection, a patched APK, or <code>android_setup</code> with <code>caMode:system</code> on an emulator.</div>`;
      $('#resStatus').textContent='TLS blocked';$('#resStatus').style.color='var(--red)';
    }else if(clientAborted(d)){
      // The client hung up (in flight or while held): nobody dropped it.
      hideInspectorSeg('res');
      $('#resView').innerHTML=`<span class="u-fg3">No response — aborted: ${esc(d.error)}.</span>`;
      $('#resStatus').textContent='aborted';$('#resStatus').style.color='var(--fg3)';
    }else if(!d.status&&(d.flags&FLAG_DROPPED)){
      // Dropped while held by the operator: there is no response, and there
      // never will be.
      hideInspectorSeg('res');
      $('#resView').innerHTML=`<span class="u-fg3">No response — ${esc(d.error||'dropped by interseptor')}.</span>`;
      $('#resStatus').textContent='dropped';$('#resStatus').style.color='var(--fg3)';
    }else if(flowPending(d)){
      // In-flight request: response not back yet. The flow.update handler
      // re-selects this flow once it lands, filling the pane in automatically.
      hideInspectorSeg('res');
      $('#resView').innerHTML='<span class="blink u-fg3">waiting for response…</span>';
      $('#resStatus').textContent='pending';$('#resStatus').style.color='var(--fg3)';
    }else{
      await renderSide('res');
      if(!current())return;
      syncResStatusLine(d);
    }
  }catch(e){if(current())showInspectorLoadError(id,e);}
}
function activeInspectVariant(detail,side,explicit){
  if(!detail||!hasOriginalSide(detail,side))return 'modified';
  const v=explicit!==undefined?explicit:(state.variant&&state.variant[side]);
  return normalizeFlowVariant(v);
}
function syncVariantToggle(side,detail){
  const seg=document.querySelector('#inspect [data-variant-side="'+side+'"]');
  if(!seg)return;
  const hasOrig=Boolean(detail&&hasOriginalSide(detail,side));
  seg.hidden=!hasOrig;
  const active=activeInspectVariant(detail,side);
  seg.querySelectorAll('button[data-variant]').forEach(b=>{
    const on=hasOrig&&b.dataset.variant===active;
    b.classList.toggle('on',on);
    b.setAttribute('aria-pressed',on?'true':'false');
  });
}
function resetInspectVariants(){
  if(!state.variant)state.variant={req:'modified',res:'modified'};
  else{state.variant.req='modified';state.variant.res='modified';}
  syncVariantToggle('req',null);
  syncVariantToggle('res',null);
}
function syncResStatusLine(detail){
  const stEl=$('#resStatus');if(!stEl||!detail)return;
  if((detail.flags&FLAG_WS)||(detail.flags&FLAG_TLS)||clientAborted(detail)||(!detail.status&&(detail.flags&FLAG_DROPPED))||flowPending(detail))return;
  const st=flowSideStatus(detail,activeInspectVariant(detail,'res'));
  stEl.textContent=(st?`${st} ${statusText(st)}`:(detail.error||''))+(detail.durationMs?` · ${fmtDur(detail.durationMs)}`:'');
  stEl.style.color=statusColor(st);
}
// fetchRawMessage caches the raw message per flowId:side:variant for the lifetime of one
// state.detail, so typing in Find-in-response re-highlights without a refetch.
let rawCache={detail:null,map:new Map(),inflight:new Map()};
function ensureRawCache(detail){
  if(rawCache.detail!==detail)rawCache={detail,map:new Map(),inflight:new Map()};
  return rawCache;
}
function peekCachedRaw(flowId,side,detail){
  if(rawCache.detail!==detail)return null;
  const variant=activeInspectVariant(detail,side);
  const val=rawCache.map.get(flowId+':'+side+':'+variant);
  return typeof val==='string'?val:null;
}
function fetchRawMessage(flowId,side,detail){
  const cache=ensureRawCache(detail);
  const variant=activeInspectVariant(detail,side);
  const key=flowId+':'+side+':'+variant;
  if(cache.map.has(key))return Promise.resolve(cache.map.get(key));
  if(cache.inflight.has(key))return cache.inflight.get(key);
  const q=variant==='original'?'&variant=original':'';
  const p=api('/api/flows/'+flowId+'/raw?side='+side+q).then(raw=>{
    cache.map.set(key,raw);
    cache.inflight.delete(key);
    return raw;
  },err=>{
    cache.inflight.delete(key);
    throw err;
  });
  cache.inflight.set(key,p);
  return p;
}
// Codec + decoded-view availability caches avoid hitting /decoded on every flow
// when a project has no codecs, while invalidating immediately on codecs.update.
let projectHasCodecs=null;
let codecsProbePromise=null;
let codecsGeneration=0;
let codecsProject;
let decodedCache={detail:null,gen:-1,map:new Map(),inflight:new Map()};
function resetCodecAvailabilityCache(){
  codecsProject=state.project;
  projectHasCodecs=null;
  codecsProbePromise=null;
  codecsGeneration++;
  decodedCache={detail:null,gen:-1,map:new Map(),inflight:new Map()};
}
function ensureCodecProject(){
  if(codecsProject!==state.project)resetCodecAvailabilityCache();
}
function ensureProjectHasCodecs(){
  ensureCodecProject();
  if(projectHasCodecs!==null)return Promise.resolve(projectHasCodecs);
  if(codecsProbePromise)return codecsProbePromise;
  const gen=codecsGeneration;
  const p=api('/api/codecs').then(r=>{
    if(gen===codecsGeneration)projectHasCodecs=Boolean(r&&Array.isArray(r.codecs)&&r.codecs.length>0);
    if(codecsProbePromise===p)codecsProbePromise=null;
    return gen===codecsGeneration?projectHasCodecs:ensureProjectHasCodecs();
  },()=>{
    if(codecsProbePromise===p)codecsProbePromise=null;
    return false;
  });
  codecsProbePromise=p;
  return p;
}
function ensureDecodedCache(detail){
  ensureCodecProject();
  if(decodedCache.detail!==detail||decodedCache.gen!==codecsGeneration){
    decodedCache={detail,gen:codecsGeneration,map:new Map(),inflight:new Map()};
  }
  return decodedCache;
}
function peekCachedDecoded(flowId,side,detail,explicitVariant){
  ensureCodecProject();
  if(decodedCache.detail!==detail||decodedCache.gen!==codecsGeneration)return null;
  const variant=activeInspectVariant(detail,side,explicitVariant);
  return decodedCache.map.get(flowId+':'+side+':'+variant)||null;
}
function fetchDecodedMessage(flowId,side,detail,explicitVariant){
  const cache=ensureDecodedCache(detail);
  const variant=activeInspectVariant(detail,side,explicitVariant);
  const key=flowId+':'+side+':'+variant;
  if(cache.map.has(key))return Promise.resolve(cache.map.get(key));
  if(cache.inflight.has(key))return cache.inflight.get(key);
  const gen=codecsGeneration;
  const q=variant==='original'?'&variant=original':'';
  const p=api('/api/flows/'+flowId+'/decoded?side='+side+q).then(d=>{
    if(gen===codecsGeneration&&cache.detail===detail)cache.map.set(key,d);
    cache.inflight.delete(key);
    return d;
  },err=>{
    cache.inflight.delete(key);
    throw err;
  });
  cache.inflight.set(key,p);
  return p;
}
function currentDecodedFlagFor(flowId,side,detail,explicitVariant){
  ensureCodecProject();
  if(projectHasCodecs===false)return false;
  const cached=peekCachedDecoded(flowId,side,detail,explicitVariant);
  return cached?isDecodedAvailable(cached):null;
}
function computeSideAvailability(side,flowId,detail,rawVal,decodedOverride,explicitVariant){
  const variant=activeInspectVariant(detail,side,explicitVariant);
  const mime=bodyMime(detail,side,variant);
  const decodedMatched=decodedOverride!==undefined?decodedOverride:currentDecodedFlagFor(flowId,side,detail,variant);
  return inspectorViewAvailability({
    side,variant,detail,raw:rawVal,mime,binary:isBinaryMime(mime),renderCap:RENDER_CAP,
    decodedMatched,hasMessage:true,hexEnabled:readHexViewPref(),jsonEnabled:readJsonViewPref(),paramsEnabled:readParamsViewPref(),
  });
}
function unmountInspectorAbility(side){
  const el=side==='req'?$('#reqView'):$('#resView');
  if(!el)return;
  const host=el.querySelector(':scope > .ab-insp-host');
  if(host&&typeof host._abilityUnmount==='function'){
    const fn=host._abilityUnmount;
    host._abilityUnmount=null;
    try{fn();}catch{}
  }
}
function clearAbilityInspectButtons(side){
  const seg=document.querySelector('#inspect .seg[data-side="'+side+'"]');
  if(seg)seg.querySelectorAll('.ab-insp-btn').forEach(b=>b.remove());
}
function syncAbilityInspectButtons(side,detail){
  const seg=document.querySelector('#inspect .seg[data-side="'+side+'"]');
  if(!seg)return [];
  const tabs=detail&&detail.id?abilityInspectorTabs(detail,side):[];
  const existing=[...seg.querySelectorAll('.ab-insp-btn')];
  const same=existing.length===tabs.length&&existing.every((b,i)=>b.dataset.view===tabs[i].id&&b.textContent===tabs[i].label);
  if(same)return tabs;
  existing.forEach(b=>b.remove());
  const more=seg.querySelector('.dsk-seg-more');
  for(const t of tabs){
    const b=document.createElement('button');
    b.type='button';
    b.className='ab-insp-btn';
    b.dataset.view=t.id;
    b.textContent=t.label;
    const on=state.view[side]===t.id;
    b.classList.toggle('on',on);
    b.setAttribute('aria-pressed',on?'true':'false');
    b.onclick=()=>{
      state.view[side]=t.id;
      setSideSegSelection(side,t.id);
      renderSide(side);
    };
    if(more)seg.insertBefore(b,more);
    else seg.appendChild(b);
  }
  return tabs;
}
function setSideSegSelection(side,view){
  const seg=document.querySelector('#inspect .seg[data-side="'+side+'"]');
  if(!seg)return;
  if(view==='pretty'){
    seg.querySelectorAll('button:not(.dsk-seg-more)').forEach(b=>{const on=b.dataset.view==='pretty';b.classList.toggle('on',on);b.setAttribute('aria-pressed',on?'true':'false');});
    return;
  }
  seg.querySelectorAll('button:not(.dsk-seg-more)').forEach(b=>{const on=b.dataset.view===view;b.classList.toggle('on',on);b.setAttribute('aria-pressed',on?'true':'false');});
}
function applyInspectorViewButtons(side,avail){
  const seg=document.querySelector('#inspect .seg[data-side="'+side+'"]');
  if(!seg)return;
  seg.querySelectorAll('button:not(.ab-insp-btn):not(.dsk-seg-more)').forEach(b=>{b.hidden=!avail.visible[b.dataset.view];});
  const hasAb=!!seg.querySelector('.ab-insp-btn:not([hidden])');
  seg.hidden=!avail.anyVisible&&!hasAb;
}
function hideInspectorSeg(side){
  unmountInspectorAbility(side);
  clearAbilityInspectButtons(side);
  applyInspectorViewButtons(side,inspectorViewAvailability({side,hasMessage:false}));
  syncVariantToggle(side,null);
}
function syncWsResButtons(flowId,detail,selectEpoch,filterEpoch){
  syncVariantToggle('res',detail);
  syncAbilityInspectButtons('res',detail);
  const variant=activeInspectVariant(detail,'res');
  applyInspectorViewButtons('res',computeSideAvailability('res',flowId,detail,peekCachedRaw(flowId,'res',detail),undefined,variant));
  if(currentDecodedFlagFor(flowId,'res',detail,variant)===null){
    ensureProjectHasCodecs().then(hasCodecs=>{
      if(selectFlowEpoch!==selectEpoch||flowFilterEpoch!==filterEpoch||state.selId!==flowId||state.detail!==detail||activeInspectVariant(detail,'res')!==variant)return;
      if(!hasCodecs){
        applyInspectorViewButtons('res',computeSideAvailability('res',flowId,detail,peekCachedRaw(flowId,'res',detail),false,variant));
        return;
      }
      return fetchDecodedMessage(flowId,'res',detail,variant).then(()=>{
        if(selectFlowEpoch!==selectEpoch||flowFilterEpoch!==filterEpoch||state.selId!==flowId||state.detail!==detail||activeInspectVariant(detail,'res')!==variant)return;
        applyInspectorViewButtons('res',computeSideAvailability('res',flowId,detail,peekCachedRaw(flowId,'res',detail),undefined,variant));
      },()=>{});
    },()=>{});
  }
}
function refreshSelectedInspectorSides(){
  const flowId=state.selId,detail=state.detail;
  if(!flowId||!detail)return;
  renderSide('req');
  if(detail.flags&FLAG_WS)syncWsResButtons(flowId,detail,selectFlowEpoch,flowFilterEpoch);
  else if(!(detail.flags&FLAG_TLS)&&!clientAborted(detail)&&!(!detail.status&&(detail.flags&FLAG_DROPPED))&&!flowPending(detail)){
    renderSide('res');
  }
}
registerSseHandler('codecs.update',()=>{
  resetCodecAvailabilityCache();
  refreshSelectedInspectorSides();
});
document.addEventListener('interseptor:abilitiesupdate',refreshSelectedInspectorSides);
window.addEventListener('hexviewchange',refreshSelectedInspectorSides);
window.addEventListener('inspectorviewchange',refreshSelectedInspectorSides);
// A socket can stream far more frames than are worth holding in the DOM at once
// (the issue flags 10,000+ nodes). Render the most recent WS_FRAME_RENDER_CAP and
// note the rest, so the pane stays light without pausing capture to disk.
const WS_FRAME_RENDER_CAP=1000;
function wsFrameRow(dir,opcode,length,text){
  const arrow=dir==='send'?'<span class="ws-dir-send">'+icon('arrow-up')+' send</span>':'<span class="u-accent">'+icon('arrow-down')+' recv</span>';
  const replayable=opcode===1; // text frames only — binary has no editable text to load
  return `<div class="ws-frame${replayable?' ws-frame-replay':''}"${replayable?` data-replay="${escAttr(text)}" tabindex="0" role="button" aria-label="Load this text frame into the WebSocket replay editor" title="Click to load this frame into the replay box"`:''}>
    <span class="ws-col ws-col-dir">${arrow}</span>
    <span class="ws-col ws-col-op">${wsOpcodeName(opcode)}</span>
    <span class="ws-col ws-col-len">${length} B</span>
    <span class="ws-col-text">${esc(text)}</span>${replayable?'<span class="hint ws-load-hint">↩ load</span>':''}</div>`;
}
// wsFramesListHTML renders the capped, most-recent slice (oldest-visible first),
// with a leading note when older frames are elided.
function wsFramesListHTML(frames){
  const extra=frames.length-WS_FRAME_RENDER_CAP;
  const shown=extra>0?frames.slice(-WS_FRAME_RENDER_CAP):frames;
  const note=extra>0?`<div class="hint ws-frame-cap">Showing the latest ${WS_FRAME_RENDER_CAP} of ${frames.length} frames.</div>`:'';
  return note+shown.map(f=>wsFrameRow(f.dir,f.opcode,f.length,f.preview)).join('');
}
// WS frame click-to-replay is handled by one delegated listener on the stable
// #resView ancestor (installed once) instead of rebinding every .ws-frame-replay
// row on each 250ms live refresh. Clicking (or Enter/Space on) a text frame loads
// its text into the #wsMsg box — rows carry role/tabindex/aria-label in markup.
let wsFrameDelegationBound=false;
function ensureWsFrameDelegation(){
  if(wsFrameDelegationBound)return;
  const root=$('#resView');if(!root)return;
  wsFrameDelegationBound=true;
  const load=row=>{const m=$('#wsMsg');if(m){m.value=row.dataset.replay||'';m.focus();}};
  root.addEventListener('click',e=>{const row=e.target.closest?.('.ws-frame-replay');if(row&&root.contains(row))load(row);});
  root.addEventListener('keydown',e=>{if(e.key!=='Enter'&&e.key!==' ')return;const row=e.target.closest?.('.ws-frame-replay');if(row&&root.contains(row)){e.preventDefault();load(row);}});
}
// flowWsURL is the replay socket's address. urlHost brackets a captured IPv6
// literal (net/url's unbracketed Hostname()), which the hand-built authority did
// not, so ws://::1:8080/… was posted to /api/ws/send and rejected as invalid.
function flowWsURL(d){const s=d.scheme==='https'?'wss':'ws';const def=(d.scheme==='https'&&d.port===443)||(d.scheme==='http'&&d.port===80);return `${s}://${urlHost(d.host)}${def?'':':'+d.port}${d.path||'/'}`;}
export async function renderWSFrames(id){
  const epoch=++wsRenderEpoch;
  const detail=state.detail;
  const selectEpoch=selectFlowEpoch;
  const filterEpoch=flowFilterEpoch;
  const current=()=>selectFlowEpoch===selectEpoch&&state.selId===id&&state.detail===detail&&flowFilterEpoch===filterEpoch&&wsRenderEpoch===epoch;
  try{
    const d=await api('/api/flows/'+id+'/ws');const frames=d.frames||[];
    if(!current())return;
    const url=flowWsURL(detail||{});
    const list=frames.length?wsFramesListHTML(frames)
      :'<span class="u-fg3">No frames captured yet — frames stream in live as the socket exchanges messages.</span>';
    // A live frame only refreshes the frame list: rebuilding the whole pane would
    // destroy the replay input's value and focus mid-typing. Click-to-replay is a
    // delegated listener on #resView (ensureWsFrameDelegation), so the refreshed
    // rows need no rebinding.
    const existing=$('#wsFrameList');
    if(existing&&existing.dataset.flowId===String(id)&&$('#wsMsg')&&$('#resView').contains(existing)){
      existing.innerHTML=list;
      ensureWsFrameDelegation();
      return;
    }
    const box=`<div class="ws-replay-row">
        <input id="wsMsg" aria-label="WebSocket replay message for ${escAttr(url)}" placeholder="Replay a frame to ${escAttr(url)}" class="btn btn-field ws-replay-input">
        <button class="btn accent" id="wsSendBtn">${icon('arrow-up')} Send</button></div>
      <div id="wsReplayOut" class="ws-replay-out"></div>`;
    $('#resView').innerHTML=box+`<div id="wsFrameList" data-flow-id="${id}">${list}</div>`;
    ensureWsFrameDelegation();
    const sb=document.getElementById('wsSendBtn');if(sb)sb.onclick=()=>wsReplay(url);
    const inp=document.getElementById('wsMsg');if(inp)inp.onkeydown=e=>{if(e.key==='Enter')wsReplay(url);};
  }catch(e){if(current())$('#resView').textContent='(error: '+e.message+')';}
}
// scheduleWSFrames coalesces a burst of ws.frame events into one trailing refresh.
const WS_FRAME_COALESCE_MS=250;
let wsFrameTimer=null,wsFrameId=null;
export function scheduleWSFrames(id){
  wsFrameId=id;
  if(wsFrameTimer)return;
  wsFrameTimer=setTimeout(()=>{
    wsFrameTimer=null;
    if(wsFrameId!=null&&state.selId===wsFrameId)renderWSFrames(wsFrameId);
  },WS_FRAME_COALESCE_MS);
}
async function wsReplay(url){
  const out=$('#wsReplayOut'),button=$('#wsSendBtn');
  if(!out||!button||button.disabled)return;
  const epoch=++wsReplayEpoch,flowId=state.selId,detail=state.detail,selectionEpoch=selectFlowEpoch;
  const current=()=>epoch===wsReplayEpoch&&selectFlowEpoch===selectionEpoch&&state.selId===flowId&&state.detail===detail&&out.isConnected&&button.isConnected&&$('#wsReplayOut')===out&&$('#wsSendBtn')===button;
  const msg=($('#wsMsg')||{}).value||'';
  if(button){button.disabled=true;button.setAttribute('aria-busy','true');button.textContent='Sending…';}
  if(out)out.innerHTML='<span class="u-fg3">opening socket…</span>';
  try{
    const r=await api('/api/ws/send',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({url,message:msg})});
    const frames=r.frames||[];
    const head=`<div class="micro-label ws-send-head">${r.status!==101?`Handshake HTTP ${r.status} · `:''}Sent · ${frames.length} frame${frames.length===1?'':'s'} received</div>`;
    if(!current())return;
    if(out){out.innerHTML=head+frames.map(f=>wsFrameRow(f.dir,f.opcode,f.len,f.text)).join('');ensureWsFrameDelegation();}
  }catch(e){if(current())out.innerHTML='<span class="u-danger">'+esc(e.message)+'</span>';
  }finally{if(current()){button.disabled=false;button.setAttribute('aria-busy','false');button.innerHTML=icon('arrow-up')+' Send';}}
}
/* ---- #104 structured inspector sub-tabs: Headers grid (with cookie jar), JSON
   tree (with JSONPath copy), Query/Form params, GraphQL viewer, and inline image
   preview. Parsing is the pure, node-tested inspector-structure.js; these build
   the markup from it and are wired into renderSide's view switch below. One
   delegated listener on #inspect handles copy, tree folding and header filtering,
   so re-rendering a view never leaks per-row handlers. ---- */
const STRUCT_VIEWS=['headers','json','params','gql'];
function kvCopyBtn(text,label){return `<button type="button" class="btn xs insp-copy" data-copy="${escAttr(text)}" aria-label="${escAttr(label)}" title="${escAttr(label)}">${icon('copy')}</button>`;}
function inspHeadersHTML(detail,side,variant='modified'){
  const rows=headerRows(flowSideHeaders(detail,side,variant));
  if(!rows.length)return '<div class="insp-struct"><div class="hint body-note">No headers.</div></div>';
  const body=rows.map(r=>{
    let extra='';
    const low=r.name.toLowerCase();
    if(low==='cookie')extra=parseCookies(r.value).map(c=>`<tr class="insp-kv-sub" data-name="${escAttr(c.name)}" data-value="${escAttr(c.value)}"><td class="insp-kv-k insp-cookie-k">${esc(c.name)}</td><td class="insp-kv-v">${esc(c.value)}${kvCopyBtn(c.value,'Copy cookie '+c.name)}</td></tr>`).join('');
    else if(low==='set-cookie'){const sc=parseSetCookie(r.value);extra=`<tr class="insp-kv-sub" data-name="${escAttr(sc.name)}" data-value="${escAttr(sc.value)}"><td class="insp-kv-k insp-cookie-k">${esc(sc.name)}</td><td class="insp-kv-v">${esc(sc.value)}${sc.attrs.length?' <span class="insp-cookie-attrs">'+sc.attrs.map(a=>esc(a.k)+(a.v?'='+esc(a.v):'')).join(' · ')+'</span>':''}${kvCopyBtn(sc.value,'Copy cookie '+sc.name)}</td></tr>`;}
    return `<tr data-name="${escAttr(r.name)}" data-value="${escAttr(r.value)}"><td class="insp-kv-k">${esc(r.name)}</td><td class="insp-kv-v">${esc(r.value)}${kvCopyBtn(r.value,'Copy '+r.name+' value')}</td></tr>`+extra;
  }).join('');
  return `<div class="insp-struct insp-headers"><input type="search" class="insp-filter" placeholder="Filter headers" aria-label="Filter headers"><table class="insp-kv"><tbody>${body}</tbody></table></div>`;
}
function jsonValText(value,type){if(type==='string')return JSON.stringify(value);if(type==='null')return 'null';return String(value);}
function inspJsonHTML(bodyText){
  const parsed=tryParseJson(bodyText);
  if(!parsed.ok)return `<div class="insp-struct"><div class="hint body-note">Body is not valid JSON — use Pretty or Raw.<br><span class="u-fg3">${esc(parsed.error||'')}</span></div></div>`;
  const {rows,truncated}=flattenJson(parsed.value);
  const html=rows.map(r=>{
    const copy=kvCopyBtn(r.path,'Copy JSONPath '+r.path);
    if(r.container)return `<div class="insp-json-row" role="treeitem" aria-expanded="true" data-depth="${r.depth}" style="--insp-depth:${r.depth}"><button type="button" class="insp-fold" aria-label="Collapse ${escAttr(r.path)}">${icon('chevron')}</button><span class="insp-json-key">${esc(r.key)}</span><span class="insp-json-preview">${esc(r.preview)}</span>${copy}</div>`;
    return `<div class="insp-json-row insp-json-leaf" role="treeitem" data-depth="${r.depth}" style="--insp-depth:${r.depth}"><span class="insp-json-key">${esc(r.key)}:</span><span class="insp-json-val insp-json-${r.type}">${esc(jsonValText(r.value,r.type))}</span>${copy}</div>`;
  }).join('');
  return `<div class="insp-struct insp-json" role="tree" aria-label="JSON tree">${html}${truncated?'<div class="hint">… tree truncated for display</div>':''}</div>`;
}
function kvTable(pairs,emptyLabel){
  if(!pairs.length)return `<div class="hint body-note">${esc(emptyLabel)}</div>`;
  return `<table class="insp-kv"><tbody>${pairs.map(p=>`<tr data-name="${escAttr(p.key||p.name||'')}"><td class="insp-kv-k">${esc(p.key!=null?p.key:p.name)}</td><td class="insp-kv-v">${esc(p.value!=null?p.value:'')}${p.filename?' <span class="insp-file">'+icon('attach')+' '+esc(p.filename)+(p.contentType?' · '+esc(p.contentType):'')+'</span>':''}${kvCopyBtn(p.value!=null?p.value:'','Copy value')}</td></tr>`).join('')}</tbody></table>`;
}
function inspParamsHTML(detail,raw,variant='modified'){
  const query=parseFormEncoded(queryOf(flowSidePath(detail,variant)||''));
  const ct=bodyMime(detail,'req',variant);
  const {body}=splitHeadBody(raw);
  let formSection='';
  if(isFormUrlEncoded(ct)){
    const form=parseFormEncoded(body);
    if(form.length)formSection=`<div class="micro-label">FORM BODY (urlencoded)</div>${kvTable(form,'No form fields.')}`;
  }else{
    const b=multipartBoundary(ct);
    if(b){
      const parts=parseMultipart(body,b);
      if(parts.length)formSection=`<div class="micro-label">FORM BODY (multipart)</div>${kvTable(parts,'No multipart fields.')}`;
    }
  }
  const querySection=query.length||!formSection?`<div class="micro-label">QUERY STRING</div>${kvTable(query,'No query parameters.')}`:'';
  return `<div class="insp-struct insp-params">${querySection}${formSection}</div>`;
}
function inspGraphQLHTML(detail,raw,variant='modified'){
  const ct=bodyMime(detail,'req',variant);
  const {body}=splitHeadBody(raw);
  const g=detectGraphQL(body,ct);
  if(!g.isGraphQL)return '<div class="insp-struct"><div class="hint body-note">Not a GraphQL request (no JSON <code>query</code> field).</div></div>';
  return `<div class="insp-struct insp-gql">${g.operationName||g.batched?`<div class="insp-gql-op">${g.operationName?'Operation: <b>'+esc(g.operationName)+'</b>':''}${g.batched?' <span class="hint">· batched (first operation shown)</span>':''}</div>`:''}<div class="micro-label">QUERY</div><pre class="insp-gql-query">${highlightBodyText(g.query,'application/graphql')}</pre>${g.variables?`<div class="micro-label">VARIABLES</div><pre class="insp-gql-vars">${highlightJSON(g.variables)}</pre>`:''}</div>`;
}
function inspImageHTML(el,flowId,side,mime,len){
  const variant=activeInspectVariant(state.detail,side);
  const href=flowBodyDownloadHref(flowId,side,variant),dl=flowBodyDownloadName(flowId,side,mime);
  el.innerHTML=`<div class="insp-struct insp-image"><img class="insp-image-img" alt="Inline ${escAttr(side==='req'?'request':'response')} image preview" src="${escAttr(href)}"><div class="hint insp-image-meta"><b>${esc(mime)}</b>${len?' · '+fmtSize(len):''} · <span class="insp-image-dims" aria-live="polite">measuring…</span></div><a class="btn body-action u-inline-block" href="${href}" download="${escAttr(dl)}"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-download"/></svg> Download</a></div>`;
  const img=el.querySelector('.insp-image-img'),dims=el.querySelector('.insp-image-dims');
  if(img&&dims){const show=()=>{dims.textContent=img.naturalWidth?img.naturalWidth+'×'+img.naturalHeight+' px':'unknown size';};img.onload=show;img.onerror=()=>{dims.textContent='could not load';};if(img.complete)show();}
}
// One delegated listener per inspector pane handles the structured views' copy
// buttons, JSON-tree folding and header filter — re-rendering never rebinds rows.
let inspStructBound=false;
function ensureInspStructDelegation(){
  if(inspStructBound)return;
  const root=$('#inspect');if(!root)return;
  inspStructBound=true;
  root.addEventListener('click',e=>{
    const copy=e.target.closest?.('.insp-copy');
    if(copy&&root.contains(copy)){copyText(copy.dataset.copy||'','copied');return;}
    const fold=e.target.closest?.('.insp-fold');
    if(fold&&root.contains(fold)){
      const row=fold.closest('.insp-json-row');if(!row)return;
      const open=row.getAttribute('aria-expanded')!=='false';
      row.setAttribute('aria-expanded',open?'false':'true');
      // The flat row list from this row down decides visibility: a container the
      // user folded *inside* the subtree must stay folded when a parent opens
      // (unhiding by depth alone unfolded it and left aria-expanded saying
      // "collapsed"), so the tree state is one pure function.
      const rows=[];
      for(let n=row;n&&n.classList.contains('insp-json-row');n=n.nextElementSibling)rows.push(n);
      const model=rows.map(n=>({depth:Number(n.dataset.depth),container:n.hasAttribute('aria-expanded'),expanded:n.getAttribute('aria-expanded')!=='false'}));
      const flags=subtreeVisibility(model,0,!open);
      for(let i=1;i<rows.length&&i-1<flags.length;i++)rows[i].hidden=flags[i-1];
    }
  });
  root.addEventListener('input',e=>{
    const f=e.target.closest?.('.insp-filter');if(!f||!root.contains(f))return;
    const term=f.value.trim().toLowerCase();
    f.closest('.insp-headers')?.querySelectorAll('tr[data-name]').forEach(tr=>{
      const hit=!term||(tr.dataset.name||'').toLowerCase().includes(term)||(tr.dataset.value||'').toLowerCase().includes(term);
      tr.hidden=!hit;
    });
  });
}

export async function renderSide(side){
  ensureInspStructDelegation();
  const el=side==='req'?$('#reqView'):$('#resView');
  const dec=side==='req'?$('#reqDecode'):$('#resDecode');
  if(dec)dec.hidden=true;
  const flowId=state.selId;
  const detail=state.detail;
  const selectEpoch=selectFlowEpoch;
  const filterEpoch=flowFilterEpoch;
  const epoch=++renderSideEpoch[side];
  if(!flowId||!detail){hideInspectorSeg(side);return;}
  syncVariantToggle(side,detail);
  const variant=activeInspectVariant(detail,side);
  const variantQuery=variant==='original'?'&variant=original':'';
  const len=flowSideLen(detail,side,variant);
  // Binary body (image/font/media/archive/…): show only the headers — the bytes
  // aren't readable as text. Built from the detail DTO, so the body isn't fetched.
  const mime=bodyMime(detail,side,variant);
  const binary=isBinaryMime(mime);
  if(side==='res'){
    const renderBtn=document.querySelector('#inspect .seg[data-side="res"] button[data-view="render"]');
    if(renderBtn)renderBtn.style.display='';
  }
  const abTabs=syncAbilityInspectButtons(side,detail);
  const activeAb=typeof state.view[side]==='string'&&state.view[side].startsWith('ab:')?abTabs.find(t=>t.id===state.view[side]):null;
  const peekRaw=peekCachedRaw(flowId,side,detail);
  const initialAvail=computeSideAvailability(side,flowId,detail,peekRaw,undefined,variant);
  applyInspectorViewButtons(side,initialAvail);
  if(!activeAb&&!initialAvail.visible[state.view[side]]&&!initialAvail.pending[state.view[side]]){
    const fb=fallbackInspectorView(initialAvail);
    state.view[side]=fb;
    setSideSegSelection(side,fb);
  }
  const view=state.view[side];
  const sameFlow=()=>selectFlowEpoch===selectEpoch&&renderSideEpoch[side]===epoch&&state.selId===flowId&&state.detail===detail&&flowFilterEpoch===filterEpoch&&activeInspectVariant(detail,side)===variant;
  const current=()=>sameFlow()&&state.view[side]===view;
  const fallbackToAvailable=async(latest)=>{
    const fb=fallbackInspectorView(latest);
    if(fb===view||!latest.visible[fb])return false;
    state.view[side]=fb;
    setSideSegSelection(side,fb);
    await renderSide(side);
    return true;
  };
  const syncFromRaw=async(raw)=>{
    const latest=computeSideAvailability(side,flowId,detail,raw,undefined,variant);
    applyInspectorViewButtons(side,latest);
    if(!latest.visible[view])return await fallbackToAvailable(latest);
    return false;
  };
  if(view!=='decoded'&&currentDecodedFlagFor(flowId,side,detail,variant)===null){
    ensureProjectHasCodecs().then(hasCodecs=>{
      if(!sameFlow())return;
      if(!hasCodecs){
        applyInspectorViewButtons(side,computeSideAvailability(side,flowId,detail,peekCachedRaw(flowId,side,detail),false,variant));
        return;
      }
      return fetchDecodedMessage(flowId,side,detail,variant).then(()=>{
        if(!sameFlow())return;
        applyInspectorViewButtons(side,computeSideAvailability(side,flowId,detail,peekCachedRaw(flowId,side,detail),undefined,variant));
      },()=>{});
    },()=>{});
  }
  if((view==='headers'||view==='decoded')&&needsBackgroundBodyProbe({side,variant,detail,mime,binary,renderCap:RENDER_CAP,rawKnown:peekRaw!==null,jsonEnabled:readJsonViewPref(),paramsEnabled:readParamsViewPref()})){
    fetchRawMessage(flowId,side,detail).then(raw=>{
      if(!sameFlow())return;
      applyInspectorViewButtons(side,computeSideAvailability(side,flowId,detail,raw,undefined,variant));
    },()=>{});
  }
  if(activeAb){
    setSideSegSelection(side,view);
    let host=el.querySelector(':scope > .ab-insp-host');
    if(!host||el.children.length!==1){
      unmountInspectorAbility(side);
      el.textContent='';
      host=document.createElement('div');
      host.className='ab-insp-host';
      el.appendChild(host);
    }
    const unmount=await activeAb.mount(host,{flow:detail,side});
    if(!current()){
      if(typeof unmount==='function'){try{unmount();}catch{}}
      return;
    }
    if(typeof unmount==='function'&&!host._abilityUnmount)host._abilityUnmount=unmount;
    refreshInspectFinder(side);
    return;
  }
  unmountInspectorAbility(side);
  const draw=async()=>{await drawBody();if(current())refreshInspectFinder(side);};
  const drawBody=async()=>{
    try{
      if(view==='headers'){el.innerHTML=inspHeadersHTML(detail,side,variant);return;}
      if(view==='json'||view==='params'||view==='gql'){
        const raw=await fetchRawMessage(flowId,side,detail);
        if(!current())return;
        if(await syncFromRaw(raw)||!current())return;
        el._rawText=raw;el._pretty=true;
        if(view==='json')el.innerHTML=inspJsonHTML(splitHeadBody(raw).body);
        else if(view==='params')el.innerHTML=inspParamsHTML(detail,raw,variant);
        else el.innerHTML=inspGraphQLHTML(detail,raw,variant);
        return;
      }
      if(view==='decoded'){
        const hasCodecs=await ensureProjectHasCodecs();
        if(!current())return;
        const d=hasCodecs?await fetchDecodedMessage(flowId,side,detail,variant):null;
        if(!current())return;
        const latest=computeSideAvailability(side,flowId,detail,peekCachedRaw(flowId,side,detail),hasCodecs?undefined:false,variant);
        applyInspectorViewButtons(side,latest);
        if(!hasCodecs||!isDecodedAvailable(d)){
          if(await fallbackToAvailable(latest)||!current())return;
        }
        if(!d||!d.matched){
          el.innerHTML=`<div class="hint body-note">No project message codec matched this ${side==='req'?'request':'response'}.<br>
            Add one in <b>Codecs</b> (or <code>project/codecs/*.star</code>).</div>`;
          return;
        }
        if(d.error){
          el.innerHTML=`<div class="hint body-note u-danger">Codec <b>${esc(d.codecId||'')}</b> error: ${esc(d.error)}</div>`;
          return;
        }
        const fields=d.fields&&Object.keys(d.fields).length
          ? `<div class="hint codec-fields">Decoded fields: ${Object.keys(d.fields).map(k=>`<code>${esc(k)}</code>`).join(', ')}</div>` : '';
        const badge=`<div class="hint codec-badge">Decoded for display · <b>${esc(d.title||d.codecId||'')}</b>${d.applyOnSend?' · apply_on_send':''}${d.note?' · '+esc(d.note):''}</div>`;
        const body=typeof d.plaintext==='string'?d.plaintext:'';
        // A codec usually returns compact JSON over an encrypted wire format, so
        // the Pretty view (which formats the raw bytes) cannot help here. Indent
        // the plaintext instead and keep the original one click away.
        const shape=decodedShape(body,PRETTY_MAX,beautifyBody);
        const beautified=shape.shown;
        const isJson=shape.beautified;
        const paint=(text)=>{
          const pre=el.querySelector('.codec-pre');
          if(pre)pre.innerHTML=highlightBodyText(text,mime||'application/json');
          el._rawText=text;
          el.querySelectorAll('[data-codec-shape]').forEach(b=>{
            const on=b.dataset.codecShape===(text===body?'raw':'pretty');
            b.classList.toggle('on',on);b.setAttribute('aria-pressed',on?'true':'false');
          });
        };
        const toggle=isJson
          ? '<div class="seg codec-shape" role="group" aria-label="Decoded body format">'
            +'<button type="button" data-codec-shape="pretty" class="on" aria-pressed="true">Pretty</button>'
            +'<button type="button" data-codec-shape="raw" aria-pressed="false">Raw</button></div>'
          : '';
        el._rawText=body;
        el._pretty=true;
        el.innerHTML=badge+fields+toggle+'<pre class="codec-pre">'+highlightBodyText(beautified,mime||'application/json')+'</pre>';
        if(isJson){
          el._rawText=beautified;
          el.querySelectorAll('[data-codec-shape]').forEach(b=>{
            b.addEventListener('click',()=>paint(b.dataset.codecShape==='raw'?body:beautified));
          });
        }
        return;
      }
      if(view==='hex'){
        // Bytes, not text: decoding would turn every byte >= 0x80 into U+FFFD.
        const raw=await fetchRawMessage(flowId,side,detail);
        const bytes=await apiBytes('/api/flows/'+flowId+'/raw?side='+side+variantQuery);
        if(!current())return;
        if(await syncFromRaw(raw)||!current())return;
        el._rawText=raw;
        el._pretty=false;
        mountHexDump(el,bytes);
        return;
      }
      const raw=await fetchRawMessage(flowId,side,detail);
      if(!current())return;
      if(await syncFromRaw(raw)||!current())return;
      el._rawText=raw;
      el._pretty=view==='pretty';
      if(side==='res'&&view==='render'&&mime&&/html/i.test(mime)){
        const renderDetail=variant==='original'&&detail.originalPath?{...detail,path:detail.originalPath}:null;
        el.innerHTML=renderDetail?renderHTMLResponse(raw,flowUrl(renderDetail)):renderHTMLResponse(raw,flowUrl(detail));
        return;
      }
      let html=highlightHTTP(view==='pretty'?prettify(raw):raw,view==='pretty',mime);
      el.innerHTML=html;
    }catch(e){if(current())el.textContent='(error: '+e.message+')';}
  };
  // Structured views (Headers always; JSON/Params/GraphQL best-effort) take
  // precedence over the binary-body note so headers stay readable for an image.
  if(STRUCT_VIEWS.includes(view)||view==='decoded'){await draw();return;}
  if(binary){
    if(view==='hex'){
      await draw();
      return;
    }
    // Inline image preview instead of "binary, not rendered" for image bodies.
    if(/^image\//i.test(mime)){inspImageHTML(el,flowId,side,mime,len);return;}
    const dl=flowBodyDownloadName(flowId,side,mime),href=flowBodyDownloadHref(flowId,side,variant);
    const hexEnabled=readHexViewPref();
    el.innerHTML=highlightHTTP(headerBlockText(detail,side,variant))+
      `<div class="hint body-note body-note-flush">Body is <b>${esc(mime)}</b>${len?' · '+fmtSize(len):''} — binary, not rendered.<br>
        <a class="btn body-action u-inline-block" href="${href}" download="${escAttr(dl)}"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-download"/></svg> Download body</a>
        <button class="btn body-action body-action-next" data-bin="1">Show raw anyway</button>
        ${hexEnabled?'<button class="btn body-action body-action-next" data-bin-hex="1">Hex dump</button>':''}</div>`;
    const b=el.querySelector('[data-bin]');
    if(b)b.onclick=()=>{el.innerHTML='<span class="hint body-pad">rendering…</span>';setTimeout(draw,10);};
    const bHex=el.querySelector('[data-bin-hex]');
    if(bHex)bHex.onclick=()=>{
      state.view[side]='hex';
      setSideSegSelection(side,'hex');
      el.innerHTML='<span class="hint body-pad">rendering…</span>';
      setTimeout(draw,10);
    };
    return;
  }
  if(len>RENDER_CAP){
    const dl=flowBodyDownloadName(flowId,side,mime),href=flowBodyDownloadHref(flowId,side,variant);
    el.innerHTML=`<div class="hint body-note body-note-lg">${side==='req'?'Request':'Response'} body is <b>${fmtSize(len)}</b> — not shown, to keep the browser responsive.<br>
      <a class="btn body-action u-inline-block" href="${href}" download="${escAttr(dl)}"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-download"/></svg> Download body</a>
      <button class="btn body-action" data-bigshow="1">Show anyway</button></div>`;
    const b=el.querySelector('[data-bigshow]');
    if(b)b.onclick=()=>{el.innerHTML='<span class="hint body-pad">rendering…</span>';setTimeout(draw,10);};
    return;
  }
  await draw();
}
// Only the inspector's request/response view segs (data-side) — NOT every .seg on the
// page. Other tabs (Intruder, Repeater, AI, Map) own their own seg handlers; a bare
// $$('.seg') here would clobber them since this module loads after them.
$$('.seg[data-side]').forEach(seg=>{const side=seg.dataset.side;seg.querySelectorAll('button').forEach(b=>b.onclick=()=>{
  state.view[side]=b.dataset.view;seg.querySelectorAll('button').forEach(x=>{x.classList.toggle('on',x===b);x.setAttribute('aria-pressed',x===b?'true':'false');});renderSide(side);});});
$$('#inspect [data-variant-side]').forEach(seg=>{
  const side=seg.dataset.variantSide;
  const choose=variant=>{
    if(!state.detail||!hasOriginalSide(state.detail,side))return;
    if(!state.variant)state.variant={req:'modified',res:'modified'};
    const next=normalizeFlowVariant(variant);
    if(state.variant[side]===next)return;
    state.variant[side]=next;
    syncVariantToggle(side,state.detail);
    if(side==='res')syncResStatusLine(state.detail);
    renderSide(side);
  };
  seg.querySelectorAll('button[data-variant]').forEach(b=>{b.onclick=()=>choose(b.dataset.variant);});
  seg.addEventListener('keydown',e=>{
    if(e.key!=='ArrowLeft'&&e.key!=='ArrowRight')return;
    e.preventDefault();
    const next=e.key==='ArrowRight'?'modified':'original';
    choose(next);
    seg.querySelector(`button[data-variant="${next}"]`)?.focus();
  });
});
// Request and response panes each host the shared Finder (finder.js): Ctrl+F opens
// the pane that holds focus (the response pane by default) and `/` opens it while
// focus is inside the inspector. Matches are <mark> ranges over the rendered text,
// so syntax highlighting survives; renderSide re-runs the search after a redraw.
const inspectFinders={};
['req','res'].forEach(side=>{
  const view=$(side==='req'?'#reqView':'#resView');
  if(view&&view.parentElement)inspectFinders[side]=createFinder(view.parentElement,{root:view,label:side==='req'?'Find in request':'Find in response'});
});
function refreshInspectFinder(side){const f=inspectFinders[side];if(f&&f.isOpen())f.refresh();}
export function openInspectFind(side='res'){const f=inspectFinders[side]||inspectFinders.res;if(f)f.open();}
{
  const reqPane=$('#reqView')&&$('#reqView').parentElement;
  const sideOf=t=>reqPane&&t&&t.closest&&t.closest('.pane')===reqPane?'req':'res';
  const registry=createKeyRegistry({isModalOpen:()=>hasOpenModal()});
  registry.register({id:'proxy.inspector.find',keys:'/',scope:'proxy-inspector',label:'Find in the inspected message',group:'History',run:()=>openInspectFind(lastInspectSide)});
  let lastInspectSide='res';
  const inspect=$('#inspect');
  if(inspect)inspect.addEventListener('keydown',e=>{
    if(e.defaultPrevented)return;
    lastInspectSide=sideOf(e.target);
    registry.handle(e,{scopes:['proxy-inspector']});
  });
  document.addEventListener('keydown',e=>{
    if(!((e.ctrlKey||e.metaKey)&&!e.altKey&&e.key.toLowerCase()==='f'))return;
    const p=document.querySelector('.panel[data-panel="proxy"]');
    if(!p||!p.classList.contains('active'))return;
    const t=e.target;if(t&&/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)&&!(t.closest&&t.closest('#inspect')&&!t.closest('.finder')))return;
    if(t&&t.closest&&t.closest('.finder'))return;
    e.preventDefault();openInspectFind(sideOf(t));
  });
}

loadFlowCols();
loadFlowColW();
renderFlowHead();
if(flowPhoneQuery)flowPhoneQuery.addEventListener('change',()=>{refreshRowHeight();renderFlowHead();renderRows();});
{const b=$('#colPickerBtn');if(b)b.onclick=e=>{e.stopPropagation();toggleColPicker();};}
{const m=$('#colPicker');if(m){m.onclick=e=>e.stopPropagation();
  // WebKit does not focus a clicked checkbox, and a label or the padding is not
  // focusable either: the mousedown would move focus to the page and the focusin
  // listener below would close the picker before the click toggled a column.
  m.addEventListener('mousedown',e=>e.preventDefault());}}
document.addEventListener('click',()=>closeColPicker());
document.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&$('#colPicker')?.style.display==='block'){
    e.preventDefault();e.stopImmediatePropagation();closeColPicker(true);
  }
},true);
document.addEventListener('focusin',e=>{if(!e.target.closest('#colPicker,#colPickerBtn'))closeColPicker();});
window.addEventListener('resize',()=>closeColPicker());
window.visualViewport?.addEventListener('resize',()=>closeColPicker());

$('#fMethod').onchange=e=>setFilter('method',e.target.value);
$('#fStatus').onchange=e=>setFilter('status',e.target.value);
$('#fSearch').oninput=e=>{state.filters.search=e.target.value;renderChips();scheduleReload();};
function syncSearchPlaceholder(){
  const inp=$('#fSearch'),sc=state.filters.searchScope||'anywhere';
  if(!inp)return;
  inp.placeholder=sc==='id'?'Flow id (e.g. 285 or #285)…':sc==='body'?'Search bodies… (-term excludes)':sc==='headers'?'Search request/response headers…':sc==='metadata'?'Search flow metadata…':sc==='script'?'Search with saved script…':'Search anywhere… (-.jpg excludes)';
  inp.title='Use -term to exclude matches (e.g. \'-.jpg -analytics\'). Quote phrases (-"image/png") or leading-dash literals ("-admin").';
}
if($('#fSearchScope'))$('#fSearchScope').onchange=e=>{state.filters.searchScope=e.target.value||'anywhere';syncSearchPlaceholder();renderChips();if(state.filters.search)loadFlows();};
syncSearchPlaceholder();
const defaultFlowSearch={searchScope:'anywhere'};
const flowSearchUI={items:[],name:''};
let flowSearchSourceEpoch=0,flowSearchLoadEpoch=0,flowSearchEditEpoch=0,flowSearchTestEpoch=0,flowSearchTestPending=false,flowSearchMutationPending=false;
function flowSearchStatus(text,error=false){const el=$('#flowSearchScriptError'),status=$('#flowSearchScriptStatus');if(el)el.textContent=error?String(text||''):'';if(status)status.textContent=error?'':String(text||'');}
function flowSearchPayload(){return {name:($('#flowSearchScriptName')||{}).value.trim(),scope:'anywhere',script:($('#flowSearchScriptEditor')||{}).value||'',flowId:state.selId||0};}
function renderFlowSearches(){const list=$('#flowSearchScriptList');if(!list)return;list.innerHTML='<option value="">new search…</option>'+flowSearchUI.items.map(x=>`<option value="${escAttr(x.name)}">${esc(x.name)} · ${esc(x.scope||'anywhere')}</option>`).join('');list.value=flowSearchUI.name;}
async function loadFlowSearches(){const epoch=++flowSearchLoadEpoch;try{const d=await api('/api/flow-searches');if(epoch!==flowSearchLoadEpoch||flowSearchMutationPending)return;flowSearchUI.items=d.searches||[];renderFlowSearches();}catch(e){if(epoch===flowSearchLoadEpoch&&!flowSearchMutationPending)flowSearchStatus(e.message,true);}}
async function loadFlowSearchSource(name){
  const epoch=++flowSearchSourceEpoch;
  const current=()=>epoch===flowSearchSourceEpoch&&$('#flowSearchScriptList')?.value===name;
  try{
    const d=await api('/api/flow-searches/'+encodeURIComponent(name)+'/source');
    if(!current())return;
    flowSearchUI.name=name;$('#flowSearchScriptName').value=d.name||name;$('#flowSearchScriptEditor').value=d.script||'';
    state.filters.search=name;state.filters.searchScope='script';syncControls();renderChips();renderFlowSearches();flowSearchStatus('loaded');loadFlows();
  }catch(e){if(current())flowSearchStatus(e.message,true);}
}
async function testFlowSearch(){
  const p=flowSearchPayload();if(!p.name){flowSearchStatus('name required',true);return;}if(!p.script.trim()){flowSearchStatus('script required',true);return;}if(flowSearchTestPending)return;
  const epoch=++flowSearchTestEpoch,editEpoch=flowSearchEditEpoch,button=$('#flowSearchScriptTest');
  const current=()=>epoch===flowSearchTestEpoch&&editEpoch===flowSearchEditEpoch;
  flowSearchTestPending=true;if(button){button.disabled=true;button.setAttribute('aria-busy','true');}flowSearchStatus('testing…');
  try{const d=await api('/api/flow-searches/test',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(p)});if(current())flowSearchStatus(d.valid?'valid':'invalid',!d.valid);}
  catch(e){if(current())flowSearchStatus(e.message,true);}
  finally{if(epoch===flowSearchTestEpoch){flowSearchTestPending=false;if(button){button.disabled=flowSearchMutationPending;button.setAttribute('aria-busy',flowSearchMutationPending?'true':'false');}}}
}
function setFlowSearchMutationPending(pending){flowSearchMutationPending=pending;['#flowSearchScriptTest','#flowSearchScriptSave','#flowSearchScriptDelete'].forEach(sel=>{const button=$(sel),busy=pending||(sel==='#flowSearchScriptTest'&&flowSearchTestPending);if(button){button.disabled=busy;button.setAttribute('aria-busy',busy?'true':'false');}});}
async function saveFlowSearch(){
  const p=flowSearchPayload();if(!p.name){flowSearchStatus('name required',true);return;}if(!p.script.trim()){flowSearchStatus('script required',true);return;}if(flowSearchMutationPending)return;
  const sourceEpoch=flowSearchSourceEpoch;setFlowSearchMutationPending(true);flowSearchLoadEpoch++;flowSearchStatus('saving…');
  let saved=false;
  try{const exists=flowSearchUI.items.some(x=>x.name===p.name);await api(exists?'/api/flow-searches/'+encodeURIComponent(p.name):'/api/flow-searches',{method:exists?'PUT':'POST',headers:{'content-type':'application/json'},body:JSON.stringify(p)});saved=true;if(sourceEpoch===flowSearchSourceEpoch&&$('#flowSearchScriptName')?.value.trim()===p.name){flowSearchUI.name=p.name;flowSearchStatus('saved');}}
  catch(e){if(sourceEpoch===flowSearchSourceEpoch)flowSearchStatus(e.message,true);}
  finally{setFlowSearchMutationPending(false);}
  if(saved)await loadFlowSearches();
}
async function deleteFlowSearch(){
  const name=flowSearchUI.name||($('#flowSearchScriptName')||{}).value.trim();if(!name||flowSearchMutationPending)return;
  const sourceEpoch=flowSearchSourceEpoch;setFlowSearchMutationPending(true);flowSearchLoadEpoch++;
  let deleted=false;
  try{await api('/api/flow-searches/'+encodeURIComponent(name),{method:'DELETE'});deleted=true;flowSearchUI.items=flowSearchUI.items.filter(x=>x.name!==name);if(sourceEpoch===flowSearchSourceEpoch){flowSearchUI.name='';$('#flowSearchScriptName').value='';$('#flowSearchScriptEditor').value='';flowSearchStatus('deleted');}}
  catch(e){if(sourceEpoch===flowSearchSourceEpoch)flowSearchStatus(e.message,true);}
  finally{setFlowSearchMutationPending(false);}
  if(deleted)await loadFlowSearches();else renderFlowSearches();
}
$('#flowSearchScriptList')&&($('#flowSearchScriptList').onchange=e=>{flowSearchEditEpoch++;if(e.target.value)loadFlowSearchSource(e.target.value);else{++flowSearchSourceEpoch;flowSearchUI.name='';$('#flowSearchScriptName').value='';$('#flowSearchScriptEditor').value='def match(flow):\\n  return False';state.filters.search='';state.filters.searchScope='anywhere';syncControls();renderChips();flowSearchStatus('');renderFlowSearches();loadFlows();}});
['#flowSearchScriptName','#flowSearchScriptEditor'].forEach(sel=>{$(sel)?.addEventListener('input',()=>{flowSearchSourceEpoch++;flowSearchEditEpoch++;flowSearchStatus(flowSearchMutationPending?'edited while save pending — save again':'unsaved');});});
$('#flowSearchScriptTest')&&($('#flowSearchScriptTest').onclick=testFlowSearch);
$('#flowSearchScriptSave')&&($('#flowSearchScriptSave').onclick=saveFlowSearch);
$('#flowSearchScriptDelete')&&($('#flowSearchScriptDelete').onclick=deleteFlowSearch);
loadFlowSearches();
if($('#notesFilter'))$('#notesFilter').onclick=()=>{state.notesOnly=!state.notesOnly;const nf=$('#notesFilter');nf.classList.toggle('on',state.notesOnly);nf.setAttribute('aria-pressed',state.notesOnly?'true':'false');renderChips();loadFlows();};
if($('#hideTlsFilter'))$('#hideTlsFilter').onclick=()=>{
  const next=!state.hideTlsFailed;
  if(next&&state.filters.tag==='tls-failed')state.filters.tag='';
  state.hideTlsFailed=next;
  try{localStorage.setItem(HIDE_TLS_KEY,state.hideTlsFailed?'1':'0');}catch(e){}
  syncHideTlsFilter();renderChips();renderTagBar();loadFlows();
};
syncHideTlsFilter();
function syncHideNoiseFilter(){
  const btn=$('#hideNoiseFilter');if(!btn)return;
  btn.classList.toggle('on',!!state.hideBrowserNoise);
  btn.setAttribute('aria-pressed',state.hideBrowserNoise?'true':'false');
}
if($('#hideNoiseFilter'))$('#hideNoiseFilter').onclick=()=>{
  state.hideBrowserNoise=!state.hideBrowserNoise;
  try{localStorage.setItem(HIDE_NOISE_KEY,state.hideBrowserNoise?'1':'0');}catch(e){}
  syncHideNoiseFilter();renderChips();loadFlows();
};
syncHideNoiseFilter();
// syncScopeToggle keeps the In scope only chip's state, icon and label together
// (the old code overwrote the whole button text with a Unicode glyph).
function syncScopeToggle(on){
  state.inScopeOnly=!!on;
  const st=$('#scopeToggle');if(!st)return;
  st.classList.toggle('on',state.inScopeOnly);
  st.setAttribute('aria-pressed',state.inScopeOnly?'true':'false');
  st.innerHTML=icon('scope')+' In scope only';
}
{const edit=$('#scopeEdit');if(edit)edit.onclick=()=>{const open=getShellApi().openSettings;if(open)open('scope');};}
// One-time tip: the project-wide scope switch lives in the Flight Bar now.
// Seen-state is a per-viewer convenience, so every storage touch is guarded.
// Only a returning viewer (one with saved History preferences) knew the old
// place, so a first-run user is not told that something "moved".
{
  const KEY='interseptor.coach.scopeSwitch';
  let seen=true;try{seen=localStorage.getItem(KEY)==='1'||![FLOW_COLS_KEY,FLOW_COLW_KEY,HIDE_TLS_KEY,'inspect.height'].some(k=>localStorage.getItem(k)!==null);}catch(e){}
  const anchor=$('#scopeEdit');
  if(!seen&&anchor&&anchor.parentNode){
    const tip=document.createElement('span');
    tip.id='scopeCoach';tip.className='coach-tip hint';tip.setAttribute('role','note');
    tip.appendChild(document.createTextNode('The scope switch moved to the Scope chip in the bar above. '));
    const ok=document.createElement('button');
    ok.type='button';ok.className='btn xs';ok.textContent='Got it';
    ok.onclick=()=>{try{localStorage.setItem(KEY,'1');}catch(e){}tip.remove();$('#scopeToggle')?.focus();};
    tip.appendChild(ok);
    anchor.parentNode.insertBefore(tip,anchor.nextSibling);
  }
}
$('#scopeToggle').onclick=()=>{
  syncScopeToggle(!state.inScopeOnly);
  renderChips();
  loadFlows();
};
function syncSourceFilters(){
  const mf=$('#manualFilter');
  if(mf){mf.classList.toggle('on',state.showManual);mf.setAttribute('aria-pressed',state.showManual?'true':'false');}
  const af=$('#aiFilter');
  if(af){af.classList.toggle('on',state.showAI);af.setAttribute('aria-pressed',state.showAI?'true':'false');}
  const cf=$('#histCollFilter');
  if(cf){cf.classList.toggle('on',state.showCollection);cf.setAttribute('aria-pressed',state.showCollection?'true':'false');}
}
export { syncSourceFilters };
$('#manualFilter')&&($('#manualFilter').onclick=()=>{state.showManual=!state.showManual;syncSourceFilters();renderChips();loadFlows();});
$('#aiFilter')&&($('#aiFilter').onclick=()=>{state.showAI=!state.showAI;syncSourceFilters();renderChips();loadFlows();});
$('#histCollFilter')&&($('#histCollFilter').onclick=()=>{state.showCollection=!state.showCollection;syncSourceFilters();renderChips();loadFlows();});
 syncSourceFilters();
export function saveNote(){
  const flowId=state.selId,detail=state.detail;
  if(!flowId)return Promise.resolve();
  const note=$('#noteInput').value;
  const editorGeneration=noteEditorGeneration(flowId);
  if(detail&&note===(detail.note||'')&&!noteSaveTails.has(flowId)){
    noteDrafts.delete(flowId);renderFlowNoteStatus(flowId);return Promise.resolve();
  }
  const draft={value:note,saving:true,error:''};
  noteDrafts.set(flowId,draft);renderFlowNoteStatus(flowId);
  const previous=noteSaveTails.get(flowId)||Promise.resolve();
  const save=previous.then(async()=>{
    try{
      await api('/api/flows/'+flowId+'/note',{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify({note})});
      if(detail)detail.note=note;
      const fl=flowStore.byId.get(flowId);
      if(fl){fl.note=note;patchFlowRow(fl);}
      if(noteDrafts.get(flowId)===draft)noteDrafts.delete(flowId);
      if(state.selId===flowId&&noteEditorGeneration(flowId)===editorGeneration&&$('#noteInput').value===note){
        if(state.detail)state.detail.note=note;
        renderFlowNoteStatus(flowId,true);
      }
    }catch(e){
      draft.saving=false;draft.error=e.message||'Could not save';
      renderFlowNoteStatus(flowId);
    }
  });
  const tail=save.catch(()=>{});
  noteSaveTails.set(flowId,tail);
  tail.finally(()=>{if(noteSaveTails.get(flowId)===tail)noteSaveTails.delete(flowId);});
  return save;
}
$('#noteInput').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();$('#noteInput').blur();}});
$('#noteInput').addEventListener('input',()=>{
  const flowId=state.selId;if(!flowId)return;
  noteEditorGenerations.set(flowId,noteEditorGeneration(flowId)+1);
  noteDrafts.set(flowId,{value:$('#noteInput').value,error:'',saving:false});
  renderFlowNoteStatus(flowId);
});
$('#noteInput').addEventListener('blur',saveNote);
$('#noteRetry').onclick=saveNote;
/* ---- saved views (one dropdown: apply / save / delete) ---- */
let viewsLoadError=null,viewsLoadEpoch=0,viewsMutationPending=false;
export async function loadViews(){const epoch=++viewsLoadEpoch;try{const d=await api('/api/views');if(epoch!==viewsLoadEpoch||viewsMutationPending)return;viewsLoadError=null;state.views=d.views||[];renderViews();}catch(e){if(epoch!==viewsLoadEpoch||viewsMutationPending)return;viewsLoadError=e;renderViews();}}
// setViewsLabel changes the Views button's text and keeps its chevron icon
// (textContent would delete the <svg> child).
function setViewsLabel(btn,txt){
  const t=[...btn.childNodes].find(n=>n.nodeType===3&&n.data.trim());
  if(t)t.data=txt+' ';else btn.insertBefore(document.createTextNode(txt+' '),btn.firstChild);
}
export function renderViews(){
  const btn=$('#viewsBtn'); if(!btn)return;
  if(viewsLoadError){setViewsLabel(btn,'Views !');btn.title='Saved views unavailable: '+(viewsLoadError.message||viewsLoadError)+' — click to retry';return;}
  const n=state.views.length;
  const txt=n?('Views · '+n):'Views';
  setViewsLabel(btn,txt);
  btn.title=n?(n+' saved view'+(n===1?'':'s')+' — click to apply, save, or delete'):'No saved views yet — click to save the current filters as a view';
}
function applyView(v){
  let f={};try{f=JSON.parse(v.data||'{}');}catch(e){}
  state.filters={scheme:f.scheme||'',method:f.method||'',status:f.status||'',search:f.search||'',searchScope:f.searchScope||'anywhere',host:f.host||'',tag:f.tag||'',color:f.color||'',exclude:Array.isArray(f.exclude)?f.exclude:[]};
  state.inScopeOnly=!!f.inScope;
  state.notesOnly=!!f.notesOnly;
  state.showManual=f.showManual!==false;state.showAI=f.showAI!==false;state.showCollection=f.showCollection!==false;
  state.hideTlsFailed=f.hideTlsFailed!==false;
  state.hideBrowserNoise=!!f.hideBrowserNoise;
  const notes=$('#notesFilter');if(notes){notes.classList.toggle('on',state.notesOnly);notes.setAttribute('aria-pressed',state.notesOnly?'true':'false');}
  syncSourceFilters();syncHideTlsFilter();syncHideNoiseFilter();
  syncControls();syncScopeToggle(state.inScopeOnly);
  renderChips();renderTagBar();loadFlows();
  toast('applied view: '+v.name);
}
async function saveCurrentView(){
  const name=await uiPrompt({title:'Save current filters as a view',placeholder:'view name'});if(!name)return;
  if(viewsMutationPending)return;
  const data={...state.filters,inScope:state.inScopeOnly,notesOnly:state.notesOnly,showManual:state.showManual,showAI:state.showAI,showCollection:state.showCollection,hideTlsFailed:state.hideTlsFailed,hideBrowserNoise:!!state.hideBrowserNoise};
  viewsMutationPending=true;viewsLoadEpoch++;if($('#viewsBtn'))$('#viewsBtn').disabled=true;
  try{await api('/api/views',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({name,data})});toast('view saved');}
  catch(e){toastError('Save view failed',e);}
  finally{viewsMutationPending=false;if($('#viewsBtn'))$('#viewsBtn').disabled=false;loadViews();}
}
async function deleteView(id,name){
  if(!await uiConfirm('Delete view','Delete saved view <b>'+esc(name)+'</b>?','Delete','btn danger','var(--red)'))return;
  if(viewsMutationPending)return;
  viewsMutationPending=true;viewsLoadEpoch++;if($('#viewsBtn'))$('#viewsBtn').disabled=true;
  try{await api('/api/views/'+id,{method:'DELETE'});toast('view deleted');}
  catch(e){toastError('Delete view failed',e);}
  finally{viewsMutationPending=false;if($('#viewsBtn'))$('#viewsBtn').disabled=false;loadViews();}
}
function openViewsMenu(){
  const btn=$('#viewsBtn'); if(!btn)return;
  btn.setAttribute('aria-haspopup','menu');
  {const cp=$('#colPicker'),cpb=$('#colPickerBtn');if(cp)cp.style.display='none';if(cpb)cpb.setAttribute('aria-expanded','false');} // Views joins the toolbar menu group
  const r=btn.getBoundingClientRect();
  const sections=[];
  if(viewsLoadError){
    sections.push({head:'SAVED VIEWS UNAVAILABLE',items:[{label:'Retry loading saved views',act:loadViews}]});
  }else if(state.views.length){
    sections.push({head:'APPLY VIEW',items:state.views.map(v=>({label:v.name,act:()=>applyView(v)}))});
    sections.push({head:'DELETE VIEW',items:state.views.map(v=>({label:v.name,danger:true,act:()=>deleteView(v.id,v.name)}))});
  }
  if(!viewsLoadError)sections.push({items:[{label:'Save current filters as a view…',act:saveCurrentView}]});
  openCtxMenu(r.left, r.bottom+2, sections, btn);
}
$('#viewsBtn')&&($('#viewsBtn').onclick=e=>{e.stopPropagation();openViewsMenu();});
/* ---- target scope ---- */
let scopeLoadEpoch=0,scopeMutationEpoch=0,scopeMutationLanes=new Map(),scopeMutationRevision=new Map(),scopeDrafts=new Map();
export async function loadScope(){
  const epoch=++scopeLoadEpoch,mutationSnapshot=scopeMutationEpoch;
  const loadState=$('#scopeLoadState');
  try{
    const d=await api('/api/scope');
    if(epoch!==scopeLoadEpoch||mutationSnapshot!==scopeMutationEpoch||scopeMutationLanes.size)return;
    if(loadState)loadState.style.display='none';
    const changed=JSON.stringify(state.scope)!==JSON.stringify(d.rules||[]);
    state.scope=d.rules||[];
    scopeLoaded=true;
    // Events replayed after an in-flight loadFlows() are judged against the rules
    // held at that moment; a changed rule set needs one more window fetch.
    if(changed&&state.inScopeOnly)scheduleReload();
    renderScope();
  }catch(e){
    if(epoch===scopeLoadEpoch&&!scopeMutationLanes.size)renderLoadError(loadState,'Scope',e,loadScope,state.scope.length>0);
  }
}
export async function addHostToScope(host){
  try{await scopeMutation(0,()=>api('/api/scope',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({action:'include',host:host,enabled:true})}));
    toast('added '+host+' to scope — turn on In scope only to focus');}
  catch(e){if(e&&e.status===409)toast(host+' is already in scope');else toastError('Add to scope failed',e);}
}
export function renderScope(){
  const body=$('#scopeBody');if(!body)return;
  const active=document.activeElement;
  const activeRow=active?.closest?.('#scopeBody tr[data-id]');
  const focus={id:activeRow?.dataset.id||'',key:active?.dataset?.k||'',start:active?.selectionStart,end:active?.selectionEnd};
  const warn=$('#scopeDupWarn');
  const rows=state.scope.map(r=>({...r,...(scopeDrafts.get(r.id)||{})}));
  const enabled=rows.filter(r=>r.enabled);
  const dup=enabled.filter((r,i,a)=>a.findIndex(x=>x.action===r.action&&x.host===r.host&&x.path===r.path&&x.scheme===r.scheme&&x.port===r.port)!==i);
  if(warn){
    if(dup.length){
      warn.style.display='block';
      warn.textContent=`Duplicate scope rule${dup.length===1?'':'s'} detected — only one is needed.`;
    }else warn.style.display='none';
  }
  if(!state.scope.length){body.innerHTML='<tr><td colspan="6" class="hint scope-empty">No scope rules — everything is in scope.</td></tr>';return;}
  body.innerHTML=rows.map(r=>`<tr data-id="${r.id}">
    <td><input type="checkbox" aria-label="Enable scope rule ${r.id}" ${r.enabled?'checked':''} data-k="enabled"></td>
    <td><select data-k="action" aria-label="Scope rule ${r.id} action"><option value="include" ${r.action==='include'?'selected':''}>include</option><option value="exclude" ${r.action==='exclude'?'selected':''}>exclude</option></select></td>
    <td><input type="text" data-k="host" aria-label="Scope rule ${r.id} host" value="${escAttr(r.host)}" placeholder="*.example.com"></td>
    <td><input type="text" data-k="path" aria-label="Scope rule ${r.id} path" value="${escAttr(r.path)}" placeholder="/"${r.pathWarning?` title="${escAttr(r.pathWarning)}"`:''}></td>
    <td><input type="text" data-k="scheme" aria-label="Scope rule ${r.id} scheme" value="${escAttr(r.scheme)}" placeholder="any"></td>
    <td><button class="btn danger" data-del="${r.id}" data-k="delete" aria-label="Delete scope rule ${r.id}">Delete</button></td></tr>`).join('');
  body.querySelectorAll('tr').forEach(tr=>{const id=Number(tr.dataset.id);
    tr.querySelectorAll('input[data-k],select[data-k]').forEach(inp=>{inp.addEventListener('input',()=>rememberScopeDraft(id,tr));inp.addEventListener('change',()=>updateScope(id,tr));});});
  body.querySelectorAll('[data-del]').forEach(b=>b.onclick=()=>deleteScope(Number(b.dataset.del)));
  if(focus.id&&focus.key)requestAnimationFrame(()=>{const el=body.querySelector(`tr[data-id="${focus.id}"] [data-k="${focus.key}"]`);if(!el)return;el.focus({preventScroll:true});if(typeof focus.start==='number'&&el.setSelectionRange)el.setSelectionRange(focus.start,focus.end);});
}
function scopeMutation(id,work){
  scopeMutationEpoch++;
  const rev=(scopeMutationRevision.get(id)||0)+1;scopeMutationRevision.set(id,rev);
  const prior=scopeMutationLanes.get(id)||Promise.resolve();
  const next=prior.catch(()=>{}).then(work);
  scopeMutationLanes.set(id,next);
  return next.finally(()=>{if(scopeMutationLanes.get(id)!==next)return;scopeMutationLanes.delete(id);if(!scopeMutationLanes.size)loadScope();});
}
function rememberScopeDraft(id,tr){
  const get=k=>tr.querySelector(`[data-k="${k}"]`);
  const draft={id,action:get('action').value,host:get('host').value.trim(),path:get('path').value.trim(),scheme:get('scheme').value.trim(),enabled:get('enabled').checked,port:0};
  scopeDrafts.set(id,draft);return draft;
}
async function updateScope(id,tr){
  const upd=rememberScopeDraft(id,tr),pending=scopeMutation(id,()=>api('/api/scope/'+id,{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify(upd)})),revision=scopeMutationRevision.get(id);
  try{const saved=await pending;if(revision===scopeMutationRevision.get(id)&&scopeDrafts.get(id)===upd){scopeDrafts.delete(id);if(saved&&saved.pathWarning)toast('Scope rule saved. '+saved.pathWarning,'warn');else toast('scope saved');}}
  catch(e){if(revision===scopeMutationRevision.get(id)){if(scopeDrafts.get(id)===upd){scopeDrafts.delete(id);renderScope();}toastError('Scope rule not saved',e);}}
}
async function deleteScope(id){
  const hadDraft=scopeDrafts.has(id),draftAtDelete=scopeDrafts.get(id);
  const pending=scopeMutation(id,()=>api('/api/scope/'+id,{method:'DELETE'})),revision=scopeMutationRevision.get(id);
  try{await pending;if(revision===scopeMutationRevision.get(id))scopeDrafts.delete(id);}
  catch(e){
    if(revision===scopeMutationRevision.get(id)&&hadDraft&&scopeDrafts.get(id)===draftAtDelete){scopeDrafts.delete(id);renderScope();}
    if(revision===scopeMutationRevision.get(id))toastError('Scope rule not deleted',e);
  }
}
let scopeAddInFlight=false,scopeAddEpoch=0;
function setScopeAddState(stateName){const b=$('#addScopeBtn');if(!b)return;b.disabled=stateName==='pending';b.setAttribute('aria-busy',stateName==='pending'?'true':'false');b.textContent=stateName==='pending'?'Adding…':stateName==='success'?'Added':'+ Add';}
$('#addScopeBtn').onclick=async()=>{
  if(scopeAddInFlight)return;
  const rule={action:$('#newScopeAction').value,host:$('#newScopeHost').value.trim(),path:$('#newScopePath').value.trim(),scheme:'',enabled:true,port:0};
  if(!rule.host&&!rule.path){toast('host or path required');return;}
  scopeAddInFlight=true;const addEpoch=++scopeAddEpoch;setScopeAddState('pending');
  try{const saved=await scopeMutation(0,()=>api('/api/scope',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(rule)}));
    $('#newScopeHost').value='';$('#newScopePath').value='';
    // "/admin/" is slash-wrapped, so the server reads it as an unanchored regex; say so once, with the anchored form.
    if(saved&&saved.pathWarning)toast('Scope rule added. '+saved.pathWarning,'warn');else toast('scope rule added');
    setScopeAddState('success');}catch(e){if(e&&e.status===409)toast('That scope rule already exists','warn');else toastError('Add scope rule failed',e);setScopeAddState('idle');}
  finally{scopeAddInFlight=false;if($('#addScopeBtn')?.textContent==='Added')setTimeout(()=>{if(addEpoch===scopeAddEpoch)setScopeAddState('idle');},600);}
};
/* ---- filters: chips + apply/clear, kept in sync with the toolbar controls ---- */
export function syncControls(){
  $('#fMethod').value=state.filters.method;
  $('#fStatus').value=state.filters.status;
  $('#fSearch').value=state.filters.search;
  const ss=$('#fSearchScope');if(ss)ss.value=state.filters.searchScope||'anywhere';
  syncSearchPlaceholder();
}
export function setFilter(key,val){
  if(key==='tag'&&val==='tls-failed'){
    state.hideTlsFailed=false;
    try{localStorage.setItem(HIDE_TLS_KEY,'0');}catch(e){}
  }
  state.filters[key]=val;syncControls();syncHideTlsFilter();renderChips();renderTagBar();loadFlows();
}
export function clearFilter(key){
  // The search chip clears the positive query only: the excluded terms are separate
  // chips, and clicking this one must not quietly bring the noise back.
  if(key==='search'&&state.filters.searchScope!=='script'){const kept=onlyExcludedTerms(state.filters.search);if(kept&&kept!==state.filters.search)return setFilter('search',kept);}
  setFilter(key,'');
}
export function clearAllFilters(){
  state.filters={scheme:'',search:'',searchScope:'anywhere',method:'',status:'',host:'',tag:'',color:'',exclude:[]};
  state.notesOnly=false;state.showManual=true;state.showAI=true;state.showCollection=true;state.inScopeOnly=false;state.hideBrowserNoise=false;
  try{localStorage.setItem(HIDE_NOISE_KEY,'0');}catch(e){}
  syncSourceFilters();syncHideTlsFilter();syncHideNoiseFilter();
  {const nf=$('#notesFilter');if(nf){nf.classList.remove('on');nf.setAttribute('aria-pressed','false');}}
  syncScopeToggle(false);
  syncControls();renderChips();renderTagBar();loadFlows();
}
export function anyFilter(){const f=state.filters;return !!(f.scheme||f.method||f.status||f.host||hasEffectiveSearch(f)||f.tag||(f.exclude&&f.exclude.length)||state.notesOnly||state.inScopeOnly||!state.showManual||!state.showAI||state.hideBrowserNoise||!state.showCollection);}
// filterByTag toggles the History tag filter (click a tag chip to filter; click the
// active one again to clear).
export function filterByTag(t){setFilter('tag',state.filters.tag===t?'':t);}
export function filterByColor(c){setFilter('color',state.filters.color===c?'':c);}
// parseTags splits a comma/space/semicolon-separated tag string into a list.
function parseTags(s){return String(s||'').split(/[,;\s]+/).map(x=>x.trim()).filter(Boolean);}
// tagFlowPrompt edits one flow's tags — prefilled with its current tags, so removing
// a tag is just deleting it from the field. Replaces the flow's tag set (PUT).
const FLOW_COLORS=['red','orange','yellow','green','blue','purple'];
function flowColorItems(ids){return [{label:'Clear color',act:()=>setFlowColor(ids,'')},...FLOW_COLORS.map(color=>({label:color,act:()=>setFlowColor(ids,color)}))];}
async function setFlowColor(ids,color){
  try{
    const path=ids.length===1?'/api/flows/'+ids[0]+'/color':'/api/flows/color';
    const body=ids.length===1?{color}:{ids,color};
    await api(path,{method:ids.length===1?'PUT':'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
    for(const id of ids){const f=flowStore.byId.get(id);if(f)f.color=color;}
    refreshVisibleRows();toast(color?'highlighted '+ids.length+' flow'+(ids.length===1?'':'s')+' '+color:'cleared flow highlight','success');
  }catch(e){toastError('Set flow color failed',e);}
}
export function applyFlowColorEvent(ids,color){
  let changed=false;
  for(const id of ids||[]){const f=flowStore.byId.get(Number(id));if(f){f.color=String(color||'');changed=true;}}
  if(changed){refreshVisibleRows();if(state.filters.color)loadFlows();}
}
function flowColorRoot(f){
  const ids=state.selected?.size>1&&state.selected.has(f.id)?[...state.selected]:[f.id];
  const children=flowColorItems(ids);
  children.push({sep:true},{label:'Filter by this color',act:()=>filterByColor(f.color||'')});
  return {label:'Highlight color',icon:'appearance',val:f.color||'none',children};
}
async function tagFlowPrompt(f){
  const cur=(f.tags||[]).join(' ');
  const v=await uiPrompt({title:'Tag flow #'+f.id,value:cur,placeholder:'space- or comma-separated, e.g. auth idor'});
  if(v==null)return;
  try{await api('/api/flows/'+f.id+'/tags',{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify({tags:parseTags(v)})});}
  catch(e){toastError('Tag failed',e);}
}
// tagSelectionPrompt ADDS tags to every selected flow (doesn't clobber existing).
async function tagSelectionPrompt(){
  const ids=[...state.selected];if(!ids.length)return;
  const v=await uiPrompt({title:'Tag '+ids.length+' selected flows',placeholder:'tags to add, e.g. auth candidate'});
  if(v==null)return;
  const add=parseTags(v);if(!add.length)return;
  await mutateFlowTags(ids,{add});
}
// tagSelectionRemovePrompt removes one tag from every selected flow.
async function tagSelectionRemovePrompt(){
  const ids=[...state.selected];if(!ids.length)return;
  const v=await uiPrompt({title:'Remove tag from '+ids.length+' selected flows',placeholder:'tag to remove, e.g. auth'});
  if(v==null)return;
  const remove=parseTags(v);if(!remove.length)return;
  await mutateFlowTags(ids,{remove});
}
// Negative filters: exclude rows matching {field,value}. Toggles off if already present.
export function addExclude(field,value){
  if(value==null||value==='')return;
  const ex=state.filters.exclude||(state.filters.exclude=[]);
  const i=ex.findIndex(e=>e.field===field&&String(e.value)===String(value));
  if(i>=0)ex.splice(i,1); else ex.push({field,value:String(value)});
  renderChips();loadFlows();
}
export function removeExclude(i){state.filters.exclude.splice(i,1);renderChips();loadFlows();}
// removeSearchTerm drops one "-term" from the search box, leaving the query and the
// other exclusions as typed.
function removeSearchTerm(i){setFilter('search',withoutSearchTerm(state.filters.search,i));}
export function renderChips(){
  const f=state.filters,box=$('#chips'),items=[];
  const add=(k,label,val)=>{if(val)items.push(`<span class="chip"><span>${label} <b>${esc(val)}</b></span><button type="button" class="x" data-clear="${k}" title="Remove filter" aria-label="Remove ${escAttr(k)} filter">${icon('close')}</button></span>`);};
  add('scheme','scheme',f.scheme);
  add('method','method',f.method);
  add('status','status',f.status?f.status+'xx':'');
  add('host','host',f.host);
  add('tag','<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-tag"/></svg>',f.tag);
  add('color','color',f.color);
  // The search box carries exclusions too ("-.jpg -analytics"), except in
  // saved-script mode where the box holds one script name.
  const searchTerms=f.searchScope==='script'?{positive:String(f.search||'').trim(),exclude:[]}:splitSearchTerms(f.search);
  add('search',{body:'body',id:'id',script:'saved search'}[f.searchScope]||'search',searchTerms.positive);
  searchTerms.exclude.forEach((term,i)=>{items.push(`<span class="chip not"><span>excluding <b>${esc(term)}</b></span><button type="button" class="x" data-exterm="${i}" title="Remove exclusion" aria-label="Stop excluding ${escAttr(term)}">${icon('close')}</button></span>`);});
  (f.exclude||[]).forEach((e,i)=>{items.push(`<span class="chip not"><span>${esc(e.field)} ≠ <b>${esc(e.value)}</b></span><button type="button" class="x" data-ex="${i}" title="Remove exclusion" aria-label="Remove ${escAttr(e.field)} exclusion">${icon('close')}</button></span>`);});
  // Source, notes and scope toggles live elsewhere (toolbar chip, Filters popover),
  // so an active one also shows here as a removable chip: removal clicks the toggle.
  [[state.inScopeOnly,'#scopeToggle','in scope only'],[state.hideBrowserNoise,'#hideNoiseFilter','hiding browser noise'],[state.notesOnly,'#notesFilter','with notes'],[!state.showManual,'#manualFilter','hiding manual'],[!state.showAI,'#aiFilter','hiding external agent'],[!state.showCollection,'#histCollFilter','hiding collections']].forEach(([on,sel,label])=>{
    if(on)items.push(`<span class="chip"><span><b>${esc(label)}</b></span><button type="button" class="x" data-toggle="${sel}" title="Remove filter" aria-label="Remove ${escAttr(label)} filter">${icon('close')}</button></span>`);
  });
  const clearableCount=items.length;
  if(state.hideTlsFailed)items.push(`<span class="chip"><span>hiding <b>TLS</b> failures</span><button type="button" class="x" id="chipHideTlsClear" title="Show TLS failures" aria-label="Show TLS failures">${icon('close')}</button></span>`);
  const hasFilters=items.length>0;
  if(clearableCount>0)items.push(`<button class="chip-clear" id="chipsClear" title="Remove all filters">Clear all ${icon('close')}</button>`);
  const nextHTML=items.join('');
  syncFiltersButton();
  if(box._chipsHTML===nextHTML)return;
  box._chipsHTML=nextHTML;
  box.innerHTML=nextHTML;
  box.classList.toggle('has',hasFilters);
  const bar=$('#activeFilterBar');if(bar)bar.hidden=!hasFilters;
  box.querySelectorAll('[data-toggle]').forEach(x=>x.onclick=()=>{$(x.dataset.toggle)?.click();});
  box.querySelectorAll('[data-clear]').forEach(x=>x.onclick=()=>clearFilter(x.dataset.clear));
  box.querySelectorAll('[data-ex]').forEach(x=>x.onclick=()=>removeExclude(Number(x.dataset.ex)));
  box.querySelectorAll('[data-exterm]').forEach(x=>x.onclick=()=>removeSearchTerm(Number(x.dataset.exterm)));
  const htc=$('#chipHideTlsClear');if(htc)htc.onclick=()=>{state.hideTlsFailed=false;try{localStorage.setItem(HIDE_TLS_KEY,'0');}catch(e){}syncHideTlsFilter();renderChips();loadFlows();};
  const cc=$('#chipsClear');if(cc)cc.onclick=clearAllFilters;
}
/* ---- right-click context menu ---- */
export const ctx=$('#ctxmenu');
const hideCtx=hideCtxMenu;
const openMenu=openCtxMenu;
// isIPHost reports whether h is an IP literal / localhost (so "domain" actions,
// which only make sense for DNS names, are suppressed).
function isIPHost(h){return !h||/^\d{1,3}(\.\d{1,3}){3}$/.test(h)||h.includes(':')||h==='localhost';}
// Second-level public suffixes so "domain" picks app.acme.co.uk → *.acme.co.uk,
// not the useless *.co.uk. Heuristic, not a full PSL — good enough for filtering.
const TWO_LEVEL_TLD=new Set(['co','com','org','net','gov','edu','ac','mil','or','ne','go']);
function registrableDomain(host){
  if(isIPHost(host))return '';
  const p=host.split('.').filter(Boolean);
  if(p.length<=2)return host;
  if(p.length>=3&&TWO_LEVEL_TLD.has(p[p.length-2])&&p[p.length-1].length<=3)return p.slice(-3).join('.');
  return p.slice(-2).join('.');
}
function looksLikeHost(s){return /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(s)&&!s.includes(' ');}
function deleteHost(f){
  return async()=>{
    const hstats=retentionStats&&retentionStats.hosts&&retentionStats.hosts.find(x=>x.host===f.host);
    const flowCount=hstats?hstats.flows:'all';
    const confirmed=await uiConfirm('Delete flows from '+esc(f.host),
      'Permanently delete '+flowCount+' flow'+(flowCount===1?'':'s')+' from <b style="color:var(--accent)">'+esc(f.host)+'</b>?<br>This cannot be undone.',
      'Delete','btn danger','var(--red)');
    if(!confirmed)return;
    try{
      const r=await api('/api/flows/purge',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({hosts:[f.host],mode:'delete'})});
      toast('deleted '+r.deleted+' flow'+(r.deleted===1?'':'s'));
      if(state.detail?.host===f.host)closeInspector();
      loadRetention();loadFlows();
    }catch(e){toastError('Purge failed',e);}
  };
}

// A replay link opens Interseptor's confirm page (GET /replay/{id}); clicking
// "Replay now" there re-sends this exact request — the easy way to re-fire a POST
// you can't reproduce from a browser URL bar. session=current runs it under the
// active session/auth; session=flow replays it exactly as captured.
function replayLink(f,session){return location.origin+'/replay/'+f.id+'?session='+session;}
function copyReplayLink(f,session){copyText(replayLink(f,session),'replay link copied');}
function sessionInspectionSelection(id){
  return state.selected?.size>1&&state.selected.has(id)?[...state.selected]:[id];
}
async function exportRawFlow(f,side,variant=''){
  try{
    const query=new URLSearchParams({side});
    if(variant)query.set('variant',variant);
    const raw=await api('/api/flows/'+f.id+'/raw?'+query.toString());
    const host=(f.host||'flow').replace(/[^a-z0-9.-]+/gi,'_');
    const method=(f.method||'HTTP').replace(/[^a-z0-9]+/gi,'_');
    const suffix=variant==='original'?'_original':'';
    const name=`flow-${f.id}_${host}_${method}_${side}${suffix}.http`;
    await saveFile(new Blob([raw],{type:'message/http'}),name,'message/http');
    toast('exported '+name);
  }catch(e){if(e&&e.name==='AbortError')return;toastError('Export '+side+(variant?' original':'')+' failed',e);}
}
function rawExportItems(f,side){
  const label=side==='req'?'request':'response';
  const items=[{label:'Export raw '+label,act:()=>exportRawFlow(f,side)}];
  if(hasOriginalSide(f,side))items.push({label:'Export original raw '+label,act:()=>exportRawFlow(f,side,'original')});
  return items;
}
/* ---- categorised flow menus ----
   A flow has roughly forty useful actions. They are grouped into seven or eight
   cascading roots (see js/ctxmenu-model.js, the 7-item rule) so the menu reads as
   a map of what can be done rather than a scrolling list of everything. */

// flowSendRoot — every tool a captured flow can be handed to.
function flowSendRoot(f){
  const ids=_authzIdsCache.filter(id=>!id.broken&&(id.name||id.headers));
  const children=[
    {label:'Repeater',icon:'repeater',act:()=>sendToRepeater(f)},
    {label:'Intruder',icon:'intruder',act:()=>sendToIntruder(f)},
    {label:'Decoder',icon:'decode',act:()=>openDecoder('')},
    {label:'Use as login macro',icon:'key',act:()=>saveLoginMacroFromFlow(f.id)},
  ];
  if(ids.length)children.push({sep:true},{label:'Replay as identity',icon:'identity',children:ids.map(id=>({label:id.name||'(unnamed)',act:()=>sendAsIdentity(f,id)}))});
  return {label:'Send to',icon:'arrow-up',children};
}

// flowCopyRoot — the clipboard and file formats. The fourteen code formats and
// the four image variants each get their own flyout; URL and cURL stay one click
// deep because they are what an operator reaches for most.
function flowCopyRoot(f,side='both'){
  const exportItems=side==='req'?rawExportItems(f,'req'):side==='res'?rawExportItems(f,'res'):[...rawExportItems(f,'req'),{sep:true},...rawExportItems(f,'res')];
  const children=[
    {label:'Code & text format',icon:'copy',children:COPY_AS_KINDS.map(k=>({label:k.label,val:k.key,act:()=>{copyAs(k.kind,[f],{redact:k.redact}).catch(e=>toastError('Copy failed',e));}}))},
    {label:'Image (PNG)',icon:'image',children:flowPngMenuItems(f.id)},
    {label:'Export raw to file',icon:'download',children:exportItems},
    {label:'Replay link',icon:'link',children:[
      {label:'Current session',val:'session=current',act:()=>copyReplayLink(f,'current')},
      {label:"The flow's own session",val:'session=flow',act:()=>copyReplayLink(f,'flow')},
    ]},
    {sep:true},
    {label:'URL',act:()=>copyURL(f)},
    {label:'cURL',act:()=>copyCurl(f)},
  ];
  return {label:'Copy as',icon:'copy',children};
}

// flowEvidenceRoot — what this flow already proves, and how to attach it.
function flowEvidenceRoot(f){
  const ff=flowFindings(f.id);
  const children=ff.map(x=>({label:x.title,icon:'finding',val:x.severity,act:()=>openFinding(x.id)}));
  if(findingsEditable()){
    if(children.length)children.push({sep:true});
    children.push({label:'Attach to a finding',icon:'plus',act:()=>addFlowToFinding(f.id)});
  }
  if(!children.length)children.push({label:'No linked findings',disabled:true});
  return {label:'Evidence & findings',icon:'evidence',val:ff.length?'in '+ff.length:'',children};
}

// flowFilterRoot — narrow History, exclude noise, grow the scope.
function flowFilterRoot(f){
  const dom=registrableDomain(f.host);
  const cls=f.status?Math.floor(f.status/100):0;
  const children=[
    {head:'FILTER',items:[
      {label:'This host',val:f.host,on:state.filters.host===f.host,act:()=>setFilter('host',f.host)},
      dom&&dom!==f.host?{label:'This domain (+subs)',val:dom,on:state.filters.host===dom,act:()=>setFilter('host',dom)}:null,
      {label:'This path',val:f.path,act:()=>setFilter('search',formatSearchLiteral(f.path))},
      {label:'This method',val:f.method,on:state.filters.method===f.method,act:()=>setFilter('method',f.method)},
      cls?{label:'This status class',val:cls+'xx',on:state.filters.status===String(cls),act:()=>setFilter('status',String(cls))}:null,
    ]},
    {head:'EXCLUDE',items:[
      {label:'This host',val:f.host,danger:true,act:()=>addExclude('host',f.host)},
      {label:'This path',val:f.path,danger:true,act:()=>addExclude('path',f.path)},
      {label:'This method',val:f.method,danger:true,act:()=>addExclude('method',f.method)},
      f.status?{label:'This status',val:String(f.status),danger:true,act:()=>addExclude('status',String(f.status))}:null,
    ]},
    {head:'SCOPE',items:[
      {label:'Add host to scope',icon:'scope',val:f.host,act:()=>addHostToScope(f.host)},
      dom&&dom!==f.host?{label:'Add domain to scope',icon:'scope',val:'*.'+dom,act:()=>addHostToScope('*.'+dom)}:null,
    ]},
    anyFilter()?{items:[{label:'Clear all filters',icon:'close',act:clearAllFilters}]}:null,
  ].filter(Boolean);
  return {label:'Filter & scope',icon:'filter',children};
}

// flowTagRoot — filter by, remove, or add tags (to this flow or the selection).
function flowTagRoot(f){
  const targets=tagActionTargets(f.id);
  const n=targets.length;
  const own=(f.tags||[]);
  const children=[];
  own.forEach(t=>{
    children.push({label:'Filter · '+t,icon:'tag',on:state.filters.tag===t,act:()=>filterByTag(t)});
    children.push({label:'Remove · '+t,danger:true,val:n>1?n+' flows':'',act:()=>mutateFlowTags(targets,{remove:[t]})});
  });
  if(own.length)children.push({sep:true});
  const selN=(state.selected&&state.selected.size>1&&state.selected.has(f.id))?state.selected.size:0;
  children.push({label:selN?('Tag '+selN+' selected…'):'Tag…',icon:'tag',act:()=>selN?tagSelectionPrompt():tagFlowPrompt(f)});
  if(selN)children.push({label:'Remove tag from '+selN+' selected…',danger:true,act:()=>tagSelectionRemovePrompt()});
  return {label:'Tags',icon:'tag',val:own.length?own.join(' '):'',children};
}

// flowAnalyseRoot — the read-only analyses that start from one captured flow.
function flowAnalyseRoot(f){
  const multi=state.selected?.size>1&&state.selected.has(f.id);
  return {label:'Analyse',icon:'timeline',children:[
    {label:'Inspect session timeline',icon:'timeline',val:multi?`${state.selected.size} selected captures`:'selected capture',act:()=>openSessionInspector(sessionInspectionSelection(f.id))},
    {label:'Auth timeline from this flow',icon:'timeline',val:'read-only',act:()=>openAuthTimeline(f.id)},
    {label:'Authz differential matrix',icon:'lock-open',val:'roles',act:()=>openAuthz(f.id)},
  ]};
}

// flowDeleteRoot — destructive, so it is the last root and always confirms.
function flowDeleteRoot(f){
  return {label:'Delete',icon:'trash',danger:true,children:[
    {label:'This flow',icon:'trash',val:'#'+f.id,danger:true,act:()=>deleteOneFlow(f)},
    {label:'All flows from this host',icon:'trash',val:f.host,danger:true,act:deleteHost(f)},
  ]};
}

async function deleteOneFlow(f){
  const ok=await uiConfirm('Delete flow #'+f.id+'?','This permanently removes the capture and its stored bodies. It cannot be undone.','Delete','btn btn-danger');
  if(!ok)return;
  try{
    const r=await api('/api/flows/delete',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({ids:[f.id]})});
    if(state.selId===f.id){state.selId=null;closeInspector();onAuthzSelectionChanged();}
    state.selected.delete(f.id);updateSelBar();loadFlows();
    toast('deleted '+(r.deleted!=null?r.deleted:1)+' flow');
  }catch(e){toastError('Delete failed',e);}
}

// flowColumnRoot — the actions keyed to the column that was right-clicked, so
// right-clicking a host offers host actions and a status offers status filters.
function flowColumnRoot(f,field){
  const dom=registrableDomain(f.host);
  if(field==='host'||field==='scheme'||field==='id'){
    const items=[
      {label:'Filter this host',val:f.host,on:state.filters.host===f.host,act:()=>setFilter('host',f.host)},
      {label:'Exclude this host',val:f.host,danger:true,act:()=>addExclude('host',f.host)},
      {label:'Add host to scope',icon:'scope',val:f.host,act:()=>addHostToScope(f.host)},
    ];
    if(dom&&dom!==f.host){
      items.push({label:'Filter domain',val:dom+' (+subs)',act:()=>setFilter('host',dom)});
      items.push({label:'Add domain to scope',icon:'scope',val:'*.'+dom,act:()=>addHostToScope('*.'+dom)});
    }
    items.push({sep:true},{label:'Delete all from host',icon:'trash',val:f.host,danger:true,act:deleteHost(f)});
    return {label:'Host',icon:'globe',val:f.host,children:items};
  }
  if(field==='status'){
    const cls=f.status?Math.floor(f.status/100):0;
    if(!cls)return {label:'Status',val:'no response yet',disabled:true};
    return {label:'Status',icon:'info',val:String(f.status),children:[
      {label:'Filter status class',val:cls+'xx',on:state.filters.status===String(cls),act:()=>setFilter('status',String(cls))},
      {label:'Exclude this status',val:String(f.status),danger:true,act:()=>addExclude('status',String(f.status))},
    ]};
  }
  if(field==='method'){
    return {label:'Method',val:f.method,children:[
      {label:'Filter method',val:f.method,on:state.filters.method===f.method,act:()=>setFilter('method',f.method)},
      {label:'Exclude method',val:f.method,danger:true,act:()=>addExclude('method',f.method)},
    ]};
  }
  if(field==='path'){
    return {label:'Path',val:f.path,children:[
      {label:'Filter path',val:f.path,act:()=>setFilter('search',formatSearchLiteral(f.path))},
      {label:'Exclude path',val:f.path,danger:true,act:()=>addExclude('path',f.path)},
      {label:'Copy path',icon:'copy',act:()=>copyText(f.path,'path copied')},
    ]};
  }
  // mime/size/time columns have no column-specific action; the roots below cover them.
  return null;
}

async function saveLoginMacroFromFlow(id){
  try{
    await api('/api/session/login/from-flow/'+id,{method:'POST'});
    toast('login macro saved — Settings → Session');
    document.querySelector('.tab[data-tab="settings"]').click();
    const b=document.querySelector('#setNav button[data-sec="session"]');if(b)b.click();
  }catch(e){toastError('Save login macro failed',e);}
}

// showCtx builds the history-row menu: the column that was clicked first, then
// the flow-wide roots. Seven or eight roots, never a flat list of forty.
export function showCtx(x,y,f,field){
  if(!f)return;
  const column=flowColumnRoot(f,field);
  const items=[
    column,
    flowSendRoot(f),
    flowCopyRoot(f,'both'),
    flowEvidenceRoot(f),
    flowColorRoot(f),
    flowFilterRoot(f),
    flowTagRoot(f),
    flowAnalyseRoot(f),
    flowDeleteRoot(f),
  ].filter(Boolean);
  const abItems=abilityFlowContextItems(f);
  if(abItems.length)items.push({label:'Abilities',icon:'abilities',children:abItems});
  openMenu(x,y,[{head:(f.method||'')+' '+(f.host||'')+(f.path||''),items}]);
}

// showInspectorCtx is the request/response pane menu: the selection first (that
// is why the operator right-clicked), then the pane's own copies, then the same
// flow roots so no action is only reachable from the row.
export function showInspectorCtx(x,y,side){
  const f=flowStore.byId.get(state.selId)||state.detail;
  if(!f)return;
  const curSide=side==='resp'?'res':side;
  const view=$(curSide==='req'?'#reqView':'#resView');
  const sel=selectionWithin(view);
  const sections=[];
  if(sel){
    const short=sel.length>40?sel.slice(0,40)+'…':sel;
    const items=[
      {label:'Copy',icon:'copy',act:()=>copyText(sel,'copied')},
      {label:'Encode / decode selection',icon:'codec',val:short,children:DEC_OPS.map(([op,label])=>({label,act:()=>copyDecoded(sel,op)}))},
      {label:'Send selection to',icon:'arrow-up',children:[
        {label:'History search filter',icon:'search',val:short,act:()=>setFilter('search',formatSearchLiteral(sel))},
        {label:'Decoder',icon:'decode',act:()=>openDecoder(sel)},
        {label:'Map search (body)',icon:'map',val:short,act:()=>focusMapSearch(sel,'body')},
        looksLikeHost(sel)?{label:'Scope',icon:'scope',val:sel,act:()=>addHostToScope(sel)}:null,
      ].filter(Boolean)},
      ...flowSelectionImageItems(f.id,curSide,sel),
    ];
    sections.push({head:'SELECTION · '+short,items});
  }
  const pane=curSide==='req'?'request':'response';
  const items=[
    {label:'Copy this '+pane,icon:'copy',children:[
      {label:'Entire '+pane,act:()=>copyFlowRaw(f,curSide)},
      {label:'Headers only',act:()=>copyFlowHeaders(f,curSide)},
      {label:'Body only',act:()=>copyFlowBody(f,curSide)},
      {sep:true},
      {label:'As a PNG image',icon:'image',act:()=>copyFlowPng(f.id,{side:curSide})},
    ]},
    flowSendRoot(f),
    flowCopyRoot(f,curSide),
    flowEvidenceRoot(f),
    flowFilterRoot(f),
    flowAnalyseRoot(f),
  ];
  const abItems=abilityFlowContextItems(f);
  if(abItems.length)items.push({label:'Abilities',icon:'abilities',children:abItems});
  if(!sel)items.push({label:'Open Decoder',icon:'decode',act:()=>openDecoder('')});
  sections.push({head:pane.toUpperCase(),items});
  openMenu(x,y,sections);
}

// copyFlowHeaders copies just the head of one side — the part that goes into a
// report when the body is noise.
async function copyFlowHeaders(f,side='req'){
  try{
    const raw=await api('/api/flows/'+f.id+'/raw?side='+side);
    const text=String(raw==null?'':raw).replace(/\r\n/g,'\n');
    const i=text.indexOf('\n\n');
    copyText(i<0?text:text.slice(0,i),(side==='req'?'Request':'Response')+' headers copied');
  }catch(e){toastError('Copy headers failed',e);}
}
function selectedInspectorFlow(){return flowStore.byId.get(state.selId)||state.detail;}
const inspectSendRepeater=$('#inspectSendRepeater');
if(inspectSendRepeater)inspectSendRepeater.onclick=()=>{const f=selectedInspectorFlow();if(f)sendToRepeater(f);};
const inspectAddFinding=$('#inspectAddFinding');
if(inspectAddFinding)inspectAddFinding.onclick=()=>{const f=selectedInspectorFlow();if(f)addFlowToFinding(f.id);};
const inspectSendIntruder=$('#inspectSendIntruder');
if(inspectSendIntruder)inspectSendIntruder.onclick=()=>{const f=selectedInspectorFlow();if(f)sendToIntruder(f);};
const inspectMoreActions=$('#inspectMoreActions');
if(inspectMoreActions)inspectMoreActions.onclick=e=>{
  // The app-wide click-to-close listener below fires later in this same
  // bubbling click, and the button is outside #ctxmenu, so without this the
  // menu is built and then hidden again before it ever paints. The row
  // overflow button solves it with a capture-phase stopImmediatePropagation.
  if(e&&e.stopPropagation)e.stopPropagation();
  const f=selectedInspectorFlow();if(!f)return;
  const r=inspectMoreActions.getBoundingClientRect();
  showCtx(r.left,r.bottom+2,f,'');
};
// A cascading flyout lives outside #ctxmenu, so outside-click dismissal has to
// ask the engine which panels are open rather than test #ctxmenu alone.
document.addEventListener('click',e=>{if(dismissOnDocumentClick(e.target,ctxMenuContains,ctxMenuTrigger()))hideCtx({restoreFocus:false});});
document.addEventListener('interceptor:session-open-flow',e=>{
  const id=Number(e.detail);
  if(Number.isSafeInteger(id)&&id>0)selectFlow(id);
});
document.addEventListener('keydown',e=>{if(e.key==='Escape'){if(hasOpenModal())return;if(ctx.classList.contains('show')){hideCtx({restoreFocus:true});return;}closeInspector();}});
// The native context menu is suppressed app-wide by core.js's universal
// dispatcher, which also owns the text-field and selection menus. Proxy only
// registers the actions it owns: the Decoder, the History search filter and the
// roots of the fallback workspace menu.
registerCtxDecoder(text=>openDecoder(text||''));
registerCtxHistorySearch(text=>{if(text)setFilter('search',formatSearchLiteral(text));});
registerWorkspaceCtxSection(()=>({head:'WORKSPACE',items:[
  {label:'Command palette',icon:'search',val:modShortcut('K'),act:()=>import('./cmdk.js').then(m=>m.cmdkOpen()).catch(e=>toastError('Command palette failed',e))},
  // Browsers reserve Ctrl/⌘+T for their own tabs, so the chord is only
  // advertised (and handled, app.js) inside the native app.
  {label:'New Repeater tab',icon:'repeater',val:hasNativeHost()?modShortcut('T'):'',act:openNewRepeaterTab},
  {label:'Open Decoder',icon:'decode',val:modShortcut('J'),act:()=>openDecoder('')},
  anyFilter()?{label:'Clear History filters',icon:'close',act:clearAllFilters}:null,
  {label:'Keyboard shortcuts',icon:'keyboard',val:'?',act:()=>openModal($('#shortcutsModal'))},
]}));
$('#rows').addEventListener('scroll',hideCtx,{passive:true});
window.addEventListener('blur',hideCtx);
// Request/response inspector panes get their own context menu (selection-aware).
// Captured WebSocket frames render into #resView, so the frame menu is checked
// first; preventDefault() is what tells the universal dispatcher to stand down.
['reqView','resView'].forEach(id=>{
  const el=$('#'+id);
  if(!el)return;
  el.addEventListener('contextmenu',e=>{
    e.preventDefault();e.stopPropagation();
    const frame=e.target instanceof Element?e.target.closest('.ws-frame'):null;
    if(frame){showWsFrameCtx(e,frame);return;}
    showInspectorCtx(e.clientX,e.clientY,id==='reqView'?'req':'res');
  });
});
// showWsFrameCtx — the WebSocket frames table used to be a dead right-click.
function showWsFrameCtx(e,frame){
  const text=frame.dataset.replay!=null?frame.dataset.replay:(frame.querySelector('.ws-col-text')?.textContent||'');
  const op=frame.querySelector('.ws-col-op')?.textContent||'';
  const replayable=frame.classList.contains('ws-frame-replay');
  openMenu(e.clientX,e.clientY,[{head:'WS FRAME · '+op,items:[
    {label:'Load into WS replay editor',icon:'repeater',disabled:!replayable,act:()=>{const m=$('#wsMsg');if(m){m.value=text;m.focus();}}},
    {label:'Copy payload',icon:'copy',children:[
      {label:'Text',act:()=>copyText(text,'frame copied')},
      {label:'Base64',act:()=>copyDecoded(text,'base64encode')},
      {label:'Hex',act:()=>copyDecoded(text,'hexencode')},
    ]},
    {label:'Decode payload',icon:'codec',children:DEC_OPS.map(([dop,label])=>({label,act:()=>copyDecoded(text,dop)}))},
    {label:'Open in Decoder',icon:'decode',act:()=>openDecoder(text)},
    {label:'Filter History by opcode',icon:'filter',val:op,act:()=>setFilter('search',formatSearchLiteral(op))},
  ]}]);
}
wireSelectionDecode($('#reqView'),$('#reqDecode'),{onDecoder:openDecoder,getContext:()=>state.selId?{flowId:state.selId,side:'req'}:null});
wireSelectionDecode($('#resView'),$('#resDecode'),{onDecoder:openDecoder,getContext:()=>state.selId?{flowId:state.selId,side:'res'}:null});
export function flowURL(f){return flowUrl(f);}
export function copyURL(f){copyText(flowURL(f),'URL copied');}
function shq(s){return "'"+String(s).replace(/'/g,"'\\''")+"'";}
// shellWord leaves a plain word bare and single-quotes anything else: an HTTP method is any token, and a captured "X`id`" pasted unquoted would run in the operator's shell.
function shellWord(s){return /^[A-Za-z0-9_-]+$/.test(String(s))?String(s):shq(s);}
export async function copyFlowRaw(f,side='req'){
  try{
    const raw=await api('/api/flows/'+f.id+'/raw?side='+side);
    copyText(raw,(side==='req'?'Request':'Response')+' copied');
  }catch(e){toastError('Copy failed',e);}
}
export async function copyFlowBody(f,side='req'){
  try{
    const raw=await api('/api/flows/'+f.id+'/raw?side='+side);
    let i=raw.indexOf('\r\n\r\n');
    let body='';
    if(i>=0){
      body=raw.slice(i+4);
    }else{
      i=raw.indexOf('\n\n');
      body=i>=0?raw.slice(i+2):'';
    }
    copyText(body,(side==='req'?'Request':'Response')+' body copied');
  }catch(e){toastError('Copy body failed',e);}
}
export async function copyCurl(f){
  try{
    const d=await api('/api/flows/'+f.id);
    const parts=[`curl -x http://${state.proxyAddr}`];
    if(f.scheme==='https')parts.push('--cacert interseptor-ca.crt');
    parts.push('-X '+shellWord(f.method));
    const headers=d.reqHeaders||{};
    Object.keys(headers).sort().forEach(k=>{if(k.toLowerCase()==='host')return;(headers[k]||[]).forEach(v=>parts.push('-H '+shq(k+': '+v)));});
    if(f.reqLen>0){const raw=await api('/api/flows/'+f.id+'/raw?side=req');const i=raw.indexOf('\r\n\r\n');const body=i>=0?raw.slice(i+4):'';if(body)parts.push('--data-raw '+shq(body));}
    parts.push(shq(flowURL(f)));
    copyText(parts.join(' \\\n  '),'cURL copied');
  }catch(e){toastError('cURL copy failed',e);}
}
// ---- History multi-select actions ----
export function updateSelBar(){
  const n=state.selected.size;
  $('#selBar').style.display=n?'flex':'none';
  $('#selCount').textContent=n+' selected';
  // Verbs stay visible and are disabled with a reason, so "Diff" is discoverable
  // before the second flow is selected.
  const buttonFor={repeater:'selSendTo',intruder:'selSendTo',tag:'selTag',color:'selColor',finding:'selAddFinding',copyas:'selCopyAs',diff:'selCompare',render:'selRender',delete:'selDelete'};
  const enabled={};
  bulkVerbs(n).forEach(v=>{
    const id=buttonFor[v.id];
    enabled[id]=enabled[id]||v.enabled;
    const btn=$('#'+id);
    if(btn&&id!=='selSendTo'){
      if(btn.dataset.title===undefined)btn.dataset.title=btn.dataset.tooltip||btn.getAttribute('title')||'';
      btn.disabled=!v.enabled||btn.dataset.busy==='1';
      btn.title=v.enabled?btn.dataset.title:v.reason;
    }
  });
  const send=$('#selSendTo');if(send)send.disabled=!enabled.selSendTo;
  // A PNG is one flow's picture, so it needs one flow — not a verb over the set.
  const png=$('#selCopyPng');
  if(png){
    const id=pngSelectionFlowId();
    png.disabled=!id;
    png.title=id?'Copy flow #'+id+' as a PNG image':'Select a flow first';
  }
  updateFindPocBtn();
}
function compareWordDiff(a,b){
  const tok=s=>String(s||'').split(/(\s+)/);
  const ta=tok(a),tb=tok(b),rows=[];
  let i=0,j=0,n=0;
  while((i<ta.length||j<tb.length)&&n<400){
    if(ta[i]===tb[j]){if(ta[i])rows.push(`<span style="color:var(--fg3)">${esc(ta[i])}</span>`);i++;j++;}
    else{
      const la=ta[i]||'',lb=tb[j]||'';
      rows.push(`<span style="color:var(--red);background:var(--redDim)">${esc(la||'∅')}</span>`);
      rows.push(`<span style="color:var(--accent);background:var(--accentDim)">${esc(lb||'∅')}</span>`);
      i++;j++;
    }
    n++;
  }
  return `<div style="font-family:var(--mono);font-size:var(--fs-xs);line-height:1.55;white-space:pre-wrap;word-break:break-word">${rows.join('')}${(i<ta.length||j<tb.length)?'<span class="hint"> …truncated</span>':''}</div>`;
}
function compareHeaderDiff(ha,hb){
  const keys=new Set([...Object.keys(ha||{}),...Object.keys(hb||{})]);
  const sorted=[...keys].sort((a,b)=>a.localeCompare(b));
  if(!sorted.length)return '<div class="hint">No response headers</div>';
  const rows=sorted.map(k=>{
    const x=(ha&&ha[k]||[]).join(', '),y=(hb&&hb[k]||[]).join(', ');
    if(x===y)return `<div style="font-family:var(--mono);font-size:var(--fs-xs);color:var(--fg3)"><b>${esc(k)}:</b> ${esc(x||'—')}</div>`;
    return `<div style="font-family:var(--mono);font-size:var(--fs-xs);margin:4px 0"><div style="color:var(--red)"><b>${esc(k)}:</b> ${esc(x||'∅')}</div><div style="color:var(--accent)"><b>${esc(k)}:</b> ${esc(y||'∅')}</div></div>`;
  });
  return rows.join('');
}
function compareLineDiff(a,b){
  const la=a.split('\n'),lb=b.split('\n'),n=Math.max(la.length,lb.length),rows=[];
  for(let i=0;i<n&&rows.length<300;i++){
    const x=la[i]??'',y=lb[i]??'';
    if(x===y)rows.push(`<div style="color:var(--fg3);font-family:var(--mono);font-size:var(--fs-xs);white-space:pre-wrap">${esc(x||' ')}</div>`);
    else rows.push(`<div style="font-family:var(--mono);font-size:var(--fs-xs)"><span style="color:var(--red);white-space:pre-wrap">${esc(x||'∅')}</span><br><span style="color:var(--accent);white-space:pre-wrap">${esc(y||'∅')}</span></div>`);
  }
  return rows.join('')+(n>300?'<div class="hint">…line diff truncated</div>':'');
}
let compareEpoch=0,compareMode='words';
function compareModalOpen(modal,box){return modal?.style.display==='flex'&&box?.isConnected&&$('#compareBody')===box;}
function closeCompare(){++compareEpoch;closeModal($('#compareModal'));}
export async function openCompare(restoreModeFocus=''){
  const epoch=++compareEpoch;
  const ids=[...state.selected].sort((a,b)=>a-b);
  if(ids.length!==2){toast('select exactly 2 flows');return;}
  const modal=$('#compareModal'),box=$('#compareBody');
  if(!compareModalOpen(modal,box))openModal(modal,{onEscape:closeCompare,onDismiss:closeCompare});
  const current=()=>epoch===compareEpoch&&compareModalOpen(modal,box)&&state.selected.size===2&&ids.every(id=>state.selected.has(id));
  $('#compareTitle').textContent='Compare responses · #'+ids[0]+' vs #'+ids[1];
  if(box)box.innerHTML='<div class="hint">loading…</div>';
  try{
    const [fa,fb]=await Promise.all(ids.map(id=>api('/api/flows/'+id)));
    if(!current())return;
    const [ra,rb]=await Promise.all(ids.map(id=>api('/api/flows/'+id+'/raw?side=res')));
    const split=s=>{const i=s.indexOf('\r\n\r\n');return i>=0?s.slice(i+4):s;};
    const limit=512*1024;
    const ba=split(ra).slice(0,limit),bb=split(rb).slice(0,limit);
    if(!current())return;
    const mode=compareMode;
    const bodyHtml=mode==='lines'?compareLineDiff(ba,bb):compareWordDiff(ba,bb);
    $('#compareTitle').textContent='Compare responses · #'+ids[0]+' vs #'+ids[1];
    if(box)box.innerHTML=`<div class="row" style="gap:12px;margin-bottom:8px;font-size:var(--fs-xs);flex-wrap:wrap">
      <span><b style="color:var(--red)">#${ids[0]}</b> ${esc(fa.method)} ${esc(fa.status||'—')} · ${fmtSize(fa.resLen)}</span>
      <span><b style="color:var(--accent)">#${ids[1]}</b> ${esc(fb.method)} ${esc(fb.status||'—')} · ${fmtSize(fb.resLen)}</span>
      <div class="seg" id="compareMode" role="group" aria-label="Response comparison mode" style="margin-left:auto"><button type="button" class="${mode==='words'?'on':''}" data-m="words" aria-pressed="${mode==='words'?'true':'false'}">Words</button><button type="button" class="${mode==='lines'?'on':''}" data-m="lines" aria-pressed="${mode==='lines'?'true':'false'}">Lines</button></div>
    </div>
    <div class="micro-label" style="margin:8px 0 4px">RESPONSE HEADERS</div>
    ${compareHeaderDiff(fa.resHeaders,fb.resHeaders)}
    <div class="micro-label" style="margin:12px 0 4px">RESPONSE BODY</div>
    ${bodyHtml}`;
    $('#compareMode')?.querySelectorAll('button').forEach(b=>{b.onclick=()=>{compareMode=b.dataset.m;openCompare(compareMode);};});
    if(restoreModeFocus)requestAnimationFrame(()=>{if(current())$('#compareMode')?.querySelector(`[data-m="${restoreModeFocus}"]`)?.focus({preventScroll:true});});
  }catch(e){if(current())box.innerHTML='<div class="hint" style="color:var(--red)">'+esc(e.message)+'</div>';}
}
if($('#selCompare'))$('#selCompare').onclick=()=>openFlowDiff();
{
  // Render image: waterfall of the selection, or a diff image of exactly two flows.
  const renderBtn=$('#selRender');
  if(renderBtn)renderBtn.onclick=()=>{
    const ids=[...state.selected];if(!ids.length)return;
    const open=(build)=>import('./evidence-render.js').then(m=>{const p=build(m);return m.open(p.kind,p.params,{opener:renderBtn});}).catch(e=>toastError('Render failed',e));
    const items=[{label:'Waterfall of '+Math.min(ids.length,50)+(ids.length>1?' flows':' flow'),act:()=>open(m=>m.waterfallPreview(ids))}];
    if(ids.length===2)items.push({label:'Diff of the two flows',act:()=>open(m=>m.diffPreview(ids[0],ids[1]))});
    // Broken Access Control proof: A is the lower id and B the higher one, the
    // order flow-diff.js's selectedPair uses.
    if(ids.length===2){const pair=ids.map(Number).sort((a,b)=>a-b);items.push({label:'Compare: same response?',act:()=>open(m=>m.comparePreview(pair[0],pair[1]))});}
    openMenu(0,0,[{head:'RENDER IMAGE',items}],renderBtn);
  };
}
if($('#compareClose'))$('#compareClose').onclick=closeCompare;
const colorBtn=$('#selColor');
if(colorBtn)colorBtn.onclick=()=>openMenu(0,0,[{head:'HIGHLIGHT COLOR',items:flowColorItems([...state.selected])}],colorBtn);
$('#selClear').onclick=()=>{state.selected.clear();state.selAnchorId=null;state.lastSelIdx=-1;renderRows();updateSelBar();};

$('#selScope').onclick=async()=>{
  const hosts=[...new Set([...state.selected].map(id=>{const f=flowStore.byId.get(id);return f&&f.host;}).filter(Boolean))];
  if(!hosts.length)return;
  const button=$('#selScope');if(!button||button.disabled)return;
  button.disabled=true;button.setAttribute('aria-busy','true');
  let added=0;const failed=[];
  try{
    await scopeMutation(0,async()=>{for(const host of hosts){try{await api('/api/scope',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({action:'include',host,enabled:true})});added++;}catch(e){failed.push(host);}}});
    if(failed.length){
      const names=failed.slice(0,3).join(', ')+(failed.length>3?' +'+(failed.length-3)+' more':'');
      toast((added?'added '+added+' of '+hosts.length+' hosts':'no hosts added')+' · failed: '+names,'warn');
    }else toast('added '+added+' host'+(added===1?'':'s')+' to scope','success');
  }finally{
    button.disabled=false;button.removeAttribute('aria-busy');
  }
};
function restoreSelDelete(btn){delete btn.dataset.busy;btn.disabled=false;btn.removeAttribute('aria-busy');btn.innerHTML=icon('trash')+' Delete';}
// bulkRun runs `work(chunk)` over BULK_CHUNK-sized id batches and announces
// "Verb N of M" through the polite #selProgress region between batches.
async function bulkRun(verb,ids,work){
  const out=$('#selProgress');
  let done=0;
  for(const chunk of chunkIds(ids,BULK_CHUNK)){
    const r=await work(chunk);
    done+=chunk.length;
    if(out)out.textContent=bulkProgressText(verb,done,ids.length);
    if(r===false)break;
  }
  return done;
}
$('#selDelete').onclick=async()=>{
  const btn=$('#selDelete');
  if(btn.disabled)return;
  const ids=[...state.selected];if(!ids.length)return;
  const ok=await uiConfirm('Delete '+ids.length+' flow'+(ids.length===1?'':'s')+'?','This permanently removes the selected flows and their stored bodies. It cannot be undone.','Delete','btn btn-danger');
  if(!ok)return;
  btn.disabled=true;btn.dataset.busy='1';btn.setAttribute('aria-busy','true');btn.textContent='Deleting…';
  let deleted=0;
  try{
    await bulkRun('Deleting',ids,async chunk=>{
      const r=await api('/api/flows/delete',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({ids:chunk})});
      deleted+=r.deleted!=null?r.deleted:chunk.length;
    });
  }catch(e){restoreSelDelete(btn);toastError('Delete failed',e);if(deleted)loadFlows();return;}
  // Restore the label first so updateSelBar and later selection changes own the final state.
  restoreSelDelete(btn);
  if(state.selected.has(state.selId)){state.selId=null;onAuthzSelectionChanged();}
  state.selected.clear();state.selAnchorId=null;state.lastSelIdx=-1;updateSelBar();loadFlows();
  const out=$('#selProgress');if(out)out.textContent='';
  toast('deleted '+deleted+' flow'+(deleted===1?'':'s'));
};
/* ---- inspector splitter ---- */
(function(){
  const SPLITTER_KEY='inspect.height';
  const MIN_H=120, MAX_PCT=0.80;
  const splitter=document.getElementById('inspectSplitter');
  const inspect=document.getElementById('inspect');
  if(!splitter||!inspect)return;
  const proxyPanel=inspect.closest('.panel');
  function maxHeight(){return Math.max(MIN_H,(proxyPanel?.clientHeight||750)*MAX_PCT);}
  function clamp(h){
    return Math.max(MIN_H,Math.min(maxHeight(),h));
  }
  function syncRange(){
    const height=clamp(inspect.offsetHeight||Number.parseFloat(inspect.style.height)||MIN_H);
    splitter.setAttribute('aria-valuemin',String(MIN_H));
    splitter.setAttribute('aria-valuemax',String(Math.round(maxHeight())));
    splitter.setAttribute('aria-valuenow',String(Math.round(height)));
  }
  function applyHeight(h){
    h=clamp(h);
    inspect.style.height=h+'px';
    // No inline flex: panel-proxy.css lets the inspector shrink before the
    // History list drops below its minimum rows.
    inspect.style.flex='';
    syncRange();
    try{localStorage.setItem(SPLITTER_KEY,String(h));}catch(e){}
  }

  // Restore persisted height on load.
  try{const saved=localStorage.getItem(SPLITTER_KEY);if(saved){const h=parseInt(saved,10);if(h>=MIN_H)applyHeight(h);}}catch(e){}
  syncRange();
  // selectedRowSpan: top/bottom of the selected History row inside the list
  // viewport, or null when nothing is selected or the row is not loaded.
  function selectedRowSpan(){
    const box=$('#rows');if(!box||state.selId==null)return null;
    const i=state.flows.findIndex(f=>f.id===state.selId);
    if(i<0)return null;
    if(flowVirt.isActive()){const top=i*ROW_H-box.scrollTop;return {top,bottom:top+ROW_H};}
    const row=box.querySelector(`.trow[data-id="${state.selId}"]`);if(!row)return null;
    const b=box.getBoundingClientRect(),r=row.getBoundingClientRect();
    return {top:r.top-b.top,bottom:r.bottom-b.top};
  }
  // A window shrink (or a taller inspector) narrows the list from below. A
  // selected row that fitted the previous viewport but not the new one is
  // scrolled back into view; rows the operator had scrolled away from are left.
  let lastListH=0,resizeRaf=0;
  function keepSelectedRowInView(){
    const box=$('#rows');if(!box)return;
    const prevH=lastListH,h=box.clientHeight;
    lastListH=h;
    if(!prevH||h>=prevH)return;
    const span=selectedRowSpan();
    if(!span||span.top<0||span.bottom>prevH||span.bottom<=h)return;
    if(resizeRaf)cancelAnimationFrame(resizeRaf);
    resizeRaf=requestAnimationFrame(()=>{resizeRaf=0;if(state.selId!=null)revealFlowRow(state.selId);});
  }
  lastListH=$('#rows')?.clientHeight||0;
  if(typeof ResizeObserver!=='undefined'){
    const observer=new ResizeObserver(()=>{
      if(proxyPanel?.clientHeight&&inspect.style.height)inspect.style.height=clamp(Number.parseFloat(inspect.style.height))+'px';
      syncRange();
      keepSelectedRowInView();
    });
    observer.observe(inspect);
    if(proxyPanel)observer.observe(proxyPanel);
    const rowsBox=$('#rows');if(rowsBox)observer.observe(rowsBox);
  }

  // Pointer drag.
  let dragY=null,dragH=null;
  splitter.addEventListener('pointerdown',e=>{
    e.preventDefault();
    dragY=e.clientY;
    dragH=inspect.offsetHeight;
    splitter.setPointerCapture(e.pointerId);
  });
  splitter.addEventListener('pointermove',e=>{
    if(dragY===null)return;
    // Dragging up (negative delta) increases inspector height.
    applyHeight(dragH-(e.clientY-dragY));
  });
  splitter.addEventListener('pointerup',()=>{dragY=null;dragH=null;});
  splitter.addEventListener('pointercancel',()=>{dragY=null;dragH=null;});

  // Keyboard: Up/Down arrows nudge by 20px.
  splitter.addEventListener('keydown',e=>{
    if(e.key!=='ArrowUp'&&e.key!=='ArrowDown')return;
    e.preventDefault();
    const delta=e.key==='ArrowUp'?20:-20;
    applyHeight(inspect.offsetHeight+delta);
  });
})();

/* ---- Proxy panel workbench: Filters popover, inspector dock, bulk verbs, Copy as, gestures ---- */
function syncFiltersButton(){
  const btn=$('#filtersBtn');if(!btn)return;
  const n=popoverFilterCount(state);
  const badge=$('#filtersCount');
  if(badge){badge.hidden=n===0;badge.textContent=String(n);}
  btn.setAttribute('aria-label',n?`Filters, ${n} active`:'Filters');
}
function setFiltersOpen(open,{restoreFocus=false}={}){
  const pop=$('#proxyFilters'),btn=$('#filtersBtn');
  if(!pop||!btn)return;
  pop.hidden=!open;
  btn.setAttribute('aria-expanded',open?'true':'false');
  if(open)pop.querySelector('button,input,select,summary')?.focus();
  else if(restoreFocus)btn.focus();
}
{
  const btn=$('#filtersBtn');
  if(btn)btn.onclick=e=>{e.stopPropagation();const pop=$('#proxyFilters');setFiltersOpen(!!pop&&pop.hidden);};
  // Esc closes the popover first (capture), and focus returns to its button.
  document.addEventListener('keydown',e=>{
    const pop=$('#proxyFilters');
    if(e.key!=='Escape'||!pop||pop.hidden)return;
    e.preventDefault();e.stopImmediatePropagation();setFiltersOpen(false,{restoreFocus:true});
  },true);
  document.addEventListener('pointerdown',e=>{
    const pop=$('#proxyFilters');
    if(pop&&!pop.hidden&&!e.target.closest('#proxyFilters,#filtersBtn'))setFiltersOpen(false);
  });
  syncFiltersButton();
}

// The shared row-height token changes with density; re-measure the virtual list.
window.addEventListener('densitychange',refreshRowHeight);
// Evidence markers come from the loaded findings, so repaint rows when the panel
// becomes visible again instead of keeping stale paperclips.
document.addEventListener('interseptor:tabchange',e=>{if(e&&e.detail&&e.detail.tab==='proxy'){refreshVisibleRows();}});

// attachFlows routes "attach as evidence" through the shared attachEvidence
// popover (one entry point for button, key, long press), falling back to the
// legacy picker when the module is unavailable or the batch is large.
const ATTACH_MAX=32;
async function attachFlows(ids,anchor){
  if(!ids.length)return;
  const attach=getHook('attachEvidence');
  if(!attach||ids.length>ATTACH_MAX){if(ids.length===1)addFlowToFinding(ids[0]);else pickFindingForSelection();return;}
  const result=await attach({kind:'flow',refs:ids},{anchor});
  if(result&&result.attached){await loadFindings();refreshVisibleRows();}
}
{
  const attach=$('#inspectAddFinding');
  if(attach)attach.onclick=()=>{const f=selectedInspectorFlow();if(f)attachFlows([f.id],attach).catch(e=>toastError('Attach failed',e));};
  const bulkAttach=$('#selAddFinding');
  if(bulkAttach)bulkAttach.onclick=()=>attachFlows([...state.selected],bulkAttach).catch(e=>toastError('Attach failed',e));
}

// Bulk verbs.
function selectedFlowRecords(){return [...state.selected].map(id=>flowStore.byId.get(id)||{id});}
{
  const send=$('#selSendTo');
  if(send)send.onclick=()=>{
    const ids=[...state.selected];if(!ids.length)return;
    const items=[{label:ids.length>1?'Repeater ('+ids.length+' tabs)':'Repeater',icon:'plus',act:async()=>{
      if(ids.length>20){toast('sending the first 20 flows to Repeater','warn');}
      for(const f of selectedFlowRecords().slice(0,20))await sendToRepeater(f);
    }}];
    if(ids.length===1){
      items.push({label:'Intruder',act:()=>{const f=selectedFlowRecords()[0];if(f)sendToIntruder(f);}});
    }
    openMenu(0,0,[{head:'SEND '+ids.length+' TO',items}],send);
  };
  const tag=$('#selTag');
  if(tag)tag.onclick=()=>{tagSelectionPrompt();};
}

// Copy as: one menu for the inspector flow, the bulk selection and the `y` chord.
function copyAsSections(getFlows){
  return [{head:'COPY AS',items:COPY_AS_KINDS.map(k=>({label:k.label,val:k.key,act:()=>{copyAs(k.kind,getFlows(),{redact:k.redact}).catch(e=>toastError('Copy failed',e));}}))}];
}
{
  const one=$('#inspectCopyAs');
  if(one)one.onclick=()=>{const f=selectedInspectorFlow();if(!f)return;openMenu(0,0,copyAsSections(()=>[f]),one);};
  const many=$('#selCopyAs');
  if(many)many.onclick=()=>{if(!state.selected.size)return;openMenu(0,0,copyAsSections(selectedFlowRecords),many);};
}

// Copy as PNG: the default button copies both sides in the active theme; this
// menu carries the variants (one side, side by side, a theme the document needs
// regardless of how the UI is set).
function pngCopySections(id){
  return [{head:'COPY AS PNG · #'+id,items:[
    ...flowPngMenuItems(id),
    {sep:true},
    {label:'Fixed theme',icon:'appearance',children:[
      {label:'Light',val:'for a light document',act:()=>copyFlowPng(id,{theme:'light'})},
      {label:'Dark',val:'for a dark document',act:()=>copyFlowPng(id,{theme:'dark'})},
    ]},
    {label:'Mask credentials',val:'hide Authorization and Cookie values',icon:'lock',children:[
      {label:'Both stacked, masked',act:()=>copyFlowPng(id,{mask:1})},
      {label:'Request, masked',act:()=>copyFlowPng(id,{side:'req',mask:1})},
      {label:'Response, masked',act:()=>copyFlowPng(id,{side:'res',mask:1})},
    ]},
  ]}];
}
// pngSelectionFlowId is the flow a PNG copy applies to: the inspected flow when
// it is part of the selection, otherwise the lowest selected id.
function pngSelectionFlowId(){
  if(state.selId&&state.selected.has(state.selId))return state.selId;
  const ids=[...state.selected].map(Number).filter(n=>n>0).sort((a,b)=>a-b);
  return ids[0]||0;
}
{
  const more=$('#inspectCopyPngMore');
  if(more)more.onclick=e=>{
    if(e&&e.stopPropagation)e.stopPropagation();
    const f=selectedInspectorFlow();if(!f)return;
    openMenu(0,0,pngCopySections(f.id),more);
  };
  const sel=$('#selCopyPng');
  if(sel)sel.onclick=e=>{
    if(e&&e.stopPropagation)e.stopPropagation();
    const id=pngSelectionFlowId();
    if(!id){toast('select a flow first');return;}
    openMenu(0,0,pngCopySections(id),sel);
  };
}

// Single-key shortcuts for the focused History row (gated by keys.js: not in
// inputs, not while a modal is open, and switchable in Settings). `d` diffs two
// selected flows, `y` then a letter copies as, `/` jumps to the filter box. The
// evidence key `e` is registered by evidence-attach.js.
{
  const registry=createKeyRegistry({isModalOpen:()=>hasOpenModal()});
  registry.register({id:'proxy.diff',keys:'d',scope:'proxy-list',label:'Diff two selected flows',group:'History',run:()=>{
    openFlowDiff();
  }});
  registry.register({id:'proxy.filter',keys:'/',scope:'proxy-list',label:'Focus the history search',group:'History',run:()=>{$('#fSearch')?.focus();}});
  COPY_AS_KINDS.forEach(k=>registry.register({id:'proxy.copyas.'+k.kind,keys:'y '+k.key,scope:'proxy-list',label:'Copy as '+k.label,group:'History',run:()=>{
    const f=selectedInspectorFlow();if(f)copyAs(k.kind,state.selected.size>1?selectedFlowRecords():[f],{redact:k.redact}).catch(e=>toastError('Copy failed',e));
  }}));
  document.addEventListener('keydown',e=>{
    if(e.defaultPrevented||!e.target||!e.target.closest||!e.target.closest('#rows .trow[data-id]'))return;
    registry.handle(e,{scopes:['proxy-list']});
  });
}

// Phone rows: a 56px two-line card has no room for inline buttons, so the row
// overflow button (always available) and a 500ms long press (8px slop) both open
// the evidence popover. Everything stays reachable without the gesture.
{
  const box=$('#rows');
  let pressId=0,suppressClick=false;
  const press=createLongPress({onLong:()=>{
    suppressClick=true;
    const row=box.querySelector(`.trow[data-id="${pressId}"]`);
    attachFlows([pressId],row||box).catch(e=>toastError('Attach failed',e));
  }});
  box.addEventListener('pointerdown',e=>{
    if(e.pointerType!=='touch')return;
    const row=e.target.closest('.trow[data-id]');if(!row)return;
    pressId=Number(row.dataset.id);suppressClick=false;press.start(e.clientX,e.clientY);
  });
  box.addEventListener('pointermove',e=>{if(e.pointerType==='touch')press.move(e.clientX,e.clientY);});
  ['pointerup','pointercancel','pointerleave'].forEach(t=>box.addEventListener(t,()=>press.end()));
  box.addEventListener('click',e=>{
    if(suppressClick){suppressClick=false;e.stopImmediatePropagation();e.preventDefault();return;}
    const more=e.target.closest('.rowOverflow[data-rowmenu]');
    if(!more)return;
    e.stopImmediatePropagation();
    const f=flowStore.byId.get(Number(more.dataset.rowmenu));
    if(f){const r=more.getBoundingClientRect();showCtx(r.left,r.bottom+2,f,'');}
  },true);
}

// Settings (import/restore, retention delete) and other panels ask History to
// reload over the bus rather than importing proxy.js — the back-edge that closed
// the settings→proxy ESM cycle. loadFlows/loadScope/refreshVisibleRows are
// defined above, so these subscriptions are live as soon as the module evaluates.
busOn(EVENTS.PROXY_RELOAD_FLOWS, () => { loadFlows(); });
busOn(EVENTS.PROXY_RELOAD_SCOPE, () => { loadScope(); });
busOn(EVENTS.PROXY_REFRESH_ROWS, () => { refreshVisibleRows(); });
// tags.js and authz.js reach History over the bus for the same reason.
busOn(EVENTS.PROXY_FILTER_TAG, (tag) => { filterByTag(tag); });
busOn(EVENTS.PROXY_SELECT_FLOW, (id) => { selectFlow(id); });
busOn(EVENTS.PROXY_RELOAD_AUTHZ_IDS, () => { refreshAuthzIds(); });

/* ---- the History filter bar: Filters sheet on phones, scope inside Filters ----
   A 390px screen used to spend seven rows of chrome (panel switcher, search,
   method/status/in-scope, Edit scope/Filters/Views/Pause, Cols, chips and the
   TLS banner) before the first flow. Two rules now hold at <=640px:
     1. the bar is two rows — the shell's panel switcher (Proxy | Intercept) and
        search + one Filters button (#proxyFiltersBtn, with an active count);
     2. every other control moves into the #filtersSheet bottom sheet, and Pause
        moves into the panel header (#dockSeg, the row that carries the switcher).
   The nodes themselves move, so a control's id, value and handler — and the one
   copy of filter state — are the ones proxy.js already wired. Coming back above
   the breakpoint (or running inside the desktop layout, which re-arranges the
   same bar itself) puts every control back in the slot index.html gave it.
   Above 640px on the web, Edit scope is no longer a toolbar button of its own:
   "In scope only" and "Edit scope" join the Filters popover, the same way the
   desktop layout already folds the scope entry in. */
const phoneFilterQuery = typeof matchMedia === 'function' ? matchMedia('(max-width:640px)') : null;
// Node -> the exact slot it came from, so leaving the phone breakpoint restores
// the toolbar byte for byte (order included).
const phoneFilterHomes = new Map();
let phoneSheet = null;

const isDesktopShell = () => document.documentElement.classList.contains('desktop-app');
const phoneLayoutOn = () => !!(phoneFilterQuery && phoneFilterQuery.matches && !isDesktopShell());
const phoneGroup = (key) => $('#phoneFiltersBody [data-g="' + key + '"]');
// A native <select> is wrapped by the ui-select shim (core.js); the wrapper is
// what the operator sees and clicks, so that is what moves.
const selectWrap = (id) => $('#' + id)?.closest('.ui-select');

function phoneMove(node, host) {
  if (!node || !host || node.parentNode === host) return;
  if (!phoneFilterHomes.has(node)) phoneFilterHomes.set(node, { parent: node.parentNode, next: node.nextSibling });
  host.appendChild(node);
}
function phoneRestore() {
  for (const [node, home] of phoneFilterHomes) {
    if (!home.parent) continue;
    if (home.next && home.next.parentNode === home.parent) home.parent.insertBefore(node, home.next);
    else home.parent.appendChild(node);
  }
  phoneFilterHomes.clear();
}

// ensurePhoneFiltersBtn adds row B's single Filters trigger next to the search
// field. It is the sheet's opener and the only filter affordance on a phone, so
// it carries the active-filter count the old popover badge owned.
function ensurePhoneFiltersBtn() {
  let btn = $('#proxyFiltersBtn');
  if (btn) return btn;
  const search = $('.proxy-toolbar .search');
  if (!search) return null;
  btn = document.createElement('button');
  btn.type = 'button';
  btn.id = 'proxyFiltersBtn';
  btn.className = 'btn';
  btn.setAttribute('aria-haspopup', 'dialog');
  btn.setAttribute('aria-expanded', 'false');
  btn.setAttribute('aria-controls', 'filtersSheet');
  btn.innerHTML = icon('filter') + ' Filters <span id="proxyFiltersCount" class="filters-count" hidden></span>';
  search.insertAdjacentElement('afterend', btn);
  btn.addEventListener('click', (e) => {
    e.stopPropagation();
    openPhoneFilters();
  });
  return btn;
}

// phoneFiltersContainer builds the sheet's body once: a stable host whose groups
// hold the moved controls. Between openings it waits in #phoneFiltersPark (a
// display:none div on <body>), so the controls are neither painted nor reachable
// by assistive tech; opening the sheet re-parents the host into the sheet body,
// closing it hands it back. Keeping one live host (instead of rendering markup
// per open) is what makes the sheet show the state that is actually applied.
function phoneFiltersContainer() {
  let park = $('#phoneFiltersPark');
  if (!park) {
    park = document.createElement('div');
    park.id = 'phoneFiltersPark';
    park.hidden = true;
    document.body.appendChild(park);
  }
  let host = $('#phoneFiltersBody');
  if (!host) {
    host = document.createElement('div');
    host.id = 'phoneFiltersBody';
    host.className = 'phone-filters';
    for (const key of ['scope', 'selects', 'active', 'sources', 'actions', 'clear']) {
      const group = document.createElement('div');
      group.className = 'phone-filters-group';
      group.dataset.g = key;
      host.appendChild(group);
    }
    host.querySelector('[data-g="clear"]').appendChild(phoneClearAllButton());
  }
  if (host.parentNode !== park) park.appendChild(host);
  return host;
}
function parkPhoneFilters() {
  const host = $('#phoneFiltersBody'), park = $('#phoneFiltersPark');
  if (host && park && host.parentNode !== park) park.appendChild(host);
}

// phoneClearAllButton is the sheet's one "Clear all". Inside the sheet every
// control is on screen already, so the chip line that used to summarise them (and
// carried its own "Clear all") is hidden there — see panel-proxy.css — and one
// button at the bottom does the whole reset: filters, source hides, the search
// field and the count badge. #chipsClear stays untouched for desktop and for the
// panel's own chip line.
function phoneClearAllButton() {
  let btn = $('#phoneFiltersClear');
  if (btn) return btn;
  btn = document.createElement('button');
  btn.type = 'button';
  btn.id = 'phoneFiltersClear';
  btn.className = 'btn phone-filters-clear';
  btn.textContent = 'Clear all';
  btn.setAttribute('aria-label', 'Clear all filters, hidden sources and the search');
  btn.addEventListener('click', () => {
    clearAllFilters();
    // clearAllFilters() resets state and repaints, but a reset that only clears the
    // search field writes no event, so the badge is synced here as well.
    syncPhoneFiltersBtn();
  });
  return btn;
}

function movePhoneControls() {
  phoneFiltersContainer();
  phoneMove($('#scopeToggle'), phoneGroup('scope'));
  phoneMove($('#scopeEdit'), phoneGroup('scope'));
  phoneMove($('#scopeCoach'), phoneGroup('scope'));
  for (const id of ['fSearchScope', 'fMethod', 'fStatus']) phoneMove(selectWrap(id), phoneGroup('selects'));
  phoneMove($('#activeFilterBar'), phoneGroup('active'));
  // The pills row, not the scope row scopeIntoFilters() put in the popover first.
  phoneMove($('#proxyFilters .proxy-filters-row:not(.proxy-filters-scope)'), phoneGroup('sources'));
  phoneMove($('#tagBar'), phoneGroup('sources'));
  phoneMove($('#flowSearchScripts'), phoneGroup('sources'));
  phoneMove($('#viewsBtn'), phoneGroup('actions'));
  phoneMove($('#colPickerBtn'), phoneGroup('actions'));
  // Panel header: the row that already carries the Proxy | Intercept switcher is
  // the only header a phone panel has, so Pause becomes a compact control there.
  // Nothing is duplicated — it is the same #freezeBtn with the same state. dock.js
  // builds that row in its own module, so until it exists the button stays in the
  // toolbar and watchPanelHeader() moves it as soon as the row appears.
  phoneMove($('#freezeBtn'), $('#dockSeg') || $('.proxy-toolbar'));
}
function watchPanelHeader() {
  const dock = $('#dockSeg'), pause = $('#freezeBtn');
  if (!dock || !pause) return false;
  if (!phoneLayoutOn() || dock.hidden || (dock.dataset.dest && dock.dataset.dest !== 'capture')) {
    const home = phoneFilterHomes.get(pause);
    if (home && home.parent && pause.parentNode !== home.parent) {
      if (home.next && home.next.parentNode === home.parent) home.parent.insertBefore(pause, home.next);
      else home.parent.appendChild(pause);
    }
    return !!dock;
  }
  if (pause.parentNode !== dock) phoneMove(pause, dock);
  return true;
}
document.addEventListener('interseptor:dock-seg', () => { watchPanelHeader(); });

// phoneFilterCount counts the filters that now live behind the sheet button. The
// search field is still on screen in row B, so its own value is not one of them.
function phoneFilterCount() {
  const n = activeFilterCount(state);
  return hasEffectiveSearch(state.filters) ? Math.max(0, n - 1) : n;
}
function syncPhoneFiltersBtn() {
  const btn = $('#proxyFiltersBtn');
  if (!btn) return;
  const n = phoneFilterCount();
  const badge = $('#proxyFiltersCount');
  if (badge) { badge.hidden = n === 0; badge.textContent = String(n); }
  btn.setAttribute('aria-label', n ? 'Filters, ' + n + ' active' : 'Filters');
}

function openPhoneFilters() {
  const btn = $('#proxyFiltersBtn');
  const svc = openSheet({
    id: 'filtersSheet',
    title: 'Filters',
    detents: ['half', 'full'],
    detent: 'half',
    opener: btn,
    // The container is returned, not rebuilt: its controls keep the values and
    // listeners they had, so reopening shows the state that is actually applied.
    content: () => { syncPhoneFiltersBtn(); return phoneFiltersContainer(); },
    onClose: () => { phoneSheet = null; parkPhoneFilters(); btn?.setAttribute('aria-expanded', 'false'); },
  });
  phoneSheet = svc;
  btn?.setAttribute('aria-expanded', 'true');
  syncPhoneFiltersBtn();
  return svc;
}

function applyPhoneFilterLayout() {
  const panel = $('#panel-proxy');
  if (!panel) return;
  const on = phoneLayoutOn();
  const applied = panel.classList.contains('phone-filters');
  syncPhoneFiltersBtn();
  if (on === applied) { if (on) movePhoneControls(); return; }
  if (on) {
    ensurePhoneFiltersBtn();
    movePhoneControls();
    panel.classList.add('phone-filters');
    return;
  }
  // Leaving the phone shape: close the sheet first, then hand every control back
  // to its index.html slot.
  if (phoneSheet) closeSheet('filtersSheet');
  phoneRestore();
  panel.classList.remove('phone-filters');
}

// scopeIntoFilters folds "In scope only" and "Edit scope" into the Filters
// popover on the web layout (the desktop layout makes the same move itself). The
// Scope chip in the Flight Bar stays the primary entry point; these are the
// History-level ones. Ids and handlers are untouched — the buttons only move.
function scopeIntoFilters() {
  if (isDesktopShell()) return;
  const pop = $('#proxyFilters');
  if (!pop) return;
  let row = pop.querySelector('.proxy-filters-scope');
  if (!row) {
    row = document.createElement('div');
    // Not .proxy-filters-row: the desktop layout styles the first row it finds
    // under that class, and it must keep finding the source pills, not this one.
    row.className = 'proxy-filters-scope';
    row.setAttribute('role', 'group');
    row.setAttribute('aria-label', 'Scope');
    pop.insertBefore(row, pop.firstChild);
  }
  for (const id of ['scopeToggle', 'scopeEdit', 'scopeCoach']) {
    const node = $('#' + id);
    if (node) row.appendChild(node);
  }
}

{
  // Edit scope leaves History for Settings → Scope, so the popover closes with it.
  $('#scopeEdit')?.addEventListener('click', () => {
    const pop = $('#proxyFilters');
    if (pop && !pop.hidden) setFiltersOpen(false);
  });
  const search = $('#fSearch');
  if (search) search.addEventListener('input', () => { if (phoneLayoutOn()) syncPhoneFiltersBtn(); });
  const chips = $('#chips');
  if (chips) new MutationObserver(() => { if (phoneLayoutOn()) syncPhoneFiltersBtn(); }).observe(chips, { childList: true });
  // Method/Status/scope/source changes all repaint the chip line; a change that
  // leaves it byte-identical (GET -> POST with no chips on screen) still moves the
  // count, so the selects are watched directly too.
  for (const id of ['fMethod', 'fStatus', 'fSearchScope']) $('#' + id)?.addEventListener('change', () => { if (phoneLayoutOn()) syncPhoneFiltersBtn(); });
  const insp = $('#inspect');
  $('#inspectMobileBar')?.querySelectorAll('[data-inspect-side]').forEach((b) => {
    b.addEventListener('click', () => {
      const side = b.dataset.inspectSide === 'res' ? 'res' : 'req';
      if (insp) insp.dataset.mobileSide = side;
      $('#inspectMobileBar')?.querySelectorAll('[data-inspect-side]').forEach((x) => {
        const on = x.dataset.inspectSide === side;
        x.classList.toggle('on', on);
        x.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
    });
  });
  $('#inspectMobileClose')?.addEventListener('click', () => { closeInspector(); $('#rows')?.focus?.(); });
  ensurePhoneFiltersBtn();
  scopeIntoFilters();
  applyPhoneFilterLayout();
  if (!watchPanelHeader()) {
    // #dockSeg does not exist yet: latch onto the first body mutation that brings it.
    const obs = new MutationObserver(() => { if (watchPanelHeader()) obs.disconnect(); });
    obs.observe(document.body, { childList: true });
    setTimeout(() => obs.disconnect(), 5000);
  }
  if (phoneFilterQuery) phoneFilterQuery.addEventListener('change', applyPhoneFilterLayout);
  window.addEventListener('resize', applyPhoneFilterLayout);
}
