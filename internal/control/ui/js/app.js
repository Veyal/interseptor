// app.js — entry module and glue. Imports the boot-loaded feature modules (which
// wire their own DOM handlers on load), then owns the cross-cutting pieces: tab
// switching, the command palette, global keyboard shortcuts, the live SSE event
// stream, theme, the version badge, and the boot sequence that kicks everything
// off. Lazy modules use their shared readiness-aware loaders below.
import { $, $$, esc, state, api, toast, toastError, clearToasts, MODAL_IDS, openModal, closeModal, icon, copyText, hasOpenModal, projectStorageKey, refreshUiSelect, getHook, clearSharedReads, revealActiveTab } from './core.js';
import { selectFlow, revealFlowRow, renderChips, renderRows, loadFlows, loadScope, loadViews, scheduleReload, renderWSFrames, scheduleWSFrames, clearAllFilters, walkFlowNav, toggleSelectAllShown, toggleSelectCurrentFlow, handleFlowNew, handleFlowUpdate, openCompare, copyCurl, openInspectFind, toggleLiveFreeze } from './proxy.js';
import { renderIntercept, toggleIntercept, toggleResponseIntercept, loadRules, interceptStateGeneration, interceptFilterGeneration, mergeInterceptFilterSince, replaceInterceptState, applyInterceptDelta } from './intercept.js';
import { repInit, intrInit, repSend, openNewRepeaterTab, sendToRepeater, sendToIntruder, intrStart, scheduleIntr, releaseWorkstationReady, uiStateSyncPending, retryUIStateSync, workspaceStorageWarningMessage } from './tools.js';
import { openDecoder } from './decoder.js';
import { initQuickDecode } from './quick-decode.js';
import { loadOob } from './oob.js';
import { loadPlaybooks, initPlaybooks } from './playbooks.js';
import { openCodecs, loadCodecsList } from './codecs.js';
import { loadSettings, loadSysProxy, loadAndroid, loadIOS, loadIOSSsh, loadChromeStatus, loadSession, loadProject, openProjectModal, applyOobDisabledUI } from './settings.js';
import { loadNotes, flushNotesSave, focusNotes, toggleNotesMode } from './notes.js';
import { loadEngagementBrief } from './engagement.js';
import { renderActivity, onActivity, loadActivity, clearActSeen, clearActivityLoadError } from './activity.js';
import { loadFindings, handleAppHash, addFlowToFinding, pickFindingForSelection } from './findings.js';
import { loadTags } from './tags.js';
import './authz.js'; // side-effect: wires authz modal buttons
import './capture-loss.js'; // side-effect: History banner when capture drops traffic
import './suppressed-banner.js'; // side-effect: History banner when the capture filters drop traffic
import { openAuthz, renderAuthzScopePanel } from './authz.js';
import { maybeShowSetup, openSetup } from './setup.js';
import { loadTrafficDiagnosis, syncTlsBannerSetting, setTlsBannerHidden } from './tlsdiag.js';
import { projectStorageReady, loadMapModule, bootProjectSnapshot } from './project.js';
import { initUiHints } from './hints.js';
import { openFlowDiff, selectedPair } from './flow-diff.js';
import { projectState } from './project-state.js';
import { initCtxbar, renderCtxbar } from './ctxbar.js';
import { initConnection, setConnectionStatus, openConnectionPopover, closeConnectionPopover } from './connection.js';
import { configureCommandPalette, cmdkOpen, cmdkClose, isCommandPaletteOpen } from './cmdk.js';
import { registerCommand, registerSseHandler, runSseHooks, setShellApi, getShellApi, emitTabChange, loadOptionalModules, streamHelloProjectCheck } from './shell-hooks.js';
import { openSheet } from './sheet.js';
import { readSingleKeyPref, isShortcutTypingTarget } from './keys.js';
import { initCanvas, canvasOpenDoc, canvasFocusedPanel } from './canvas.js';
import { canvasCloseDoc } from './canvas.js';
import { initAbilities, loadAbilities, mountAbilityPanel } from './abilities.js';
import { documentTitle, tabLabel } from './shell-title.js';
import { liveEventStalesReads, bootReads } from './api-inflight.js';
import { singleKeyShortcutsOn } from './keyboard.js';
import { initDesktop, noteDesktopStatus, desktopReady, isDesktopApp, requestNativeUpdateCheck } from './desktop.js';
import { openUpdateDialog, handleUpdateProgress } from './update.js';
import { handleBadgeClick } from './update-model.js';
import { initDesktopShell } from './desktop-shell.js';
import { isMac, hasNativeHost } from './desktop-panel-kit.js';
export { registerCommand, registerSseHandler };
initUiHints();
// map.js is NOT imported here: every other feature module is already reachable
// from the boot sequence below (loadFindings/loadSettings/etc. all run
// unconditionally on load, and proxy.js's own import chain pulls in
// tags/ai/authz/tlsdiag/flowmodal regardless of active tab), so static-importing
// it buys nothing. Map's code never runs unless the user visits it — see
// project.js keeps Map lazy while ensuring every entry point waits for the
// active project before reading scoped preferences (Phase 4a).

/* ---- nav-rail badges (Discover/Map off-screen-update dots) ---- */
// Mirrors the existing heldBadge/actBadge pattern (set on event, clear on tab
// visit) but as a simple on/off dot per the roadmap's minimal-first-pass ask —
// full SSE-contract unification is a later, separate step.
// The dot itself is decorative (aria-hidden); the unread state reaches assistive
// tech as visually-hidden text inside the owning tab, so it is not colour-only.
const NAV_DOT_NOTE=' (new updates)';
function setNavDot(id,on){
  const el=$('#'+id); if(!el)return;
  el.classList.toggle('on',!!on);
  const tab=el.closest('.tab'); if(!tab)return;
  const note=tab.querySelector('.nav-dot-note');
  if(on&&!note){
    const n=document.createElement('span');n.className='visually-hidden nav-dot-note';n.textContent=NAV_DOT_NOTE;tab.appendChild(n);
  }else if(!on&&note)note.remove();
}
function clearNavDot(id){ setNavDot(id,false); }

/* ---- breadcrumb (top bar "Group / Panel" context) ---- */
// panelLabelOf reads a rail tab's name without its count badges and screen-reader notes.
function panelLabelOf(t){
  const label=t.cloneNode(true);
  label.querySelectorAll('.badge,.nav-dot,.nav-dot-note').forEach(n=>n.remove());
  return tabLabel(label.textContent,NAV_DOT_NOTE);
}
function updateCrumb(t){
  const crumb=$('#crumb'); if(!crumb)return;
  const g=crumb.querySelector('.crumb-group'), p=crumb.querySelector('.crumb-panel');
  if(g)g.textContent=t.dataset.group||'';
  if(p)p.textContent=panelLabelOf(t);
}

/* ---- document title + panel headings ---- */
// The browser tab says which tool is focused ("Proxy · demo · Interseptor"), and
// each panel opens with a visually hidden heading so screen-reader users can
// jump between panels (and the split's two panes) by heading.
let titlePanel='', titleProject='';
const cssAttr=v=>String(v).replace(/["\\]/g,'\\$&');
function syncDocumentTitle(){
  const t=titlePanel&&document.querySelector('.tab[data-tab="'+cssAttr(titlePanel)+'"]');
  document.title=documentTitle(t?panelLabelOf(t):'',titleProject);
}
function setTitleProject(name){titleProject=String(name||'');syncDocumentTitle();noteDesktopStatus();}
function ensurePanelHeadings(){
  $$('.panel[data-panel]').forEach(panel=>{
    if(panel.querySelector(':scope > .panel-heading'))return;
    const t=document.querySelector('.tab[data-tab="'+cssAttr(panel.dataset.panel)+'"]');if(!t)return;
    const h=document.createElement('h2');h.className='u-sr panel-heading';h.textContent=panelLabelOf(t);
    panel.insertBefore(h,panel.firstChild);
  });
}
ensurePanelHeadings();

/* ---- tabs ---- */
let projectScopedUIReady=false;
$$('.tab').forEach(tab=>{tab.disabled=true;});
{const button=$('#cmdkBtn');if(button)button.disabled=true;}
// activateTab routes a rail click to the canvas: it opens (or focuses) that
// tool's document in the focused pane. The canvas owns panel placement, the
// `.panel.active` visibility flag, the rail focus reflection and the
// entrance motion; the shell keeps the navigation side effects (below).
function activateTab(t){
  if(!projectScopedUIReady)return;
  if(!t)return;
  clearToasts('error');
  canvasOpenDoc(t.dataset.tab);
}
// isPanelVisible is the canvas-era gate: a panel is "visible" when it is mounted
// in a visible pane (one in a single layout, up to two when split), which the
// canvas marks with `.panel.active`. Live-event work gates on this so a panel
// sharing a split keeps rendering while a panel in no visible pane still pauses.
function isPanelVisible(name){const p=document.querySelector('.panel[data-panel="'+cssAttr(name)+'"]');return !!p&&p.classList.contains('active');}
// loadPanelData refetches a tool's data when its document is shown or focused —
// the canvas calls it for the focused pane (onCanvasFocusChange) and for a second
// pane that becomes visible in a split (onCanvasDocShown).
function loadPanelData(name){
  // A tab strip rendered while its panel was hidden could not measure itself, so
  // bring the active tab into view now that the panel is displayed.
  try{document.querySelectorAll('.panel[data-panel="'+name+'"] .rep-tabs').forEach(revealActiveTab);}catch{}
  if(name==='proxy')renderRows();
  else if(name==='activity'){clearActSeen();loadActivity();}
  else if(name==='intruder'){clearNavDot('intrBadge');scheduleIntr();}
  else if(name==='playbooks')loadPlaybooks();
  else if(name==='findings')loadFindings();
  else if(name==='map'){clearNavDot('mapBadge');loadMapModule().then(m=>m.loadEndpoints());}
  else if(name==='notes')loadNotes();
  else if(name==='abilities')loadAbilities();
  else if(typeof name==='string'&&name.startsWith('ability:'))mountAbilityPanel(name);
}
function updateCrumbByName(name){const t=document.querySelector('.tab[data-tab="'+cssAttr(name)+'"]');if(t)updateCrumb(t);}
// onCanvasFocusChange runs the shell-side navigation effects whenever the focused
// document changes (and on an explicit re-open of the same one, mirroring the old
// re-click-reloads behaviour): flush a leaving Notes draft, remember the tab,
// update the breadcrumb, emit the tabchange event collections/settings-health/
// report-preflight/dock listen for, and refetch the panel's data.
function onCanvasFocusChange(name,prev){
  if(prev==='notes'&&name!=='notes')flushNotesSave();
  try{localStorage.setItem('tab',name);}catch(e){} // remember the focused tab across refresh
  updateCrumbByName(name);
  titlePanel=name;syncDocumentTitle();
  emitTabChange(name,prev||'');
  loadPanelData(name);
}
function onCanvasDocShown(name){loadPanelData(name);}
// resolveSavedTab mirrors restoreTab's legacy redirects so the canvas seeds its
// first document with the same tab restoreTab will focus (no stray extra tab).
let pendingSavedAbilityTab='';
function resolveSavedTab(){
  let id='';try{id=localStorage.getItem('tab')||'';}catch(e){}
  if(id==='api')id='settings';
  if(id==='discover')id='map';
  if(id.startsWith('ability:')){pendingSavedAbilityTab=id;return 'abilities';}
  const known=['proxy','intercept','repeater','intruder','identities','collections','playbooks','map','findings','notes','activity','abilities','settings'];
  return known.includes(id)?id:'proxy';
}
function goToNotes(){
  const tab=document.querySelector('.tab[data-tab="notes"]');
  if(tab)activateTab(tab);
  focusNotes();
}
$$('.tab').forEach(t=>{
  t.onclick=()=>activateTab(t);
  // Roving tabindex: only the active tab is in the tab sequence initially
  t.tabIndex=t.classList.contains('active')?0:-1;
});
function syncMobileToolNav(){
  const select=$('#mobileToolSelect');if(!select)return;
  const tabs=$$('.tab');
  select.disabled=tabs.every(tab=>tab.disabled);
  const projectButton=$('#mobileProjectBtn');if(projectButton)projectButton.disabled=select.disabled;
  [...select.options].forEach(option=>{option.disabled=!!tabs.find(tab=>tab.dataset.tab===option.value)?.disabled;});
  select.value=tabs.find(tab=>tab.classList.contains('active'))?.dataset.tab||'proxy';
}
$('#mobileToolSelect').onchange=e=>{
  const val=e.currentTarget.value;
  const tab=$$('.tab').find(tab=>tab.dataset.tab===val);
  if(tab&&!tab.disabled)tab.click();
  else if(val&&val.startsWith('ability:'))activateTabByName(val);
  syncMobileToolNav();
};
new MutationObserver(syncMobileToolNav).observe($('#tabs'),{childList:true,subtree:true,attributes:true,attributeFilter:['class','disabled']});
syncMobileToolNav();
const mobileNavMedia=matchMedia('(max-width:720px)');
function syncMainNavigationOrientation(){
  const nav=$('#tabs');
  if(!nav)return;
  nav.setAttribute('aria-orientation',mobileNavMedia.matches?'horizontal':'vertical');
}
syncMainNavigationOrientation();
if(mobileNavMedia.addEventListener)mobileNavMedia.addEventListener('change',syncMainNavigationOrientation);
else mobileNavMedia.addListener(syncMainNavigationOrientation);
// Roving arrow-key navigation within the tablist (ARIA tablist pattern). The
// desktop rail is vertical and the mobile strip is horizontal. Accept both
// arrow pairs so the controls remain predictable while a viewport changes.
$('#tabs').addEventListener('keydown',e=>{
  if(e.key!=='ArrowLeft'&&e.key!=='ArrowRight'&&e.key!=='ArrowUp'&&e.key!=='ArrowDown'&&e.key!=='Home'&&e.key!=='End')return;
  const tabs=$$('.tab');
  const idx=tabs.indexOf(document.activeElement);
  if(idx<0)return;
  e.preventDefault();
  const fwd=e.key==='ArrowRight'||e.key==='ArrowDown';
  const next=e.key==='Home'?tabs[0]:e.key==='End'?tabs[tabs.length-1]:fwd?tabs[(idx+1)%tabs.length]:tabs[(idx-1+tabs.length)%tabs.length];
  next.focus();
  activateTab(next);
});
// Re-open whichever tab was active before a refresh (default stays Proxy).
function restoreTab(){
  try{let id=localStorage.getItem('tab');
    // Legacy: Findings used to be a sub-view of the removed Scanner tab.
    // It is now its own top-level tab — redirect old saved state to it.
    if(id==='api'){id='settings';localStorage.setItem('tab','settings');}
    // Legacy Discover tab was removed — guided discovery lives under Map.
    if(id==='discover'){id='map';localStorage.setItem('tab','map');}
    if(!id||id==='proxy')return;
    const b=document.querySelector('.tab[data-tab="'+id+'"]');if(b)b.click();
    if(id==='settings'){
      // Restore any valid settings subsection, while ignoring stale ids from
      // older builds. The panel update above is synchronous even when the
      // optional panel entrance is enabled, so this runs after Settings is
      // active and keeps the saved subsection selection intact.
      const sec=localStorage.getItem('setSec');
      const b=sec&&document.querySelector('#setNav button[data-sec="'+sec+'"]');
      if(b) b.click();
    }
  }catch(e){}
}

// ↑/↓/j/k walk History; Shift extends range, Ctrl+Shift toggles — only on Proxy tab.
document.addEventListener('keydown',e=>{
  const mod=e.ctrlKey||e.metaKey;
  const p=document.querySelector('.panel[data-panel="proxy"]');
  if(p&&p.classList.contains('active')&&mod&&e.shiftKey&&e.key.toLowerCase()==='a'){
    const t=e.target;
    if(isTypingTarget(t))return;
    e.preventDefault();toggleSelectAllShown();return;
  }
  if(e.key!=='ArrowDown'&&e.key!=='ArrowUp'&&e.key!=='j'&&e.key!=='k')return;
  // Plain j/k only: Cmd/Ctrl/Alt+J|K belong to the Decoder and the palette.
  if((e.key==='j'||e.key==='k')&&(e.ctrlKey||e.metaKey||e.altKey))return;
  if((e.key==='j'||e.key==='k')&&!readSingleKeyPref())return;
  if(!p||!p.classList.contains('active'))return;
  if((e.key==='j'||e.key==='k')&&!singleKeyShortcutsOn())return;
  const t=e.target;
  if(isTypingTarget(t))return;
  if(MODAL_IDS.some(id=>{const m=$('#'+id);return m&&m.style.display==='flex';}))return;
  if(isCommandPaletteOpen())return;
  const down=e.key==='ArrowDown'||e.key==='j';
  e.preventDefault();
  const id=walkFlowNav(down,e);
  if(id==null)return;
  revealFlowRow(id,{focus:true});
});

/* ---- capture liveness (top bar) ---- */
let capLast=0, capCount=0;
function setCapDot(live){ const d=$('#capDot'); if(!d)return; d.classList.toggle('live',live); d.setAttribute('aria-label',live?'Capturing live':'Capture idle'); }
function onCapture(){ capLast=Date.now(); capCount++; setCapDot(true); renderCapStat(); }
function renderCapStat(){
  const s=$('#capStat'); if(!s)return;
  if(!capLast){ s.textContent='· idle'; renderIcptStat(); return; }
  const ago=Math.round((Date.now()-capLast)/1000);
  if(ago<3){ s.textContent='· capturing live'; }
  else { setCapDot(false); s.textContent='· idle · '+capCount+' flows this session'; }
  renderIcptStat();
}
function renderIcptStat(){
  const el=$('#icptStat'); if(!el)return;
  const ic=state.intercept||{};
  const held=(ic.queue||[]).length+(ic.responseQueue||[]).length;
  const parts=[];
  if(ic.enabled) parts.push('REQ intercept ON');
  if(ic.responseEnabled) parts.push('RESP intercept ON');
  if(held) parts.push(held+' held');
  if(parts.length){ el.style.display='inline'; el.textContent='· '+parts.join(' · '); }
  else el.style.display='none';
  noteDesktopStatus();
}
// Cheap status ticker: skip work entirely while the tab is hidden.
renderCapStat();
setInterval(()=>{ if(!document.hidden) renderCapStat(); },1000);

let mapRefreshT=null, mapLoadedSig='';
function scheduleMapRefresh(){
  // Throttle, not trailing debounce: constant traffic would starve a debounce
  // and the Map would never refresh while flows keep arriving.
  if(mapRefreshT)return;
  mapRefreshT=setTimeout(()=>{
    mapRefreshT=null;
    if(!isPanelVisible('map')) return;
    // On a busy proxy the SSE stream fires constantly; don't re-fetch + re-render
    // the (potentially huge) map unless new flows actually arrived since the last
    // load. Newest id + count is a cheap "did anything change" signal.
    const sig=state.flows.length+':'+((state.flows[0]&&state.flows[0].id)||0);
    if(sig===mapLoadedSig) return;
    mapLoadedSig=sig;
    loadMapModule().then(m=>m.loadEndpoints());
  },2000);
}

/* ---- live events ---- */
// Native EventSource auto-reconnects on a transient drop but replays nothing: any
// broadcast fanned out while this tab had no open connection is gone (confirmed
// server-side: internal/control/events.go drops a disconnected client's channel,
// no replay buffer). A drop of ANY length can hide a missed event, so every
// reconnect triggers one debounced full resync. The server emits a named `hello`
// event on each connection — used purely as the "stream is open" signal.
// When the browser gives up entirely (readyState CLOSED, e.g. an HTTP error or a
// restarted server), connectEvents() is rebuilt by scheduleSseReconnect() with a
// capped backoff.
const SSE_BACKOFF_MS=[1000,2000,5000,15000];
const SSE_RESYNC_DEBOUNCE_MS=400;
let sseSource=null;        // the live EventSource, kept in module scope so it can be closed
let sseConnectedOnce=false; // false until the very first `hello` (initial connect)
let sseHadError=false;      // an error occurred since the last hello
let sseRetryCount=0;        // consecutive failed (re)connect attempts
let sseRetryTimer=null;
let sseAttemptToken=0;      // bumped by every schedule/connect; an attempt whose token is stale is abandoned
let sseResyncTimer=null;
function sseRetryDelay(attempt){
  return SSE_BACKOFF_MS[Math.min(Math.max(attempt,0),SSE_BACKOFF_MS.length-1)];
}
// shouldResyncOnReconnect is the whole reconnect decision, pulled out of the
// `hello` handler so it can be reasoned about (and tested) on its own.
//   reason 'boot'      — the first connection of the session. The boot sequence
//                        already loaded every panel, so there is nothing to catch
//                        up on — unless an earlier connect attempt failed, in
//                        which case the stream was down while panels loaded.
//   reason 'reconnect' — any later connection: always resync.
function shouldResyncOnReconnect(reason,hadError){
  return reason==='reconnect'||!!hadError;
}
// The server re-execs into the new project when ANY client switches it (the
// UI's own switch reloads itself), so the stream drops and a fresh `hello`
// arrives from a different project. Remember which project the stream first
// saw and reload when a later hello reports another one: the window title,
// status bar and detail pane would otherwise keep the old project's identity.
let sseProjectKey=null;
function projectIdentityKey(d){return String(d&&d.dir||'')+'\u0000'+String(d&&d.current||'');}
async function checkProjectIdentityAfterHello(){
  // project.js read the active project before this module ran. The first hello
  // of a stream that connected cleanly needs no second read of it; one that
  // follows a failed attempt, and every later one, asks the server.
  const hadError=sseHadError; // read now: the hello handler resets it
  await projectStorageReady.catch(()=>{}); // the stream can open before that read has answered
  const boot=bootProjectSnapshot();
  const check=streamHelloProjectCheck({knownKey:sseProjectKey,bootKey:boot?projectIdentityKey(boot):null,hadError});
  sseProjectKey=check.baseline;
  if(!check.ask)return;
  try{
    const key=projectIdentityKey(await api('/api/project?_t='+Date.now()));
    if(sseProjectKey===null){sseProjectKey=key;return;}
    if(key!==sseProjectKey){sseProjectKey=key;location.reload();}
  }catch(e){/* the next hello checks again */}
}
function scheduleResync(){
  clearTimeout(sseResyncTimer);
  sseResyncTimer=setTimeout(resyncAfterStaleReconnect,SSE_RESYNC_DEBOUNCE_MS);
}
function resyncAfterStaleReconnect(){
  // Full-refresh path per panel/global state a gap could have gone stale for.
  // Mirrors scheduleReload()'s "just refetch everything" philosophy but applied
  // beyond just the flow list, since ANY event type could have been dropped.
  scheduleReload();
  loadScope();
  loadRules();
  loadTags();
  loadViews();
  loadSession();
  loadSettings();
  loadProject();
  refreshProjectState('resync');
  if(isPanelVisible('intruder'))scheduleIntr();
  if(isPanelVisible('findings'))loadFindings();
  if(isPanelVisible('notes'))loadNotes();
  if(isPanelVisible('activity'))loadActivity();
  if(isPanelVisible('map'))loadMapModule().then(m=>m.loadEndpoints());
  if(isPanelVisible('playbooks'))loadPlaybooks();
  loadAbilities();

  refreshIntercept().then(()=>renderIcptStat());
}
// debounce coalesces bursts of nudge events (a bulk tag/finding/note change fires
// one SSE message per row) into one trailing fetch.
function debounce(fn,ms){
  let timer=null;
  return (...args)=>{clearTimeout(timer);timer=setTimeout(()=>{timer=null;fn(...args);},ms);};
}
const SSE_NUDGE_DEBOUNCE_MS=200;
/* ---- SSE event contract convention ----
   The event stream (`/api/events`) currently mixes several different contracts
   per the UI-REDESIGN-ROADMAP.md §4 audit:
     - payload-inline:        the message carries the full changed object, no
                               refetch needed at all (flow.new/flow.update when
                               `m.flow` is present, intercept.update, activity).
     - always-reload:         the message is just a nudge ("something changed");
                               the handler unconditionally refetches, regardless
                               of which tab/panel is open (rules.update,
                               notes.update, findings.update, tags.update,
                               views.update, session.update, settings.update).
     - panel-gated nudge:     refetch only if the relevant panel is the active
                               tab, to avoid needless work for a panel the user
                               isn't looking at (discovery.update, flow.new
                               — the latter also sets a nav-rail badge when the
                               panel is inactive instead of silently no-op'ing).
     - modal-gated nudge:     same idea as panel-gated, but gated on a modal's
                               open state instead of a tab (oob.update — it
                               follows
                               the exact same shape: "reload this modal's list
                               if it's currently open, else do nothing since
                               there's no badge/affordance for these modals").
     - conditional/derived:   the handler's action depends on more than just
                               "which panel is open" (flow.new/flow.update
                               without a payload, ws.frame keyed to the selected
                               flow id, scope.update fanning out to up to 3
                               different panels' reload calls).
   This registry doesn't migrate every event (that's explicitly out of scope for
   this pass — see UI-REDESIGN-ROADMAP.md §4's "partial, correct, and
   well-documented is better than complete-but-risky") but gives the modal-gated
   and always-reload shapes ONE shared helper each, so the next contributor
   adding a modal-nudge event has a documented pattern to extend instead of
   copy-pasting a fourth `if($('#xModal').style.display==='flex')...` clause.
   `onModalUpdate` generalizes the same "refresh if open, else no-op" contract
   the Phase 3 Discover/Map badges already established for tabs (see
   setNavDot/clearNavDot above) — for events with no badge affordance, "else"
   is simply a no-op instead of setting a dot. */
// onModalUpdate: reload a modal's contents only while it's open — the shared
// shape behind oob.update below.
function onModalUpdate(modalId,reloadFn){
  const m=$('#'+modalId);
  if(m&&m.style.display==='flex')reloadFn();
}
function onPanelUpdate(panelName,reloadFn,badgeId){
  const panel=document.querySelector(`.panel[data-panel="${panelName}"]`);
  if(panel?.classList.contains('active'))reloadFn();
  else if(badgeId)setNavDot(badgeId,true);
}
function refreshVisibleAllowlist(){
  const panel=document.querySelector('.panel[data-panel="settings"]');
  const section=document.querySelector('.set-sec[data-sec="api"]');
  const pane=$('#apiAllowlist');
  if(!panel?.classList.contains('active')||section?.hidden!==false||pane?.style.display!=='block')return;
  import('./apipanel.js').then(module=>module.loadAllowlist());
}
// SSE_HANDLERS documents (and, for the modal-gated group, implements) each
// event's contract in one place. Events not listed here are still handled
// directly in the es.onmessage dispatcher below — this is a partial migration,
// not a full replacement of the if/else chain (see the comment above).
const SSE_HANDLERS={
  'codecs.update':{contract:'modal-gated nudge',run:()=>onModalUpdate('codecsModal',loadCodecsList)},
  'oob.update':{contract:'modal-gated nudge',run:()=>onModalUpdate('oobModal',loadOob)},
  'intruder.update':{contract:'panel-gated nudge',run:()=>onPanelUpdate('intruder',scheduleIntr,'intrBadge')},
  'notes.update':{contract:'panel-gated nudge (debounced)',run:debounce(()=>onPanelUpdate('notes',loadNotes),SSE_NUDGE_DEBOUNCE_MS)},
  'engagement.update':{contract:'always-reload',run:loadEngagementBrief},
  'findings.update':{contract:'panel-gated nudge (debounced)',run:debounce(()=>onPanelUpdate('findings',loadFindings),SSE_NUDGE_DEBOUNCE_MS)},
  'tags.update':{contract:'always-reload (debounced)',run:debounce(loadTags,SSE_NUDGE_DEBOUNCE_MS)},
  'flow.color':{contract:'row patch (single or bulk)',run:m=>{const ids=Array.isArray(m.ids)?m.ids:(m.id!=null?[m.id]:[]);import('./proxy.js').then(p=>p.applyFlowColorEvent?.(ids,m.color));}},
  'allowlist.update':{contract:'visible-pane nudge',run:refreshVisibleAllowlist},
};
function connectEvents(){
  sseAttemptToken++;if(sseSource){sseSource.close();sseSource=null;}
  const es=new EventSource('/api/events');
  sseSource=es;
  // Fires on the initial connect AND every browser auto-reconnect (the server
  // sends it fresh on each new stream, see handleEvents in events.go). The very
  // first `hello` is the normal boot connection — the boot sequence already
  // loaded everything — unless an earlier attempt failed (sseHadError). Every
  // `hello` after that is a reconnect by definition and resyncs once, debounced.
  es.addEventListener('hello',()=>{
    if(sseSource!==es)return; // a superseded source must not reset the retry state
    clearTimeout(sseRetryTimer);sseRetryCount=0;
    setSseStatus('ok');
    const reason=sseConnectedOnce?'reconnect':'boot';
    if(sseConnectedOnce)clearSharedReads();
    if(sseConnectedOnce)refreshVisibleAllowlist();
    checkProjectIdentityAfterHello();
    if(shouldResyncOnReconnect(reason,sseHadError))scheduleResync();
    if($('#verBadge')?.dataset.failed==='true')loadVersion(false); // the boot read failed while the server was down
    sseConnectedOnce=true;
    sseHadError=false;
  });
  es.onmessage=e=>{let m;try{m=JSON.parse(e.data);}catch(err){return;}
    if(liveEventStalesReads(m.type))clearSharedReads(); // a refetch this event triggers must not join a read that predates it
    dispatchSseMessage(m);
    runSseHooks(m);
  };
  es.onerror=()=>{if(sseSource!==es)return;
    sseHadError=true;
    // CONNECTING: the browser is already retrying on its own. CLOSED: it gave up
    // (HTTP error, restarted server) and will never retry — rebuild it ourselves.
    if(es.readyState===EventSource.CLOSED){es.close();sseSource=null;scheduleSseReconnect();}
    else setSseStatus('reconnecting');
  };
}
// dispatchSseMessage is the original event chain, unchanged. New features hook
// in through registerSseHandler() (shell-hooks.js), which runs after it.
function dispatchSseMessage(m){
  {
    const handler=SSE_HANDLERS[m.type];
    if(handler){handler.run(m);return;}
    if(m.type==='flow.new'){if(m.flow)handleFlowNew(m.flow);else scheduleReload();onCapture();scheduleMapRefresh();if(!isPanelVisible('map'))setNavDot('mapBadge',true);}
    else if(m.type==='flow.update'){if(m.flow)handleFlowUpdate(m.flow);else scheduleReload();if(m.flow&&m.flow.id===state.selId)selectFlow(state.selId);}
    else if(m.type==='activity')onActivity(m.item);
    else if(m.type==='activity.clear'){state.activity=[];clearActivityLoadError();if(isPanelVisible('activity'))renderActivity();clearActSeen();}
    else if(m.type==='intercept.update'){replaceInterceptState(m.intercept);renderIntercept();renderIcptStat();}
    // intercept.state is the full snapshot a newly connected client receives (and
    // the baseline the deltas reconcile against); it is applied exactly like an update.
    else if(m.type==='intercept.state'){replaceInterceptState(m.intercept);renderIntercept();renderIcptStat();}
    // Per-item deltas: apply in place, falling back to a full refreshIntercept
    // snapshot on a detected gap (a dropped or out-of-order frame).
    else if(m.type==='intercept.held'||m.type==='intercept.released'){applyInterceptDelta(m,refreshIntercept);renderIcptStat();}
    else if(m.type==='rules.update')loadRules();
    else if(m.type==='ws.frame'){if(m.flowId===state.selId)scheduleWSFrames(state.selId);}
    else if(m.type==='scope.update'){loadScope();if(state.inScopeOnly)loadFlows();if($('#authzModal')&&$('#authzModal').style.display==='flex')renderAuthzScopePanel();}
    else if(m.type==='views.update')loadViews();
    else if(m.type==='session.update')loadSession();

    else if(m.type==='settings.update'){loadSettings();loadVersion(false);loadSysProxy();loadAndroid();loadIOS();loadIOSSsh();loadChromeStatus();applyOobDisabledUI();}
    else if(m.type==='tunnel.update')window.dispatchEvent(new CustomEvent('interceptor:tunnel'));
  }
}
// scheduleSseReconnect retries a closed stream with a capped backoff. Each try
// probes /api/version first so an expired session (401) reaches the /login
// redirect in api() instead of looping on an unauthenticated stream.
function scheduleSseReconnect(immediate){
  clearTimeout(sseRetryTimer);
  const token=++sseAttemptToken;
  setSseStatus('offline');
  const delay=immediate?0:sseRetryDelay(sseRetryCount++);
  sseRetryTimer=setTimeout(async()=>{
    if(token!==sseAttemptToken)return;
    try{await api('/api/version');}
    catch(e){if(token!==sseAttemptToken)return;if(e&&e.message==='unauthorized')return;scheduleSseReconnect();return;}
    if(token!==sseAttemptToken)return;
    connectEvents();
  },delay);
}

// The Connection chip (connection.js) owns the status markup; this keeps the
// original entry point so the SSE chain below is unchanged.
// sseStatusNow mirrors it for the desktop bridge's status message.
let sseStatusNow='reconnecting';
function setSseStatus(s){
  sseStatusNow=s;
  setConnectionStatus(s);
  noteDesktopStatus();
}
{const retry=$('#sseRetry');if(retry)retry.onclick=()=>scheduleSseReconnect(true);}

/* ---- command palette (Ctrl/Cmd+K): UI lives in cmdk.js; the base command list stays here ---- */
// The palette NAVIGATES — it jumps to a tab, a Settings subsection, or a tool
// screen — plus a few non-destructive conveniences (toggle theme, copy the
// selected flow as cURL) and workflow entries that only OPEN a dialog (New
// finding, Export findings, Add to finding). It deliberately never performs a
// mutating/irreversible action (send a request or start an Intruder attack, toggle
// intercept, send/delete a request) so a mis-typed Enter can't do anything
// destructive; you act from the screen it takes you to. `kw` adds search aliases.
function cmdkCommands(){
  const go=name=>()=>document.querySelector('.tab[data-tab="'+name+'"]').click();
  const goSet=sec=>()=>{document.querySelector('.tab[data-tab="settings"]').click();const b=document.querySelector('#setNav button[data-sec="'+sec+'"]');if(b)b.click();};
  return [
    {t:'Go to Proxy',kw:'proxy history flows requests traffic inspect captured',run:go('proxy')},
    {t:'Go to Intercept',kw:'hold forward drop match replace rules',run:go('intercept')},
    {t:'Go to Repeater',kw:'resend craft edit request',run:go('repeater')},
    {t:'Go to Intruder',kw:'fuzz brute force payloads enumerate',run:go('intruder')},
    {t:'Go to Collections',kw:'collections api requests postman insomnia bruno environments runner',run:go('collections')},
    {t:'Go to Playbooks',kw:'playbooks guides test corpus coverage what to test',run:go('playbooks')},
    {t:'Go to Map',kw:'endpoints attack surface graph tree headers body search',run:go('map')},
    {t:'Go to Findings',kw:'findings poc vulnerability record curated impact',run:go('findings')},
    {t:'Go to Notes',kw:'scratchpad markdown findings notebook',run:goToNotes},
    {t:'Go to Activity',kw:'external agent mcp activity log',run:go('activity')},
    {t:'Go to Abilities',kw:'abilities copy abilities plugins extensions hooks menus',run:go('abilities')},
    {t:'Go to Settings',kw:'settings preferences configuration options',run:go('settings')},
    {t:'Edit message codecs',kw:'encrypt decrypt aes codec plaintext decoded',run:openCodecs},
    ...(state.oobEnabled?[{t:'Open OOB catcher',kw:'out of band blind ssrf callback collab',run:()=>{openModal($('#oobModal'));loadOob();}}]:[]),
    {t:'Open Authz test',kw:'authorization access control roles identity',run:()=>{const f=selectedFlow();if(f)openAuthz(f.id);else toast('select a flow in History first');}},
    {t:'Send selected flow to Repeater',kw:'resend craft edit request history',run:()=>{const f=selectedFlow();if(f)sendToRepeater(f);else toast('select a flow in History first');}},
    {t:'Send selected flow to Intruder',kw:'fuzz brute force payloads enumerate',run:()=>{const f=selectedFlow();if(f)sendToIntruder(f);else toast('select a flow in History first');}},
    {t:'Open Decoder (base64 / url / jwt / hex…)',kw:'encode decode smart',run:()=>openDecoder()},
    {t:'New finding',kw:'create finding record report vulnerability',run:()=>{go('findings')();document.querySelector('#findNew')?.click();}},
    {t:'Export findings',kw:'export report markdown html json download findings',run:()=>{go('findings')();const o=getShellApi().openReport;if(!o||!o())toast('Open the relevant view first');}},
    {t:'Add selected flow to finding',kw:'add evidence poc finding attach history',run:()=>{if(state.selected?.size)pickFindingForSelection();else{const f=selectedFlow();if(f)addFlowToFinding(f.id);else toast('select a flow in History first');}}},
    {t:'Find inside selected message (Ctrl+F)',kw:'search find text request response body inspector',run:()=>{go('proxy')();openInspectFind();}},
    {t:'Diff selected flows',kw:'compare diff two flows responses hunks side by side',run:()=>openFlowDiff()},
    {t:'Compare two flows as evidence (same response?)',kw:'compare evidence proof png idor broken access control same response render',run:()=>openCompareEvidence()},
    {t:'Compare selected flows word by word',kw:'compare diff two flows words lines headers modal',run:()=>openCompare()},
    {t:'Copy selected flow as cURL',kw:'curl copy clipboard request reproduce',run:()=>{const f=selectedFlow();if(f)copyCurl(f);else toast('select a flow in History first');}},
    {t:'Switch or create project',kw:'projects workspace engagement open new default',run:openProjectModal},
    {t:'Run setup wizard',kw:'setup wizard onboarding first run guide proxy ca scope',run:openSetup},
    {t:'Toggle theme (dark / light)',kw:'dark mode light appearance ui color scheme',run:toggleTheme},
    {t:'Settings: Proxy & network',kw:'listener bind port upstream system proxy capture browser background telemetry firefox chromium suggestions sponsored remote settings android gms crashlytics invisible',run:goSet('proxy')},
    {t:'Settings: TLS / CA — download CA certificate',kw:'https certificate cert trust install ca download mitm ssl pinning diagnosis passthrough bypass',run:goSet('tls')},
    {t:'Settings: Mobile devices — Android / iOS',kw:'android ios adb simulator device jailbreak ssh proxy install ca mobile phone',run:goSet('devices')},
    {t:'Settings: Scope',kw:'include exclude host path in scope',run:goSet('scope')},

    {t:'Settings: Out-of-band (OOB)',kw:'oob callback catcher out of band ssrf blind',run:goSet('oob')},
    {t:'Settings: Session / auth headers',kw:'cookie token authorization bearer login macro',run:goSet('session')},
    {t:'Settings: Project & data — export, import, retention',kw:'export import har json switch project data retention delete purge gc reclaim space',run:goSet('project')},
    {t:'Settings: API & MCP',kw:'keys tokens rest mcp reference',run:goSet('api')},
    {t:'Shortcuts',kw:'help cheatsheet keys hotkeys',run:()=>openModal($('#shortcutsModal'))},
  ];
}
// openCompareEvidence opens the 2x2 "changed request, same response" render for
// exactly the two selected flows (A = lower id, B = higher id, whichever order
// they were selected in).
function openCompareEvidence(){
  const ids=selectedPair(state.selected);
  if(!ids){toast('select exactly two flows to compare');return;}
  import('./evidence-render.js')
    .then(m=>{const p=m.comparePreview(ids[0],ids[1]);return m.open(p.kind,p.params);})
    .catch(e=>toastError('Render failed',e));
}
configureCommandPalette({
  commands:cmdkCommands,
  ready:()=>projectScopedUIReady,
  blocked:()=>workflowShortcutBlocked(),
  openFlow:f=>{document.querySelector('.tab[data-tab="proxy"]').click();selectFlow(f.id);},
});

/* ---- global keyboard shortcuts ---- */
function selectedFlow(){return state.selId?state.flows.find(x=>x.id===state.selId):null;}
// The "active panel" for shortcuts is the FOCUSED pane's panel (`.is-focused`),
// which in a single layout is the only visible one; fall back to any visible
// panel before the canvas has marked focus.
function activePanel(){const p=document.querySelector('.panel.is-focused')||document.querySelector('.panel.active');return p?p.dataset.panel:'';}
function hasAnyModifier(e){return !!(e.ctrlKey||e.metaKey||e.altKey||e.shiftKey);}
function exactModifiers(e,{mod=false,shift=false,alt=false}={}){
  return !!(e.ctrlKey||e.metaKey)===mod&&!!e.shiftKey===shift&&!!e.altKey===alt;
}
function isModShortcut(e,key){return e.key.toLowerCase()===key.toLowerCase()&&exactModifiers(e,{mod:true});}
function isModSpace(e){return (e.key===' '||e.code==='Space')&&exactModifiers(e,{mod:true});}
// Bare-character shortcuts honour the Settings switch "Single-key shortcuts" (WCAG 2.1.4).
function isPlainShortcut(e,key,{shift=false}={}){return e.key.toLowerCase()===key.toLowerCase()&&exactModifiers(e,{shift})&&readSingleKeyPref();}
function isModShiftShortcut(e,key){return e.key.toLowerCase()===key.toLowerCase()&&exactModifiers(e,{mod:true,shift:true});}
function isHelpShortcut(e){return e.key==='?'&&!e.ctrlKey&&!e.metaKey&&!e.altKey&&readSingleKeyPref();}
// History's and the hold queue's listboxes have no typeahead: their rows take
// the plain-letter shortcuts (see keys.js).
const isTypingTarget=isShortcutTypingTarget;
function workflowShortcutBlocked(){return MODAL_IDS.some(id=>{const m=$('#'+id);return m&&m.style.display==='flex';});}
// Flow send shortcuts apply only where History selection is the focus — not Settings, Repeater, etc.
function flowSendShortcutAllowed(){return activePanel()==='proxy';}
function sendSelectedFlow(to){const f=selectedFlow();if(f){(to==='intruder'?sendToIntruder:sendToRepeater)(f);return true;}return false;}
const GO_MNEMONICS={p:'proxy',i:'intercept',r:'repeater',u:'intruder',c:'collections',m:'map',f:'findings',n:'notes',a:'activity',b:'abilities',t:'settings'};
// isBareCharacterKey: a printable character without Ctrl/Cmd/Alt (Shift allowed,
// so ? counts). WCAG 2.1.4: these act only while the Single-key switch is on.
function isBareCharacterKey(e){return e.key.length===1&&e.key!==' '&&!e.ctrlKey&&!e.metaKey&&!e.altKey;}
let gotoPending=false,gotoTimer=null;
function resetGoto(){gotoPending=false;clearTimeout(gotoTimer);}
document.addEventListener('keydown',e=>{
  const typing=isTypingTarget(e.target);
  if(gotoPending&&(typing||hasAnyModifier(e)))resetGoto();
  if(isModShortcut(e,'k')){e.preventDefault();isCommandPaletteOpen()?cmdkClose():cmdkOpen();return;}
  // Cmd/Ctrl+J opens the Decoder "Convert" drawer from anywhere (#102).
  if(isModShortcut(e,'j')){e.preventDefault();openDecoder();return;}
  // Cmd+T opens a new Repeater tab. Only the native app gets the chord; a
  // browser keeps Ctrl/⌘+T for its own tabs.
  if(isModShortcut(e,'t')&&hasNativeHost()){e.preventDefault();openNewRepeaterTab();return;}
  if(isCommandPaletteOpen())return; // the palette handles its own keys
  if(e.key==='Escape'){resetGoto();return;}
  if(workflowShortcutBlocked())return;
  // Notes: Cmd/Ctrl+E switches View / Edit, including from inside the editor.
  if(activePanel()==='notes'&&isModShortcut(e,'e')){e.preventDefault();toggleNotesMode();return;}
  // Repeater Send works while the request editor is focused (caret in textarea).
  if(activePanel()==='repeater'&&(isModSpace(e)||isModShortcut(e,'Enter'))){e.preventDefault();repSend();return;}
  if(activePanel()==='intruder'&&isModShortcut(e,'Enter')){e.preventDefault();intrStart();return;}
  // Intercept: Cmd/Ctrl+Enter forwards and Cmd/Ctrl+Shift+D drops the held
  // message. Placed before the typing guard so they work with the caret inside
  // the #heldRaw editor — tampering with a payload no longer needs the mouse.
  if(state.heldSel&&activePanel()==='intercept'){
    if(isModShortcut(e,'Enter')){e.preventDefault();$('#forwardBtn')?.click();return;}
    if(isModShiftShortcut(e,'d')){e.preventDefault();$('#dropBtn')?.click();return;}
  }
  // Pause/resume the live History stream. Ctrl/Cmd+Alt+P works anywhere in Proxy;
  // capture to disk is unaffected, only the viewport is held.
  if(activePanel()==='proxy'&&(e.ctrlKey||e.metaKey)&&e.altKey&&!e.shiftKey&&(e.code==='KeyP'||e.key.toLowerCase()==='p')){e.preventDefault();toggleLiveFreeze();return;}
  // Plain-letter workflow shortcuts never act through an editor. In particular,
  // typing an f or d into a held HTTP message must not forward or drop it.
  if(typing)return;
  if(isBareCharacterKey(e)&&!singleKeyShortcutsOn()){resetGoto();return;}
  // Space also toggles the freeze, but not when a row or control is focused
  // (there Space is activation), so it never steals row selection.
  if(activePanel()==='proxy'&&(e.key===' '||e.code==='Space')&&!hasAnyModifier(e)&&!(e.target&&e.target.closest&&e.target.closest('button,a,input,select,textarea,[role="button"],.trow'))){e.preventDefault();toggleLiveFreeze();return;}
  if(activePanel()==='intercept'&&state.heldSel&&(isPlainShortcut(e,'f')||isPlainShortcut(e,'d'))){
    e.preventDefault();$(e.key.toLowerCase()==='d'?'#dropBtn':'#forwardBtn').click();return;
  }
  if(isHelpShortcut(e)){e.preventDefault();openModal($('#shortcutsModal'));return;} // ?: keyboard cheatsheet
  if(gotoPending){
    const panel=isPlainShortcut(e,e.key)?GO_MNEMONICS[e.key.toLowerCase()]:null;
    resetGoto();
    if(panel){e.preventDefault();document.querySelector('.tab[data-tab="'+panel+'"]')?.click();}
    return;
  }
  if(isPlainShortcut(e,'g')){
    e.preventDefault();gotoPending=true;gotoTimer=setTimeout(resetGoto,1200);return;
  }
  if(flowSendShortcutAllowed()&&(isModShortcut(e,'r')||isPlainShortcut(e,'r'))){
    if(sendSelectedFlow('repeater'))e.preventDefault();
    return;
  }
  if(flowSendShortcutAllowed()&&isPlainShortcut(e,'i')){
    if(sendSelectedFlow('intruder'))e.preventDefault();
    return;
  }
  if(flowSendShortcutAllowed()&&isPlainShortcut(e,'c')){
    const f=selectedFlow();
    if(f){e.preventDefault();copyCurl(f);return;}
  }
  if(flowSendShortcutAllowed()&&isPlainShortcut(e,'a')){
    const f=selectedFlow();
    if(state.selected?.size){e.preventDefault();pickFindingForSelection();return;}
    if(f){e.preventDefault();addFlowToFinding(f.id);return;}
  }
  if(flowSendShortcutAllowed()&&isPlainShortcut(e,'x')){
    e.preventDefault();
    toggleSelectCurrentFlow();
    return;
  }
  if(activePanel()==='proxy'&&!e.defaultPrevented&&isPlainShortcut(e,'/')){const s=$('#fSearch');if(s){e.preventDefault();s.focus();}return;} // /: focus search
});
$('#scClose').onclick=()=>closeModal($('#shortcutsModal'));
// The skip link moves focus without touching location.hash (findings.js routes on it).
{const skip=$('#skipLink');if(skip)skip.addEventListener('click',e=>{e.preventDefault();$('#main')?.focus();});}

/* ---- project badge → Projects picker (switch / create) ---- */
$('#mobileProjectBtn').onclick=e=>{if(projectScopedUIReady)openProjectModal(e.currentTarget);};
$('#mobileProjectChip')?.addEventListener('click',e=>{if(projectScopedUIReady)openProjectModal(e.currentTarget);});
$('#projBadge')?.addEventListener('click',e=>openProjectModal(e.currentTarget));

/* ---- version / update check ---- */
function markVersionFailed(el){
  el.textContent='v?';el.dataset.failed='true';el.classList.remove('is-update');
  el.title='Could not read the version. Click to retry.';
}
// A click retries a failed read; with an update available it opens the update
// dialog, or hands off to the native macOS app's own updater. Otherwise the
// badge is a plain link to the releases page.
function versionBadgeClick(el){
  return handleBadgeClick({
    failed:!!el&&el.dataset.failed==='true',
    updateAvailable:!!el&&el.classList.contains('is-update'),
    retry:()=>loadVersion(false),
    // Only a server the macOS app itself runs is updated by the app; a remote,
    // Homebrew or standalone server updates through its own dialog.
    requestNative:()=>!!el&&el.dataset.installMethod==='desktop'&&requestNativeUpdateCheck(),
    openDialog:openUpdateDialog,
  });
}
{const el=$('#verBadge');if(el)el.addEventListener('click',e=>{
  if(versionBadgeClick(el))e.preventDefault();
});}
registerSseHandler('update.progress',handleUpdateProgress);
async function loadVersion(retry){
  const el=$('#verBadge');
  try{
    // The boot call takes the answer project.js already has; later calls ask.
    const d=(await bootReads.take('/api/version'))||await api('/api/version');if(!el)return;
    delete el.dataset.failed;
    el.dataset.installMethod=d.installMethod||'';
    if(d.project)setTitleProject(d.project);
    const pb=$('#projBadge');if(pb&&d.project){pb.style.display='inline-block';pb.textContent=d.project;pb.title='Active project: '+d.project+(d.projectDir?'\n'+d.projectDir:'');}
    const pdh=$('#projDirHint');if(pdh&&d.projectDir)pdh.textContent=d.projectDir;
    if(d.updateAvailable&&d.latest){
      el.textContent='↑ v'+d.latest+' available';el.classList.add('is-update');
      el.title='You have v'+(d.version||'?')+' — v'+d.latest+' is available. Click to update.';
    }else{
      el.textContent='v'+(d.version||'');el.classList.remove('is-update');
      el.title='Interseptor v'+(d.version||'');
    }
    if(!d.latest&&retry)setTimeout(()=>loadVersion(false),3500); // the server's update check may still be in flight
  }catch(e){if(el)markVersionFailed(el);}
}

/* ---- theme ---- */
// data-theme is light | hc; dark is the unmarked base. Boot re-applies whatever the
// pre-paint script chose, so high contrast must survive it.
function currentTheme(){const t=document.documentElement.getAttribute('data-theme');return t==='light'||t==='hc'?t:'dark';}
function applyTheme(t){
  if(t==='light'||t==='hc')document.documentElement.setAttribute('data-theme',t);
  else document.documentElement.removeAttribute('data-theme');
  const b=$('#themeToggle');if(b){b.innerHTML=t==='light'?icon('sun'):icon('moon');const nx=t==='dark'?'light':'dark';const l='Theme: '+(t==='hc'?'high contrast':t)+'. Switch to '+nx+'.';b.setAttribute('aria-label',l);b.title=l;}
}
function toggleTheme(){const t=currentTheme()==='dark'?'light':'dark';try{localStorage.setItem('theme',t);}catch(e){}applyTheme(t);}
$('#themeToggle').onclick=toggleTheme;
applyTheme(currentTheme()); // sync the button icon with the theme applied pre-paint

{const tlsBanner=$('#tlsShowBanner');
if(tlsBanner){
  syncTlsBannerSetting();
  tlsBanner.onchange=()=>{setTlsBannerHidden(!tlsBanner.checked);loadTrafficDiagnosis();};
}}

/* ---- boot ---- */
let interceptUnknown=false;
function renderInterceptUnavailable(error){
  interceptUnknown=true;noteDesktopStatus();
  ['#interceptToggle','#respInterceptToggle'].forEach(sel=>{const button=$(sel);if(button)button.disabled=true;});
  ['#icptReqState','#icptResState'].forEach(sel=>{const label=$(sel);if(label)label.textContent='Unknown';});
  const warning=$('#interceptWarning');if(!warning)return;
  warning.style.display='block';
  warning.classList.add('is-unavailable');
  warning.innerHTML=`Intercept state unavailable: ${esc(error?.message||'connection failed')} <button type="button" class="btn" data-intercept-retry>Retry</button>`;
  const retry=warning.querySelector('[data-intercept-retry]');if(retry)retry.onclick=refreshIntercept;
}
async function refreshIntercept(){
  const generation=interceptStateGeneration();
  const filterGeneration=interceptFilterGeneration();
  try{
    // Summary only: a resync (boot, SSE sequence gap, retry) must not download
    // the raw bytes of every held message. The selected item's body loads on
    // demand (selectHeld -> /api/intercept/held/{id}/raw).
    const next=await api('/api/intercept?summary=1');
    if(generation!==interceptStateGeneration())return;
    replaceInterceptState(mergeInterceptFilterSince(next,filterGeneration));
    ['#interceptToggle','#respInterceptToggle'].forEach(sel=>{const button=$(sel);if(button)button.disabled=false;});
    interceptUnknown=false;
    const unavailable=$('#interceptWarning');if(unavailable)unavailable.classList.remove('is-unavailable');
    renderIntercept();noteDesktopStatus();
  }catch(e){if(generation!==interceptStateGeneration())return;renderInterceptUnavailable(e);}
}
async function bootProjectScopedUI(){
  await projectStorageReady;
  return await Promise.all([repInit(),intrInit()]);
}
const WORKSPACE_BOOT_TIMEOUT_MS=7000;
async function bootProjectScopedUIWithDeadline(work){
  let timer;
  const deadline=new Promise((_,reject)=>{
    timer=setTimeout(()=>{
      const error=new Error('workspace initialization timed out');
      error.name='WorkspaceBootTimeout';
      reject(error);
    },WORKSPACE_BOOT_TIMEOUT_MS);
  });
  try{return await Promise.race([work,deadline]);}
  finally{clearTimeout(timer);}
}
function settleWorkspaceBootWatchdog(){globalThis.__interseptorWorkspaceBoot?.settle?.();}
function completeProjectScopedUIHydration(statuses){
  projectScopedUIReady=true;
  refreshProjectState('hydrated');
  const storageWarning=workspaceStorageWarningMessage();
  const failed=statuses.includes('error')||Boolean(storageWarning);
  const pending=statuses.includes('pending');
  const nav=$('#tabs');if(nav)nav.setAttribute('aria-busy','false');
  $$('.tab').forEach(tab=>{tab.disabled=false;});
  const command=$('#cmdkBtn');if(command)command.disabled=false;
  ['repeater','intruder'].forEach(name=>{
    const panel=document.querySelector(`.panel[data-panel="${name}"]`);if(!panel)return;
    panel.setAttribute('aria-busy','false');panel.removeAttribute('inert');
  });
  // Build the multi-document canvas now that project-scoped UI is live: it moves
  // the tool panels into the restored (or default) pane layout and takes over the
  // `.panel.active` visibility flag. restoreTab() then focuses the saved tab.
  initCanvas({initialPanel:resolveSavedTab(),onFocusedChange:onCanvasFocusChange,onDocShown:onCanvasDocShown,defaultPanel:'proxy'});
  // The seeded first document raises no focus change, so name it here.
  titlePanel=canvasFocusedPanel()||resolveSavedTab();syncDocumentTitle();
  const status=$('#workspaceHydrationStatus');
  if(status){
    status.setAttribute('role','status');status.setAttribute('aria-live','polite');
    delete status.dataset.syncPending;
    if(failed&&storageWarning){status.innerHTML=esc(storageWarning)+' <button type="button" class="btn xs" data-workspace-warning-dismiss>Continue</button>';status.classList.add('is-error');}
    else if(failed){status.innerHTML='Saved workspace unavailable · local drafts only <button type="button" class="btn xs" data-workspace-retry>Retry</button>';status.classList.add('is-error');}
    else if(pending&&uiStateSyncPending()){
      renderWorkspaceSyncPending('Restored local workspace · server sync pending');
      setTimeout(()=>{if(status.dataset.syncPending==='true'&&!uiStateSyncPending()){status.hidden=true;status.classList.remove('is-error');delete status.dataset.syncPending;}},0);
    }
    else{status.hidden=true;status.classList.remove('is-error');}
    const retry=status.querySelector('[data-workspace-retry]');if(retry)retry.onclick=()=>location.reload();
    const dismiss=status.querySelector('[data-workspace-warning-dismiss]');if(dismiss)dismiss.onclick=()=>{
      const restoreFocus=document.activeElement===dismiss;
      status.hidden=true;status.classList.remove('is-error');
      if(restoreFocus)(mobileNavMedia.matches?$('#mobileToolSelectUi'):document.querySelector('.tab.active:not(:disabled)'))?.focus();
    };
  }
}
function renderWorkspaceSyncPending(message='Local draft · server sync pending'){
  const status=$('#workspaceHydrationStatus');if(!status)return;
  status.setAttribute('role','status');status.setAttribute('aria-live','polite');
  status.hidden=false;status.innerHTML=`${message} <button type="button" class="btn xs" data-workspace-sync-retry>Retry</button>`;
  status.classList.add('is-error');status.dataset.syncPending='true';
  const retry=status.querySelector('[data-workspace-sync-retry]');
  if(retry)retry.onclick=async()=>{
    retry.disabled=true;retry.setAttribute('aria-busy','true');
    try{await retryUIStateSync();}
    catch(e){toast('Could not retry saved workspace sync: '+(e?.message||'request failed'),'error');}
    finally{if(retry.isConnected){retry.disabled=false;retry.setAttribute('aria-busy','false');}}
  };
}
document.addEventListener('interseptor:ui-state-sync',event=>{
  const status=$('#workspaceHydrationStatus');
  if(event.detail?.pending){
    if(status&&!status.hidden&&status.querySelector('[data-workspace-warning-dismiss]'))return;
    renderWorkspaceSyncPending();return;
  }
  if(status?.dataset.syncPending==='true'){status.hidden=true;status.classList.remove('is-error');delete status.dataset.syncPending;}
});
async function bootFirstRunUI(){
  try{
    const statuses=await bootProjectScopedUIWithDeadline(bootProjectScopedUI());
    completeProjectScopedUIHydration(statuses);
    restoreTab();
    handleAppHash();
    releaseWorkstationReady();
    desktopReady();
    loadOptionalModules(path=>import(path));
    void initAbilities({
      activateTab:activateTabByName,
      openFlow:(id,opts)=>import('./core.js').then(m=>m.openFlow(id,opts)),
      getSelectedFlow:()=>selectedFlow(),
      registerCommand,
      registerSseHandler,
      handlesTabChange:true,
    }).then(()=>{
      if(pendingSavedAbilityTab&&canvasFocusedPanel()==='abilities'&&!location.hash){
        const target=pendingSavedAbilityTab;
        pendingSavedAbilityTab='';
        activateTabByName(target);
      }else{
        pendingSavedAbilityTab='';
      }
    }).catch(()=>{pendingSavedAbilityTab='';});
    await loadFlows();
    // The wizard prints the proxy and control addresses from settings; wait for
    // them so a non-default port never shows the 127.0.0.1:8080 fallback.
    await bootSettings.catch(()=>{});
    maybeShowSetup();
  }catch(e){
    const timedOut=e?.name==='WorkspaceBootTimeout';
    const failureMessage=timedOut?'Workspace initialization timed out · project-scoped tools are locked':'Active project unavailable · project-scoped tools are locked';
    if(timedOut)releaseWorkstationReady({ok:false,message:failureMessage});
    else releaseWorkstationReady({ok:false,message:'Active project unavailable · project-scoped tools are locked'});
    const failedNav=$('#tabs');if(failedNav)failedNav.setAttribute('aria-busy','false');
    ['repeater','intruder'].forEach(name=>document.querySelector(`.panel[data-panel="${name}"]`)?.setAttribute('aria-busy','false'));
    const status=$('#workspaceHydrationStatus');
    if(status){
      status.innerHTML=failureMessage+' <button type="button" class="btn xs" data-workspace-retry>Retry</button>';
      status.classList.add('is-error');status.setAttribute('role','alert');status.setAttribute('aria-live','assertive');
      const retry=status.querySelector('[data-workspace-retry]');if(retry)retry.onclick=()=>location.reload();
    }
    toast('Could not initialize project-scoped UI: '+e.message,'error');
    desktopReady();
  }
}
/* ---- Flight Bar engagement state, connection chip and project state ---- */
projectState.attach({fetchJson:path=>api(path)});
function goSettingsSection(sec){
  const tab=document.querySelector('.tab[data-tab="settings"]');
  if(!tab||tab.disabled)return;
  tab.click();
  const b=document.querySelector('#setNav button[data-sec="'+sec+'"]');if(b)b.click();
}
function activateTabByName(name){
  const tab=document.querySelector('.tab[data-tab="'+cssAttr(name)+'"]');
  if(tab&&!tab.disabled)activateTab(tab);
}
// The strip only fetches once the project workspace is hydrated.
function refreshProjectState(reason){if(projectScopedUIReady)projectState.refresh({reason});}
setShellApi({activateTab:activateTabByName,closeDoc:canvasCloseDoc,openSettings:goSettingsSection,openProject:()=>{if(projectScopedUIReady)openProjectModal();}});
initConnection({copyText,hasOpenModal});
// Desktop shells (native macOS app, Chrome --app window): a no-op beyond the
// theme-color meta in a browser tab. Every action reuses the shell's own path.
initDesktop({
  readStatus:()=>({project:titleProject,live:sseStatusNow,intercept:state.intercept}),
  activePanel,
  actions:{
    // A menu-driven panel switch closes the palette first, so it never stays
    // open over the panel it just left.
    panel:name=>{const tab=document.querySelector('.tab[data-tab="'+name+'"]');if(!projectScopedUIReady||!tab||tab.disabled)return false;if(isCommandPaletteOpen())cmdkClose();activateTab(tab);return true;},
    toggleRequestIntercept:()=>{const b=$('#interceptToggle');if(!b||b.disabled)return false;toggleIntercept();return true;},
    toggleResponseIntercept:()=>{const b=$('#respInterceptToggle');if(!b||b.disabled)return false;toggleResponseIntercept();return true;},
    openPalette:()=>{cmdkOpen();return isCommandPaletteOpen();},
    openProject:()=>{if(!projectScopedUIReady)return false;openProjectModal();return true;},
    toggleTheme:()=>{toggleTheme();return true;},
  },
});
// The desktop skin's chrome (status bar, intercept pill, palette entries for the
// controls that leave the title toolbar). Built only inside a desktop host.
if(isDesktopApp()){
  const clickIf=sel=>()=>{const b=$(sel);if(b&&!b.hidden&&!b.disabled)b.click();};
  const desktopWarnings=()=>{
    const b=$('#tlsDiagBanner');if(!b||b.classList.contains('u-hidden')||!b.textContent.trim())return [];
    const head=b.querySelector('.tls-diag-head > span');
    return [{title:(head?head.textContent:b.textContent).trim().slice(0,160),detail:(b.querySelector('.tls-diag-detail')?.textContent||'').trim().slice(0,400)}];
  };
  initDesktopShell({
    mac:isMac(),
    read:()=>{
      const ps=projectState.get(),ic=state.intercept||{};
      const addr=($('#proxyAddr')?.textContent||'').trim();
      return {
        proxyAddr:addr==='…'?'':addr,
        proxyAuthPasswordMissing:!!state.proxyAuthPasswordMissing,
        intercept:{unknown:interceptUnknown,enabled:!!ic.enabled,responseEnabled:!!ic.responseEnabled,held:(ic.queue||[]).length+(ic.responseQueue||[]).length},
        scope:{loaded:!!ps.loaded,inCount:ps.scope?.inCount,outCount:ps.scope?.outCount},
        flows:ps.evidence?.flows||(state.flows||[]).length,
        live:sseStatusNow,project:titleProject,
        version:($('#verBadge')?.textContent||'').trim(),
        warnings:desktopWarnings(),
      };
    },
    actions:{
      openPanel:activateTabByName,
      // The TLS diagnosis lives in Proxy with its own actions; the status bar
      // warning opens it there with the details expanded and focused.
      showWarnings:()=>{
        activateTabByName('proxy');
        const t=$('#tlsDiagBanner [data-tls-action="details"]');
        if(!t)return;
        if(t.getAttribute('aria-expanded')!=='true')t.click();
        t.focus({preventScroll:false});
      },
      openSettings:goSettingsSection,
      openConnection:()=>setTimeout(openConnectionPopover,0),
      closeConnection:()=>closeConnectionPopover(),
      connectionOpen:()=>!!$('#connPop')&&!$('#connPop').hidden,
      openProject:()=>{if(projectScopedUIReady)openProjectModal();},
      // The version item acts like the badge (#verBadge sits in the hidden rail
      // foot on desktop): retry a failed read, update when a release is
      // available, otherwise open the releases page.
      openReleases:()=>{const b=$('#verBadge');if(versionBadgeClick(b))return;window.open((b&&b.href)||'https://github.com/Veyal/interseptor/releases','_blank','noopener');},
      toggleIntercept:()=>{const b=$('#interceptToggle');if(b&&!b.disabled)toggleIntercept();},
    },
    registerCommand,
    commands:[
      {t:'View: Split left and right',kw:'split pane side by side columns layout',run:clickIf('#splitLrBtn')},
      {t:'View: Split top and bottom',kw:'split pane stacked rows layout',run:clickIf('#splitTbBtn')},
      {t:'View: Close this document',kw:'close pane split document',run:clickIf('#paneCloseBtn')},
      {t:'History: In-scope only filter',kw:'scope filter in scope only toggle',run:clickIf('#scopeToggle')},
      {t:'Connection details',kw:'live connection proxy listener device address control ui',run:()=>setTimeout(openConnectionPopover,0)},
    ],
  });
}
function readSavedIdentity(){try{return localStorage.getItem(projectStorageKey('activeIdentity'))||'';}catch(e){return '';}}
function saveActiveIdentity(name){try{if(name)localStorage.setItem(projectStorageKey('activeIdentity'),name);else localStorage.removeItem(projectStorageKey('activeIdentity'));}catch(e){}}
initCtxbar({
  openSettings:goSettingsSection,
  openProject:()=>{if(projectScopedUIReady)openProjectModal();},
  activateTab:activateTabByName,
  // The History "In scope only" chip stays the owner of the filter; the bar mirrors it.
  toggleScopeFilter:()=>$('#scopeToggle')?.click(),
  scopeFilterOn:()=>!!state.inScopeOnly,
  openEngagement:()=>{const open=getHook('openEngagementSheet');if(!open)return false;open();return true;},
  openSheet,
  refreshSelect:refreshUiSelect,
  hasOpenModal,
  loadIdentity:readSavedIdentity,
  saveIdentity:saveActiveIdentity,
  toast,
});
projectState.subscribe(s=>{state.activeIdentity=s.activeIdentity;});
{const st=$('#scopeToggle');if(st)new MutationObserver(()=>renderCtxbar()).observe(st,{attributes:true,attributeFilter:['aria-pressed']});}
['scope.update','settings.update','session.update','activity','findings.update','engagement.update'].forEach(type=>registerSseHandler(type,()=>refreshProjectState(type)));
registerSseHandler('flow.new',()=>{if(projectScopedUIReady)projectState.noteFlowNew();});

renderChips();const bootSettings=loadSettings();loadEngagementBrief();loadSysProxy();loadChromeStatus();loadAndroid();loadIOS();loadIOSSsh();loadSession();loadTrafficDiagnosis();loadRules();loadScope();loadViews();refreshIntercept().then(()=>renderIcptStat());loadActivity();loadProject();loadVersion(true);loadFindings();loadTags();connectEvents();
bootReads.clear(); // a boot answer nobody took above is never handed out later
// Reaching this line proves the static module graph loaded and evaluated. The
// separate project-workspace deadline below still owns async hydration.
settleWorkspaceBootWatchdog();
bootFirstRunUI();
{const cb=$('#cmdkBtn');if(cb)cb.onclick=()=>cmdkOpen();}
{const db=$('#decoderBtn');if(db)db.onclick=()=>openDecoder();}
initQuickDecode();
initPlaybooks();
