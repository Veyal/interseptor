import { wireOverlayGutter } from './overlay-gutter.js';
import { markersHighlightHTML } from './intruder-markers-model.js';
import { renamedTabLabel, placeAfter, repeaterEscapeAction, mergeHistoryNewestFirst } from './repeater-tab-model.js';
import { $, hasOpenModal, ctxMenuOpen, revealActiveTab, esc, escAttr, toast, toastError, copyText, api, apiBytes, methodColor, statusColor, statusText, highlightHTTP, highlightHeaderLines, highlightBodyText, prettify, beautifyBody, fmtDur, fmtSize, openCtxMenu, DEC_OPS, contentTypeFromRaw, pickTextFile, normalizeListText, parseListLines, previewListLines, LIST_PREVIEW_LINES, wireRowKey, uiPrompt, createTabManager, projectStorageKey, projectStorageLegacyKeys, consumeStorageMigrationWarning, isSafePersistedTabState, MAX_PROJECT_UI_STATE_BYTES, persistedStateByteLength, syncUiSelectStyles, icon } from './core.js';
import { animateOnce, MOTION } from './motion.js';
import { binaryHandoff, repeaterLoadedText } from './intercept-model.js';
import { wireListbox, focusOption } from './listbox.js';
import { wireRepeaterExtras } from './repeater.js';
import { wireRepeaterRequestUI } from './repeater-request-ui.js';
import { wireRepeaterWireNotice } from './repeater-wire-notice.js';
import { wireIntruderPreview } from './evidence-render.js';
import { wireIntruderExtras, chipsHTML, baselineOf, needsLargeRunConfirm, intrRowTitle, intrRequestCount, intrRepeatError, intrCountLabel, intrNumbersError, intrProgressLabel, intrValidateRegex, intrValidateTarget, intrSortRows, mergeLiveHead, presetFromEditor, pollRebasesRunRows, intrCaptureRows, intrRowSelection, INTR_MAX_DELAY_MS, INTR_MAX_NUMBERS, INTR_MAX_REPEAT } from './intruder.js';
import { renderHTMLResponse, RENDER_CAP, flowBodyDownloadHref, flowBodyDownloadName, mountHexDump } from './core.js';
import { flowPngMenuItems, flowSelectionImageItems, copyPreviewPng, mountFlowCopyPng, openTextFieldCtxMenu, saveFile } from './core.js';
import { createListView, openFlow } from './core.js';
import { readHexViewPref } from './settings-model.js';
import { defaultRepeaterOptions, normalizeRepeaterOptions, repeaterOptionBadges, repeaterSendOptionsPayload } from './repeater-options-model.js';
import { toggleGetPost } from './repeater-transform-model.js';

// friendlySendError turns a raw backend/network error (Go's url.Parse wording,
// net.OpError text, etc.) into a short, actionable lead sentence for a user who
// isn't reading Go source — the raw detail stays appended for anyone who is.
function friendlySendError(raw){
  const m=raw||'';
  const lead=
    /invalid request URL/i.test(m) ? "That doesn't look like a valid URL — check the scheme (http/https) and try again." :
    /refusing to (send|attack|forward).*own listener/i.test(m) ? "Can't target Interseptor's own address — that would create a loop." :
    /context canceled/i.test(m) ? 'The send was cancelled before a response arrived.' :
    /connection refused/i.test(m) ? 'Connection refused — nothing is listening at that address.' :
    /no such host|lookup .* no such host|dns/i.test(m) ? "Couldn't resolve that host — check the domain name." :
    /(deadline exceeded|timeout|timed out)/i.test(m) ? 'The request timed out.' :
    /x509|certificate/i.test(m) ? "TLS certificate error — the target's certificate isn't trusted." :
    null;
  return lead ? lead+' ('+m+')' : m;
}

// repStatusLine builds a rich response summary: "200 OK · 142 ms · 4.1 KB".
// A transport failure is stored as a synthetic 502 flow with an error; it must
// not read as if the target itself answered 502 Bad Gateway.
function repStatusLine(f){
  const head=f.error?'No response from the target':f.status?f.status+' '+statusText(f.status):'sent';
  return head+(Number.isFinite(f.durationMs)?' · '+fmtDur(f.durationMs):'')+(f.resLen!=null?' · '+fmtSize(f.resLen):'');
}
// REP_RES_EMPTY — the response pane's placeholder before any send. #repResView
// is a <pre> (it renders raw/highlighted HTTP once a response arrives), so the
// shared .state-empty block is nested inside it rather than replacing the tag.
const REP_RES_EMPTY='<div class="state-empty"><div class="state-empty-icon"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-repeater"/></svg></div><div class="state-empty-title">No response yet</div><p class="state-empty-hint">Send a request to see the response.</p></div>';
const REP_RES_CANCELLED='<div class="state-empty"><div class="state-empty-icon"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-repeater"/></svg></div><div class="state-empty-title">Send cancelled</div><p class="state-empty-hint">The request was stopped before a response arrived.</p></div>';
const REP_RES_GONE='<div class="state-empty"><div class="state-empty-icon"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-repeater"/></svg></div><div class="state-empty-title">Response no longer in History</div><p class="state-empty-hint">Its flow was deleted. Send again for a fresh response.</p></div>';
let repResponseEpoch=0;

function repSyncResView(t){
  const isHTML=!!t.resId&&/html/i.test(t.resMime||'');
  const hexAllowed=typeof readHexViewPref==='function'?readHexViewPref():true;
  if(t.resView==='render'&&t.resId&&!isHTML)t.resView='pretty';
  if(t.resView==='hex'&&!hexAllowed)t.resView='pretty';
  t.resView=t.resView||'pretty';
  $('#repResSeg').querySelectorAll('button').forEach(button=>{
    const on=button.dataset.view===t.resView;
    button.classList.toggle('on',on);button.setAttribute('aria-pressed',on?'true':'false');
    if(button.dataset.view==='render'){button.hidden=!isHTML;button.disabled=!!(t.sendPending||t.sendError);}
    if(button.dataset.view==='hex'){button.hidden=!hexAllowed;}
  });
}

function setRepSendState(stateName,label){
  const button=$('#repSend');if(!button)return;
  button.classList.remove('is-pending','is-success','is-error');
  if(stateName!=='idle')button.classList.add('is-'+stateName);
  button.dataset.state=stateName;
  button.setAttribute('aria-busy',stateName==='pending'?'true':'false');
  const hadFocus=document.activeElement===button;
  button.disabled=stateName==='pending';
  const labelEl=$('#repSendLabel');
  if(labelEl)labelEl.textContent=label;
  else button.textContent=label;
  // Cancel is offered only while this tab's send is in flight. Disabling Send
  // would drop keyboard focus to <body>, so focus follows to Cancel instead.
  const cancel=$('#repCancel');if(!cancel)return;
  const cancelHadFocus=document.activeElement===cancel;
  cancel.hidden=stateName!=='pending';
  if(hadFocus&&!cancel.hidden)cancel.focus();
  else if(cancelHadFocus&&cancel.hidden)button.focus();
}
// repCancelSend aborts the active tab's in-flight send. The control plane ties
// the upstream exchange to that request, so aborting the fetch also tears down
// the connection to the target instead of leaving it running in the background.
export function repCancelSend(){
  const t=repCur();
  if(!t||!t.sendPending||!t.sendAbort)return false;
  t.sendAbort.abort();
  return true;
}
function resetRepSend(delay,t,sendEpoch){setTimeout(()=>{if(repCur()===t&&t.sendEpoch===sendEpoch&&!t.sendPending&&!t.sendError)setRepSendState('idle','Send ▸');},delay);}

/* ---- repeater (multi-tab; each tab owns its request workspace + history) ---- */
// A Repeater tab owns every send made during its lifetime. Keep the complete
// list in tab state, but only paint a bounded window so long sessions do not
// turn opening History into a large synchronous DOM update.
const REP_HISTORY_RENDER_BATCH=100;
const REP_HISTORY_DELETE_BATCH=64;
const REP_HISTORY_DB_NAME='interseptor-repeater-history';
const REP_HISTORY_DB_VERSION=1;
const REP_HISTORY_STORE='entries';
let repHistoryDBPromise=null,repHistoryKeySeq=0;
function newRepHistoryKey(){
  if(globalThis.crypto?.randomUUID)return globalThis.crypto.randomUUID();
  repHistoryKeySeq++;
  return Date.now().toString(36)+'-'+repHistoryKeySeq.toString(36)+'-'+Math.random().toString(36).slice(2);
}
function repHistoryEntry(flow){
  return {id:Number(flow&&flow.id),method:String(flow&&flow.method||''),status:Number(flow&&flow.status)||0,host:String(flow&&flow.host||''),path:String(flow&&flow.path||'')};
}
function normalizeRepHistory(history){
  const out=[],seen=new Set();
  for(const item of Array.isArray(history)?history:[]){
    const entry=repHistoryEntry(item),id=entry.id;
    if(!Number.isSafeInteger(id)||id<=0||seen.has(id))continue;
    seen.add(id);
    entry.method=entry.method.slice(0,32);
    entry.host=entry.host.slice(0,512);
    entry.path=entry.path.slice(0,2048);
    out.push(entry);
  }
  return out;
}
function repHistoryDB(){
  if(repHistoryDBPromise)return repHistoryDBPromise;
  repHistoryDBPromise=new Promise((resolve,reject)=>{
    if(!globalThis.indexedDB){reject(new Error('IndexedDB is unavailable'));return;}
    const request=indexedDB.open(REP_HISTORY_DB_NAME,REP_HISTORY_DB_VERSION);
    request.onupgradeneeded=()=>{
      const db=request.result;
      const store=db.objectStoreNames.contains(REP_HISTORY_STORE)?request.transaction.objectStore(REP_HISTORY_STORE):db.createObjectStore(REP_HISTORY_STORE,{keyPath:'key'});
      if(!store.indexNames.contains('tabKey'))store.createIndex('tabKey','tabKey',{unique:false});
    };
    request.onsuccess=()=>resolve(request.result);
    request.onerror=()=>reject(request.error||new Error('Could not open Repeater history storage'));
    request.onblocked=()=>reject(new Error('Repeater history storage is blocked by another window'));
  }).catch(error=>{repHistoryDBPromise=null;throw error;});
  return repHistoryDBPromise;
}
function repHistoryTabKey(t){return projectStorageKey('rep.history')+'|'+t.historyKey;}
function repHistoryLegacyTabKeys(t){return projectStorageLegacyKeys('rep.history').map(prefix=>prefix+'|'+t.historyKey);}
function repHistoryTabKeys(t){return [...new Set([repHistoryTabKey(t),...repHistoryLegacyTabKeys(t)])];}
function repHistoryCleanupStorageKey(){return projectStorageKey('rep.history.cleanup');}
function repHistoryCleanupKeys(){
  try{
    const raw=localStorage.getItem(repHistoryCleanupStorageKey());
    if(!raw)return[];
    const prefixes=[projectStorageKey('rep.history'),...projectStorageLegacyKeys('rep.history')].map(prefix=>prefix+'|');
    return [...new Set(JSON.parse(raw).filter(key=>typeof key==='string'&&prefixes.some(prefix=>key.startsWith(prefix))&&key.length<=512))];
  }catch(e){return[];}
}
function repWriteHistoryCleanupKeys(keys){
  if(keys.length)localStorage.setItem(repHistoryCleanupStorageKey(),JSON.stringify(keys));
  else localStorage.removeItem(repHistoryCleanupStorageKey());
}
function repMarkHistoryCleanup(t){
  const tabKeys=repHistoryTabKeys(t),keys=repHistoryCleanupKeys();
  for(const tabKey of tabKeys)if(!keys.includes(tabKey))keys.push(tabKey);
  repWriteHistoryCleanupKeys(keys);
  return tabKeys;
}
function repClearHistoryCleanup(tabKey){repWriteHistoryCleanupKeys(repHistoryCleanupKeys().filter(key=>key!==tabKey));}
function repHistoryTxnDone(tx){
  return new Promise((resolve,reject)=>{
    tx.oncomplete=()=>resolve();
    tx.onerror=()=>reject(tx.error||new Error('Repeater history transaction failed'));
    tx.onabort=()=>reject(tx.error||new Error('Repeater history transaction was aborted'));
  });
}
// IndexedDB transactions are ordered per connection, but a send, hydration,
// and tab-close cleanup can all reach the database from different async
// continuations. Serialize every tab-owned history operation so cleanup is
// queued behind an in-flight writer and late writers become no-ops after the
// manager marks the tab closed.
function repHistoryOperation(t,work,allowClosed=false){
  if(!t||(!allowClosed&&t._closed))return Promise.resolve(false);
  const previous=t.historyOperation||Promise.resolve();
  const next=previous.catch(()=>{}).then(async()=>{
    if(!allowClosed&&t._closed)return false;
    await work();
    return true;
  });
  t.historyOperation=next.catch(()=>{});
  return next;
}
async function repStoreHistoryEntries(t,entries){
  const normalized=normalizeRepHistory(entries);if(!normalized.length)return;
  return repHistoryOperation(t,async()=>{
    const db=await repHistoryDB();
    if(t._closed)return false;
    const tabKey=repHistoryTabKey(t);
    const tx=db.transaction(REP_HISTORY_STORE,'readwrite'),store=tx.objectStore(REP_HISTORY_STORE);
    normalized.forEach(entry=>store.put({key:tabKey+'|'+entry.id,tabKey,entry}));
    await repHistoryTxnDone(tx);
  });
}
async function repMigrateLegacyHistoryRows(t){
  const legacyTabKeys=repHistoryLegacyTabKeys(t);if(!legacyTabKeys.length)return;
  const db=await repHistoryDB(),tabKey=repHistoryTabKey(t);
  const tx=db.transaction(REP_HISTORY_STORE,'readwrite'),store=tx.objectStore(REP_HISTORY_STORE),index=store.index('tabKey');
  for(const legacyTabKey of legacyTabKeys){
    const request=index.openCursor(legacyTabKey);
    request.onsuccess=()=>{
      const cursor=request.result;if(!cursor)return;
      const entries=normalizeRepHistory([cursor.value?.entry]);
      if(entries.length){const entry=entries[0];store.put({key:tabKey+'|'+entry.id,tabKey,entry});cursor.delete();}
      cursor.continue();
    };
  }
  await repHistoryTxnDone(tx);
}
async function repReadHistory(t){
  await repMigrateLegacyHistoryRows(t);
  const db=await repHistoryDB(),tx=db.transaction(REP_HISTORY_STORE,'readonly');
  const index=tx.objectStore(REP_HISTORY_STORE).index('tabKey');
  const request=index.getAll(repHistoryTabKey(t));
  const rows=await new Promise((resolve,reject)=>{request.onsuccess=()=>resolve(request.result||[]);request.onerror=()=>reject(request.error||new Error('Could not read Repeater history'));});
  await repHistoryTxnDone(tx);
  return normalizeRepHistory(rows.map(row=>row.entry)).sort((a,b)=>b.id-a.id);
}
function repHistoryCleanupTurn(){
  return new Promise(resolve=>{
    if(typeof globalThis.requestIdleCallback==='function'){
      globalThis.requestIdleCallback(()=>resolve(),{timeout:250});
      return;
    }
    setTimeout(resolve,0);
  });
}
async function repDeleteHistoryBatch(tabKey){
  const db=await repHistoryDB(),tx=db.transaction(REP_HISTORY_STORE,'readwrite');
  const index=tx.objectStore(REP_HISTORY_STORE).index('tabKey');
  let deleted=0;
  const request=index.openCursor(tabKey);
  request.onsuccess=()=>{const cursor=request.result;if(!cursor||deleted>=REP_HISTORY_DELETE_BATCH)return;cursor.delete();deleted++;cursor.continue();};
  await repHistoryTxnDone(tx);
  return deleted;
}
async function repDeleteHistoryKey(tabKey){
  let deleted;
  do{
    await repHistoryCleanupTurn();
    deleted=await repDeleteHistoryBatch(tabKey);
  }while(deleted===REP_HISTORY_DELETE_BATCH);
}
async function repDeleteHistory(t){
  const tabKeys=repHistoryTabKeys(t);
  // The retry ledger is a resilience aid, not a prerequisite for deletion.
  // Browsers can deny localStorage while leaving IndexedDB usable; closing a
  // task must still attempt to remove that tab's durable history.
  try{repMarkHistoryCleanup(t);}catch(e){}
  return repHistoryOperation(t,async()=>{
    if(!t._closed)return;
    for(const tabKey of tabKeys)await repDeleteHistoryKey(tabKey);
    for(const tabKey of tabKeys)try{repClearHistoryCleanup(tabKey);}catch(e){}
  },true);
}
async function repRetryHistoryCleanup(openTabs){
  const openKeys=new Set(openTabs.flatMap(repHistoryTabKeys));
  let cleanupKeys;
  try{cleanupKeys=repHistoryCleanupKeys();}catch(e){return;}
  for(const tabKey of cleanupKeys){
    if(openKeys.has(tabKey)){try{repClearHistoryCleanup(tabKey);}catch(e){}continue;}
    try{await repDeleteHistoryKey(tabKey);}catch(e){continue;}
    try{repClearHistoryCleanup(tabKey);}catch(e){}
  }
}
async function repHydrateTabHistory(t){
  if(t.historyHydrationPromise)return t.historyHydrationPromise;
  t.historyHydrationPromise=(async()=>{
    const embedded=normalizeRepHistory(t.history);
    try{
      const stored=await repReadHistory(t);
      t.history=normalizeRepHistory([...(t.history||[]),...embedded,...stored]).sort((a,b)=>b.id-a.id);
      if(t.historyStoreNeedsMigration&&t.history.length)await repStoreHistoryEntries(t,t.history);
      t.historyStoreNeedsMigration=false;t.historyStorageError='';
    }catch(e){
      t.history=normalizeRepHistory([...(t.history||[]),...embedded]).sort((a,b)=>b.id-a.id);
      t.historyStorageError=e.message||'unknown error';
    }
  })();
  await t.historyHydrationPromise;
}
async function repRecordHistory(t,flow){
  if(!t||!flow)return;
  const entry=repHistoryEntry(flow);
  t.history=normalizeRepHistory([entry,...(t.history||[])]);
  t.historyLoadError='';
  try{await repStoreHistoryEntries(t,t.historyStoreNeedsMigration?t.history:[entry]);t.historyStoreNeedsMigration=false;t.historyStorageError='';}
  catch(e){const first=!t.historyStorageError;t.historyStoreNeedsMigration=true;t.historyStorageError=e.message||'unknown error';if(first)toast('Repeater history could not be saved for reload: '+t.historyStorageError,'error');}
}
function persistedText(value,fallback=''){return typeof value==='string'?value:fallback;}
function persistedInteger(value,fallback,min,max){return Number.isSafeInteger(value)&&value>=min&&value<=max?value:fallback;}
function persistedStringList(value){return Array.isArray(value)?value.map(item=>persistedText(item)).filter(Boolean):[];}
function persistedPlainObject(value,fallback){return value&&typeof value==='object'&&!Array.isArray(value)?{...value}:{...fallback};}
export function repBlank(seq){return {tid:seq,title:'new tab',label:'',method:'GET',url:'',headers:'',body:'',options:defaultRepeaterOptions(),reqView:'pretty',resId:null,resView:'pretty',status:'',color:'',sendError:'',sourceFlowId:null,codecId:'',rawBody:'',applyOnSend:false,decodedPlain:'',reqEditEpoch:0,requestAdoptionPristine:false,warnings:[],history:[],historyKey:newRepHistoryKey(),historyVisibleCount:REP_HISTORY_RENDER_BATCH,historyNeedsMigration:false,historyLegacyURL:'',historyStoreNeedsMigration:false};}
function normalizeRepeaterTab(t,normalizedTabs=[]){
  const url=persistedText(t.url);
  const hasHistory=Object.prototype.hasOwnProperty.call(t,'history')&&Array.isArray(t.history);
  const historyKeys=new Set(normalizedTabs.map(tab=>tab.historyKey));
  let historyKey=typeof t.historyKey==='string'&&t.historyKey?t.historyKey.slice(0,160):newRepHistoryKey();
  while(historyKeys.has(historyKey))historyKey=newRepHistoryKey();
  const hasPersistedHistoryKey=typeof t.historyKey==='string'&&!!t.historyKey;
  const historyNeedsMigration=t.historyNeedsMigration===true||(!hasPersistedHistoryKey&&!hasHistory);
  const history=normalizeRepHistory(t.history);
  const reqView=['pretty','raw','decoded'].includes(t.reqView)?t.reqView:'pretty';
  const resView=['pretty','raw','decoded','hex','render'].includes(t.resView)?t.resView:'pretty';
  // The last response is restored by flow id so a reload keeps it on screen.
  const resId=Number.isSafeInteger(t.resId)&&t.resId>0?t.resId:null;
  const status=resId?persistedText(t.resStatus).slice(0,200):'';
  const resCode=persistedInteger(t.resCode,0,0,999);
  return {tid:t.tid,method:persistedText(t.method,'GET').slice(0,32)||'GET',url,headers:persistedText(t.headers),body:persistedText(t.body),options:t.options||defaultRepeaterOptions(),reqView,resView,resId,status,color:resId?(/cancelled/i.test(status)?'var(--fg3)':statusColor(resCode)):'',resCode,resMime:resId?persistedText(t.resMime).slice(0,200):'',resLen:resId?persistedInteger(t.resLen,0,0,Number.MAX_SAFE_INTEGER):0,resError:resId?persistedText(t.resError).slice(0,500):'',sendError:'',title:'',label:persistedText(t.label),sourceFlowId:Number.isSafeInteger(t.sourceFlowId)&&t.sourceFlowId>0?t.sourceFlowId:null,codecId:persistedText(t.codecId),rawBody:persistedText(t.rawBody),applyOnSend:!!t.applyOnSend,decodedPlain:persistedText(t.decodedPlain),reqEditEpoch:0,requestAdoptionPristine:t.requestAdoptionPristine===true,warnings:persistedStringList(t.warnings),history,historyKey,historyVisibleCount:REP_HISTORY_RENDER_BATCH,historyNeedsMigration,historyLegacyURL:historyNeedsMigration?persistedText(t.historyLegacyURL,url):'',historyStoreNeedsMigration:hasHistory&&history.length>0};
}
function serializeRepeaterTab(t){
  const out={tid:t.tid,method:t.method,url:t.url,headers:t.headers,body:t.body,options:normalizeRepeaterOptions(t.options),reqView:t.reqView||'pretty',resView:t.resView,sourceFlowId:t.sourceFlowId||null,codecId:t.codecId||'',rawBody:t.rawBody||'',applyOnSend:!!t.applyOnSend,decodedPlain:t.decodedPlain||'',label:t.label||'',requestAdoptionPristine:!!t.requestAdoptionPristine,warnings:t.warnings||[],historyKey:t.historyKey,historyNeedsMigration:!!t.historyNeedsMigration,historyLegacyURL:t.historyNeedsMigration?String(t.historyLegacyURL||t.url||''):''};
  if(t.historyStoreNeedsMigration)out.history=normalizeRepHistory(t.history);
  if(t.resId){out.resId=t.resId;out.resStatus=t.status||'';out.resCode=t.resCode||0;out.resMime=t.resMime||'';out.resLen=t.resLen||0;out.resError=t.resError||'';}
  return out;
}
function repWarningSuffix(t){const warnings=Array.isArray(t&&t.warnings)?t.warnings.filter(w=>typeof w==='string'&&w):[];return warnings.length?' [warning] '+warnings.join(' · '):'';}
// repReqContentType reads Content-Type from the editable headers pane so the body
// overlay highlights with the right syntax (JSON/markup/CSS) even before a send.
function repReqContentType(){const h=$('#repHeaders');if(!h)return'';const m=(h.value||'').match(/^content-type:\s*(\S.*?)(?:\s*;|\s*$)/im);return m?m[1].trim():'';}
// repRefreshHL repaints the colored overlays behind the request headers/body
// textareas from their current values. A trailing newline mirrors the textarea's
// reserved last line so the two stay vertically aligned.
export function repRefreshHL(){
  const h=$('#repHeadersHL'),b=$('#repBodyHL');
  if(h)h.innerHTML=highlightHeaderLines(($('#repHeaders').value)||'')+'\n';
  if(b)b.innerHTML=highlightBodyText(($('#repBody').value)||'',repReqContentType())+'\n';
}
export function repTitle(t){const warning=repWarningSuffix(t),label=persistedText(t?.label),url=persistedText(t?.url),method=persistedText(t?.method,'GET');if(label)return label+warning;if(!url)return 'new tab'+warning;try{const u=new URL(url);return method+' '+u.host+u.pathname+warning;}catch(e){return method+' '+url.slice(0,46)+warning;}}
// Keep tab/flow identity in lockstep with the history API contract. URL.host
// drops an explicit default port, while flow metadata always carries one, so
// normalize both sides to scheme + hostname + port + queryless path first.
function repEndpointParts(scheme,host,port,path){
  const s=String(scheme||'').trim().toLowerCase().replace(/:$/,'');
  const h=String(host||'').trim().toLowerCase().replace(/^\[|\]$/g,'');
  if(!s||!h)return null;
  const n=Number(port);
  const p=n>0?n:(s==='https'?443:80);
  let pathname=String(path||'').split(/[?#]/)[0];
  if(!pathname)pathname='/';
  if(pathname[0]!=='/')pathname='/'+pathname;
  return {scheme:s,host:h,port:p,path:pathname};
}
function repEndpointKey(ep){return ep?ep.scheme+'|'+ep.host+'|'+ep.port+'|'+ep.path:null;}
function repEndpointAuthority(scheme,host,port){
  const ep=repEndpointParts(scheme,host,port,'/');
  if(!ep)return '';
  let authority=ep.host;
  if(authority.includes(':'))authority='['+authority.replace(/%/g,'%25')+']';
  const def=(ep.scheme==='https'&&ep.port===443)||(ep.scheme==='http'&&ep.port===80);
  return authority+(def?'':':'+ep.port);
}
function repTabEndpointParts(t){
  if(!t||!t.url)return null;
  try{const u=new URL(t.url);return repEndpointParts(u.protocol,u.hostname,u.port,u.pathname);}catch(e){return null;}
}
export function repTabEndpoint(t){return repEndpointKey(repTabEndpointParts(t));}
export function repFlowEndpoint(f){return repEndpointKey(repEndpointParts(f&&f.scheme,f&&f.host,f&&f.port,f&&f.path));}
export function headersToText(h){if(!h)return'';const out=[];(h.Host||[]).forEach(v=>out.push('Host: '+v));Object.keys(h).sort().forEach(k=>{if(k==='Host')return;(h[k]||[]).forEach(v=>out.push(k+': '+v));});return out.join('\n');}

function compactBody(s){
  const t=(s||'').replace(/^\uFEFF/,'').trim();
  if(t&&(t[0]==='{'||t[0]==='[')){try{return JSON.stringify(JSON.parse(t));}catch(e){}}
  return s||'';
}
function repBodyForDisplay(body,view){
  if(view==='pretty')return beautifyBody(body||'');
  return body||'';
}
function repSyncReqSeg(view){
  const seg=$('#repReqSeg');if(!seg)return;
  seg.querySelectorAll('button').forEach(x=>{const on=x.dataset.view===view;x.classList.toggle('on',on);x.setAttribute('aria-pressed',on?'true':'false');});
}

// repTabs — shared tab-manager instance (docs/UI-REDESIGN-ROADMAP.md §4).
// Storage is scoped by the encoded canonical project directory so switching
// projects does not leak another engagement's drafts (#17). Legacy state is
// migrated only when projectStorageKey can prove a unique owner.
const uiPersistenceReady=new Map();
const uiPersistenceQueues=new Map();
// A malformed/oversized pending blob is left intact for recovery, but should
// not keep the sync banner permanently active in this page. A later explicit
// draft write clears the session-only ignore marker.
const ignoredPendingStateKeys=new Set();
let resolveRepeaterReady,resolveIntruderReady,resolveWorkstationReady;
let repRequestActionEpoch=0;
const repeaterReady=new Promise(resolve=>{resolveRepeaterReady=resolve;});
const intruderReady=new Promise(resolve=>{resolveIntruderReady=resolve;});
export const workstationReady=new Promise(resolve=>{resolveWorkstationReady=resolve;});
const guardedHydratedTabStates=new Map();
const workspaceStorageWarnings=[];
function reportWorkspaceStorageWarning(message){
  if(!workspaceStorageWarnings.includes(message))workspaceStorageWarnings.push(message);
  toast(message,'warn');
}
export function workspaceStorageWarningMessage(){return workspaceStorageWarnings.join(' ');}
function persistedUIStateIsUnsafe(raw,valid){
  if(raw===null)return false;
  if(persistedStateByteLength(raw)>MAX_PROJECT_UI_STATE_BYTES)return true;
  try{return !valid(JSON.parse(raw));}catch(e){return true;}
}
export function releaseWorkstationReady(result={ok:true}){resolveWorkstationReady(result);}
export async function waitForWorkstationReady(){
  const result=await workstationReady;
  if(result?.ok)return true;
  toast(result?.message||'Active project unavailable · project-scoped tools are locked','error');
  return false;
}
function uiPendingStateKey(panel){return projectStorageKey('ui.pending.'+panel);}
export function uiStateSyncPending(){
  try{return ['repeater','intruder','intruder-presets'].some(panel=>{const key=uiPendingStateKey(panel);return !ignoredPendingStateKeys.has(key)&&localStorage.getItem(key)!==null;});}
  catch(e){return true;}
}
function readPendingUIState(panel){
  const key=uiPendingStateKey(panel);
  const migrationWarning=consumeStorageMigrationWarning(key);
  let raw;
  try{raw=localStorage.getItem(key);}
  catch(e){
    ignoredPendingStateKeys.add(key);
    reportWorkspaceStorageWarning('Saved workspace pending state could not be read. It was kept for recovery; your next edit will replace it.');
    return null;
  }
  if(migrationWarning){
    const hasCanonical=raw!==null;
    if(hasCanonical)ignoredPendingStateKeys.delete(key);
    else ignoredPendingStateKeys.add(key);
    const message=migrationWarning==='ambiguous legacy project state'
      ?'An older pending workspace draft cannot be assigned to one project. It was kept unchanged for recovery.'
      :migrationWarning==='legacy project ownership unavailable'
        ?'An older pending workspace draft cannot be assigned while project ownership is unavailable. Its legacy migration is deferred.'
      :migrationWarning==='conflicting unscoped legacy state'
        ?'An older unscoped pending workspace draft differs from the project-specific draft. Both were kept.'
      :migrationWarning==='legacy project state could not be migrated'
        ?'An older pending workspace draft could not be migrated in this browser. It was kept for recovery.'
        :'An older pending workspace draft is too large to restore safely. It was kept for recovery.';
    reportWorkspaceStorageWarning(message+(hasCanonical
      ?' The project-specific pending draft remains authoritative.'
      :' Your next edit will create a project-specific replacement.'));
    if(!hasCanonical)return null;
  }
  try{
    if(raw===null)return null;
    if(persistedStateByteLength(raw)>MAX_PROJECT_UI_STATE_BYTES){
      ignoredPendingStateKeys.add(key);
      reportWorkspaceStorageWarning('Saved workspace pending state is too large to restore safely. It was kept for recovery; your next edit will replace it.');
      return null;
    }
    return JSON.parse(raw);
  }catch(e){
    ignoredPendingStateKeys.add(key);
    reportWorkspaceStorageWarning('Saved workspace pending state could not be read. It was kept for recovery; your next edit will replace it.');
    return null;
  }
}
function uiPersistenceQueue(panel){
  let queue=uiPersistenceQueues.get(panel);
  if(!queue){queue={pending:null,saving:false,version:0};uiPersistenceQueues.set(panel,queue);}
  return queue;
}
async function drainUIState(panel){
  const queue=uiPersistenceQueue(panel);
  if(queue.saving||uiPersistenceReady.get(panel)!==true)return;
  queue.saving=true;
  try{
    while(queue.pending!==null){
      const body=queue.pending,version=queue.version;queue.pending=null;
      try{
        await api('/api/ui/'+panel,{method:'PUT',headers:{'content-type':'application/json'},body});
        if(queue.pending===null&&queue.version===version){
          try{
            if(localStorage.getItem(uiPendingStateKey(panel))===body){
              localStorage.removeItem(uiPendingStateKey(panel));
              document.dispatchEvent(new CustomEvent('interseptor:ui-state-sync',{detail:{pending:uiStateSyncPending()}}));
            }
          }catch(e){}
        }
      }catch(e){
        if(queue.version!==version)continue;
        if(queue.pending===null)queue.pending=body;
        document.dispatchEvent(new CustomEvent('interseptor:ui-state-sync',{detail:{pending:true,error:true,panel}}));
        break;
      }
    }
  }finally{queue.saving=false;}
}
export async function retryUIStateSync(){
  const panels=['repeater','intruder','intruder-presets'].filter(panel=>uiPersistenceQueue(panel).pending!==null);
  await Promise.all(panels.map(panel=>drainUIState(panel)));
  const pending=uiStateSyncPending();
  document.dispatchEvent(new CustomEvent('interseptor:ui-state-sync',{detail:{pending}}));
  return !pending;
}
function persistUIState(panel, blob){
  let body;
  try{body=JSON.stringify(blob);}catch(e){return false;}
  const key=uiPendingStateKey(panel);
  const queue=uiPersistenceQueue(panel);
  queue.version++;
  if(persistedStateByteLength(body)>MAX_PROJECT_UI_STATE_BYTES){
    queue.pending=null;
    ignoredPendingStateKeys.add(key);
    try{localStorage.setItem(key,body);}catch(e){}
    reportWorkspaceStorageWarning('Saved workspace exceeds the project storage limit. The browser draft was kept for recovery and will not be retried until it is reduced or replaced.');
    document.dispatchEvent(new CustomEvent('interseptor:ui-state-sync',{detail:{pending:uiStateSyncPending()}}));
    return false;
  }
  const replacedIgnoredPending=ignoredPendingStateKeys.delete(key);
  if(replacedIgnoredPending)uiPersistenceReady.set(panel,true);
  try{localStorage.setItem(key,body);}catch(e){}
  queue.pending=body;
  if(uiPersistenceReady.get(panel)!==true)return false;
  drainUIState(panel);
  return true;
}
const UI_HYDRATE_TIMEOUT_MS=2500;
async function readBoundedUIState(panel){
  const controller=new AbortController();
  let timer;
  const request=api('/api/ui/'+panel,{signal:controller.signal}).then(d=>{
    if(d&&d.value!=null)return {status:'success',value:d.value};
    return {status:'empty'};
  },error=>({status:'error',error}));
  const deadline=new Promise(resolve=>{
    timer=setTimeout(()=>{
      controller.abort();
      resolve({status:'error',error:new Error('saved workspace request timed out')});
    },UI_HYDRATE_TIMEOUT_MS);
  });
  try{
    return await Promise.race([request,deadline]);
  }
  finally{clearTimeout(timer);}
}
function hasValidBrowserUIState(storageBase,valid){
  try{
    const raw=localStorage.getItem(projectStorageKey(storageBase));
    if(raw===null||persistedStateByteLength(raw)>MAX_PROJECT_UI_STATE_BYTES)return false;
    const value=JSON.parse(raw);
    if(!valid(value))return false;
    return !((storageBase==='rep.tabs'||storageBase==='intr.tabs')&&value.tabs.length===0);
  }catch(e){return false;}
}
async function hydrateUIState(panel,storageBase,valid=()=>true){
  const key=uiPendingStateKey(panel);
  guardedHydratedTabStates.delete(storageBase);
  let pending=readPendingUIState(panel);
  if(pending!==null&&!valid(pending)){
    // Keep an invalid draft for manual recovery. Ignore it only for this page
    // session so it cannot block the workspace sync indicator indefinitely.
    ignoredPendingStateKeys.add(key);
    reportWorkspaceStorageWarning('Saved workspace pending state is not recognized. It was kept for recovery; your next edit will replace it.');
    pending=null;
  }
  const result=await readBoundedUIState(panel);
  const validServer=result.status!=='success'||valid(result.value);
  const canReplaceInvalidServer=pending!==null&&result.status==='success';
  uiPersistenceReady.set(panel,result.status!=='error'&&(validServer||canReplaceInvalidServer));
  if(ignoredPendingStateKeys.has(key)){
    if(result.status==='success'&&validServer){
      if(!hasValidBrowserUIState(storageBase,valid))guardedHydratedTabStates.set(storageBase,result.value);
    }
    return 'error';
  }
  if(!validServer&&!canReplaceInvalidServer)return 'error';
  if(pending!==null){
    let restoredInMemory=false;
    const storageKey=projectStorageKey(storageBase);
    try{localStorage.setItem(storageKey,JSON.stringify(pending));}
    catch(e){
      restoredInMemory=true;
      guardedHydratedTabStates.set(storageBase,pending);
      reportWorkspaceStorageWarning('Saved workspace could not be copied into browser storage; it was restored in memory and project sync remains available.');
    }
    if(result.status!=='error')persistUIState(panel,pending);
    return result.status==='error'||restoredInMemory?'error':'pending';
  }
  if(result.status==='success'){
    const storageKey=projectStorageKey(storageBase);
    let preserveLocal=false;
    try{preserveLocal=persistedUIStateIsUnsafe(localStorage.getItem(storageKey),valid);}
    catch(e){preserveLocal=true;}
    if(preserveLocal)guardedHydratedTabStates.set(storageBase,result.value);
    else try{localStorage.setItem(storageKey,JSON.stringify(result.value));}
    catch(e){
      guardedHydratedTabStates.set(storageBase,result.value);
      reportWorkspaceStorageWarning('Saved workspace could not be copied into browser storage; it was restored in memory and project sync remains available.');
      return 'error';
    }
  }
  return result.status;
}
export const repTabs=createTabManager({
  storageKey:()=>projectStorageKey('rep.tabs'),
  blank:repBlank,
  title:repTitle,
  onSave:()=>repSaveEditor(),
  onLoad:()=>repLoadEditor(),
  normalize:normalizeRepeaterTab,
  serialize:serializeRepeaterTab,
  labelStyle:(t,active)=>`color:${active?methodColor(t.method):'inherit'}`,
  tablistLabel:'Repeater tabs',
  tabPanelId:'repTabPanel',
  onPersist:blob=>persistUIState('repeater',blob),
  storageLabel:'Repeater',
  onStorageWarning:reportWorkspaceStorageWarning,
  // Closing a tab abandons its in-flight send: stop it at the target too.
  onClose:t=>{t.sendAbort?.abort();return repDeleteHistory(t);},
});
export function repCur(){return repTabs.cur();}
export function renderRepTabs(){repTabs.render('#repTabs');}
export function repSwitch(tid){repTabs.switchTo(tid);}
export function repCloseTab(tid){repTabs.close(tid);}
export function repPersist(){repTabs.persist();}
export function repPersistDebounced(){repTabs.persistDebounced();}
function repHistoryVisible(){const box=$('#repHistory');return !!box&&box.style.display!=='none';}
function repSetHistoryCount(t){const toggle=$('#repHistToggle'),count=normalizeRepHistory(t?.history).length;if(toggle)toggle.textContent='⟲ History'+(count?' ('+count+')':'');}
function refreshRepHistory(t=repCur()){
  if(repCur()!==t)return;
  if(repHistoryVisible()){loadRepHistory();return;}
  repSetHistoryCount(t);
  // After a reload the tab's earlier sends live only in IndexedDB. Load them
  // even with the rail closed: the count and "Diff vs previous" depend on them.
  if(t&&!t.historyHydrationPromise)repHydrateTabHistory(t).then(()=>{if(repCur()===t&&!repHistoryVisible()){repSetHistoryCount(t);syncRepActions();}},()=>{});
}
export function repSaveEditor({operatorEdit=false}={}){
  const t=repCur();if(!t)return;
  const method=$('#repMethod').value,url=$('#repUrl').value,headers=$('#repHeaders').value;
  const v=$('#repBody').value;
  const previous=((t.reqView||'raw')==='decoded'?t.decodedPlain:t.body)||'';
  const changed=method!==t.method||url!==t.url||headers!==t.headers||v!==previous;
  if(changed)t.reqEditEpoch=(t.reqEditEpoch||0)+1;
  if(changed&&operatorEdit)t.requestAdoptionPristine=false;
  t.method=method;t.url=url;t.headers=headers;
  if((t.reqView||'raw')==='decoded')t.decodedPlain=v;
  else t.body=v;
  t.title=repTitle(t);
  syncRepWireNotice();
}
function repSetMethod(method){
  const select=$('#repMethod');if(!select)return;
  const value=String(method||'GET');
  if(![...select.options].some(option=>option.value===value)){
    const option=document.createElement('option');option.value=value;option.textContent=value;select.append(option);
  }
  select.value=value;
}
function repCodecBadge(t){
  const b=$('#repCodecBadge');if(!b)return;
  if((t.reqView||'')==='decoded'&&t.codecId){
    b.style.display='';
    b.textContent=(t.applyOnSend?'re-encode on send · ':'display · ')+(t.codecId);
  }else{b.style.display='none';b.textContent='';}
}
// openNewRepeaterTab switches to Repeater and adds a blank tab through the tab
// bar's + button (the same path as a click, so the tab limit applies).
export function openNewRepeaterTab(){document.querySelector('.tab[data-tab="repeater"]')?.click();document.querySelector('#repTabs .rep-tab-add')?.click();}
export function repNewTab(){repSaveEditor();const t=repTabs.create();if(!t)return null;repTabs.active=t.tid;renderRepTabs();return t;}
export function repLoadEditor(){
  const t=repCur();if(!t)return;
  // A diff panel is tied to the response it was opened for; leaving it mounted
  // across a tab switch hid #repResView while the status line described the new
  // tab's response. closeDiff is a no-op when it is not open.
  if(repExtras)repExtras.closeDiff();
  repResponseEpoch++;
  if(t.sendPending)setRepSendState('pending','Sending…');
  else if(t.sendError)setRepSendState('error','Send failed');
  else setRepSendState('idle','Send ▸');
  repSetMethod(t.method);$('#repUrl').value=t.url||'';$('#repUrl').removeAttribute?.('aria-invalid');$('#repHeaders').value=t.headers||'';
  repRequestUI?.sync(t);
  const rv=t.reqView||'raw';
  repSyncReqSeg(rv);
  if(rv==='decoded')$('#repBody').value=t.decodedPlain||'';
  else $('#repBody').value=repBodyForDisplay(t.body,rv);
  repCodecBadge(t);
  repRefreshHL();
  syncRepWireNotice();
  repSyncResView(t);
  if(t.sendPending){$('#repStatus').textContent='sending…';$('#repStatus').style.color='var(--fg3)';$('#repResView').textContent='sending…';}
  else if(t.sendError){$('#repStatus').textContent='send failed';$('#repStatus').style.color='var(--red)';$('#repResView').textContent='(error: '+t.sendError+')';}
  else if(t.resId){$('#repStatus').textContent=t.status||'';$('#repStatus').style.color=t.color||'var(--fg3)';renderRepResponse();}
  else{$('#repStatus').textContent='';$('#repResView').innerHTML=REP_RES_EMPTY;}
  refreshRepHistory(t);
  syncRepActions();
}
// repEncodeWire asks the message codec to re-encode the edited plaintext into the
// wire body (the same transform Send applies with bodyMode=decoded).
async function repEncodeWire(t){
  const d=await api('/api/codecs/encode',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({id:t.codecId,flowId:t.sourceFlowId||0,side:'req',plaintext:t.decodedPlain||'',rawBody:t.rawBody||t.body||''})});
  return typeof d.body==='string'?d.body:null;
}
async function repEnterDecoded(t){
  const flowId=t.sourceFlowId||t.resId;
  const wire=t.body||'';
  const startView=t.reqView||'pretty';
  t.reqDecodeEpoch=(t.reqDecodeEpoch||0)+1;
  const decodeEpoch=t.reqDecodeEpoch;
  const editorEpoch=t.reqEditEpoch||0;
  t.reqDecodePending=true;
  const current=()=>t.reqDecodeEpoch===decodeEpoch&&t.reqEditEpoch===editorEpoch&&t.reqView===startView&&(t.sourceFlowId||t.resId)===flowId&&(t.body||'')===wire;
  try{
    let d;
    if(flowId){
      d=await api('/api/flows/'+flowId+'/decoded?side=req');
    }else{
      d=await api('/api/codecs/test',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({side:'req',rawBody:wire,host:(()=>{try{return new URL(t.url).host;}catch(e){return'';}})()})});
    }
    if(!current())return null;
    if(!d.matched||d.error){
      if(repCur()===t)toast(d.error||'no message codec matched');
      return false;
    }
    t.reqView='decoded';t.codecId=d.codecId||'';t.applyOnSend=!!d.applyOnSend;t.rawBody=wire;t.decodedPlain=d.plaintext||'';t.decodedBase=t.decodedPlain;
    if(repCur()!==t)return true;
    $('#repBody').value=t.decodedPlain;repCodecBadge(t);repRefreshHL();return true;
  }catch(e){
    if(!current())return null;
    if(repCur()===t)toast(e.message);
    return false;
  }finally{t.reqDecodePending=false;}
}
export async function repSend(){
  repSaveEditor();const t=repCur();if(!t)return;
  if(t.sendPending)return;
  const rawUrl=(t.url||'').trim();
  const urlInput=$('#repUrl');
  if(!rawUrl||!/^https?:\/\//i.test(rawUrl)){
    if(urlInput){urlInput.setAttribute('aria-invalid','true');urlInput.focus?.();}
    toast(rawUrl?'URL must start with http:// or https://':'Enter a URL','error');
    return;
  }
  urlInput?.removeAttribute?.('aria-invalid');
  let body=t.body,payload={method:t.method,url:rawUrl,headers:t.headers,body};
  const sendOptions=repeaterSendOptionsPayload(t.options);
  Object.assign(payload,sendOptions);
  if((t.reqView||'raw')==='decoded'){
    if(t.applyOnSend&&t.codecId){
      payload.bodyMode='decoded';payload.codecId=t.codecId;payload.body=t.decodedPlain||'';
      payload.rawBody=t.rawBody||t.body||'';
      if(t.sourceFlowId)payload.flowId=t.sourceFlowId;
    }else{
      toast('decoded view is display-only for this codec — sending raw wire body');
      payload.body=t.rawBody||t.body||'';
    }
  }else{
    t.body=compactBody(t.body);payload.body=t.body;
    if((t.reqView||'raw')==='pretty')$('#repBody').value=repBodyForDisplay(t.body,'pretty');
    else $('#repBody').value=t.body;
  }
  repRefreshHL();
  t.sendError='';
  t.sendEpoch=(t.sendEpoch||0)+1;
  const sendEpoch=t.sendEpoch;
  const current=()=>!t._closed&&t.sendEpoch===sendEpoch;
  const abort=new AbortController();
  t.sendAbort=abort;
  t.sendPending=true;syncRepActions();
  repResponseEpoch++;repSyncResView(t);
  setRepSendState('pending','Sending…');
  $('#repStatus').textContent='sending…';$('#repStatus').style.color='var(--fg3)';
  $('#repResView').innerHTML='<span style="color:var(--fg3)">sending…</span>';
  try{
    const flow=await api('/api/repeater/send',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(payload),signal:abort.signal});
    if(!current())return;
    t.sendAbort=null;
    t.sendError='';t.resId=flow.id;t.status=repStatusLine(flow);t.color=statusColor(flow.status);t.resCode=flow.status||0;
    t.resMime=flow.mime||'';t.resLen=flow.resLen||0;t.resError=flow.error||'';
    await repRecordHistory(t,flow);
    if(!current())return;
    t.sendPending=false;repPersist();
    // The send transmitted the re-encoded Decoded edit; bring the wire body (what
    // Raw/Pretty show) up to date so it no longer holds the pre-edit bytes.
    if((t.reqView||'raw')==='decoded'&&t.applyOnSend&&t.codecId&&t.decodedBase!==t.decodedPlain){
      try{const wire=await repEncodeWire(t);if(wire!==null){t.body=wire;t.rawBody=wire;t.decodedBase=t.decodedPlain;repPersist();}}catch(e){/* Raw stays on the previous wire body */}
      if(!current())return;
    }
    // The editor panes are shared between tabs. A slow send can finish after
    // the operator has switched to another tab; keep the result on its source
    // tab, but never paint that result into the currently visible tab.
    if(repCur()!==t||!current())return;
    $('#repStatus').textContent=t.status;$('#repStatus').style.color=t.color;syncRepActions();
    // The exchange is done: release Send (and hide Cancel) now rather than after
    // a large response body has been fetched and painted.
    setRepSendState('success','Sent');resetRepSend(600,t,sendEpoch);
    if(repExtras)repExtras.afterSend();
    if(flow.status===401) toast('401 Unauthorized — run login macro in Settings → Session or enable Re-auth on 401');
    await renderRepResponse();
    if(repCur()!==t||!current())return;
    await animateOnce($('#repResView'),[{opacity:.55},{opacity:1}],{duration:MOTION.base,easing:MOTION.enter});
    if(repCur()!==t||!current())return;
    refreshRepHistory(t);
  }catch(e){
    if(!current())return;
    t.sendPending=false;t.sendAbort=null;
    if(abort.signal.aborted){
      // Cancelled by the operator, not an error: the previous response (if
      // any) stays this tab's response and the status line says what happened.
      t.sendError='';t.status=t.resId?'Send cancelled · showing the previous response':'Send cancelled';t.color='var(--fg3)';
      repPersist();
      if(repCur()!==t)return;
      setRepSendState('idle','Send ▸');syncRepActions();
      $('#repStatus').textContent=t.status;$('#repStatus').style.color=t.color;
      if(t.resId)await renderRepResponse();
      else $('#repResView').innerHTML=REP_RES_CANCELLED;
      return;
    }
    const msg=friendlySendError(e.message);
    t.sendError=msg;t.status='send failed';t.color='var(--red)';
    if(repCur()!==t){repPersist();return;}
    $('#repStatus').textContent='send failed';$('#repStatus').style.color='var(--red)';
    $('#repResView').textContent='(error: '+msg+')';
    await animateOnce($('#repResView'),[{opacity:.55},{opacity:1}],{duration:MOTION.fast,easing:MOTION.enter});
    if(repCur()!==t||!current()){repPersist();return;}
    setRepSendState('error','Send failed');resetRepSend(900,t,sendEpoch);toast(msg);
  }
}
export async function renderRepResponse(){
  const epoch=++repResponseEpoch;
  const t=repCur();if(!t||!t.resId||t.sendPending||t.sendError)return;
  repSyncResView(t);
  const resId=t.resId,resView=t.resView||'pretty';
  const current=()=>repResponseEpoch===epoch&&repCur()===t&&t.resId===resId&&t.resView===resView&&!t.sendPending&&!t.sendError;
  $('#repResView').innerHTML='<span class="hint">Loading response…</span>';
  // A transport failure has no response to show: name the failure instead of
  // painting the synthetic 502 the flow is stored with.
  if(t.resError&&!t.resLen){
    $('#repResView').innerHTML=`<div class="state-empty" role="alert"><div class="state-empty-title">No response from the target</div><p class="state-empty-hint">${esc(friendlySendError(t.resError))}</p></div>`;
    return;
  }
  // Raw and Pretty paint the whole message into the DOM: a multi-megabyte body
  // stalls the tab for seconds, so it waits for an explicit opt-in like History.
  const heavyView=resView==='render'||resView==='raw'||resView==='pretty';
  if(heavyView&&t.resLen>RENDER_CAP&&t.largeRenderId!==resId){
    const what=resView==='render'?'Large HTML response':'Large response';
    $('#repResView').innerHTML=`<div class="hint" style="padding:14px;line-height:1.8">${what} · <b>${fmtSize(t.resLen)}</b> · not shown, to keep the browser responsive.<br><a class="btn" href="${flowBodyDownloadHref(resId,'res')}" download="${escAttr(flowBodyDownloadName(resId,'res',t.resMime))}">Download body</a> <button type="button" class="btn" data-rep-render-anyway>Show anyway</button></div>`;
    const button=$('#repResView').querySelector('[data-rep-render-anyway]');
    if(button)button.onclick=()=>{if(current()){t.largeRenderId=resId;void renderRepResponse();}};
    return;
  }
  try{
    // Message-codec Decoded view (same engine as History inspect).
    if(resView==='decoded'){
      const d=await api('/api/flows/'+resId+'/decoded?side=res');
      if(!current())return;
      if(!d.matched){
        $('#repResView').innerHTML=`<div class="hint" style="padding:14px;line-height:1.7">No project message codec matched this response.<br>
          Add one in <b>Codecs</b> (or <code>project/codecs/*.star</code>).</div>`;
        return;
      }
      if(d.error){
        $('#repResView').innerHTML=`<div class="hint" style="padding:14px;color:var(--red)">Codec <b>${esc(d.codecId||'')}</b> error: ${esc(d.error)}</div>`;
        return;
      }
      const fields=d.fields&&Object.keys(d.fields).length
        ? `<div class="hint" style="padding:8px 0 10px">Decoded fields: ${Object.keys(d.fields).map(k=>`<code>${esc(k)}</code>`).join(', ')}</div>` : '';
      const badge=`<div class="hint" style="padding:0 0 8px">Decoded for display · <b>${esc(d.title||d.codecId||'')}</b>${d.note?' · '+esc(d.note):''}</div>`;
      const body=typeof d.plaintext==='string'?d.plaintext:'';
      $('#repResView').innerHTML=badge+fields+'<pre style="margin:0;white-space:pre-wrap">'+highlightBodyText(body,'application/json')+'</pre>';
      return;
    }
    if(resView==='hex'){
      const bytes=await apiBytes('/api/flows/'+resId+'/raw?side=res');
      if(!current())return;
      mountHexDump($('#repResView'),bytes);
      return;
    }
    const raw=await api('/api/flows/'+resId+'/raw?side=res');
    // A tab switch during the fetch would otherwise paint this response into the
    // now-active tab's shared #repResView pane.
    if(!current())return;
    $('#repResView').innerHTML=resView==='render'?renderHTMLResponse(raw,String(t.url||'').trim()):highlightHTTP(resView==='pretty'?prettify(raw):raw,resView==='pretty',contentTypeFromRaw(raw));
  }catch(e){
    if(!current())return;
    // A restored or history response whose flow was since deleted is not an
    // error worth a raw message: say what happened and how to recover.
    if(e&&e.status===404)$('#repResView').innerHTML=REP_RES_GONE;
    else $('#repResView').textContent='(error: '+e.message+')';
  }
}
async function migrateLegacyRepHistory(t){
  if(!t.historyNeedsMigration)return true;
  if(t.historyMigrationPromise)return t.historyMigrationPromise;
  const legacyURL=t.historyLegacyURL||t.url;
  const ep=repTabEndpointParts({url:legacyURL});
  if(!ep){t.historyNeedsMigration=false;t.historyLegacyURL='';repPersist();return true;}
  const params=new URLSearchParams({scheme:ep.scheme,host:ep.host,port:String(ep.port),path:ep.path});
  t.historyMigrationPromise=(async()=>{
    try{
      const d=await api('/api/repeater/history?'+params.toString());
      // A send can complete while this one-time snapshot is in flight, and the
      // legacy endpoint answers for the whole endpoint (so it can hold a flow
      // captured after this tab's last send). Merge by id, newest first: the rail
      // and previousHistoryEntry() read the list positionally.
      const legacy=normalizeRepHistory(d.flows||[]);
      t.history=mergeHistoryNewestFirst(t.history,legacy);
      await repStoreHistoryEntries(t,legacy);
      t.historyNeedsMigration=false;t.historyLegacyURL='';t.historyLoadError='';repPersist();return true;
    }catch(e){t.historyLoadError=e.message||'unknown error';return false;}
    finally{t.historyMigrationPromise=null;}
  })();
  return t.historyMigrationPromise;
}
export async function loadRepHistory(){
  const box=$('#repHistory');if(!box)return;const t=repCur();if(!t)return;
  const focusedHistory=document.activeElement?.closest?.('#repHistory .h[data-id]');
  const focusedHistoryID=focusedHistory?.dataset.id||'';
  await repHydrateTabHistory(t);
  if(repCur()!==t)return;
  let migrationError=t.historyStorageError?`<div class="state-error" style="margin:8px"><span>History reload storage unavailable: ${esc(t.historyStorageError)}</span> <button type="button" class="btn xs" data-rep-history-storage-retry>Retry</button></div>`:'';
  if(t.historyNeedsMigration){
    repSetHistoryCount({history:[]});box.innerHTML='<div class="hint" style="padding:10px">Loading this tab’s saved history…</div>';
    const migrated=await migrateLegacyRepHistory(t);
    if(repCur()!==t)return;
    if(!migrated)migrationError=`<div class="state-error" style="margin:8px"><span>Could not restore older sends: ${esc(t.historyLoadError||'unknown error')}</span> <button type="button" class="btn xs" data-rep-history-retry>Retry</button></div>`;
  }
  const flows=normalizeRepHistory(t.history);
  t.history=flows;repSetHistoryCount(t);
  const restoreHistoryFocus=!!focusedHistory&&document.activeElement===focusedHistory;
  if(!flows.length){box.innerHTML=migrationError||'<div class="hint" style="padding:10px">Send a request to start this tab’s history.</div>';}
  else{
    const visibleCount=Math.min(flows.length,Math.max(REP_HISTORY_RENDER_BATCH,Number(t.historyVisibleCount)||0));
    const visible=flows.slice(0,visibleCount);
    const remaining=flows.length-visibleCount;
    // The rows live in their own listbox wrapper so the retry banner and the
    // "show older" button stay outside it — a listbox may only own options.
    box.innerHTML=migrationError+`<div data-rep-history-rows>`+visible.map(f=>`<div class="h ${f.id===t.resId?'sel':''}" data-id="${f.id}" data-evidence-flow="${f.id}" aria-selected="${f.id===t.resId?'true':'false'}">
    <div><span style="color:${methodColor(f.method)};font-weight:700">${esc(f.method||'—')}</span> <span style="color:${statusColor(f.status)};font-weight:700">${f.status||'—'}</span></div>
    <div class="u">${esc((f.host||'')+(f.path||''))}</div></div>`).join('')+`</div>`+(remaining?`<button type="button" class="rep-hist-more" data-rep-history-more>Show ${Math.min(REP_HISTORY_RENDER_BATCH,remaining)} older <span aria-hidden="true">·</span> ${remaining} remaining</button>`:'');
    box.querySelector('[data-rep-history-more]')?.addEventListener('click',()=>{
      t.historyVisibleCount=Math.min(flows.length,visibleCount+REP_HISTORY_RENDER_BATCH);
      loadRepHistory();
    });
  }
  box.querySelector('[data-rep-history-storage-retry]')?.addEventListener('click',async()=>{t.historyHydrationPromise=null;await repHydrateTabHistory(t);if(repCur()===t){repPersist();loadRepHistory();}});
  box.querySelector('[data-rep-history-retry]')?.addEventListener('click',loadRepHistory);
  // Arrows only move the Tab stop here: committing a history entry reloads the
  // whole editor and refetches the flow, so it stays an explicit Enter/Space.
  wireListbox(box.querySelector('[data-rep-history-rows]'),box.querySelectorAll('.h'),{
    label:'Send history',
    activate:el=>repLoadSend(Number(el.dataset.id)),
  });
  if(restoreHistoryFocus){
    const optionEls=[...box.querySelectorAll('.h')];
    const focusTarget=box.querySelector(`.h[data-id="${CSS.escape(focusedHistoryID)}"]`);
    if(focusTarget)focusOption(optionEls,optionEls.indexOf(focusTarget));
  }
}
// Toggle the per-tab history rail (hidden by default to give the editor full width).
$('#repHistToggle')&&($('#repHistToggle').onclick=()=>{
  const h=$('#repHistory');if(!h)return;
  const show=h.style.display==='none';h.style.display=show?'':'none';
  $('#repHistToggle').setAttribute('aria-expanded',show?'true':'false');
  if(show)loadRepHistory();
});
// A History row has its own menu so the generic workspace menu never covers it.
$('#repHistory')&&$('#repHistory').addEventListener('contextmenu',e=>{
  const row=e.target instanceof Element?e.target.closest('.h[data-id]'):null;
  if(!row)return;
  e.preventDefault();
  const id=Number(row.dataset.id),t=repCur();
  const f=t&&normalizeRepHistory(t.history).find(x=>x.id===id);
  const png=flowPngMenuItems(id);
  openCtxMenu(e.clientX,e.clientY,[{head:'SEND · '+(f?((f.method||'')+' '+(f.status||'')).trim():'#'+id),items:[
    {label:'Load this send',icon:'repeater',act:()=>repLoadSend(id)},
    {label:'Copy host and path',icon:'copy',disabled:!f,act:()=>copyText((f.host||'')+(f.path||''))},
    png.length?{label:'Copy exchange as PNG',icon:'image',children:png}:{label:'Copy exchange as PNG',icon:'image',disabled:true},
  ]}]);
});
export async function repLoadSend(id){
  const t=repCur();if(!t)return;
  const actionEpoch=++repRequestActionEpoch;
  t.historyLoadEpoch=(t.historyLoadEpoch||0)+1;
  const loadEpoch=t.historyLoadEpoch;
  const editorEpoch=t.reqEditEpoch||0;
  const current=()=>repCur()===t&&actionEpoch===repRequestActionEpoch&&t.historyLoadEpoch===loadEpoch&&(t.reqEditEpoch||0)===editorEpoch;
  try{
    const d=await api('/api/flows/'+id);
    if(!current())return;
    const raw=await api('/api/flows/'+id+'/raw?side=req');
    if(!current())return;
    const i=raw.indexOf('\r\n\r\n');
    t.method=d.method;t.url=`${d.scheme}://${repEndpointAuthority(d.scheme,d.host,d.port)}${d.path}`;t.headers=headersToText(d.reqHeaders);
    t.body=i>=0?raw.slice(i+4):'';
    t.reqView='pretty';t.resView='pretty';t.sourceFlowId=id;t.codecId='';t.decodedPlain='';t.rawBody='';t.applyOnSend=false;t.label='';t.requestAdoptionPristine=false;
    t.reqEditEpoch=(t.reqEditEpoch||0)+1;
    t.sendError='';t.resId=id;t.status=repStatusLine(d);t.color=statusColor(d.status);t.resCode=d.status||0;t.title=repTitle(t);
    t.resMime=d.mime||'';t.resLen=d.resLen||0;t.resError=d.error||'';
    renderRepTabs();repLoadEditor();repPersist();
  }catch(e){if(current())toast('History item #'+id+' is no longer available: '+e.message,'warn');}
}
export async function sendToRepeater(f){
  const actionEpoch=++repRequestActionEpoch;
  if(!await waitForWorkstationReady())return false;
  if(actionEpoch!==repRequestActionEpoch)return false;
  repSaveEditor();
  const tabSnapshots=repTabs.tabs.map(tab=>({tab,endpoint:repTabEndpoint(tab),editEpoch:tab.reqEditEpoch||0,pristine:tab.requestAdoptionPristine===true}));
  try{
    const d=await api('/api/flows/'+f.id);
    const raw=await api('/api/flows/'+f.id+'/raw?side=req');
    // Findings and other callers may pass only {id}. Resolve metadata before
    // choosing a tab so requests do not collapse into an "undefined" endpoint.
    if(actionEpoch!==repRequestActionEpoch)return false;
    const fep=repFlowEndpoint(d);
    const reusable=tabSnapshots.find(snapshot=>snapshot.endpoint===fep
      &&snapshot.pristine
      &&repTabs.tabs.includes(snapshot.tab)
      &&repTabEndpoint(snapshot.tab)===snapshot.endpoint
      &&snapshot.tab.requestAdoptionPristine===true
      &&snapshot.editEpoch===(snapshot.tab.reqEditEpoch||0)
      &&snapshot.tab.sendPending!==true);
    // An untouched empty tab (the one every fresh Repeater starts with) is
    // filled instead of being left behind next to a new tab.
    const blank=reusable?null:tabSnapshots.find(snapshot=>repTabs.tabs.includes(snapshot.tab)
      &&snapshot.editEpoch===(snapshot.tab.reqEditEpoch||0)
      &&repTabIsBlank(snapshot.tab));
    let t=reusable?.tab||blank?.tab||null;
    if(!t){t=repTabs.create();if(!t)return false;}
    repTabs.active=t.tid;
    t.reqEditEpoch=(t.reqEditEpoch||0)+1;
    t.method=d.method;t.url=`${d.scheme}://${repEndpointAuthority(d.scheme,d.host,d.port)}${d.path}`;t.headers=headersToText(d.reqHeaders);
    const i=raw.indexOf('\r\n\r\n');t.body=i>=0?raw.slice(i+4):'';
    t.reqView='pretty';t.sourceFlowId=f.id;t.codecId='';t.decodedPlain='';t.rawBody='';t.applyOnSend=false;t.label='';t.requestAdoptionPristine=true;
    t.resId=null;t.status='';t.color='';t.sendError='';t.title=repTitle(t);
    renderRepTabs();repPersist();
    // Stay on the source panel when either read fails. Navigating now confirms
    // that a complete editable request is ready.
    document.querySelector('.tab[data-tab="repeater"]').click();
    repLoadEditor();
    toast('loaded #'+f.id+' into Repeater');
    return true;
  }catch(e){toast(e.message);return false;}
}
// repTabIsBlank: a tab with no request, label, response or history yet.
export function repTabIsBlank(t){
  return !!t&&!t.sendPending&&!t.resId&&!t.sourceFlowId&&!t.label
    &&!String(t.url||'').trim()&&!String(t.headers||'').trim()&&!String(t.body||'').trim()
    &&!(Array.isArray(t.history)&&t.history.length)&&!t.historyNeedsMigration;
}
// ---- Repeater response-pane actions: Intruder / + Finding / Copy cURL ----
function shellQuote(v){return "'"+String(v).replace(/'/g,"'\\''")+"'";}
function repExportBody(t){
  if((t.reqView||'raw')==='decoded')return t.rawBody||t.body||'';
  return compactBody(t.body||'');
}
// repBuildRaw turns the active tab into the pieces other tools need: the
// target origin plus a raw HTTP/1.1 request. Returns null for an unusable URL.
function repBuildRaw(t){
  let u;
  try{u=new URL((t.url||'').trim());}catch(e){return null;}
  if(u.protocol!=='http:'&&u.protocol!=='https:')return null;
  const headers=(t.headers||'').split(/\r?\n/).filter(line=>line.trim());
  if(!headers.some(line=>/^host:/i.test(line)))headers.unshift('Host: '+u.host);
  const method=t.method||'GET';
  const raw=`${method} ${u.pathname}${u.search} HTTP/1.1\n${headers.join('\n')}\n\n${repExportBody(t)}`;
  // curl derives Host from the URL, so only a Host that differs from it (a
  // vhost or Host-header test) is kept as an explicit header.
  const keepHeader=line=>!/^host:/i.test(line)||line.replace(/^host:\s*/i,'').trim().toLowerCase()!==u.host.toLowerCase();
  return {target:u.origin,raw,url:u.href,method,headers:headers.filter(keepHeader),body:repExportBody(t)};
}
function repCurlCommand(built){
  // curl -X HEAD waits for a body that never comes; -I is curl's HEAD.
  const parts=[built.method==='HEAD'?'curl -I':'curl -i -X '+built.method];
  built.headers.forEach(line=>parts.push('-H '+shellQuote(line)));
  if(built.body)parts.push('--data-raw '+shellQuote(built.body));
  parts.push(shellQuote(built.url));
  return parts.join(' \\\n  ');
}
function repActionRequest(){
  repSaveEditor();
  const t=repCur();if(!t)return null;
  const built=repBuildRaw(t);
  if(!built){toast('Enter a valid http(s) URL first','warn');return null;}
  return {t,built};
}
async function repToIntruder(){
  const req=repActionRequest();if(!req)return;
  if(!await waitForWorkstationReady())return;
  if((intrStartPending||intrLastRunning)&&!intrTabPristine(intrTabs.cur())){toast('An attack is running — stop it before loading another request into Intruder','warn');return;}
  document.querySelector('.tab[data-tab="intruder"]').click();
  const tab=intrTabForLoad();if(!tab)return;
  $('#intrTarget').value=req.built.target;
  $('#intrTemplate').value=req.built.raw;
  updateIntrMode();intrTouch();
  toast('loaded Repeater request into Intruder · add § markers');
}
function repCopyCurl(){
  const req=repActionRequest();if(!req)return;
  copyText(repCurlCommand(req.built),'cURL copied');
}
function repAddToFinding(){
  const t=repCur();
  if(!t||!t.resId){toast('Send the request first — a finding attaches the captured flow','warn');return;}
  import('./findings.js').then(m=>m.addFlowToFinding(t.resId)).catch(e=>toastError('Add to finding failed',e));
}
let repExtras=null,repRequestUI=null,repWireNotice=null,intrExtras=null,intrBaseline=null,intrRender=null,intrLastRunId='';
// repSendBody is the body this tab will actually put on the wire, or null when a
// codec re-encodes it on send (the wire length is then the codec's business).
function repSendBody(t){
  if(!t)return null;
  if((t.reqView||'raw')==='decoded'&&t.applyOnSend&&t.codecId)return null;
  return compactBody($('#repBody')?$('#repBody').value:t.body||'');
}
function syncRepWireNotice(){repWireNotice?.sync();}
function syncRepActions(){
  if(repExtras)repExtras.sync();
  const btn=$('#repAddFinding');if(!btn)return;
  const t=repCur();
  btn.disabled=!t||!t.resId||!!t.sendPending;
  btn.title=btn.disabled?'Send the request first to attach its flow to a finding':'Add this response flow to a finding';
}
function wireRepeaterActions(){
  const head=document.querySelector('#panel-repeater .rep-res .pane-head');
  if(!head||$('#repActions'))return;
  const group=document.createElement('div');
  group.id='repActions';group.className='rep-actions';group.setAttribute('role','group');group.setAttribute('aria-label','Request actions');
  group.innerHTML='<button type="button" class="btn xs" id="repToIntruder" title="Load this request into Intruder">Intruder</button>'
    +'<button type="button" class="btn xs findings-write" id="repAddFinding" title="Add this response flow to a finding">+ Finding</button>'
    +'<button type="button" class="btn xs" id="repCopyCurl" title="Copy this request as a cURL command">Copy cURL</button>';
  head.insertBefore(group,$('#repResSeg'));
  $('#repToIntruder').onclick=repToIntruder;
  $('#repAddFinding').onclick=repAddToFinding;
  $('#repCopyCurl').onclick=repCopyCurl;
  repExtras=wireRepeaterExtras({$,api,toast,toastError,openCtxMenu,repCur,mountFlowCopyPng,flowPngMenuItems,flowSelectionImageItems,saveFile});
  repRequestUI=wireRepeaterRequestUI({repCur,repSaveEditor,repPersistDebounced,repRefreshHL,toast,api,onOptionsChange:syncRepWireNotice});
  repWireNotice=wireRepeaterWireNotice({repCur,setOption:repRequestUI?.setOption,sendBody:repSendBody});
  syncRepWireNotice();
  syncRepActions();
}
// parseRawRequest splits an edited raw HTTP request (CRLF or LF) into method,
// target, header text and body. Returns null when there is no request line.
export function parseRawRequest(raw){
  const text=String(raw||'');
  const m=/\r?\n\r?\n/.exec(text);
  const head=m?text.slice(0,m.index):text;
  const body=m?text.slice(m.index+m[0].length):'';
  const lines=head.split(/\r?\n/);
  const first=/^([A-Za-z]+)\s+(\S+)(?:\s+HTTP\/\d(?:\.\d)?)?\s*$/.exec(lines.shift()||'');
  if(!first)return null;
  return {method:first[1].toUpperCase(),target:first[2],headers:lines.filter(line=>line.trim()).join('\n'),body};
}
// sendRawToRepeater opens an edited raw request (for example a held Intercept
// message) in a new Repeater tab. It never reuses a tab, so no work is lost.
export async function sendRawToRepeater({scheme,host,raw,label,heldState='held',binaryBodyLen=0}){
  let notice='';
  if(binaryBodyLen>0){const h=binaryHandoff(raw,binaryBodyLen);raw=h.raw;notice=h.notice;}
  const req=parseRawRequest(raw);
  if(!req){toast('Held message is not an editable HTTP request','warn');return false;}
  if(!await waitForWorkstationReady())return false;
  const hostHeader=/^host:\s*(\S+)/im.exec(req.headers);
  const authority=(hostHeader&&hostHeader[1])||host||'';
  const url=/^https?:\/\//i.test(req.target)?req.target:`${scheme||'http'}://${authority}${req.target.startsWith('/')?'':'/'}${req.target}`;
  const t=repNewTab();if(!t)return false;
  t.method=req.method;t.url=url;t.headers=req.headers;t.body=req.body;
  t.reqView='pretty';t.sourceFlowId=null;t.codecId='';t.decodedPlain='';t.rawBody='';t.applyOnSend=false;
  t.label=label||'';t.requestAdoptionPristine=false;t.resId=null;t.status='';t.color='';t.sendError='';
  t.warnings=notice?['binary body not carried']:[];
  t.reqEditEpoch=(t.reqEditEpoch||0)+1;t.title=repTitle(t);
  renderRepTabs();repPersist();
  document.querySelector('.tab[data-tab="repeater"]').click();
  repLoadEditor();
  toast(repeaterLoadedText(heldState));
  if(notice)toast(notice,'warn');
  return true;
}
export async function repInit(){
  if(repInit._done)return repeaterReady;repInit._done=true;
  let hydration=await hydrateUIState('repeater','rep.tabs',isSafePersistedTabState);
  repTabs.init('#repTabs',guardedHydratedTabStates.get('rep.tabs'));
  guardedHydratedTabStates.delete('rep.tabs');
  repRetryHistoryCleanup(repTabs.tabs).catch(()=>{});
  // First persist migrates localStorage drafts into the project DB.
  // A warning raised during init means the original local draft is intentionally
  // retained. A warning raised by persist itself still becomes persistent UI.
  if(repTabs.tabs.length&&hydration!=='error'&&!repTabs.storageWarning)repTabs.persist();
  if(repTabs.storageWarning)hydration='error';
  ['#repMethod','#repUrl'].forEach(s=>{const el=$(s);if(el)el.addEventListener('input',()=>{
    el.removeAttribute?.('aria-invalid');
    repSaveEditor({operatorEdit:true});
    // Typing in method/url only changes the active tab's label — don't rebuild the
    // whole tab bar (and re-wire every tab) on every keystroke. Update the label.
    const t=repCur(); if(t){
      const lbl=document.querySelector('#repTabs .rep-tab.on .rt-label');
      if(lbl){lbl.textContent=t.title||'new tab'; lbl.style.color=t.tid===repTabs.active?methodColor(t.method):'inherit';}
      const tab=document.querySelector('#repTabs .rep-tab.on'); if(tab)tab.title=t.title||'new tab';
      revealActiveTab($('#repTabs')); // a longer title must not push the tab off the strip
    }
    repPersistDebounced();
  });});
  ['#repHeaders','#repBody'].forEach(s=>{const el=$(s);if(el)el.addEventListener('input',()=>{repSaveEditor({operatorEdit:true});repRefreshHL();repPersistDebounced();});});
  // Keep each colored overlay scrolled in lockstep with its textarea.
  [['#repHeaders','#repHeadersHL'],['#repBody','#repBodyHL']].forEach(([ta,hl])=>{
    const t=$(ta),p=$(hl);if(t&&p)t.addEventListener('scroll',()=>{p.scrollTop=t.scrollTop;p.scrollLeft=t.scrollLeft;});
    wireOverlayGutter(t,p); // same wrap width when only the textarea shows a scrollbar
  });
  repRefreshHL();
  repWireEncodeCtx();
  wirePostmanImport();
  wireRepeaterActions();
  resolveRepeaterReady(hydration);
  return hydration;
}

async function repEncodeSel(el,op){
  const ownerTab=repCur();if(!ownerTab)return;
  const ownerEditEpoch=ownerTab.reqEditEpoch||0;
  const ownerValue=el.value;
  const a=el.selectionStart,b=el.selectionEnd,s=el.value.substring(a,b);
  if(!s){toast('select text first');return;}
  try{
    const r=await api('/api/decode',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({op,input:s})});
    if(repCur()!==ownerTab||!el.isConnected||ownerTab.reqEditEpoch!==ownerEditEpoch||el.value!==ownerValue)return;
    if(r.error){toast(r.error);return;}
    el.value=el.value.slice(0,a)+r.output+el.value.slice(b);
    el.selectionStart=a;el.selectionEnd=a+r.output.length;
    repSaveEditor({operatorEdit:true});repRefreshHL();repPersistDebounced();
  }catch(e){toast(e.message);}
}

// repShowEncodeCtx — the request editors get the shared text-field menu (clipboard
// bridge, encoders, inserts) plus the in-place encode of a selection, which only
// Repeater can do because it owns the editor's undo and persistence.
function repShowEncodeCtx(e,el){
  e.preventDefault();
  const a=el.selectionStart,b=el.selectionEnd,s=el.value.substring(a,b);
  const extra=s?[{head:'SELECTION · '+(s.length>28?s.slice(0,28)+'…':s),items:[
    {label:'Transform in place',icon:'codec',children:DEC_OPS.filter(([op])=>op!=='jwtdecode'&&op!=='smart')
      .map(([op,label])=>({label,act:()=>repEncodeSel(el,op)}))},
    {label:'Mark as Intruder position',icon:'intruder',val:'§…§',act:()=>repMarkPosition(el)},
  ]}]:[];
  openTextFieldCtxMenu(e,el,{payloadMarker:true,sections:extra});
}
// repMarkPosition wraps the selection in § markers, the shape Intruder reads.
function repMarkPosition(el){
  const a=el.selectionStart,b=el.selectionEnd;
  if(a===b){toast('select the value to mark first');return;}
  el.value=el.value.slice(0,a)+'§'+el.value.slice(a,b)+'§'+el.value.slice(b);
  el.selectionStart=a;el.selectionEnd=b+2;
  repSaveEditor({operatorEdit:true});repRefreshHL();repPersistDebounced();
}
function repWireEncodeCtx(){
  ['#repUrl','#repHeaders','#repBody'].forEach(sel=>{
    const el=$(sel);if(!el)return;
    el.addEventListener('contextmenu',e=>repShowEncodeCtx(e,el));
  });
  // Tab header menu: rename, duplicate, diff against another tab, close.
  const bar=$('#repTabs');
  if(bar)bar.addEventListener('contextmenu',e=>{
    const tabEl=e.target instanceof Element?e.target.closest('.rep-tab[data-tid]'):null;
    if(!tabEl)return;
    e.preventDefault();
    const tid=Number(tabEl.dataset.tid);
    const t=repTabs.tabs.find(x=>x.tid===tid);
    if(!t)return;
    const others=repTabs.tabs.filter(x=>x.tid!==tid);
    const png=t.resId?flowPngMenuItems(t.resId):[];
    openCtxMenu(e.clientX,e.clientY,[{head:'TAB · '+(t.title||'Repeater'),items:[
      {label:'Rename tab…',icon:'edit',act:()=>repRenameTab(t)},
      {label:'Duplicate tab',icon:'copy',act:()=>repDuplicateTab(t)},
      png.length?{label:'Copy exchange as PNG',icon:'image',children:png}:{label:'Copy exchange as PNG',icon:'image',disabled:true},
      others.length?{label:'Diff against tab',icon:'diff',children:others.map(o=>({label:repTitle(o),disabled:!o.resId||!t.resId,act:()=>repDiffTabs(t,o)}))}:null,
      {sep:true},
      {label:'Close other tabs',icon:'close',disabled:!others.length,danger:true,act:()=>{others.forEach(o=>repTabs.close(o.tid));}},
      {label:'Close tab',icon:'close',danger:true,act:()=>repTabs.close(tid)},
    ].filter(Boolean)}]);
  });
}
// repRenameTab sets the tab's own label, which repTitle prefers over the URL.
async function repRenameTab(t){
  const name=await uiPrompt({title:'Rename Repeater tab',placeholder:'Tab name',value:t.label||''});
  if(name==null)return; // Cancel or Esc keeps the current name
  t.label=renamedTabLabel(t.label,name);
  t.title=repTitle(t);
  renderRepTabs();repPersist();
}
function repDuplicateTab(t){
  repSaveEditor();
  const copy=repTabs.create();
  if(!copy)return;
  copy.method=t.method;copy.url=t.url;copy.headers=t.headers;copy.body=t.body;
  copy.label=t.label||'';
  copy.title=repTitle(copy);
  placeAfter(repTabs.tabs,copy,t);
  repTabs.active=copy.tid;renderRepTabs();repLoadEditor();repPersist();
}
async function repDiffTabs(a,b){
  if(!a.resId||!b.resId){toast('both tabs need a sent response to diff','warn');return;}
  try{
    const {openFlowDiffPair}=await import('./flow-diff.js');
    openFlowDiffPair(b.resId,a.resId);
  }catch(e){toastError('Diff failed',e);}
}
$('#repSend').onclick=repSend;
$('#repCancel')&&($('#repCancel').onclick=()=>{repCancelSend();$('#repSend')?.focus();});
// Escape in the active Repeater closes the diff panel, else cancels an
// in-flight send — wherever focus is: WebKit leaves it on <main> after a mouse
// click on Send. The response finder consumes its own Escape first.
document.addEventListener('keydown',e=>{
  if(e.key!=='Escape'||e.ctrlKey||e.metaKey||e.altKey||e.shiftKey)return;
  const t=repCur();
  const action=repeaterEscapeAction({
    panelActive:!!$('#panel-repeater')?.classList.contains('active'),
    modalOpen:hasOpenModal()||ctxMenuOpen(),
    defaultPrevented:e.defaultPrevented,
    diffOpen:!!repExtras?.diffOpen?.(),
    sendPending:!!(t&&t.sendPending),
    historyOpen:repHistoryVisible(),
  });
  if(action==='diff'){e.preventDefault();repExtras.closeDiff();}
  else if(action==='cancel'&&repCancelSend())e.preventDefault();
  else if(action==='history'){
    e.preventDefault();
    const hadFocus=!!document.activeElement?.closest?.('#repHistory');
    $('#repHistToggle')?.click();
    if(hadFocus)$('#repHistToggle')?.focus();
  }
});
$('#repReqSeg')&&$('#repReqSeg').querySelectorAll('button').forEach(b=>b.onclick=async()=>{
  const t=repCur();if(!t)return;
  const next=b.dataset.view;
  if(next===(t.reqView||'raw'))return;
  repSaveEditor();
  if(next==='decoded'){
    if(t.reqDecodePending)return;
    b.disabled=true;b.setAttribute('aria-busy','true');
    const ok=await repEnterDecoded(t);
    b.disabled=false;b.setAttribute('aria-busy','false');
    if(ok===null)return;
    if(repCur()!==t)return;
    if(ok){repSyncReqSeg('decoded');}
    else{$('#repBody').value=repBodyForDisplay(t.body,t.reqView||'pretty');repSyncReqSeg(t.reqView||'pretty');repCodecBadge(t);}
    repRefreshHL();repPersistDebounced();
    return;
  }
  if((t.reqView||'raw')==='pretty'&&next==='raw')t.body=compactBody(t.body);
  if((t.reqView||'raw')==='decoded'&&next!=='decoded'){
    // Leaving Decoded: a re-encode-on-send codec turns the edit back into the
    // wire body, so Raw/Pretty show what Send would transmit and returning to
    // Decoded decodes that same body (the edit survives the round trip).
    if(t.reqDecodePending)return;
    if(t.applyOnSend&&t.codecId&&t.decodedBase!==t.decodedPlain){
      b.disabled=true;b.setAttribute('aria-busy','true');
      let wire=null;
      try{wire=await repEncodeWire(t);}catch(e){if(repCur()===t)toast(e.message);}
      b.disabled=false;b.setAttribute('aria-busy','false');
      if(repCur()!==t)return;
      if(wire===null)return; // keep the Decoded edit rather than lose it
      t.body=wire;t.rawBody=wire;t.decodedBase=t.decodedPlain;
    }else if(t.rawBody)t.body=t.rawBody;
  }
  t.reqView=next;
  repSyncReqSeg(next);
  $('#repBody').value=repBodyForDisplay(t.body,next);
  repCodecBadge(t);
  repRefreshHL();
  repPersistDebounced();
});
$('#repResSeg').querySelectorAll('button').forEach(b=>b.onclick=()=>{
  const t=repCur();if(!t)return;
  t.resView=b.dataset.view;
  $('#repResSeg').querySelectorAll('button').forEach(x=>{x.classList.toggle('on',x===b);x.setAttribute('aria-pressed',x===b?'true':'false');});
  renderRepResponse();
  repPersistDebounced();
});
function syncRepHexButton(){
  const hexAllowed=readHexViewPref();
  const btn=$('#repResSeg')?.querySelector('button[data-view="hex"]');
  if(btn)btn.hidden=!hexAllowed;
  return hexAllowed;
}
syncRepHexButton();
window.addEventListener('hexviewchange',()=>{
  const hexAllowed=syncRepHexButton();
  const t=repCur();if(!t)return;
  const wasHex=t.resView==='hex';
  repSyncResView(t);
  if(!hexAllowed&&wasHex&&t.resId){renderRepResponse();repPersistDebounced();}
});

/* ---- intruder ---- */
function postmanDocumentKind(doc){
  if(doc&&doc.collection&&doc.collection.info&&Array.isArray(doc.collection.item))return 'wrapper';
  if(doc&&doc.info&&Array.isArray(doc.item))return 'collection';
  if(doc&&Array.isArray(doc.values))return 'environment';
  return '';
}
async function importPostmanFiles(files){
  const docs=[];
  for(const file of files){
    let doc;
    try{doc=JSON.parse(await file.text());}
    catch(e){throw new Error((file.name||'file')+' is not valid JSON');}
    docs.push({file,doc,kind:postmanDocumentKind(doc)});
  }
  let collection=null,environment=null;
  for(const entry of docs){
    if(entry.kind==='wrapper'){
      if(collection)throw new Error('select one Postman collection');
      collection=entry.doc.collection;environment=entry.doc.environment||environment;
    }else if(entry.kind==='collection'){
      if(collection)throw new Error('select one Postman collection');
      collection=entry.doc;
    }else if(entry.kind==='environment'){
      if(environment)throw new Error('select one Postman environment');
      environment=entry.doc;
    }else throw new Error((entry.file.name||'file')+' is not a Postman collection or environment');
  }
  if(!collection)throw new Error('select a Postman collection JSON');
  const payload=environment?{collection,environment}:collection;
  const result=await api('/api/import/postman',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(payload)});
  const requests=Array.isArray(result.requests)?result.requests:[];
  if(!requests.length)throw new Error('the collection has no importable HTTP requests');
  const available=repTabs.availableSlots();
  if(requests.length>available)throw new Error(`collection has ${requests.length} importable requests, but Repeater has only ${available} tab slot${available===1?'':'s'} available; close tabs and import again`);
  repSaveEditor();
  const created=[];
  requests.forEach((request,index)=>{
    const tab=repTabs.create();
    if(!tab)return;
    tab.label=((request.folder?request.folder+' / ':'')+(request.name||request.method+' '+request.url||('request '+(index+1))));
    tab.method=request.method||'GET';tab.url=request.url||'';tab.headers=request.headers||'';tab.body=request.body||'';
    tab.warnings=Array.isArray(request.warnings)?request.warnings.slice():[];
    created.push(tab);
  });
  repTabs.active=created[0].tid;renderRepTabs();repLoadEditor();repPersist();
  const unresolved=Array.isArray(result.unresolved)?result.unresolved:[];
  const skipped=result.skipped?` · ${result.skipped} skipped`:'';
  const warnings=Array.isArray(result.warnings)?result.warnings:[];
  const caution=warnings.length?` · ${warnings.length} warning${warnings.length===1?'':'s'} — review imported tabs`:'';
  const missing=unresolved.length?` · unresolved: ${unresolved.join(', ')} — review before Send`:'';
  toast(`Postman: loaded ${requests.length} request${requests.length===1?'':'s'} from ${result.name||'collection'} into Repeater${skipped}${caution}${missing}`);
}
function wirePostmanImport(){
  const button=$('#repPostmanImport'),input=$('#repPostmanFile');
  if(!button||!input)return;
  button.onclick=()=>input.click();
  input.onchange=async e=>{
    const files=[...e.target.files||[]];
    if(!files.length)return;
    try{await importPostmanFiles(files);}catch(err){toast('Postman import: '+err.message);}
    e.target.value='';
  };
}
// Per-position colours tie each §-marker to its payload list (cycle if > 6 markers).
const POS_COLORS=['var(--accent)','var(--blue)','var(--amber)','var(--violet)','var(--cyan)','var(--red)'];
const INTR_TPL='POST /login HTTP/1.1\nHost: example.com\nContent-Type: application/json\n\n{"user":"§admin§","pass":"§password§"}';
const INTR_SNIPER="admin\nadministrator\nroot\n' OR 1=1--\n../../../etc/passwd";
const INTR_POS=["admin\nadministrator\nroot","password\n123456\nchangeme"];
// INTR_RESULTS_EMPTY — the idle state of #intrResults before the first attack.
const INTR_RESULTS_EMPTY='<div class="state-empty"><div class="state-empty-icon"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-intruder"/></svg></div><div class="state-empty-title">No results yet</div><p class="state-empty-hint">Set a target, mark <b>§</b> injection points, add payloads, then <b>Start</b>.</p></div>';
// Live editing mirror of the active tab's mode + payload lists (the other fields —
// target/template/threads/delay/repeat — live in the DOM and are snapshotted to tabs).
const INTR_NUM_DEFAULT=()=>({start:1,end:100,step:1,mode:'sequence',count:100,pad:0,unique:false});
export const intrState={type:'sniper',sniper:INTR_SNIPER,pos:INTR_POS.slice(),sniperLines:null,posLines:[],sniperFile:null,posFiles:[],sniperSource:'list',sniperNums:INTR_NUM_DEFAULT(),posSources:[],posNums:[]};
let intrLastFlowId=null; // last flow loaded into Intruder (for the Generate action)
export function lines(s){return s.split('\n').map(x=>x.trim()).filter(Boolean);}

// expandNumbers — client-side Numbers payload source (#15). Mirrors
// internal/intruder.ExpandNumbers (sequence + random, optional pad/unique).
export function expandNumbers(cfg, maxN=INTR_MAX_NUMBERS){
  const c=cfg||{};
  const start=Number(c.start), end=Number(c.end);
  let step=Number(c.step);
  const mode=(c.mode||'sequence')==='random'?'random':'sequence';
  const pad=Math.max(0,parseInt(c.pad,10)||0);
  const fmt=n=>{
    let s=String(n);
    if(pad>0){
      const neg=n<0; if(neg) s=String(-n);
      while(s.length<pad) s='0'+s;
      if(neg) s='-'+s;
    }
    return s;
  };
  if(mode==='sequence'){
    if(!Number.isFinite(start)||!Number.isFinite(end)) return [];
    if(!step) step=start>end?-1:1;
    if(step===0) return [];
    if((step>0&&start>end)||(step<0&&start<end)) return [];
    const out=[];
    for(let n=start;;){
      out.push(fmt(n));
      if(out.length>=maxN) break;
      const next=n+step;
      if(step>0?next>end:next<end) break;
      n=next;
    }
    return out;
  }
  let count=Math.max(0,parseInt(c.count,10)||0);
  if(!count||!Number.isFinite(start)||!Number.isFinite(end)) return [];
  if(count>maxN) count=maxN;
  let lo=start,hi=end; if(lo>hi){const t=lo;lo=hi;hi=t;}
  // latticeCount is how many distinct values the range offers. It is computed,
  // never materialised, so a wide range samples across the whole range — the
  // same rule as internal/intruder/numbers.go (a materialised lattice only ever
  // drew from its first maxN values).
  const absStep=step?Math.abs(step):0;
  const span=hi-lo+1;
  const latticeCount=absStep>0?Math.floor((hi-lo)/absStep)+1:span;
  if(!(latticeCount>0)) return [];
  const at=k=>absStep>0?lo+k*absStep:lo+k;
  const out=[];
  if(c.unique){
    const n=Math.min(count,latticeCount);
    if(latticeCount<=maxN){
      // Partial Fisher-Yates over the index space: exact, no rejection stalls.
      const pool=Array.from({length:latticeCount},(_,i)=>i);
      for(let i=0;i<n;i++){
        const j=i+Math.floor(Math.random()*(latticeCount-i));
        const t=pool[i];pool[i]=pool[j];pool[j]=t;
        out.push(fmt(at(pool[i])));
      }
      return out;
    }
    const seen=new Set();
    while(out.length<n){
      const k=Math.floor(Math.random()*latticeCount);
      if(seen.has(k)) continue;
      seen.add(k);
      out.push(fmt(at(k)));
    }
    return out;
  }
  for(let i=0;i<count;i++) out.push(fmt(at(Math.floor(Math.random()*latticeCount))));
  return out;
}
function intrNumsFor(slot){
  if(slot==='s') return intrState.sniperNums||INTR_NUM_DEFAULT();
  const i=Number(slot);
  return (intrState.posNums&&intrState.posNums[i])||INTR_NUM_DEFAULT();
}
function intrSourceFor(slot){
  if(slot==='s') return intrState.sniperSource||'list';
  return (intrState.posSources&&intrState.posSources[Number(slot)])||'list';
}
function intrGetPayloadLines(slot){
  if(intrSourceFor(slot)==='numbers') return expandNumbers(intrNumsFor(slot));
  if(slot==='s') return intrState.sniperLines||lines(intrState.sniper||'');
  const i=Number(slot);
  if(intrState.posLines?.[i]) return intrState.posLines[i];
  return lines(intrState.pos[i]||'');
}
function intrPayloadTruncated(slot){
  if(slot==='s') return !!intrState.sniperLines;
  return !!intrState.posLines?.[Number(slot)];
}
function intrPayloadNote(slot){
  if(!intrPayloadTruncated(slot)) return '';
  const n=intrGetPayloadLines(slot).length;
  return `${LIST_PREVIEW_LINES} of ${n.toLocaleString()} (preview)`;
}
function intrPayloadNoteFile(slot){
  return slot==='s'?intrState.sniperFile:intrState.posFiles?.[Number(slot)];
}
function intrSetNote(note,slot){
  note.textContent=intrPayloadNote(slot);
  const file=intrPayloadNoteFile(slot);
  note.title=note.textContent?`${file?file+': ':''}Only the first ${LIST_PREVIEW_LINES} payloads are shown. The full list is kept for the attack, so the editor is a read-only preview. Use Clear (trash) to empty it, or Load to replace it.`:'';
}
function intrSetPayloadLines(slot, arr, fileName){
  const prev=previewListLines(arr, LIST_PREVIEW_LINES);
  if(slot==='s'){
    if(prev.truncated){intrState.sniperLines=arr;intrState.sniper=prev.text;intrState.sniperFile=fileName||null;}
    else{intrState.sniperLines=null;intrState.sniperFile=null;intrState.sniper=arr.join('\n');}
    return;
  }
  const i=Number(slot);
  while(intrState.pos.length<=i) intrState.pos.push('');
  if(!intrState.posLines) intrState.posLines=[];
  while(intrState.posLines.length<=i) intrState.posLines.push(null);
  if(!intrState.posFiles) intrState.posFiles=[];
  while(intrState.posFiles.length<=i) intrState.posFiles.push(null);
  if(prev.truncated){intrState.posLines[i]=arr;intrState.pos[i]=prev.text;intrState.posFiles[i]=fileName||null;}
  else{intrState.posLines[i]=null;intrState.posFiles[i]=null;intrState.pos[i]=arr.join('\n');}
}
function intrClearPayloadLines(slot){
  if(slot==='s'){intrState.sniperLines=null;intrState.sniperFile=null;return;}
  const i=Number(slot);
  if(intrState.posLines) intrState.posLines[i]=null;
  if(intrState.posFiles) intrState.posFiles[i]=null;
}
// Empty §§ pairs are not injection points, so they are never counted.
// intrRefreshHL repaints the colored backdrop behind #intrTemplate. Coalesced to one
// repaint per frame so typing in a very large template stays cheap. Race / repeat has
// no injection points, so markers are shown as plain text there.
let intrHLFrame=0;
function intrPaintHL(){
  intrHLFrame=0;
  const ta=$('#intrTemplate'),hl=$('#intrTemplateHL');if(!ta||!hl)return;
  // Sniper and Battering ram share one payload list, so every position takes its swatch colour.
  const shared=intrState.type==='sniper'||intrState.type==='battering';
  hl.innerHTML=markersHighlightHTML(ta.value||'',shared?POS_COLORS.slice(0,1):POS_COLORS,{enabled:intrState.type!=='repeat'})+'\n';
  hl.scrollTop=ta.scrollTop;hl.scrollLeft=ta.scrollLeft;
}
function intrRefreshHL(){
  if(intrHLFrame)return;
  intrHLFrame=typeof requestAnimationFrame==='function'?requestAnimationFrame(intrPaintHL):(intrPaintHL(),0);
}
function intrMarkers(){return (($('#intrTemplate').value||'').match(/§[^§]+§/g)||[]).map(s=>s.slice(1,-1));}

/* ---- intruder tabs: each is a full saved attack config (mirrors Repeater) ---- */
function intrBlank(seq){return {tid:seq,target:'',template:INTR_TPL,type:'sniper',threads:1,delay:0,repeat:20,sniper:INTR_SNIPER,pos:INTR_POS.slice(),sniperLines:null,posLines:[],sniperFile:null,posFiles:[],sniperSource:'list',sniperNums:INTR_NUM_DEFAULT(),posSources:[],posNums:[],grep:'',extract:'',proc:'',barrier:false};}
function intrTypeLabel(t){return t==='repeat'?'repeat':(t||'sniper');}
function intrTitle(t){if(!t)return 'new attack';const target=persistedText(t.target),type=persistedText(t.type,'sniper');let h='';try{h=new URL(target).host;}catch(e){h=target.replace(/^https?:\/\//,'');}return intrTypeLabel(type)+(h?' · '+h:' attack');}
function intrReadEditor(){return {target:$('#intrTarget').value,template:$('#intrTemplate').value,
  threads:parseInt($('#intrThreads').value,10)||1,delay:parseInt($('#intrDelay').value,10)||0,repeat:parseInt($('#intrRepeat').value,10)||20,barrier:!!($('#intrBarrier')&&$('#intrBarrier').checked),
  grep:$('#intrGrep').value,extract:$('#intrExtract').value,proc:$('#intrProc').value,
  type:intrState.type,sniper:intrState.sniper,pos:intrState.pos.slice(),
  sniperLines:intrState.sniperLines,posLines:intrState.posLines?.slice()||[],sniperFile:intrState.sniperFile,posFiles:intrState.posFiles?.slice()||[],
  sniperSource:intrState.sniperSource||'list',sniperNums:{...(intrState.sniperNums||INTR_NUM_DEFAULT())},
  posSources:(intrState.posSources||[]).slice(),posNums:(intrState.posNums||[]).map(n=>({...(n||INTR_NUM_DEFAULT())}))};}
function intrSaveCur(){const t=intrTabs.cur();if(t)Object.assign(t,intrReadEditor());}
function intrApply(t){if(!t)return;
  $('#intrTarget').value=t.target||'';$('#intrTemplate').value=t.template||'';
  $('#intrThreads').value=t.threads||1;$('#intrDelay').value=t.delay||0;$('#intrRepeat').value=t.repeat||20;if($('#intrBarrier'))$('#intrBarrier').checked=!!t.barrier;
  $('#intrGrep').value=t.grep||'';$('#intrExtract').value=t.extract||'';$('#intrProc').value=t.proc||'';
  intrState.type=t.type||'sniper';intrState.sniper=t.sniper||'';intrState.pos=Array.isArray(t.pos)?t.pos.slice():[];
  intrState.sniperLines=t.sniperLines||null;intrState.posLines=Array.isArray(t.posLines)?t.posLines.slice():[];
  intrState.sniperFile=t.sniperFile||null;intrState.posFiles=Array.isArray(t.posFiles)?t.posFiles.slice():[];
  intrState.sniperSource=t.sniperSource||'list';intrState.sniperNums={...(t.sniperNums||INTR_NUM_DEFAULT())};
  intrState.posSources=Array.isArray(t.posSources)?t.posSources.slice():[];
  intrState.posNums=Array.isArray(t.posNums)?t.posNums.map(n=>({...(n||INTR_NUM_DEFAULT())})):[];
  updateIntrMode();}
const INTR_PERSISTED_PAYLOAD_MAX=500;
function intrTabForStorage(t){
  const o={...t};
  delete o._editEpoch;
  if(o.sniperLines?.length>INTR_PERSISTED_PAYLOAD_MAX){o.sniperLarge=true;o.sniperCount=o.sniperLines.length;delete o.sniperLines;}
  if(o.posLines?.length){
    o.posCounts=o.posLines.map(a=>a?.length||0);
    o.posLines=o.posLines.map(a=>(a&&a.length<=INTR_PERSISTED_PAYLOAD_MAX)?a:null);
  }
  return o;
}
function normalizeIntruderTab(t){
  const type=['sniper','battering','pitchfork','cluster','repeat'].includes(t.type)?t.type:'sniper';
  const sniperLines=Array.isArray(t.sniperLines)?t.sniperLines.map(item=>persistedText(item)):null;
  const posLines=Array.isArray(t.posLines)?t.posLines.map(items=>Array.isArray(items)?items.map(item=>persistedText(item)):null):[];
  const sniperSource=['list','numbers'].includes(t.sniperSource)?t.sniperSource:'list';
  return {tid:t.tid,target:persistedText(t.target),template:persistedText(t.template,INTR_TPL),type,
    threads:persistedInteger(t.threads,1,1,64),delay:persistedInteger(t.delay,0,0,Number.MAX_SAFE_INTEGER),repeat:persistedInteger(t.repeat,20,1,INTR_MAX_REPEAT),barrier:t.barrier===true,
    sniper:persistedText(t.sniper),pos:Array.isArray(t.pos)?t.pos.map(item=>persistedText(item)):[],sniperLines,posLines,
    sniperFile:typeof t.sniperFile==='string'?t.sniperFile:null,posFiles:Array.isArray(t.posFiles)?t.posFiles.map(item=>typeof item==='string'?item:null):[],
    sniperLarge:!!t.sniperLarge,sniperCount:persistedInteger(t.sniperCount,0,0,Number.MAX_SAFE_INTEGER),
    posCounts:Array.isArray(t.posCounts)?t.posCounts.map(item=>persistedInteger(item,0,0,Number.MAX_SAFE_INTEGER)):[],
    sniperSource,sniperNums:persistedPlainObject(t.sniperNums,INTR_NUM_DEFAULT()),
    posSources:Array.isArray(t.posSources)?t.posSources.map(item=>item==='numbers'?'numbers':'list'):[],
    posNums:Array.isArray(t.posNums)?t.posNums.map(item=>persistedPlainObject(item,INTR_NUM_DEFAULT())):[],
    grep:persistedText(t.grep),extract:persistedText(t.extract),proc:persistedText(t.proc)};
}
// intrTabs — scoped by the encoded canonical project directory so attack
// configs do not leak across projects (#18). Legacy state migrates only when
// its project owner is unambiguous.
const intrTabs=createTabManager({
  storageKey:()=>projectStorageKey('intr.tabs'),
  blank:intrBlank,
  title:intrTitle,
  onSave:()=>intrSaveCur(),
  onLoad:t=>intrLoadTab(t),
  normalize:normalizeIntruderTab,
  serialize:intrTabForStorage,
  tablistLabel:'Intruder tabs',
  tabPanelId:'intrTabPanel',
  onPersist:blob=>persistUIState('intruder',blob),
  storageLabel:'Intruder',
  onStorageWarning:reportWorkspaceStorageWarning,
});
function intrTouch(){const t=intrTabs.cur();if(t)t._editEpoch=(t._editEpoch||0)+1;intrSaveCur();renderIntrTabs();intrTabs.persistDebounced();} // save editor → active tab
function renderIntrTabs(){intrTabs.render('#intrTabs');syncIntrTabLock(intrStartPending||intrLastRunning);}
export async function intrInit(){
  if(intrInit._done)return intruderReady; intrInit._done=true;
  const [tabHydration,presetHydration]=await Promise.all([hydrateUIState('intruder','intr.tabs',isSafePersistedTabState),hydrateIntrPresets()]);
  let hydration=[tabHydration,presetHydration].includes('error')?'error':[tabHydration,presetHydration].includes('pending')?'pending':tabHydration;
  intrTabs.init('#intrTabs',guardedHydratedTabStates.get('intr.tabs'));
  guardedHydratedTabStates.delete('intr.tabs');
  if(intrTabs.tabs.length&&hydration!=='error'&&!intrTabs.storageWarning)intrTabs.persist();
  if(intrTabs.storageWarning)hydration='error';
  renderIntrHistory();loadIntrPresets(guardedHydratedTabStates.get('intruder.presets'));
  guardedHydratedTabStates.delete('intruder.presets');
  const tabBar=$('#intrTabs');
  if(tabBar)tabBar.addEventListener('keydown',e=>{
    if((intrStartPending||intrLastRunning)&&['ArrowLeft','ArrowRight','Home','End'].includes(e.key)){
      e.preventDefault();e.stopImmediatePropagation();
    }
  },true);
  $('#intrTarget')&&$('#intrTarget').addEventListener('input',intrTouch);
  $('#intrTemplate')&&$('#intrTemplate').addEventListener('input',()=>{intrTemplateChanged();intrTouch();});
  {const ta=$('#intrTemplate'),hl=$('#intrTemplateHL');
   if(ta&&hl){
     ta.addEventListener('scroll',()=>{hl.scrollTop=ta.scrollTop;hl.scrollLeft=ta.scrollLeft;});
     wireOverlayGutter(ta,hl);
     intrRefreshHL();
   }}
  ['#intrThreads','#intrDelay','#intrRepeat'].forEach(s=>{const el=$(s);if(el)el.addEventListener('input',()=>{if(intrState.type==='repeat')renderPayloadInputs();else updateIntrCount();intrTouch();});});
  ['#intrGrep','#intrExtract','#intrProc'].forEach(s=>{const el=$(s);if(el)el.addEventListener('input',intrTouch);});
  {const bar=$('#intrBarrier');if(bar)bar.addEventListener('change',intrTouch);}
  const gen=$('#intrAiGen');if(gen)gen.onclick=()=>intrGeneratePayloads();
  wireIntrSortHeaders();
  intrRender=wireIntruderPreview();
  intrExtras=wireIntruderExtras({$,api,toast,toastError,openCtxMenu,flowPngMenuItems,copyPreviewPng,
    getResults:()=>intrDisplayedResults,openResult:openIntrResult,
    getRunId:()=>intrDisplayOwner==='history'&&intrDisplayedHistory?(intrDisplayedHistory.runId||''):intrLastRunId,
    sendToRepeater,
    runChartPngURL:(runId,kind)=>'/api/intruder/attacks/'+encodeURIComponent(runId)+'/render.png?kind='+encodeURIComponent(kind),
    // Driving the existing segmented control keeps one owner of the filter state.
    setResultFilter:key=>$('#intrResFilter')?.querySelector(`[data-f="${key}"]`)?.click()});
  resolveIntruderReady(hydration);
  return hydration;
}

/* ---- intruder run history (this session) ---- */
const intrHistory=[]; let intrHistorySeq=0,intrCapturePending=false, intrRunCfg=null;
let intrStartPending=false;
let intrRunTabId=null;
let intrPollError='';
let intrLastRunning=false,intrLastTotal=0,intrLastDone=0;
function syncIntrTabLock(locked){
  const bar=$('#intrTabs');if(!bar)return;
  // The strip has no role (createTabManager().render): the tablist that owns the tab buttons is
  // #intrTabsList, so the busy state goes there, where assistive technology reads it.
  bar.removeAttribute('aria-busy');
  const list=bar.querySelector('[role="tablist"]');
  if(list)list.setAttribute('aria-busy',locked?'true':'false');
  bar.querySelectorAll('.rt-select').forEach(button=>{
    const tid=Number(button.closest('.rep-tab')?.dataset.tid);
    button.disabled=!!locked&&tid!==intrRunTabId;
  });
  bar.querySelectorAll('.rt-close,.rep-tab-add').forEach(button=>{button.disabled=!!locked;});
  bar.title=locked?'Attack tabs are locked until the active run finishes':'';
}
function activeIntrHistory(){
  const activeId=intrTabs.cur()?.tid??null;
  return intrHistory.filter(h=>h.tid===activeId);
}
function renderIntrHistory(){
  const box=$('#intrHistory'),tg=$('#intrHistToggle');
  const visibleHistory=activeIntrHistory();
  if(tg)tg.textContent='⟲ History'+(visibleHistory.length?' ('+visibleHistory.length+')':'');
  if(!box)return;
  const focusedLive=!!document.activeElement?.closest?.('#intrHistory [data-intr-live]');
  const focusedHistoryID=document.activeElement?.closest?.('#intrHistory .h[data-hid]')?.dataset.hid||'';
  if(!visibleHistory.length){box.removeAttribute('role');box.removeAttribute('aria-label');box.innerHTML='<div class="hint" style="padding:10px">No attacks for this tab yet this session.</div>';return;}
  const liveRow=intrDisplayOwner==='history'?`<div class="h intr-live" data-intr-live title="Return to the current run"><div><span style="font-weight:700;color:var(--accent)">Live / current run</span></div><div class="u">${esc((intrRunCfg&&intrRunCfg.target)||intrDisplayedTarget||'')}</div></div>`:'';
  box.innerHTML=liveRow+visibleHistory.map(h=>`<div class="h${h===intrDisplayedHistory?' sel':''}" data-hid="${h.id}" aria-selected="${h===intrDisplayedHistory?'true':'false'}" title="re-open this run + its config"><div><span style="font-weight:700;text-transform:capitalize">${esc(intrTypeLabel(h.type))}</span> <span style="color:var(--fg3)">${h.total} req${h.flagged?' · <span style="color:var(--accent)">'+h.flagged+'<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-finding"/></svg></span>':''}</span></div><div class="u">${esc(h.target||'')}</div></div>`).join('');
  // Live row + past runs are one single-select list (exactly one of them owns
  // the results pane), so they share one listbox and one Tab stop. Arrows move
  // focus only: committing swaps the whole results pane and its config.
  const live=box.querySelector('[data-intr-live]');
  wireListbox(box,box.querySelectorAll('.h'),{
    label:'Attack history',
    activate:el=>{if(el.hasAttribute('data-intr-live'))showIntrLiveResults();else intrLoadHistory(Number(el.dataset.hid));},
  });
  const optionEls=[...box.querySelectorAll('.h')];
  const focusTarget=focusedLive?live:focusedHistoryID?box.querySelector(`.h[data-hid="${CSS.escape(focusedHistoryID)}"]`):null;
  if(focusTarget)focusOption(optionEls,optionEls.indexOf(focusTarget));
}
function intrLoadHistory(id){
  const h=intrHistory.find(item=>item.id===id);if(!h||h.tid!==(intrTabs.cur()?.tid??null))return;
  // History is a display choice, not a replacement for the authoritative
  // server snapshot. Keep polling, locks, and recovery tied to the active run
  // while filters and finding creation operate on what the operator chose.
  intrDisplayOwner='history';
  intrDisplayedHistory=h;
  intrDisplayedTarget=h.target||'';
  intrDisplayedResults=h.results.slice();
  if(h.cfg&&!intrLastRunning&&!intrStartPending){
    // Reuse the same complete config applicator as tab navigation. History
    // includes processing, extraction, numeric generators, and per-position
    // payload sources—not just the visible target/template fields.
    intrApply(h.cfg);
    intrTouch();}
  renderIntrHistory();
  renderIntr({running:false,total:h.total,done:h.total,results:intrDisplayedResults,capped:h.capped},{authoritative:false});
}
$('#intrHistToggle')&&($('#intrHistToggle').onclick=()=>{
  const h=$('#intrHistory');if(!h)return;
  const show=h.style.display==='none';h.style.display=show?'':'none';
  $('#intrHistToggle').setAttribute('aria-expanded',show?'true':'false');
});
// Esc closes the run history, like Repeater's.
document.addEventListener('keydown',e=>{
  if(e.key!=='Escape'||e.defaultPrevented||e.ctrlKey||e.metaKey||e.altKey||e.shiftKey)return;
  if(!$('#panel-intruder')?.classList.contains('active')||hasOpenModal()||ctxMenuOpen())return;
  const h=$('#intrHistory');if(!h||h.style.display==='none'||h.hidden||!$('#intrHistToggle')||$('#intrHistToggle').getAttribute('aria-expanded')!=='true')return;
  e.preventDefault();
  const hadFocus=!!document.activeElement?.closest?.('#intrHistory');
  $('#intrHistToggle').click();
  if(hadFocus)$('#intrHistToggle').focus();
});

function intrModeText(){
  if(intrState.type==='repeat')
    return 'Race / repeat — resend the template verbatim with no payloads or § markers. Use for duplicate submits, idempotency checks, rate limits, or concurrent replays (raise threads, 0 ms delay).';
  if(intrState.type==='battering')
    return 'Battering ram — one payload list applied to every § marker at once (same value in all positions). Good for hitting every field with the same token.';
  if(intrState.type==='cluster')
    return 'Cluster bomb — one payload list per § marker; every combination is tried (cartesian product). Mark N points → fill N lists.';
  if(intrState.type==='pitchfork')
    return 'Pitchfork — one payload list per § marker (colour-matched below). Lists advance together, so mark N injection points → fill N lists; fires min(list lengths) requests. Load each list from a file with the Load / Append buttons.';
  return 'Sniper — a single payload list, tried at each § marker one position at a time (the others keep their original value). Load payloads from a file with the Load / Append buttons.';
}
const INTR_PRESETS={
  sqli_auth:[
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR 1=1 --",
    "admin' --",
    "admin' #",
    "' OR '1'='1' /*",
    "\" OR \"1\"=\"1",
    "\" OR 1=1 --",
    "' OR ''='",
    "admin' OR '1'='1"
  ],
  sqli_probe:[
    "'",
    "''",
    "`",
    "\"",
    "\\",
    "')",
    "'))",
    "' UNION SELECT NULL--",
    "' UNION SELECT NULL,NULL--",
    "' UNION SELECT NULL,NULL,NULL--",
    "' AND SLEEP(5)--",
    "1' ORDER BY 1--",
    "1' ORDER BY 10--"
  ],
  xss:[
    "<script>alert(1)</script>",
    "\"><script>alert(1)</script>",
    "'><script>alert(1)</script>",
    "\"><img src=x onerror=alert(1)>",
    "'><img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "\"><svg/onload=alert(1)>",
    "javascript:alert(1)",
    "\"><iframe src=\"javascript:alert(1)\">",
    "{{7*7}}",
    "${7*7}"
  ],
  traversal:[
    "../../../../etc/passwd",
    "../../../../windows/win.ini",
    "..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
    "....//....//....//....//etc/passwd",
    "..\\..\\..\\..\\windows\\win.ini",
    "/etc/passwd",
    "C:\\windows\\win.ini"
  ],
  ssrf:[
    "http://127.0.0.1/",
    "http://localhost/",
    "http://[::1]/",
    "http://127.0.0.1:8080/",
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/",
    "http://0.0.0.0/",
    "http://127.1/",
    "http://2130706433/"
  ],
  cmdi:[
    ";id",
    "|id",
    "`id`",
    "$(id)",
    "& id",
    "; whoami",
    "| whoami",
    "`whoami`",
    "$(whoami)",
    "& whoami"
  ],
  auth_bypass:[
    "admin",
    "administrator",
    "root",
    "guest",
    "user",
    "test",
    "true",
    "false",
    "null",
    "undefined",
    "0",
    "1",
    "-1"
  ]
};
const INTR_FILE_BTNS=`<div class="spacer"></div><select class="btn btn-field intr-preset-select" title="Insert built-in attack payloads" aria-label="Insert built-in attack payloads"><option value="" disabled selected>Presets</option><option value="sqli_auth">SQLi Auth Bypass</option><option value="sqli_probe">SQLi Error/Probe</option><option value="xss">Cross-Site Scripting</option><option value="traversal">Path Traversal / LFI</option><option value="ssrf">SSRF Localhost</option><option value="cmdi">Command Injection</option><option value="auth_bypass">Auth / Role Tokens</option></select><button type="button" class="btn intr-file-load" data-mode="replace" title="Load payloads from file"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-folder"/></svg></button><button type="button" class="btn intr-file-load" data-mode="append" title="Append payloads from file" aria-label="Append payloads from file"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-plus"/></svg></button><button type="button" class="btn intr-file-clear" title="Clear this payload list" aria-label="Clear this payload list"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-trash"/></svg></button>`;
async function intrLoadPayloadFile(ta, append){
  const ownerTab=intrTabs.cur(),ownerEditEpoch=intrTabs.cur()?._editEpoch||0;
  try{
    const got=await pickTextFile();
    if(!got||!ta) return;
    if(!ownerTab||intrTabs.cur()!==ownerTab||(ownerTab._editEpoch||0)!==ownerEditEpoch||!ta.isConnected)return;
    const p=ta.dataset.pos;
    const incoming=parseListLines(got.text);
    const merged=append?[...intrGetPayloadLines(p),...incoming]:incoming;
    intrSetPayloadLines(p, merged, got.name);
    ta.value=p==='s'?intrState.sniper:(intrState.pos[Number(p)]||'');
    ta.readOnly=intrPayloadTruncated(p);
    const note=ta.closest('.intr-pl')?.querySelector('.intr-pl-note');
    if(note) intrSetNote(note,p);
    updateIntrCount();
    intrTouch();
    toast((append?'appended ':'loaded ')+merged.length.toLocaleString()+' payload'+(merged.length===1?'':'s')+' from '+got.name+(merged.length>LIST_PREVIEW_LINES?' (preview only in editor)':''));
  }catch(e){ toast(e.message); }
}
function wireIntrPayloadFileButtons(wrap){
  if(!wrap) return;
  wrap.querySelectorAll('.intr-file-load').forEach(btn=>btn.onclick=e=>{
    e.stopPropagation();
    const ta=btn.closest('.intr-pl')?.querySelector('textarea');
    if(ta) intrLoadPayloadFile(ta, btn.dataset.mode==='append');
  });
  wrap.querySelectorAll('.intr-file-clear').forEach(btn=>btn.onclick=e=>{
    e.stopPropagation();
    const ta=btn.closest('.intr-pl')?.querySelector('textarea');
    if(!ta) return;
    const p=ta.dataset.pos;
    intrSetPayloadLines(p, [], null);
    ta.value='';
    ta.readOnly=false;
    const note=ta.closest('.intr-pl')?.querySelector('.intr-pl-note');
    if(note) note.textContent='';
    updateIntrCount();
    intrTouch();
    ta.focus();
  });
  wrap.querySelectorAll('.intr-preset-select').forEach(sel=>{
    sel.onchange=e=>{
      e.stopPropagation();
      const val=sel.value;
      if(!val||!INTR_PRESETS[val]) return;
      const ta=sel.closest('.intr-pl')?.querySelector('textarea');
      if(ta){
        const list=INTR_PRESETS[val];
        const p=ta.dataset.pos;
        intrSetPayloadLines(p, list, val);
        ta.value=p==='s'?intrState.sniper:(intrState.pos[Number(p)]||'');
        ta.readOnly=intrPayloadTruncated(p);
        const note=ta.closest('.intr-pl')?.querySelector('.intr-pl-note');
        if(note) intrSetNote(note,p);
        updateIntrCount();
        intrTouch();
        toast('loaded '+list.length+' '+sel.options[sel.selectedIndex].text+' payloads');
      }
      sel.value='';
    };
  });
}
function intrSourceToggleHTML(slot){
  const src=intrSourceFor(slot);
  return `<span class="intr-src-seg" data-slot="${escAttr(String(slot))}"><button type="button" class="btn${src==='list'?' on':''}" data-src="list" title="Line list / file">List</button><button type="button" class="btn${src==='numbers'?' on':''}" data-src="numbers" title="Numeric range">Numbers</button></span>`;
}
function intrNumbersHTML(slot){
  const n=intrNumsFor(slot);
  const rand=n.mode==='random';
  return `<div class="intr-nums" data-pos="${escAttr(String(slot))}">
    <label>Start <input type="number" data-k="start" value="${escAttr(String(n.start))}"></label>
    <label>End <input type="number" data-k="end" value="${escAttr(String(n.end))}"></label>
    <label>Step <input type="number" data-k="step" value="${escAttr(String(n.step))}" ${rand?'disabled':''}></label>
    <label>Mode <select data-k="mode"><option value="sequence"${!rand?' selected':''}>sequence</option><option value="random"${rand?' selected':''}>random</option></select></label>
    <label class="intr-num-count"${rand?'':' style="display:none"'}>How many <input type="number" data-k="count" min="1" value="${escAttr(String(n.count||100))}"></label>
    <label>Pad <input type="number" data-k="pad" min="0" value="${escAttr(String(n.pad||0))}" title="Zero-pad width (0 = none)"></label>
    <label class="intr-num-unique"${rand?'':' style="display:none"'}><input type="checkbox" data-k="unique"${n.unique?' checked':''}> unique</label>
    <span class="hint intr-num-preview"></span>
  </div>`;
}
function setIntrSource(slot, src){
  if(slot==='s'){intrState.sniperSource=src;return;}
  const i=Number(slot);
  if(!intrState.posSources) intrState.posSources=[];
  while(intrState.posSources.length<=i) intrState.posSources.push('list');
  intrState.posSources[i]=src;
}
function setIntrNums(slot, patch){
  if(slot==='s'){intrState.sniperNums={...(intrState.sniperNums||INTR_NUM_DEFAULT()),...patch};return;}
  const i=Number(slot);
  if(!intrState.posNums) intrState.posNums=[];
  while(intrState.posNums.length<=i) intrState.posNums.push(INTR_NUM_DEFAULT());
  intrState.posNums[i]={...(intrState.posNums[i]||INTR_NUM_DEFAULT()),...patch};
}
function wireIntrNumbers(wrap){
  wrap.querySelectorAll('.intr-nums').forEach(box=>{
    const slot=box.dataset.pos;
    const refresh=()=>{
      const prev=box.querySelector('.intr-num-preview');
      const arr=expandNumbers(intrNumsFor(slot));
      const bad=intrNumbersError(intrNumsFor(slot));
      if(prev){
        prev.textContent=bad||(arr.length?`will send ${arr.length.toLocaleString()} payload${arr.length===1?'':'s'}`:'no values');
        prev.classList.toggle('intr-invalid',!!bad);
      }
      const rand=intrNumsFor(slot).mode==='random';
      const countEl=box.querySelector('.intr-num-count');
      const uniqEl=box.querySelector('.intr-num-unique');
      const stepEl=box.querySelector('input[data-k="step"]');
      if(countEl) countEl.style.display=rand?'':'none';
      if(uniqEl) uniqEl.style.display=rand?'':'none';
      if(stepEl) stepEl.disabled=rand; // random mode draws between start and end; Step does not apply
      updateIntrCount();
    };
    box.querySelectorAll('input,select').forEach(el=>{
      el.addEventListener('input',()=>{
        const k=el.dataset.k; if(!k) return;
        if(k==='unique') setIntrNums(slot,{unique:!!el.checked});
        else if(k==='mode') setIntrNums(slot,{mode:el.value});
        else setIntrNums(slot,{[k]:el.type==='number'?Number(el.value):el.value});
        refresh();intrTouch();
      });
      el.addEventListener('change',()=>{ /* same as input for select */ });
    });
    refresh();
  });
  wrap.querySelectorAll('.intr-src-seg').forEach(seg=>{
    const slot=seg.dataset.slot;
    seg.querySelectorAll('button').forEach(btn=>btn.onclick=()=>{
      setIntrSource(slot, btn.dataset.src);
      renderPayloadInputs();intrTouch();
    });
  });
}
// Build the payload inputs: one shared list for Sniper, one colour-coded list per
// marker for Pitchfork. Values persist in intrState across re-renders.
function renderPayloadInputs(){
  const wrap=$('#intrPayloadsWrap');if(!wrap)return;
  if(intrState.type==='repeat'){
    wrap.innerHTML='<div class="hint">Race / repeat — no payload lists. The request above is sent verbatim <b>'+(intrRepeatError($('#intrRepeat').value)?'invalid repeat (1–'+INTR_MAX_REPEAT.toLocaleString()+')':'×'+Number($('#intrRepeat').value))+'</b> times across <b>'+(parseInt($('#intrThreads').value,10)||1)+'</b> threads.</div>';
    updateIntrCount();return;
  }
  if(intrState.type!=='pitchfork'&&intrState.type!=='cluster'){
    const src=intrSourceFor('s');
    wrap.innerHTML=`<div class="intr-pl"><div class="intr-pl-h"><span class="sw" style="background:var(--accent)"></span>ALL § POSITIONS${intrSourceToggleHTML('s')}${src==='list'?INTR_FILE_BTNS:''}</div><div class="intr-pl-note hint"></div>${src==='numbers'?intrNumbersHTML('s'):'<textarea class="rep-edit" data-pos="s" spellcheck="false" aria-label="Payload list for all § positions" placeholder="one payload per line"></textarea>'}</div>`;
  }else{
    const mk=intrMarkers();
    if(!mk.length){wrap.innerHTML='<div class="hint">Mark injection points with <b>§…§</b> in the template (select text → <b>§ Mark</b>). Each marker gets its own colour-matched payload list here.</div>';updateIntrCount();return;}
    wrap.innerHTML=mk.map((content,i)=>{const c=POS_COLORS[i%POS_COLORS.length];const src=intrSourceFor(i);
      return `<div class="intr-pl">
        <div class="intr-pl-h" title="payloads for the ${ordinal(i+1)} § marker${content?' (currently '+escAttr(content)+')':''}"><span class="sw" style="background:${c}"></span>§${i+1}${content?' · '+esc(content):''}${intrSourceToggleHTML(i)}${src==='list'?INTR_FILE_BTNS:''}</div>
        <div class="intr-pl-note hint"></div>
        ${src==='numbers'?intrNumbersHTML(i):`<textarea class="rep-edit" data-pos="${i}" spellcheck="false" aria-label="Payload list for marker §${i+1}" placeholder="payloads for §${i+1}"></textarea>`}</div>`;}).join('');
  }
  wrap.querySelectorAll('textarea').forEach(ta=>{
    const p=ta.dataset.pos;
    ta.setAttribute('aria-label',p==='s'?'Payload list for all injection positions':`Payload list for injection position ${Number(p)+1}`);
    ta.value=p==='s'?(intrState.sniper||''):(intrState.pos[Number(p)]||'');
    ta.readOnly=intrPayloadTruncated(p);
    const note=ta.closest('.intr-pl')?.querySelector('.intr-pl-note');
    if(note){
      intrSetNote(note,p);
      const tab=intrTabs.cur();
      if(p==='s'&&tab?.sniperLarge&&!intrState.sniperLines){
        note.textContent=(tab.sniperCount?tab.sniperCount.toLocaleString()+' payloads were':'Large payload list was')+' not restored after reload — load the file again with the Load button.';
      }else if(p!=='s'&&tab?.posCounts?.[Number(p)]&&!intrState.posLines?.[Number(p)]){
        note.textContent=`${tab.posCounts[Number(p)].toLocaleString()} payloads were not restored after reload — load the file again with the Load button.`;
      }
    }
    // Switch a long list to the read-only preview (the full list is kept for
    // the attack). Never mid-typing: that flips the textarea read-only and
    // drops keystrokes, so typed text stays editable until the field is left.
    const collapseLarge=()=>{
      if(ta.readOnly) return false;
      const arr=parseListLines(ta.value);
      if(arr.length<=LIST_PREVIEW_LINES) return false;
      intrSetPayloadLines(p, arr, null);
      ta.value=p==='s'?intrState.sniper:(intrState.pos[Number(p)]||'');
      ta.readOnly=true;
      if(note) intrSetNote(note,p);
      return true;
    };
    ta.addEventListener('blur',()=>{if(collapseLarge()){updateIntrCount();intrTouch();}});
    ta.addEventListener('input',e=>{
      if(ta.readOnly) return;
      const arr=parseListLines(ta.value);
      const bulk=/^insertFrom(Paste|Drop)|^insertReplacementText$/.test(e?.inputType||'');
      if(arr.length>LIST_PREVIEW_LINES&&bulk){
        collapseLarge();
      }else{
        intrClearPayloadLines(p);
        if(p==='s') intrState.sniper=ta.value; else intrState.pos[Number(p)]=ta.value;
        if(note){note.title='';note.textContent=arr.length>LIST_PREVIEW_LINES?`${arr.length.toLocaleString()} payloads (preview on leave)`:'';}
      }
      updateIntrCount();intrTouch();
    });
  });
  wireIntrPayloadFileButtons(wrap);
  wireIntrNumbers(wrap);
  updateIntrCount();
}
async function intrLoadTemplateFile(){
  const ownerTab=intrTabs.cur(),ownerEditEpoch=intrTabs.cur()?._editEpoch||0;
  const template= $('#intrTemplate');
  try{
    const got=await pickTextFile({accept:'.txt,.http,.req,text/plain'});
    if(!got) return;
    if(!ownerTab||intrTabs.cur()!==ownerTab||(ownerTab._editEpoch||0)!==ownerEditEpoch||template!==$('#intrTemplate')||!template.isConnected)return;
    template.value=normalizeListText(got.text);
    intrTemplateChanged();
    intrTouch();
    toast('loaded template from '+got.name);
  }catch(e){toast(e.message);}
}
if($('#intrTplLoad'))$('#intrTplLoad').onclick=intrLoadTemplateFile;
function ordinal(n){return n+({1:'st',2:'nd',3:'rd'}[n%10>3||(n%100>=11&&n%100<=13)?0:n%10]||'th');}
// Live payload/request count on the PAYLOADS header + attack bar.
function updateIntrCount(){
  updateIntrCountInner();
  // A Numbers range that cannot produce values is a validation state, not a count.
  const cnt=$('#intrCount');
  if(!cnt||intrState.type==='repeat')return;
  const slots=intrState.type==='sniper'||intrState.type==='battering'?['s']:intrMarkers().map((_,i)=>i);
  const bad=slots.map(slot=>intrSourceFor(slot)==='numbers'?intrNumbersError(intrNumsFor(slot)):'').find(Boolean);
  if(bad){
    cnt.textContent='invalid Numbers range';
    const hint=$('#intrPayHint');
    if(hint)hint.textContent='fix the Numbers range';
  }
  cnt.title=bad||'';
}
function updateIntrCountInner(){
  const hint=$('#intrPayHint'),cnt=$('#intrCount'),mk=intrMarkers();
  if(intrState.type==='repeat'){
    const repeatEl=$('#intrRepeat'),repeatBad=intrRepeatError(repeatEl.value);
    if(hint)hint.textContent='no payloads — verbatim resend';
    if(cnt)cnt.textContent=intrCountLabel('repeat',{repeat:repeatEl.value});
    repeatEl.setAttribute('aria-invalid',repeatBad?'true':'false');
    repeatEl.title=repeatBad||'';
    return;
  }
  if(intrState.type==='pitchfork'){
    const counts=mk.map((_,i)=>intrGetPayloadLines(i).length);
    const reqs=intrRequestCount('pitchfork',counts,mk.length);
    if(hint)hint.textContent=counts.length?counts.map((n,i)=>`§${i+1}:${n.toLocaleString()}`).join(' · '):'no § markers yet';
    if(cnt)cnt.textContent=mk.length?`${reqs.toLocaleString()} request${reqs===1?'':'s'}`:'mark § first';
  }else if(intrState.type==='cluster'){
    const counts=mk.map((_,i)=>intrGetPayloadLines(i).length);
    const reqs=intrRequestCount('cluster',counts,mk.length);
    if(hint)hint.textContent=counts.length?counts.map((n,i)=>`§${i+1}:${n.toLocaleString()}`).join(' · '):'no § markers yet';
    if(cnt)cnt.textContent=mk.length?`${reqs.toLocaleString()} request${reqs===1?'':'s'}`:'mark § first';
  }else{
    const n=intrGetPayloadLines('s').length,P=mk.length,reqs=intrRequestCount(intrState.type,[n],P);
    if(hint)hint.textContent=`${n.toLocaleString()} payload${n===1?'':'s'}`+(P>1&&intrState.type!=='battering'?` × ${P} § positions`:'');
    if(cnt)cnt.textContent=P?`${reqs.toLocaleString()} request${reqs===1?'':'s'}`:`${n.toLocaleString()} payloads · mark § first`;
  }
}
// The 5 attack types are presented as 3 primary modes — Sniper / Lists / Repeat —
// with the list-combination (Battering / Pitchfork / Cluster) chosen by a sub-
// select that appears under "Lists". intrState.type still holds one of the 5.
const LIST_TYPES=['battering','pitchfork','cluster'];
function intrPrimary(){return intrState.type==='sniper'?'sniper':intrState.type==='repeat'?'repeat':'__lists__';}
function updateIntrMode(){
  const repeat=intrState.type==='repeat';
  const primary=intrPrimary();
  $('#intrType').querySelectorAll('button').forEach(x=>{const on=x.dataset.t===primary;x.classList.toggle('on',on);x.setAttribute('aria-pressed',on?'true':'false');});
  syncButtonGroupTabStops($('#intrType'));
  const lm=document.getElementById('intrListMode');
  if(lm){
    const isList=primary==='__lists__';
    lm.style.display=isList?'':'none';
    syncUiSelectStyles(lm);
    if(isList&&LIST_TYPES.includes(intrState.type))lm.value=intrState.type;
  }
  const h=$('#intrHint');if(h)h.textContent=intrModeText();
  const rw=$('#intrRepeatWrap');if(rw)rw.style.display=repeat?'inline-flex':'none'; // "× N sends" only in Race
  const bw=$('#intrBarrierWrap');if(bw)bw.style.display=repeat?'inline-flex':'none'; // Barrier only in Race
  const mk=$('#intrWrap');if(mk){mk.style.opacity=repeat?'.4':'';mk.disabled=repeat;} // § markers irrelevant in Race
  intrRefreshHL();
  renderPayloadInputs();
}
$('#intrType').querySelectorAll('button').forEach(b=>b.onclick=()=>{
  const t=b.dataset.t;
  if(t==='__lists__'){if(!LIST_TYPES.includes(intrState.type))intrState.type='cluster';}
  else intrState.type=t;
  updateIntrMode();intrTouch();
});
function syncButtonGroupTabStops(group){
  if(!group)return;
  const buttons=[...group.querySelectorAll('button')];
  const active=buttons.find(b=>b.getAttribute('aria-pressed')==='true')||buttons[0];
  buttons.forEach(b=>b.tabIndex=b===active?0:-1);
}
function wireButtonGroupKeys(group){
  if(!group)return;
  const buttons=[...group.querySelectorAll('button')];
  syncButtonGroupTabStops(group);
  buttons.forEach((button,i)=>button.addEventListener('keydown',e=>{
    let next=-1;
    if(e.key==='ArrowRight'||e.key==='ArrowDown')next=(i+1)%buttons.length;
    else if(e.key==='ArrowLeft'||e.key==='ArrowUp')next=(i-1+buttons.length)%buttons.length;
    else if(e.key==='Home')next=0;
    else if(e.key==='End')next=buttons.length-1;
    else return;
    e.preventDefault();buttons[next].focus();buttons[next].click();
  }));
}
wireButtonGroupKeys($('#intrType'));
const _intrListMode=document.getElementById('intrListMode');
if(_intrListMode)_intrListMode.onchange=()=>{intrState.type=_intrListMode.value;updateIntrMode();intrTouch();};
function intrWrapSelection(){const ta=$('#intrTemplate');const a=ta.selectionStart,b=ta.selectionEnd,v=ta.value;
  // Nothing selected: inserting an empty §§ would only add a bogus position.
  if(a===b){toast('select the text to mark first');ta.focus();return;}
  ta.value=v.slice(0,a)+'§'+v.slice(a,b)+'§'+v.slice(b);ta.focus();ta.selectionStart=a+1;ta.selectionEnd=b+1;intrTemplateChanged();intrTouch();}
$('#intrWrap').onclick=intrWrapSelection;
// Alt+M wraps the selection in § markers from the keyboard (Race mode has no
// markers, so the shortcut follows the disabled button). e.code is used because
// Alt+M types a different character on macOS layouts.
$('#intrTemplate').addEventListener('keydown',e=>{
  if(!e.altKey||e.ctrlKey||e.metaKey||e.shiftKey||e.code!=='KeyM')return;
  e.preventDefault();
  if($('#intrWrap').disabled)return;
  intrWrapSelection();
});
// Re-derive the per-marker inputs whenever the template's § markers change. (Input
// listeners for the editor fields are wired in intrInit so they also save to the tab.)
function intrTemplateChanged(){intrRefreshHL();if(intrState.type==='pitchfork'||intrState.type==='cluster')renderPayloadInputs();else updateIntrCount();}
// setSniperPayloads: used by the AI assistant's "load into Intruder" action.
export function setSniperPayloads(text){intrState.type='sniper';intrSetPayloadLines('s', parseListLines(text||''), null);updateIntrMode();intrTouch();}
// The Intruder has no request cap — payload lists run in full. A very large run
// is confirmed once (needsLargeRunConfirm) instead of being refused.
// Focus a runtime option, opening the collapsed Options disclosure first so the
// field is actually reachable (it is hidden inside <details> at narrow heights).
function focusIntrOption(sel){
  const el=$(sel);if(!el)return;
  const d=el.closest('details');if(d&&!d.open)d.open=true;
  el.focus();
}
// Focus the payload editor for a position ('s' = sniper/all positions).
function focusIntrPayloads(pos){
  const wrap=$('#intrPayloadsWrap');if(!wrap)return;
  const el=wrap.querySelector(`[data-pos="${pos}"]`)||wrap.querySelectorAll('.intr-pl')[pos==='s'?0:Number(pos)]?.querySelector('textarea,input')||wrap.querySelector('textarea,input');
  if(el)el.focus();
}
function setIntrStartState(stateName,label){
  const button=$('#intrStart');if(!button)return;
  button.classList.remove('is-pending','is-success','is-error');
  if(stateName!=='idle')button.classList.add('is-'+stateName);
  button.dataset.state=stateName;
  button.setAttribute('aria-busy',stateName==='pending'?'true':'false');
  button.disabled=stateName==='pending';
  button.textContent=label;
  const stopBtn=$('#intrStop');
  if(stopBtn)stopBtn.classList.toggle('u-hidden',stateName!=='pending');
}
function resetIntrStart(delay,epoch){setTimeout(()=>{if(epoch===intrStartEpoch&&!intrLastRunning)setIntrStartState('idle','Start ▸');},delay);}
let intrStartEpoch=0;
let intrLargeRunConfirmed=false;
export async function intrStart(){
  if(intrStartPending)return;
  const confirmed=intrLargeRunConfirmed;intrLargeRunConfirmed=false;
  const target=$('#intrTarget').value.trim();
  const targetErr=intrValidateTarget(target);
  if(targetErr){toast(targetErr,'error');$('#intrTarget').focus();return;}
  const threadsValue=Number($('#intrThreads').value),delayValue=Number($('#intrDelay').value);
  if(!Number.isInteger(threadsValue)||threadsValue<1||threadsValue>64){toast('threads must be between 1 and 64','error');focusIntrOption('#intrThreads');return;}
  if(!Number.isInteger(delayValue)||delayValue<0||delayValue>INTR_MAX_DELAY_MS){toast(`delay must be between 0 and ${INTR_MAX_DELAY_MS.toLocaleString()} ms`,'error');focusIntrOption('#intrDelay');return;}
  // Flag falls back to a literal substring match when it is not a valid regex
  // (documented server behaviour), so only Extract — which needs a capture
  // group and is silently skipped when invalid — is validated here.
  const extractErr=intrValidateRegex('Extract',$('#intrExtract').value);
  if(extractErr){toast(extractErr,'error');focusIntrOption('#intrExtract');return;}
  const threads=threadsValue,delayMs=delayValue;
  const body={target,template:$('#intrTemplate').value,attackType:intrState.type,threads,delayMs,
    grepMatch:$('#intrGrep').value.trim(),grepExtract:$('#intrExtract').value.trim(),
    processRules:lines($('#intrProc').value.replace(/,/g,'\n')).map(s=>s.trim()).filter(Boolean)};
  if(intrState.type==='repeat'){
    const repeatValue=Number($('#intrRepeat').value);
    if(intrRepeatError($('#intrRepeat').value)){toast(intrRepeatError($('#intrRepeat').value),'error');focusIntrOption('#intrRepeat');return;}
    body.repeat=repeatValue;
    body.barrier=!!($('#intrBarrier')&&$('#intrBarrier').checked);
    if(!confirmed&&intrExtras&&needsLargeRunConfirm(repeatValue)){intrExtras.confirmLarge(repeatValue,()=>{intrLargeRunConfirmed=true;intrStart();});return;}
  }else{
    const mk=intrMarkers();
    if(!mk.length){toast('mark at least one § injection point — or use Race / repeat for payload-free resends','error');$('#intrTemplate').focus();return;}
    // A Numbers source the panel marks invalid must stop Start: expandNumbers
    // clamps, so an unusable range would otherwise silently send a different
    // payload set than the one shown.
    const numSlots=(intrState.type==='pitchfork'||intrState.type==='cluster')?mk.map((_,i)=>i):['s'];
    for(const slot of numSlots){
      if(intrSourceFor(slot)!=='numbers') continue;
      const bad=intrNumbersError(intrNumsFor(slot));
      if(bad){toast(`§${slot==='s'?1:Number(slot)+1} numbers: ${bad}`,'error');focusIntrPayloads(slot);return;}
    }
    // A list too large for the tab snapshot was not restored after a reload: the
    // editor holds only its 40-line preview. Starting would silently send 40
    // payloads instead of the thousands the operator loaded, so refuse until the
    // file is loaded again or the field is edited/cleared.
    const tabNow=intrTabs.cur();
    const unrestored=(slot)=>{
      if(intrSourceFor(slot)!=='list')return false;
      if(slot==='s'){
        if(!tabNow?.sniperLarge||intrState.sniperLines)return false;
        return lines(intrState.sniper||'').length>0&&(intrState.sniper||'')===(tabNow.sniper||'');
      }
      const i=Number(slot);
      if(!tabNow?.posCounts?.[i]||intrState.posLines?.[i])return false;
      return lines(intrState.pos[i]||'').length>0&&(intrState.pos[i]||'')===(tabNow.pos?.[i]||'');
    };
    const lostSlot=(intrState.type==='pitchfork'||intrState.type==='cluster')
      ?(mk.map((_,i)=>i).find(i=>unrestored(i))??null)
      :(unrestored('s')?'s':null);
    if(lostSlot!==null){
      toast("this tab's large payload list was not restored after reload — Load it again (or Clear the field) before starting",'error');
      focusIntrPayloads(lostSlot);return;
    }
    if(intrState.type==='pitchfork'||intrState.type==='cluster'){
      body.payloads=mk.map((_,i)=>intrGetPayloadLines(i));
      const empty=body.payloads.findIndex(l=>!l.length);
      if(empty>=0){toast('add payloads for every § position','error');focusIntrPayloads(empty);return;}
    }else{
      body.payloads=[intrGetPayloadLines('s')];
      if(!body.payloads[0].length){toast('add at least one payload','error');focusIntrPayloads('s');return;}
    }
    const reqs=intrRequestCount(intrState.type,body.payloads.map(l=>l.length),mk.length);
    if(!confirmed&&intrExtras&&needsLargeRunConfirm(reqs)){intrExtras.confirmLarge(reqs,()=>{intrLargeRunConfirmed=true;intrStart();});return;}
  }
  intrTouch();                       // persist the launched config to the active tab
  intrRunCfg={...intrReadEditor(),tid:intrTabs.cur()?.tid??null}; // snapshot + tab owner for history
  intrLastResults=[];intrDisplayedResults=[];intrSelectedId=null;intrPageRunKey='';
  intrLastRunning=false;intrLastTotal=0;intrLastDone=0;intrLastRunId='';
  intrCapturePending=true;           // capture this run into history on completion
  intrStartPending=true;
  intrRunTabId=intrTabs.cur()?.tid??null;
  syncIntrTabLock(true);
  const epoch=++intrStartEpoch;
  const pollEpoch=invalidateIntrPoll();
  intrPollError='';
  showIntrLiveResults();
  setIntrStartState('pending','Starting…');
  try{
    const started=await api('/api/intruder/start',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
    intrStartPending=false;
    intrDisplayOwner='live';
    intrDisplayedHistory=null;
    renderIntrHistory();
    if(pollEpoch===intrPollEpoch)renderIntr(started);
    else scheduleIntr();
  }catch(e){
    intrStartPending=false;intrCapturePending=false;
    intrRunTabId=null;syncIntrTabLock(false);
    setIntrStartState('error','Start failed');
    resetIntrStart(1000,epoch);
    toast('attack: '+e.message,'error');
  }
}
$('#intrStart').onclick=intrStart;
export async function intrStop(){
  const stopBtn=$('#intrStop');
  if(stopBtn)stopBtn.disabled=true;
  try{
    const st=await api('/api/intruder/stop',{method:'POST'});
    renderIntr(st);
  }catch(e){
    toast('stop failed: '+e.message,'error');
  }finally{
    if(stopBtn)stopBtn.disabled=false;
  }
}
const stopBtn=$('#intrStop');
if(stopBtn)stopBtn.onclick=intrStop;
function intrPresetsKey(){return projectStorageKey('intruder.presets');}
function normalizeIntruderPreset(p){
  if(!p||typeof p!=='object'||Array.isArray(p))return null;
  const normalized=normalizeIntruderTab({...p,tid:1});
  return {name:persistedText(p.name).slice(0,128),target:normalized.target,template:normalized.template,type:normalized.type,
    sniper:normalized.sniper,pos:normalized.pos,sniperSource:normalized.sniperSource,sniperNums:normalized.sniperNums,
    posSources:normalized.posSources,posNums:normalized.posNums,threads:normalized.threads,delay:normalized.delay,
    repeat:normalized.repeat,grep:normalized.grep,extract:normalized.extract,proc:normalized.proc,
    // A list longer than the editor preview lives only in sniperLines/posLines;
    // dropping them saved 40 of 1000 payloads and restored a silently short attack.
    sniperLines:normalized.sniperLines,posLines:normalized.posLines,
    sniperFile:normalized.sniperFile,posFiles:normalized.posFiles};
}
function normalizeIntruderPresets(value){
  if(!Array.isArray(value))return null;
  return value.slice(0,20).map(normalizeIntruderPreset).filter(Boolean);
}
async function hydrateIntrPresets(){
  return hydrateUIState('intruder-presets','intruder.presets',value=>normalizeIntruderPresets(value)!==null);
}
function readIntrPresetBrowserState(){
  const key=intrPresetsKey();
  const migrationWarning=consumeStorageMigrationWarning(key);
  if(migrationWarning==='ambiguous legacy project state')reportWorkspaceStorageWarning('Intruder presets has saved browser state under an older key shared by multiple project names; it was kept unchanged for recovery.');
  else if(migrationWarning==='legacy project ownership unavailable')reportWorkspaceStorageWarning('Intruder presets legacy migration is deferred until project ownership is known; the older draft was kept unchanged.');
  else if(migrationWarning==='conflicting unscoped legacy state')reportWorkspaceStorageWarning('Intruder presets has an older unscoped browser draft that differs from current project state; both were kept.');
  else if(migrationWarning==='legacy project state could not be migrated')reportWorkspaceStorageWarning('Intruder presets legacy browser state could not be migrated; the original draft was kept for recovery.');
  else if(migrationWarning)reportWorkspaceStorageWarning('Intruder presets legacy saved state is too large to load safely; the original draft was kept.');
  let raw;
  try{raw=localStorage.getItem(key);}catch(e){reportWorkspaceStorageWarning('Intruder presets saved state could not be read; the original draft was kept for recovery.');return null;}
  if(raw===null)return null;
  if(persistedStateByteLength(raw)>MAX_PROJECT_UI_STATE_BYTES){
    reportWorkspaceStorageWarning('Intruder presets saved state is too large to load safely; the original draft was kept for recovery. Saving a preset will replace it.');
    return null;
  }
  try{
    const list=normalizeIntruderPresets(JSON.parse(raw));
    if(list!==null)return list;
  }catch(e){}
  reportWorkspaceStorageWarning('Intruder presets saved state is not recognized; the original draft was kept for recovery. Saving a preset will replace it.');
  return null;
}
function loadIntrPresets(fallback=null){
  const sel=$('#intrPreset');if(!sel)return;
  const browserList=readIntrPresetBrowserState();
  let list=normalizeIntruderPresets(fallback);
  if(list===null)list=browserList;
  list=normalizeIntruderPresets(list)||[];
  sel.innerHTML='<option value="">Saved presets…</option>'+list.map((p,i)=>`<option value="${i}">${esc(p.name||'preset '+i)}</option>`).join('');
  sel.onchange=()=>{
    const i=parseInt(sel.value,10);if(isNaN(i)||!list[i])return;
    const p=list[i];
    intrState.type=p.type||'sniper';intrState.sniper=p.sniper||'';intrState.pos=(p.pos||[]).slice();
    // Replace the payload lists wholesale: intrGetPayloadLines reads sniperLines
    // first, so a leftover array from the previous tab/preset would be what the
    // attack actually sends while the editor shows the preset's own list.
    intrState.sniperLines=Array.isArray(p.sniperLines)?p.sniperLines.slice():null;
    intrState.posLines=Array.isArray(p.posLines)?p.posLines.map(a=>Array.isArray(a)?a.slice():null):[];
    intrState.sniperFile=typeof p.sniperFile==='string'?p.sniperFile:null;
    intrState.posFiles=Array.isArray(p.posFiles)?p.posFiles.map(f=>typeof f==='string'?f:null):[];
    intrState.sniperSource=p.sniperSource||'list';intrState.sniperNums={...(p.sniperNums||INTR_NUM_DEFAULT())};
    intrState.posSources=Array.isArray(p.posSources)?p.posSources.slice():[];
    intrState.posNums=Array.isArray(p.posNums)?p.posNums.map(n=>({...(n||INTR_NUM_DEFAULT())})):[];
    $('#intrTarget').value=p.target||'';$('#intrTemplate').value=p.template||'';
    $('#intrThreads').value=p.threads||1;$('#intrDelay').value=p.delay||0;$('#intrRepeat').value=p.repeat||20;
    $('#intrGrep').value=p.grep||'';$('#intrExtract').value=p.extract||'';$('#intrProc').value=p.proc||'';
    updateIntrMode();intrTouch();toast('loaded preset');
  };
}
if($('#intrPresetSave'))$('#intrPresetSave').onclick=async()=>{
  const snapshot=intrReadEditor();
  const name=await uiPrompt({title:'Save attack preset',placeholder:'preset name'});if(!name)return;
  const list=readIntrPresetBrowserState()||[];
  // presetFromEditor keeps the full payload lists: the tab serializer's
  // localStorage cap would otherwise save a >500-line list as its 40-line
  // preview, and loading the preset back would send the wrong attack.
  list.unshift(presetFromEditor(snapshot,name));
  if(list.length>20)list.length=20;
  let storedLocally=true;
  const presetKey=intrPresetsKey();
  try{localStorage.setItem(presetKey,JSON.stringify(list));}catch(e){storedLocally=false;}
  const serverSyncQueued=persistUIState('intruder-presets',list);
  loadIntrPresets(list);
  const message=storedLocally
    ?(serverSyncQueued?'preset saved locally · server sync queued':'preset saved locally · server sync unavailable')
    :(serverSyncQueued?'preset kept in this session · server sync queued':'preset kept in this session · storage unavailable');
  toast(message,storedLocally&&serverSyncQueued?'success':'warn');
};
let intrFilter='all', intrLastResults=[], intrDisplayedResults=[], intrDisplayOwner='live', intrDisplayedTarget='', intrDisplayedHistory=null;
let intrPollEpoch=0;
let intrPollInFlight=false,intrPollQueued=false;
export let intrTimer=null;
const INTR_POLL_MS=400;
// A state poll carries only the bounded live head of a run (the engine's
// liveHeadCap), so the pane pages the remainder from /api/intruder/results. That
// keeps a 500k-request run's poll a fixed size while every attempt stays
// reachable, instead of the results list freezing at the head.
const INTR_RESULT_PAGE=2000;
// History keeps a bounded slice of each finished run: 30 entries x a 500k-row
// run would pin gigabytes in the tab. The run id still resolves the full record.
const INTR_HISTORY_RESULTS_MAX=5000;
let intrPageRunKey='',intrPageInFlight=false,intrLastCapped=false;
// intrPageOwnsPane: is the results pane still showing the run a page addresses?
// The live view of the run's own attack tab is; a History view (or another attack
// tab) is not, so a page that lands there is dropped instead of being spliced in.
function intrPageOwnsPane(){
  const activeId=intrTabs.cur()?.tid??null;
  return pollRebasesRunRows(intrDisplayOwner,intrRunCfg?.tid==null||intrRunCfg.tid===activeId);
}
// intrPageResults streams the missing tail of the current run into the view.
// Safe to call on every poll: it no-ops when a page is in flight or the view is
// already complete, and stops on the first empty/erroring page.
async function intrPageResults(target){
  if(intrPageInFlight||intrDisplayOwner!=='live'||!intrLastRunId)return;
  if(intrDisplayedResults.length>=(target||0))return;
  intrPageInFlight=true;
  // Offsets address one run's log. Name the run so the server can refuse a page
  // when another client started a new run meanwhile, instead of concatenating
  // rows from two runs into one view.
  const wantRun=intrLastRunId;
  let ok=true,abandon=false;
  try{
    const page=await api('/api/intruder/results?offset='+intrDisplayedResults.length+'&limit='+INTR_RESULT_PAGE+'&runId='+encodeURIComponent(wantRun));
    if(wantRun!==intrLastRunId){abandon=true;ok=false;}
    else if(page?.stale){ok=false;}
    // Opening History (or switching attack tab) while the page was in flight
    // moves the pane off this run: appending would splice the run's rows into
    // another run's view — and then record that mixture as the run snapshot.
    else if(!intrPageOwnsPane()){abandon=true;ok=false;}
    else{
      const rows=Array.isArray(page?.results)?page.results:[];
      if(!rows.length)ok=false;
      else{
        intrDisplayedResults=intrDisplayedResults.concat(rows);
        intrLastResults=intrDisplayedResults.slice();
        renderIntr({running:intrLastRunning,total:intrLastTotal,done:intrLastDone,results:intrDisplayedResults},{authoritative:false});
      }
    }
  }catch(e){
    ok=false;
  }finally{
    intrPageInFlight=false;
  }
  // A page for a run this view has already left is dropped, not recorded: the
  // rows belong to the old run but the state now names the new one.
  if(abandon)return;
  // An empty or stale page still finishes the paging pass, so History captures
  // whatever arrived instead of waiting forever for a page that will not come.
  if(ok&&intrDisplayedResults.length<(target||0))intrPageResults(target);
  else intrCaptureHistory(!ok);
}
// intrCaptureHistory records the finished run once every result is in hand, so
// a run whose head arrived first is not captured with only the head.
function intrCaptureHistory(force){
  if(!intrCapturePending||intrLastRunning||intrLastTotal<=0)return;
  // History records the run's own attempts. While the History pane owns the view
  // the displayed array is another run's rows (and its flagged count), so capture
  // waits for the run's own view instead — returning to Live, or to the run's tab,
  // retries it (see showIntrLiveResults and intrLoadTab).
  const rows=intrCaptureRows(intrDisplayOwner,intrDisplayedResults,intrLastResults);
  if(!rows)return;
  // Wait for the paged tail; force records what arrived when a page fails, so a
  // broken results endpoint cannot leave the run missing from History entirely.
  if(!force&&intrDisplayedResults.length<intrLastDone)return;
  intrCapturePending=false;
  intrHistory.unshift({id:++intrHistorySeq,tid:intrRunCfg?.tid??intrRunTabId,ts:Date.now(),target:(intrRunCfg&&intrRunCfg.target)||'',type:(intrRunCfg&&intrRunCfg.type)||intrState.type,runId:intrLastRunId,total:intrLastTotal,flagged:rows.filter(r=>r.flagged).length,results:rows.slice(0,INTR_HISTORY_RESULTS_MAX),capped:intrLastCapped,cfg:intrRunCfg});
  if(intrHistory.length>30)intrHistory.length=30;
  renderIntrHistory();
}
// One poll timer: a burst of intruder.update events must not keep re-arming it,
// or the 400 ms delay never elapses while results arrive faster than that.
let intrTimerArmed=false;
function showIntrLiveResults(){
  const activeId=intrTabs.cur()?.tid??null;
  const belongsHere=intrRunCfg?.tid==null||intrRunCfg.tid===activeId;
  intrDisplayOwner='live';
  intrDisplayedHistory=null;
  intrDisplayedResults=belongsHere?intrLastResults.slice():[];
  intrDisplayedTarget=belongsHere&&intrRunCfg?intrRunCfg.target:($('#intrTarget').value||'');
  renderIntrHistory();
  renderIntr({running:belongsHere&&intrLastRunning,total:belongsHere?intrLastTotal:0,done:belongsHere?intrLastDone:0,results:intrDisplayedResults},{authoritative:false});
  // A run that finished while History owned the pane was not captured (capture
  // never records another view's rows). Now that the run's own rows are back on
  // screen, record it instead of leaving it missing from this tab's History.
  if(belongsHere&&!intrLastRunning&&intrLastTotal>0&&intrCapturePending)intrCaptureHistory();
}
function intrLoadTab(t){
  // The diff panel compares one attempt with the run's baseline; both belong to
  // the attack tab that was open. Close it so the next tab does not inherit it.
  intrExtras?.closeDiff?.();
  intrApply(t);
  if(intrDisplayedHistory?.tid!==t.tid){intrDisplayOwner='live';intrDisplayedHistory=null;}
  const belongsHere=intrRunCfg?.tid==null||intrRunCfg.tid===t.tid;
  intrDisplayedResults=belongsHere?intrLastResults.slice():[];
  intrDisplayedTarget=belongsHere&&intrRunCfg?intrRunCfg.target:(t.target||'');
  renderIntrHistory();
  renderIntr({running:belongsHere&&intrLastRunning,total:belongsHere?intrLastTotal:0,done:belongsHere?intrLastDone:0,results:intrDisplayedResults},{authoritative:false});
  // Same for a tab switch: coming back to the run's own attack tab restores (and
  // finally records) an uncaptured finished run.
  if(belongsHere&&!intrLastRunning&&intrLastTotal>0&&intrCapturePending)intrCaptureHistory();
}
function invalidateIntrPoll(){
  clearTimeout(intrTimer);intrTimerArmed=false;
  intrPollQueued=false;
  return ++intrPollEpoch;
}
function intrIsInteresting(r){return !!(r&& (r.flagged||r.matched||r.anomaly));}
let intrSort={col:'id',dir:'asc'};
function updateIntrSortHeaders(){
  const head=$('.intr-head');if(!head)return;
  head.querySelectorAll('[data-sort]').forEach(el=>{
    const col=el.dataset.sort;
    const base=col==='id'?'#':col==='payload'?'Payload':col==='status'?'St':col==='length'?'Len':'Time';
    if(intrSort.col===col){
      const sortIcon=intrSort.dir==='asc'?icon('arrow-up'):icon('arrow-down');el.innerHTML=base+' '+sortIcon;
      el.classList.add('sorted');
    }else{
      el.textContent=base;
      el.classList.remove('sorted');
    }
  });
}
function wireIntrSortHeaders(){
  const head=$('.intr-head');if(!head)return;
  head.querySelectorAll('[data-sort]').forEach(el=>{
    el.onclick=()=>{
      const col=el.dataset.sort;
      if(intrSort.col===col){
        intrSort.dir=intrSort.dir==='asc'?'desc':'asc';
      }else{
        intrSort.col=col;
        intrSort.dir=(col==='length'||col==='timeMs')?'desc':'asc';
      }
      updateIntrSortHeaders();
      renderIntr({running:intrLastRunning,total:intrLastTotal,done:intrLastDone,results:intrDisplayedResults},{authoritative:false});
    };
  });
  updateIntrSortHeaders();
}
function intrApplySort(rows){
  return intrSortRows(rows,intrSort);
}
function intrApplyFilter(res){
  let out=res;
  if(intrFilter==='interesting') out=out.filter(intrIsInteresting);
  else if(intrFilter==='error') out=out.filter(r=>r.error);
  return intrApplySort(out);
}
// A running attack that has made no progress since the last poll needs neither
// a re-render nor a results copy; just keep polling.
function intrPollUnchanged(st){
  if(!st||!st.running||st.error||intrPollError||!intrLastRunning)return false;
  // Progress counters are the authoritative "nothing new" signal; the head
  // length is fixed at the engine cap, so it cannot stand in for the row count
  // now that pages are appended past it.
  return (st.done||0)===intrLastDone&&(st.total||0)===intrLastTotal;
}
export function scheduleIntr(){
  if(intrPollInFlight){intrPollQueued=true;return;}
  if(intrTimerArmed)return;
  const epoch=++intrPollEpoch;
  intrTimerArmed=true;
  intrTimer=setTimeout(async()=>{
    intrTimerArmed=false;
    intrPollInFlight=true;
    try{
      const st=await api('/api/intruder/state');
      if(epoch!==intrPollEpoch)return;
      if(intrPollUnchanged(st))scheduleIntr();
      else renderIntr(st);
    }catch(e){
      if(epoch!==intrPollEpoch)return;
      // Keep the last result set visible while the state endpoint is unavailable.
      // A retry affordance makes a long-running attack recoverable instead of
      // silently freezing at its last progress value.
      intrPollError=e&&e.message?e.message:'connection unavailable';
      renderIntr({running:intrLastRunning,total:intrLastTotal,done:intrLastDone,results:intrDisplayedResults,pollFailed:true},{authoritative:false});
    }finally{
      intrPollInFlight=false;
      if(intrPollQueued){intrPollQueued=false;scheduleIntr();}
    }
  },INTR_POLL_MS);
}
export function renderIntr(st,{authoritative=true}={}){
  const running=!!st.running,total=st.total||0,done=st.done||0,res=Array.isArray(st.results)?st.results:[];
  const activeTabId=intrTabs.cur()?.tid??null;
  const liveBelongsHere=intrRunCfg?.tid==null||intrRunCfg.tid===activeTabId;
  if(authoritative){
    if(running&&intrRunTabId==null)intrRunTabId=intrTabs.cur()?.tid??null;
    if(!st.pollFailed){
      intrPollError='';intrLastRunning=running;intrLastTotal=total;intrLastDone=done;intrLastCapped=!!st.capped;
      if(st.runId)intrLastRunId=String(st.runId);
      if(intrDisplayOwner==='live'&&liveBelongsHere){
        // The state head is always a prefix of the run and is rewritten in place
        // when the run finishes (derived flags land then), so merge it over the
        // shown rows instead of only accepting a longer head; the paged tail is
        // preserved. See mergeLiveHead().
        const runKey=intrLastRunId||'';
        const newRun=runKey!==intrPageRunKey;
        if(newRun)intrPageRunKey=runKey;
        intrDisplayedResults=mergeLiveHead(intrDisplayedResults,res,newRun);
        intrDisplayedTarget=(intrRunCfg&&intrRunCfg.target)||$('#intrTarget').value||'';
      }
      // intrLastResults is the active run's own row snapshot, never the pane's.
      // While History owns the view (or the run belongs to another attack tab)
      // the displayed array is another run's rows, so adopting it would make
      // "Live / current run" show foreign attempts and the pager continue from a
      // foreign offset. See pollRebasesRunRows().
      if(pollRebasesRunRows(intrDisplayOwner,liveBelongsHere))intrLastResults=intrDisplayedResults.slice();
    }
    if(!running&&!intrStartPending)intrRunTabId=null;
    if(!intrStartPending)setIntrStartState(running?'pending':'idle',running?'Running…':'Start ▸');
    if(!running&&total>0&&intrCapturePending)intrCaptureHistory();
    if(running&&!st.pollFailed)scheduleIntr();
    // Stream the results past the state's bounded head as the run progresses.
    if(liveBelongsHere&&!st.pollFailed&&done>intrDisplayedResults.length)intrPageResults(done);
  }
  const displayRes=authoritative
    ?(intrDisplayOwner==='live'?(liveBelongsHere?intrDisplayedResults:[]):intrDisplayedResults)
    :(Array.isArray(st.results)?st.results:intrDisplayedResults);
  const displayState=intrDisplayOwner==='history'&&intrDisplayedHistory
    ?{running:false,total:intrDisplayedHistory.total||0,done:intrDisplayedHistory.total||0,capped:!!intrDisplayedHistory.capped}
    :(liveBelongsHere?{running,total,done,capped:!!st.capped}:{running:false,total:0,done:0,capped:false});
  syncIntrTabLock(intrLastRunning||intrStartPending);
  $('#intrProgress').textContent=intrProgressLabel(displayState);
  const pollStatus=$('#intrPollStatus');
  if(pollStatus){
    if(intrPollError){
      pollStatus.innerHTML='<span class="state-error-msg">Attack status unavailable: '+esc(intrPollError)+'</span> <button type="button" class="btn xs" data-intr-poll-retry>Retry</button>';
      const retry=pollStatus.querySelector('[data-intr-poll-retry]');
      if(retry)retry.onclick=()=>{intrPollError='';pollStatus.textContent='Retrying…';scheduleIntr();};
    }else pollStatus.textContent='';
  }
  // progress bar
  const bar=$('#intrProgBar'),fill=$('#intrProgFill');
  if(bar&&fill){bar.style.display=(displayState.running||displayState.total)?'block':'none';fill.style.width=displayState.total?Math.round(displayState.done/displayState.total*100)+'%':'0';}
  // results summary (flagged count)
  // Filter and sort once per render; the stats line and the rows share the view.
  const view=intrApplyFilter(displayRes);
  intrBaseline=baselineOf(displayRes);
  if(intrRender)intrRender.update({runId:intrDisplayOwner==='history'&&intrDisplayedHistory?(intrDisplayedHistory.runId||''):(liveBelongsHere?intrLastRunId:''),running:displayState.running,total:displayState.total,results:displayRes});
  if(intrExtras)intrExtras.onRender({running:displayState.running,total:displayState.total,done:displayState.done,results:displayRes});
  const stats=$('#intrStats');
  if(stats){
    let fl=0,int=0;
    for(const r of displayRes){if(r.flagged)fl++;if(intrIsInteresting(r))int++;}
    const pending=intrDisplayOwner==='live'?Math.max(0,(displayState.done||0)-displayRes.length):0;
    const kept=intrDisplayOwner==='history'&&displayState.total>displayRes.length?` · first ${displayRes.length.toLocaleString()} of ${displayState.total.toLocaleString()} kept`:'';
    stats.textContent=displayRes.length?`${displayRes.length} sent${fl?' · '+fl+' flagged':''}${int&&intrFilter!=='interesting'?' · '+int+' interesting':''}${pending?' · '+pending.toLocaleString()+' loading':''}${kept}${intrFilter!=='all'?' · showing '+view.length:''}`:'';
  }
  const box=$('#intrResults');
  if(st.error){intrSuspendListView();box.innerHTML='<div class="state-error"><div class="state-error-icon"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-alert"/></svg></div><div class="state-error-msg">'+esc(st.error)+'</div></div>';return;}
  if(!displayRes.length){
    intrSuspendListView();
    box.innerHTML=displayState.running?'<div class="hint" style="padding:12px">sending…</div>':INTR_RESULTS_EMPTY;
    return;
  }
  if(!view.length){
    intrSuspendListView();
    box.innerHTML='<div class="state-empty"><div class="state-empty-icon"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-search"/></svg></div><div class="state-empty-title">No matches</div><p class="state-empty-hint">No results match this filter.</p></div>';
    return;
  }
  intrViewItems=view;ensureIntrListView(box).render();
}
{const seg=$('#intrResFilter');
if(seg)seg.querySelectorAll('button').forEach(b=>b.onclick=()=>{
  intrFilter=b.dataset.f||'all';
  seg.querySelectorAll('button').forEach(x=>{const on=x===b;x.classList.toggle('on',on);x.setAttribute('aria-pressed',on?'true':'false');});
  syncButtonGroupTabStops(seg);
  renderIntr({running:intrLastRunning,total:intrLastTotal,done:intrLastDone,results:intrDisplayedResults},{authoritative:false});
});}
wireButtonGroupKeys($('#intrResFilter'));
let intrToFindingPending=false;
const INTR_FINDING_FLOW_CAP=20, INTR_FINDING_FALLBACK=10;
// intrFindingSelection picks the attempts to attach and explains how, so the
// picker never silently substitutes a fallback or truncates.
function intrFindingSelection(pool){
  const withFlow=pool.filter(r=>(r.flowId||r.flowID)>0);
  const interesting=withFlow.filter(intrIsInteresting);
  const fallback=!interesting.length;
  const chosen=fallback?withFlow.slice(0,INTR_FINDING_FALLBACK):interesting;
  const ids=chosen.map(r=>Number(r.flowId||r.flowID)).filter(Boolean);
  const notes=[];
  if(fallback&&ids.length)notes.push(`Nothing was flagged or interesting, so the first ${ids.length} captured attempt${ids.length===1?'':'s'} are used.`);
  if(ids.length>INTR_FINDING_FLOW_CAP)notes.push(`${ids.length} attempts qualify; only the first ${INTR_FINDING_FLOW_CAP} are attached.`);
  return {flowIds:ids.slice(0,INTR_FINDING_FLOW_CAP),note:notes.join(' ')};
}
async function intrToFinding(){
  if(intrToFindingPending)return;
  const pool=intrApplyFilter(intrDisplayedResults);
  const {flowIds,note}=intrFindingSelection(pool);
  if(!flowIds.length){toast('no attempts with captured flows to attach','warn');return;}
  const displayTarget=intrDisplayedTarget||$('#intrTarget').value||'';
  const button=$('#intrToFinding');
  intrToFindingPending=true;
  if(button){button.disabled=true;button.setAttribute('aria-busy','true');}
  try{
    const m=await import('./findings.js');
    m.pickFindingForFlows(flowIds,{
      target:displayTarget,note,
      titleHint:displayTarget.replace(/^https?:\/\//,'')||'Intruder finding',
      extra:{
        why:'Intruder attack produced interesting responses (flagged / matched / anomalous).',
        impact:'Confirm whether the differing responses indicate unauthorized access or injection.',
        verificationInstructions:'Open each attached PoC flow, compare status/length/body to the baseline, and confirm impact on the target.',
      },
    });
  }catch(e){toastError('Could not open the finding picker',e);}
  finally{
    intrToFindingPending=false;
    if(button){button.disabled=false;button.setAttribute('aria-busy','false');button.textContent='→ Finding';}
  }
}
if($('#intrToFinding'))$('#intrToFinding').onclick=intrToFinding;
// Virtualized Intruder results: rendering thousands of result rows on every poll
// (every poll while running) rebuilds the whole DOM and janks the tab. Render only
// the visible window, repaint on scroll — same pattern as the Map table / Proxy rows.
const INTR_ROW_H=25, INTR_VIRT_MIN=200;
function intrRowHTML(r){
  const fid=r.flowId||r.flowID||0;
  const title=intrRowTitle(r);
  return `<div class="intr-row ${r.flagged?'flag':''}${r.matched?' match':''}${intrSelectedId!=null&&r.id===intrSelectedId?' sel':''}" aria-selected="${intrSelectedId!=null&&r.id===intrSelectedId?'true':'false'}" data-attempt="${r.id}" data-flow="${fid||''}"${fid?` data-evidence-flow="${fid}"`:''} data-err="${escAttr(r.error||'')}" title="${escAttr(title)}" tabindex="0" role="button">
    <div class="intr-id">${r.id}</div>
    <div class="pl"><span class="pl-text">${esc(r.payload)}</span>${chipsHTML(r,intrBaseline,esc)}${r.extracted?' <span class="ext" title="extracted">→ '+esc(r.extracted)+'</span>':''}</div>
    <div class="intr-st" style="color:${statusColor(r.status)};font-weight:700;text-align:center">${r.error?'ERR':(r.status||'—')}</div>
    <div class="intr-len" style="color:${r.anomaly?'var(--amber)':'var(--fg2)'};text-align:right;font-weight:${r.anomaly?'700':'400'}">${r.length}</div>
    <div class="intr-ms" style="color:var(--fg3);text-align:right">${r.timeMs}ms</div></div>`;
}
let intrSelectedId=null;
function markIntrSelected(el){
  intrSelectedId=Number(el.dataset.attempt);
  el.parentElement?.querySelectorAll('.intr-row.sel').forEach(x=>{x.classList.remove('sel');x.setAttribute('aria-selected','false');});
  el.classList.add('sel');el.setAttribute('aria-selected','true');
}
function openIntrResult(el){
  markIntrSelected(el);
  const fid=Number(el.dataset.flow||0);
  const err=el.dataset.err||'';
  if(fid>0){
    if(!openFlow(fid,{source:'intruder'}))toast('flow inspector unavailable','warn');
    return;
  }
  toast(err||'no captured flow for this attempt (send failed or evidence purged)','warn');
}
// Intruder results are rendered through the shared createListView helper
// (core.js): above INTR_VIRT_MIN rows it windows the DOM (the same spacer +
// translateY shape this module used to hand-roll, keeping its .intr-virt-*
// classes so UI_SELECT_SKIP and the CSS still match); below it renders the whole
// list. Either way one delegated click/keydown listener on #intrResults replaces
// the per-row rebind loop, so a running attack's poll no longer re-wires every row.
let intrListView=null,intrViewItems=[];
function ensureIntrListView(box){
  if(intrListView&&intrListView.container===box)return intrListView;
  intrListView=createListView({
    container:box,rowHeight:INTR_ROW_H,threshold:INTR_VIRT_MIN,buffer:8,
    rowSelector:'.intr-row',renderRow:intrRowHTML,getItems:()=>intrViewItems,
    containerClass:'intr-virt',bodyClass:'intr-virt-body',spacerClass:'intr-virt-spacer',
    on:{
      click:(row)=>openIntrResult(row),
      keydown:(row,e)=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();openIntrResult(row);}},
    },
  });
  return intrListView;
}
function intrSuspendListView(){if(intrListView)intrListView.suspend();}
// Apply structured AI Intruder suggestion (#16). Does not Start the attack.
export function applyIntruderPayloadSuggestion(data, opts){
  if(!data||!Array.isArray(data.positions)||!data.positions.length){toast('no payload positions in AI reply','warn');return;}
  document.querySelector('.tab[data-tab="intruder"]')?.click();
  const at=(data.attackType||'sniper').toLowerCase();
  if(['sniper','battering','pitchfork','cluster'].includes(at)) intrState.type=at;
  else intrState.type='sniper';
  if(data.template){ $('#intrTemplate').value=String(data.template).replace(/\r\n/g,'\n'); }
  const pos=data.positions;
  if(intrState.type==='pitchfork'||intrState.type==='cluster'){
    intrState.posSources=pos.map(()=>'list');
    pos.forEach((p,i)=>{
      const list=Array.isArray(p.payloads)?p.payloads.map(String):[];
      intrSetPayloadLines(i, list, null);
    });
  }else{
    intrState.sniperSource='list';
    const merged=[];
    pos.forEach(p=>{(p.payloads||[]).forEach(v=>merged.push(String(v)));});
    // Prefer first position's list for sniper (dedupe while preserving order).
    const first=pos[0].payloads||[];
    const seen=new Set(); const list=[];
    (first.length?first:merged).forEach(v=>{const s=String(v);if(!seen.has(s)){seen.add(s);list.push(s);}});
    intrSetPayloadLines('s', list, null);
    if(!data.template&&pos[0].point&&pos[0].marker!=null){
      // Best-effort: wrap the first occurrence of the marker value in §…§.
      const ta=$('#intrTemplate'); const raw=ta.value||'';
      const m=String(pos[0].marker);
      if(m&&raw.includes(m)&&!raw.includes('§')){
        ta.value=raw.replace(m,'§'+m+'§');
      }
    }
  }
  if(Array.isArray(pos[0]?.processRules)&&pos[0].processRules.length){
    $('#intrProc').value=pos[0].processRules.join(', ');
  }
  updateIntrMode();intrTouch();
  const n=pos.reduce((a,p)=>a+(p.payloads||[]).length,0);
  toast((opts&&opts.toast)||(`loaded ${n} AI payload${n===1?'':'s'} into Intruder — review & Start`));
}
// A tab is pristine when it still holds the untouched blank attack, so loading a
// flow may reuse it; anything the operator configured is never overwritten.
function intrTabPristine(t){
  if(!t)return false;
  const blank=intrBlank(0);
  const empty=v=>!v||(Array.isArray(v)&&v.every(x=>!x));
  return (t.template===blank.template||!t.template)&&!t.target&&t.type==='sniper'
    &&(t.threads||1)===1&&!(t.delay||0)&&(t.repeat||20)===20&&!t.barrier
    &&!t.grep&&!t.extract&&!t.proc&&empty(t.sniperLines)&&empty(t.posLines)&&!t.sniperFile&&empty(t.posFiles)
    &&(t.sniperSource||'list')==='list'&&(t.posSources||[]).every(v=>v==='list')
    &&(t.sniper||INTR_SNIPER)===INTR_SNIPER&&JSON.stringify(t.pos||INTR_POS)===JSON.stringify(INTR_POS);
}
// Choose the attack tab a loaded flow should land in: the current one when it is
// pristine, otherwise a fresh one (mirrors sendToRepeater). Returns null when the
// tab limit refuses a new tab.
function intrTabForLoad(forceNew=false){
  intrSaveCur();
  const cur=intrTabs.cur();
  if(!forceNew&&intrTabPristine(cur))return cur;
  const tab=intrTabs.create();
  if(!tab)return null;
  intrTabs.active=tab.tid;
  renderIntrTabs();intrLoadTab(tab);
  return tab;
}
let intrLoadActionEpoch=0;
export async function sendToIntruder(f){
  const epoch=++intrLoadActionEpoch;
  if(!await waitForWorkstationReady())return false;
  if(epoch!==intrLoadActionEpoch)return false;
  // Snapshot editor ownership before any await: when the operator edits or
  // switches tabs during the fetch, the request lands in a new tab instead.
  const target=intrTabs.cur();
  if(!target)return false;
  const targetEditEpoch=target._editEpoch||0;
  try{
    const [d,raw]=await Promise.all([api('/api/flows/'+f.id),api('/api/flows/'+f.id+'/raw?side=req')]);
    if(epoch!==intrLoadActionEpoch)return false;
    const editorMoved=intrTabs.cur()!==target||(target._editEpoch||0)!==targetEditEpoch;
    if((intrStartPending||intrLastRunning)&&!intrTabPristine(intrTabs.cur())){toast('An attack is running — stop it before loading another request into Intruder','warn');return false;}
    document.querySelector('.tab[data-tab="intruder"]').click();
    const loadTab=intrTabForLoad(editorMoved);
    if(!loadTab){toast('Intruder tab limit reached — close a tab first','warn');return false;}
    intrLastFlowId=f.id;
    const def=(d.scheme==='https'&&d.port===443)||(d.scheme==='http'&&d.port===80);
    $('#intrTarget').value=`${d.scheme}://${d.host}${def?'':':'+d.port}`;
    $('#intrTemplate').value=raw.replace(/\r\n/g,'\n');
    updateIntrMode(); // refresh marker-derived payload inputs for the new template
    intrTouch();      // save the loaded request into the attack tab
    toast('loaded #'+f.id+' into Intruder · add § markers');
    return true;
  }catch(e){toastError('Send to Intruder failed',e);return false;}
}
