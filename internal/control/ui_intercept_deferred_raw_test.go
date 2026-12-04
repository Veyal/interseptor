package control

import (
	"strings"
	"testing"
)

// A summary snapshot carries no raw bytes, so a cold selection reads them lazily.
// While that read is in flight (or after it failed) the editor and the per-item
// actions must stay off: the drop-mark/Forward All/action-restore paths all call
// the same enable helper, and an "enable" from one of them used to expose an
// empty editor whose late showEditor would overwrite typed input.
func TestUIHeldRawReadinessOwnsSharedControls(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/intercept.js"))
	block := sliceBetween(t, src, "function heldRawReady(){", "function heldRowMarkup(h){")
	script := `
let heldLoadingKey = null;
let heldLoadFailedKey = null;
let heldActionInFlight = null;
let forwardAllBusy = false;
const dropMarks = new Set();
const heldKey = (s, id) => s + ':' + id;
const heldItems = () => [{ id: 1, side: 'req' }];
const selectionDropping = () => false;
const controls = {};
const $ = (sel) => {
  if (!controls[sel]) controls[sel] = { disabled: false, value: '', placeholder: '', style: {}, remove() {} };
  return controls[sel];
};
const document = { querySelector: () => null };
const resetHeldView = () => {};
const setHeldChrome = () => {};
const setHeldDecodeState = () => {};
` + block + `
const editor = () => controls['#heldRaw'];
const forward = () => controls['#forwardBtn'];
const drop = () => controls['#dropBtn'];
const forwardAll = () => controls['#forwardAllBtn'];
const state = (what) => JSON.stringify({
  holding: heldLoadingKey, failed: heldLoadFailedKey,
  editor: editor().disabled, forward: forward().disabled, drop: drop().disabled, forwardAll: forwardAll().disabled,
}) + ' (' + what + ')';

showHeldLoading({ id: 1, side: 'req' });
if (!editor().disabled || !forward().disabled || !drop().disabled) {
  throw new Error('loading must disable the editor and the per-item actions: ' + state('loading'));
}
if (forwardAll().disabled) throw new Error('Forward All must stay independent of the lazy read: ' + state('loading'));

// syncDropMarks and Forward All both ask the shared helper for "enabled" while
// the raw read is still pending.
setHeldControlsDisabled(false);
if (!editor().disabled || !forward().disabled || !drop().disabled) {
  throw new Error('a competing enable re-enabled the empty editor while raw was loading: ' + state('loading'));
}

// A failed read leaves the editor empty too: it must not reopen without a retry.
showHeldLoadError({ id: 1, side: 'req' }, new Error('boom'));
setHeldControlsDisabled(false);
if (!editor().disabled || !forward().disabled) {
  throw new Error('a failed raw read must keep the editor and actions off: ' + state('error'));
}

// showEditor clears the failure and enables once the bytes are in the editor.
heldLoadFailedKey = null;
setHeldControlsDisabled(false);
if (editor().disabled || forward().disabled) {
  throw new Error('a loaded raw must re-enable the editor and actions: ' + state('loaded'));
}
`
	nodeModule(t, script)

	// The loads that hand bytes to the editor are the only places allowed to
	// clear the blocking state, so a failed item cannot be re-enabled elsewhere.
	showEditorSrc := sliceBetween(t, src, "function showEditor(h){", "function selectHeld(")
	requireUIContains(t, showEditorSrc,
		"heldLoadFailedKey=null;",
		"setHeldControlsDisabled(false);",
	)
	selectSrc := sliceBetween(t, src, "export async function selectHeld(", "export function applyInterceptDelta(")
	requireUIContains(t, selectSrc,
		"showHeldLoading({...h,side});",
		"showHeldLoadError({...h,side},e);",
		"heldLoadingKey=null;",
	)
	if strings.Index(selectSrc, "heldLoadingKey=null;") > strings.Index(selectSrc, "showEditor({...h,side,raw});") {
		t.Error("the lazy read must settle before showEditor enables the editor")
	}
}

// A raw read can finish after the operator moved on, including A -> B -> A where
// the selection is the same item again — a key-only completion check passes and
// the late bytes then overwrite newer bytes or a typed edit. Every read carries
// the selection token it started under, so only the live read may write; a
// repeat click on the loading item joins the read in flight instead of starting
// a duplicate.
func TestUIHeldRawLoadTokenOwnsLateCompletions(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/intercept.js"))
	block := sliceBetween(t, src, "export async function selectHeld(", "export function applyInterceptDelta(")
	script := `
const heldKey=(s,id)=>s+':'+id;
const state={heldSel:null};
const heldRawCache=new Map();
const heldOriginalCache=new Map();
const heldBinaryInfo=new Map();
const queue=[{id:1,side:'req',len:10},{id:2,side:'req',len:20}];
const released=new Set();
const heldItem=(id,side)=>released.has(id)||side!=='req'?undefined:queue.find(x=>x.id===id);
const heldOriginal=(h)=>h.original||h.raw||'';
let heldLoadingKey=null;
let heldLoadFailedKey=null;
let heldLoadEpoch=0;
let heldDecodeEpoch=0;
let heldActionInFlight=null;
const heldView='raw';
const restoreHeldActionControls=()=>{};
const $$=()=>[];
const setListboxSelection=()=>{};
const $=()=>({});
const document={activeElement:null};
const calls={loading:[],error:[],editor:[]};
const showHeldLoading=(h)=>{heldLoadingKey=heldKey(h.side,h.id);heldLoadFailedKey=null;calls.loading.push(heldKey(h.side,h.id));};
const showHeldLoadError=(h,e)=>{heldLoadingKey=null;heldLoadFailedKey=heldKey(h.side,h.id);calls.error.push(heldKey(h.side,h.id)+': '+e.message);};
const showEditor=(h)=>{heldLoadingKey=null;heldLoadFailedKey=null;calls.editor.push({key:heldKey(h.side,h.id),raw:h&&h.raw});};
const requests=[];
const api=(path)=>new Promise((resolve,reject)=>{requests.push({path,resolve,reject});});
const flush=async()=>{await new Promise((r)=>setTimeout(r,0));};
const expect=(ok,msg)=>{if(!ok)throw new Error(msg);};
const reset=()=>{heldRawCache.clear();heldOriginalCache.clear();released.clear();queue.forEach((h)=>{delete h.raw;});state.heldSel=null;heldLoadingKey=null;heldLoadFailedKey=null;heldLoadEpoch=0;heldDecodeEpoch=0;requests.length=0;calls.loading.length=0;calls.error.length=0;calls.editor.length=0;};
const lastEditor=()=>calls.editor[calls.editor.length-1];
` + strings.ReplaceAll(block, "export ", "") + `
// 1. A repeat click on the loading item joins its in-flight read.
reset();
const first=selectHeld(1,'req');
await flush();
expect(requests.length===1,'first click should start one raw GET, got '+requests.length);
const repeat=selectHeld(1,'req');
await flush();
expect(requests.length===1,'a repeat click on the loading item started a duplicate raw GET ('+requests.length+')');
requests[0].resolve({raw:'GET /1 HTTP/1.1\r\n\r\n'});
await first;await repeat;await flush();
expect(calls.editor.length===1&&lastEditor().key==='req:1'&&lastEditor().raw==='GET /1 HTTP/1.1\r\n\r\n','the joined read must fill the editor: '+JSON.stringify(calls.editor));

// 2. A -> B -> A: the abandoned read for A must not overwrite the newer one.
reset();
const a1=selectHeld(1,'req');
await flush();
const b=selectHeld(2,'req');
await flush();
const a2=selectHeld(1,'req');
await flush();
expect(requests.length===3,'expected the A1, B and A2 reads, got '+requests.length);
requests[2].resolve({raw:'GET /1 NEW HTTP/1.1\r\n\r\n'});
await a2;await flush();
expect(lastEditor().raw==='GET /1 NEW HTTP/1.1\r\n\r\n','the newest read must own the editor');
// The operator edits the loaded message (the input handler caches that edit).
heldRawCache.set('req:1','GET /1 EDITED HTTP/1.1\r\n\r\n');
const editorCalls=calls.editor.length;
requests[0].resolve({raw:'GET /1 STALE HTTP/1.1\r\n\r\n'});
await a1;await flush();
expect(calls.editor.length===editorCalls,'a late read repainted the editor over a typed edit: '+JSON.stringify(calls.editor));
expect(heldRawCache.get('req:1')==='GET /1 EDITED HTTP/1.1\r\n\r\n','a late read overwrote the cached edit: '+heldRawCache.get('req:1'));

// 3. A rejection from an abandoned read must not replace a loaded editor.
reset();
const r1=selectHeld(1,'req');
await flush();
const b2=selectHeld(2,'req');
await flush();
const r2=selectHeld(1,'req');
await flush();
requests[2].resolve({raw:'GET /1 OK HTTP/1.1\r\n\r\n'});
await r2;await flush();
requests[0].reject(new Error('boom'));
await r1;await flush();
expect(calls.error.length===0,'a stale rejection showed the load error: '+JSON.stringify(calls.error));
expect(lastEditor().raw==='GET /1 OK HTTP/1.1\r\n\r\n','a stale rejection replaced the loaded editor');

// 4. A click on a released row (kept while its Forward exit animation runs) while
// B is loading must not move the selection or invalidate B's live read: the old
// code left B's loading key behind, and reconciling B then deduped to the
// abandoned request and spun forever.
reset();
const coldB=selectHeld(2,'req');
await flush();
expect(requests.length===1,'B should start one raw GET');
const epochBefore=heldLoadEpoch;
released.add(1);
await selectHeld(1,'req');
expect(state.heldSel&&state.heldSel.id===2,'a released row stole the selection from the loading item: '+JSON.stringify(state.heldSel));
expect(heldLoadEpoch===epochBefore,'a released row invalidated the live raw read');
expect(heldLoadingKey==='req:2','the loading key no longer belongs to B: '+heldLoadingKey);
expect(requests.length===1,'a released row must not start or drop a read');
requests[0].resolve({raw:'GET /2 HTTP/1.1\r\n\r\n'});
await coldB;await flush();
expect(lastEditor()&&lastEditor().key==='req:2'&&lastEditor().raw==='GET /2 HTTP/1.1\r\n\r\n','B was left on a stuck spinner: '+JSON.stringify(calls.editor));
expect(heldLoadingKey===null,'B finished loading but the loading key stayed set: '+heldLoadingKey);
`
	nodeModule(t, script)

	// A released row is validated before the selection, its epochs or the DOM
	// change, so an early return can never strand the previous item's read.
	validate := strings.Index(block, "const h=heldItem(id,side);if(!h)return;")
	mutate := strings.Index(block, "state.heldSel={id,side};")
	if validate < 0 || mutate < 0 || validate > mutate {
		t.Error("selectHeld must validate the held item before mutating the selection and its epochs")
	}

	// Static wiring of the token: a selection change and clearing the editor both
	// bump it, one read joins another only while it is still loading, and both
	// completion paths check the token before touching the cache or the editor.
	requireUIContains(t, block,
		"if(previousKey!==nextKey)heldLoadEpoch++;",
		"const epoch=heldLoadEpoch;",
		"if(heldLoadingKey===cacheKey)return;",
	)
	if n := strings.Count(block, "epoch!==heldLoadEpoch"); n != 2 {
		t.Errorf("both the load success and its rejection must check the read token, found %d checks", n)
	}
	editor := sliceBetween(t, src, "function showEditor(h){", "export async function selectHeld(")
	clearStart := strings.Index(editor, "if(!h){")
	clearEnd := strings.Index(editor, "if(head)head.style.display='flex';")
	bump := strings.Index(editor, "heldLoadEpoch++;")
	if clearStart < 0 || clearEnd <= clearStart || bump < clearStart || bump > clearEnd {
		t.Error("clearing the selection must invalidate the raw read in flight (showEditor(null) bumps heldLoadEpoch)")
	}
}
