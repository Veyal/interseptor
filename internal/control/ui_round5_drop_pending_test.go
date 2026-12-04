package control

import (
	"strings"
	"testing"
)

// Round 5: a drop waiting on its Undo toast must win over every bulk release.
// The UI marks the item on the server while the toast is up (so another
// client's intercept-off or Forward cannot send it), clears the mark on Undo,
// and commits pending drops before it turns intercept off itself or the window
// goes away.
func TestUIPendingDropWinsOverBulkRelease(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/intercept.js"))
	requireUIContains(t, src,
		"markDropPending({side:sel.side,id:sel.id},true);",
		// Undo reports the hold it actually has: still held -> clear the pending
		// mark and say "kept"; released elsewhere meanwhile -> say so instead.
		"const outcome=undoDropOutcome({cancelled:dropScheduler.undo(key),held:!!heldItem(sel.id,sel.side)});",
		"if(outcome==='kept'){markDropPending({side:sel.side,id:sel.id},false);",
		"dropScheduler.takeAll(",
		"if(state.intercept.enabled)await commitPendingDrops('req');",
		"if(state.intercept.responseEnabled)await commitPendingDrops('resp');",
		"window.addEventListener('pagehide',()=>{commitPendingDrops('',{keepalive:true});});",
		"keepalive:true",
	)
	toggle := src[strings.Index(src, "export async function toggleIntercept()"):]
	toggle = toggle[:strings.Index(toggle, "$('#interceptToggle').onclick")]
	if strings.Index(toggle, "commitPendingDrops('req')") > strings.Index(toggle, "/api/intercept/toggle") {
		t.Error("pending drops must be committed before intercept is turned off")
	}
}

// A held request whose client hung up is not an operator drop: History shows
// ABRT and "aborted", not DROP / "dropped".
func TestUIClientDisconnectWhileHeldIsAbortedNotDropped(t *testing.T) {
	proxy := executableJS(readUIAsset(t, "js/proxy.js"))
	requireUIContains(t, proxy,
		"const CLIENT_HELD_ABORT_ERROR='client disconnected while held';",
		"const clientAborted=f=>!f.status&&(f.error===CLIENT_ABORT_ERROR||f.error===CLIENT_HELD_ABORT_ERROR);",
	)
	row := proxy[strings.Index(proxy, "const stHTML="):]
	row = row[:strings.Index(row, "\n")]
	if strings.Index(row, "clientAborted(f)") > strings.Index(row, "FLAG_DROPPED") {
		t.Error("the row must test clientAborted before FLAG_DROPPED")
	}
	insp := proxy[strings.Index(proxy, "}else if(d.flags&FLAG_TLS){"):]
	if a, d := strings.Index(insp, "clientAborted(d)"), strings.Index(insp, "d.flags&FLAG_DROPPED"); a < 0 || a > d {
		t.Error("the inspector must test clientAborted before the dropped branch")
	}
}

func TestUIToggleInterceptConfirmsWhenHeldTrafficExists(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/intercept.js"))
	block := sliceBetween(t, src, "async function confirmReleaseBeforeDisable(", "const HELD_NAV_KEYS")
	script := `
let state = { intercept: { enabled: true, responseEnabled: true, queue: [{ id: 1 }], responseQueue: [{ id: 2 }] } };
let confirms = [], confirmReply = false, apiCalls = [], commits = [], toasts = [];
const dropMarks = new Set();
const heldKey = (s, id) => s + ':' + id;
const $ = () => ({ onclick: null });
const uiConfirm = async (title, msg, okLabel) => { confirms.push({ title, msg, okLabel }); return confirmReply; };
const commitPendingDrops = async (side) => { commits.push(side); };
const applyInterceptMutation = async (fn) => fn();
const api = async (path, opts) => { apiCalls.push({ path, body: JSON.parse(opts.body) }); return {}; };
const toast = (m) => { toasts.push(m); };
` + strings.ReplaceAll(block, "export ", "") + `
await toggleIntercept();
if (confirms.length !== 1) throw new Error('expected confirm prompt when held request exists');
if (commits.length || apiCalls.length) throw new Error('cancel must not commit drops or toggle intercept off');

confirmReply = true;
await toggleIntercept();
if (commits[0] !== 'req' || apiCalls.length !== 1 || apiCalls[0].body.enabled !== false) {
  throw new Error('confirm must commit drops and toggle off: ' + JSON.stringify({ commits, apiCalls }));
}
if (!toasts.some(m => m.includes('1 held request'))) {
  throw new Error('expected summary toast on forward all & turn off, got ' + JSON.stringify(toasts));
}

await toggleResponseIntercept();
if (confirms.length !== 3 || apiCalls.length !== 2 || apiCalls[1].path !== '/api/intercept/response/toggle?summary=1') {
  throw new Error('expected response intercept confirmation + toggle: ' + JSON.stringify({ confirms, apiCalls }));
}

state.intercept.queue = [];
await toggleIntercept();
if (confirms.length !== 3 || apiCalls.length !== 3) {
  throw new Error('empty hold queue must toggle immediately without confirm: ' + JSON.stringify({ confirms, apiCalls }));
}
`
	nodeModule(t, script)
}
