package control

import (
	"strings"
	"testing"
)

// A resync (boot, an SSE sequence gap while a drop is in flight, the retry
// button) and the intercept switches must ask for the bounded summary snapshot.
// The full default answer retransmits every held body, which is exactly what a
// reconnect storm must not do; the UI loads a raw body on demand instead
// (selectHeld -> /api/intercept/held/{id}/raw).
func TestUIInterceptResyncRequestsSummarySnapshot(t *testing.T) {
	app := executableJS(readUIAsset(t, "js/app.js"))
	refresh := sliceBetween(t, app, "async function refreshIntercept(){", "async function bootProjectScopedUI(")
	requireUIContains(t, refresh, "const next=await api('/api/intercept?summary=1');")
	if strings.Contains(refresh, "api('/api/intercept')") {
		t.Error("refreshIntercept must not request the full snapshot with raw bodies")
	}
}

// toggleIntercept/toggleResponseIntercept answer with a snapshot of the queue
// they just changed. That snapshot is metadata only, so turning a switch on a
// queue full of 64 MB held responses does not download the queue.
func TestUIInterceptTogglesRequestSummarySnapshot(t *testing.T) {
	src := readUIAsset(t, "js/intercept.js")
	block := sliceBetween(t, src, "async function confirmReleaseBeforeDisable(", "const HELD_NAV_KEYS")
	script := `
let state = { intercept: { enabled: false, responseEnabled: false, queue: [], responseQueue: [] } };
const apiCalls = [];
const dropMarks = new Set();
const heldKey = (s, id) => s + ':' + id;
const $ = () => ({ onclick: null });
const uiConfirm = async () => true;
const commitPendingDrops = async () => {};
const applyInterceptMutation = async (fn) => fn();
const api = async (path, opts) => { apiCalls.push(path); return { seq: 1, queue: [], responseQueue: [] }; };
const toast = () => {};
` + strings.ReplaceAll(block, "export ", "") + `
await toggleIntercept();
await toggleResponseIntercept();
const want = ['/api/intercept/toggle?summary=1', '/api/intercept/response/toggle?summary=1'];
if (JSON.stringify(apiCalls) !== JSON.stringify(want)) {
  throw new Error('toggles must request the summary snapshot, got ' + JSON.stringify(apiCalls));
}
`
	nodeModule(t, script)
}
