package control

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/Veyal/interseptor/internal/mcp"
	"github.com/Veyal/interseptor/internal/store"
	"github.com/Veyal/interseptor/internal/version"
)

const (
	maxAPIKeyRequestBytes = 4 << 10
	maxAPIKeyLabelBytes   = 256
)

// ---- API keys ----

func (h *metaAPI) listKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := h.st.ListAPIKeys()
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	if keys == nil {
		keys = []store.APIKey{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (h *metaAPI) createKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Label     string `json:"label"`
		Scope     string `json:"scope"`     // "full" (default) | "read"
		ExpiresIn int64  `json:"expiresIn"` // seconds from now; 0 = never
	}
	if !decodeOptionalLimitedJSON(w, r, maxAPIKeyRequestBytes, &in) {
		return
	}
	if len(in.Label) > maxAPIKeyLabelBytes {
		httpErr(w, http.StatusBadRequest, "label too long")
		return
	}
	if in.Scope != "" && in.Scope != store.ScopeFull && in.Scope != store.ScopeRead {
		httpErr(w, http.StatusBadRequest, "scope must be full or read")
		return
	}
	if in.ExpiresIn < 0 {
		httpErr(w, http.StatusBadRequest, "expiresIn must not be negative")
		return
	}
	if in.Label == "" {
		in.Label = "key"
	}
	var expires int64
	if in.ExpiresIn > 0 {
		now := time.Now().UnixMilli()
		if in.ExpiresIn > (math.MaxInt64-now)/1000 {
			httpErr(w, http.StatusBadRequest, "expiresIn is too large")
			return
		}
		expires = now + in.ExpiresIn*1000
	}
	token, key, err := h.st.CreateAPIKey(in.Label, store.NormalizeScope(in.Scope), expires)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	// The token is returned exactly once.
	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "key": key})
}

func (h *metaAPI) deleteKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	if err := h.st.DeleteAPIKey(id); err != nil {
		httpInternalErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- REST reference ----

type apiRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Desc   string `json:"desc"`
}

var apiRoutes = []apiRoute{
	{"GET", "/api/project/readiness", "Engagement-strip aggregate (counts only): {scope:{enabled,in,out}, brief:{target,ok}, evidence:{flows,shots,ws}, findings:{total,ready,items:[{id,stage,gaps}] (max 200),truncated}, blockers[], capture:{flowWritesDropped,wsFramesDropped}}. Non-zero capture counters mean History is missing traffic. Blocker codes are project-level (brief_target, scope) then server finding gap codes"},
	{"GET", "/api/findings/readiness", "Project-wide report readiness: board rows (id, title, severity, status, ready, blocking gaps) sorted by severity, per-finding checks and final-gate issues {rule, field, capability, message}; filters statuses (default every status; hidden counts by status what a narrower filter left out) and tag"},
	{"GET", "/api/finding-quality/{id}", "Final report-quality gate for one finding; same issues as the project-wide readiness entry"},
	{"GET", "/api/findings/deleted", "List recoverable deleted findings"},
	{"GET", "/api/finding-revisions/{id}", "List immutable revision metadata; ?before= for pagination"},
	{"GET", "/api/finding-revisions/{id}/{revisionId}", "Historical snapshot and field-level diff"},
	{"POST", "/api/finding-revisions/{id}/{revisionId}/restore", "Restore a version as a new revision; body {reason?}"},
	{"POST", "/api/finding-targets/preview", "Preview deduplication and optional templates; body {targets?,legacy?}; no persistence"},
	{"POST", "/api/findings/{id}/normalize-targets", "Apply reviewer-approved path templates to a finding's targets; body {approve:[suggestion indexes], dryRun?} (dryRun defaults to true; false persists)"},
	{"GET", "/api/flows", "List compact captured proxy flows as {flows:[{id,method,host,path,...}],truncated}. When a body search or the inScope scan stops before the page is full, the reply also carries searchMore:true with searchCursor (and scanStopped:true for an in-scope stop): pass searchCursor as before to continue, even when flows is empty. Filters: method, host, search, searchScope=anywhere|body|id, savedSearch, hasNote=1, color=red,orange,..., hideBrowserNoise=1 (hide the browser's own background traffic), scheme, status, before, limit, inScope=1, includeTools=1, collection=0|only. By default excludes Repeater/Intruder (History-shaped) and includes collection-sent flows (flag 512, COLL chip); collection=0 hides them, collection=only shows only them; includeTools=1 returns all sources"},
	{"GET", "/api/flows/{id}/auth-timeline", "Read-only auth timeline for a login flow and the same client's following flows (windowSeconds default 120 max 600, max default 40): redirects, Set-Cookie create/replace/clear/reject, cookie send/omit, session and CSRF rotation, MFA state, scheme/host changes, and the first transition where authenticated state appears lost. Inferences are labelled hypothesis; cookie values are never returned (short fingerprints only)"},
	{"GET", "/api/flows/session-inspect", "Passive session timeline for selected captured flow ids (ids=1,2&roles=anonymous,user); cookie values are redacted, fingerprints are short, and browser decisions/MFA completion/side effects remain unknown"},
	{"GET", "/api/flow-searches", "List project-scoped saved flow searches without source"},
	{"POST", "/api/flow-searches", "Compile and save a project-scoped Starlark flow search. Body: {name,scope,script}"},
	{"POST", "/api/flow-searches/test", "Compile a Starlark flow search without saving. Body: {name,scope,script}"},
	{"GET", "/api/flow-searches/{name}/source", "Get source for one project-scoped saved flow search"},
	{"PUT", "/api/flow-searches/{name}", "Compile and replace a project-scoped saved flow search. Body: {name?,scope,script}"},
	{"DELETE", "/api/flow-searches/{name}", "Delete one project-scoped saved flow search"},
	{"GET", "/api/flows/{id}", "Flow detail (headers, body hashes, flags)"},
	{"GET", "/api/flows/{id}/raw", "Reconstructed raw request/response (?side=req|res)"},
	{"GET", "/api/flows/{id}/decoded", "App-layer message codec decode (?side=req|res). Response: {matched, codecId, plaintext, fields?, applyOnSend?, error?} — display-only; never mutates the stored flow"},
	{"GET", "/api/flows/{id}/preview.png", "Interseptor-styled PNG preview of request/response (?scale=1..3 or width=<px> renders at that linear size with scaled text instead of upscaling a 1x bitmap, side=both|req|res, pretty=0|1 default 1, layout=vertical|horizontal default vertical with request above response, theme=light|dark default light, maskHeaders=0|1 default 0 to redact Authorization and Cookie values). Focus mode centers a long message on the proof instead of its first 80 lines: focus=<text> (repeatable; case-insensitive literal, or RE2 with regex=1), focusSide=req|res|both, lines=res:400-440 (repeatable, 1-based logical lines after pretty-print), context=0..40 (default 6), caption=<=120 chars drawn under the title, mode=top|focus. Matches are highlighted, the first line is kept, headers collapse unless matched, hidden lines become gap markers. Headers: X-Interseptor-Focus-Mode, X-Interseptor-Focus-Matches (req=N,res=M), X-Interseptor-Focus-Notfound (percent-encoded, comma separated), X-Interseptor-Focus-Masked: 1 when a not-found text only occurs in a masked value. A bad regex or range is 400"},
	{"GET", "/api/flows/{id}/browser-render", "Render the captured response in a real headless Chrome at the flow's original URL and report browser-side execution as evidence, unlike preview.png which is a drawing of the captured bytes: screenshot, alert/confirm/prompt dialogs, console output, uncaught exceptions, rendered DOM, blocked requests. The render is network-contained: the only bytes the browser can receive are the stored response; every HTTP request is served from the stored bytes or failed, and every other connection attempt — WebSocket, preconnect, DNS, WebRTC — is broken at the network layer by a dead loopback proxy. Connection attempts surface as console errors, not in the blocked tally; blocked lists only the HTTP requests the interception saw. Query: format=json (default) | png, timeoutMs=1000..60000 (default 20000), width/height=200..4000 (default 1280x900), fullPage=0|1 (default 1), dom=0|1 (default 1: include renderedDom), console=0|1 (default 1), png=0|1 (default 1: embed the base64 PNG in JSON). JSON: {png, bytes, dialogs:[{type,message,url}], console:[{level,text,source}], exceptions:[{text,url,lineNumber}], renderedDom, title, finalUrl, blocked:[{host,count}], warnings, navigationError, timings:{renderMs}}; png is omitted with pngOmitted:true when the screenshot exceeds 1 MiB (use format=png for the full image). format=png serves image/png inline as flow-<id>-browser.png. Dialog, console and DOM text is hostile page output. Requires Chrome: a missing browser is 503 naming INTERSEPTOR_CHROME; a render timeout is 503; a response body over 24 MiB is 413; a navigation failure is not an error (navigationError and warnings carry it) but format=png answers 422 when there is no image. A real browser screenshot cannot be masked: it shows whatever the page showed"},
	{"GET", "/api/flows/{id}/body", "Body bytes only (?side=req|res) — for download with MIME extension"},
	{"GET", "/api/flows/{id}/ws", "Captured WebSocket frames for a flow"},
	{"GET", "/api/flows/inscope", "Boolean readiness probe: {inScope}; use GET /api/flows?inScope=1 for compact flow rows"},
	{"GET", "/api/params", "Aggregate query/form/JSON parameter names from captured traffic (?host=, ?inScope=1)"},
	{"POST", "/api/ws/send", "WebSocket Repeater: open a socket, send a message, return reply frames. Body: {url, message, binary?, headers?} — headers is \"Key: Value\" lines. Response: {status, frames, flowId} — the handshake and every frame are recorded as a flow (flowId) that findings can cite; a failed handshake returns {error, status, flowId} with 502"},
	{"PUT", "/api/flows/{id}/ws/{frameId}/note", "Annotate one captured WebSocket frame. Body: {note} — \"\" clears. 204 on success, 404 if the frame is not part of the flow"},
	{"POST", "/api/decode", "Decode/encode a string (base64, url, hex, html, jwt, smart). Body: {op, input} — op one of base64encode/base64decode/urlencode/urldecode/hexencode/hexdecode/htmlencode/htmldecode/jwtdecode/smart. Response: {output} or {error} (200 either way)"},
	{"POST", "/api/selection-decode", "Preview decode for highlighted text: project message codecs (when flowId given) then smart. Body: {input, flowId?, side?}. Response: {matched, kind, output, codecId?, title?, note?} or {matched:false}"},
	{"GET", "/api/rules", "List match-&-replace rules"},
	{"POST", "/api/rules", "Create a rule. Body: {ord, enabled, type, match, replace, bigBody?} — type one of req-header/req-body/res-header/res-body; match is a regex; bigBody opts a body rule into the 64 MB scan cap (default 2 MB)"},
	{"PUT", "/api/rules/{id}", "Update a rule. Body: same shape as POST /api/rules"},
	{"DELETE", "/api/rules/{id}", "Delete a rule"},
	{"GET", "/api/intercept", "Intercept state + hold queue"},
	{"GET", "/api/intercept/held/{id}/raw", "Raw text of a held intercepted request/response (?side=resp for the response side, else request); a binary body is left out and flagged (binary, bodyLen)"},
	{"GET", "/api/intercept/held/{id}/body", "Body bytes of a held message (?side=resp); raster images are served as themselves for preview, anything else as an attachment"},
	{"POST", "/api/intercept/toggle", "Enable/disable intercept. Body: {enabled}"},
	{"POST", "/api/intercept/filter", "Configure the conditional-intercept regex filter ({enabled,target,pattern})"},
	{"POST", "/api/intercept/{id}/forward", "Forward a held request (optionally edited). Body: {raw?, keepBody?} — full raw HTTP request to substitute (keepBody: raw is the head only, the held body bytes are kept); omit to forward unmodified"},
	{"POST", "/api/intercept/{id}/drop", "Drop a held request"},
	{"POST", "/api/intercept/{id}/drop-pending", "Mark or clear a scheduled drop on a held request. Body: {pending}. While marked, Forward is refused (409) and turning intercept off drops it instead of forwarding it"},
	{"POST", "/api/intercept/response/toggle", "Enable/disable response interception ({enabled})"},
	{"POST", "/api/intercept/response/{id}/forward", "Forward a held intercepted response (optionally edited). Body: {raw?, keepBody?} as for a held request"},
	{"POST", "/api/intercept/response/{id}/drop", "Drop a held intercepted response"},
	{"POST", "/api/intercept/response/{id}/drop-pending", "Mark or clear a scheduled drop on a held response. Body: {pending}; same rules as for a held request"},
	{"POST", "/api/repeater/send", "Send a request from Repeater. Body: {method, url, headers?, body?, bodyMode?, codecId?, flowId?, rawBody?, identity?, followRedirects?, maxRedirects?, verifyTls?, serverName?, http2?, timeoutMs?, rawHeaders?} — headers is \"Key: Value\" lines or a {\"Key\":\"Value\"} object; identity names a saved Authz identity to apply over captured headers before send (and skips session auto-apply); bodyMode=decoded + codecId re-encodes plaintext via a message codec before send; the replay options are off by default so a bare send keeps the historical behaviour (no redirects, no TLS verification, HTTP/1.1); timeoutMs bounds the whole exchange and defaults to 5 minutes; the send is aborted when the caller disconnects; rawHeaders=true writes the header block over HTTP/1.1 exactly as typed (order, case, duplicates; no User-Agent added, the typed Content-Length kept, session headers/token macro/login macro skipped) and is refused with 4xx — never silently downgraded — for http2, an HTTP(S) upstream proxy, a selected identity, an unreadable header line or a method net/http cannot build; refuses targets that resolve to Interseptor's own listeners. Response: flow detail (id, status, headers, body hashes), plus {wire:{headersAsTyped, automaticOff[], addedHeaders[]}} when rawHeaders=true"},
	{"GET", "/api/repeater/history", "Repeater send history"},
	{"POST", "/api/repeater/params/parse", "Split a URL's query string and an optional x-www-form-urlencoded body into ordered {key,value} fields, preserving order and duplicate keys. Body: {url, body?, form?}. Response: {base, query:[], form?:[]}"},
	{"POST", "/api/repeater/params/build", "Rebuild a URL and form body from ordered {key,value} fields (inverse of params/parse). Body: {base|url, query?:[], form?:[]}. Response: {url, body}"},
	{"POST", "/api/flows/{id}/replay", "Re-send a captured flow's request as a new Repeater flow. Body: {session} — \"current\" applies the active session headers, \"flow\" (default) replays exactly as captured."},
	{"GET", "/replay/{id}", "Side-effect-free replay confirmation page (?session=current|flow) that POSTs to /api/flows/{id}/replay only after operator confirmation."},
	{"POST", "/api/intruder/start", "Start a Sniper/Battering/Pitchfork/Cluster attack. Body: {target, template, attackType, payloads, repeat?, threads?, delayMs?, grepMatch?, grepExtract?, matchRules?, extractRules?, processRules?, barrier?, maxBackoffMs?} — template marks fuzz points with §…§, payloads is a list of payload lists, matchRules/extractRules add rules beyond the single grepMatch/grepExtract, maxBackoffMs caps the adaptive pause on a 429/503 Retry-After. Response: attack state"},
	{"POST", "/api/intruder/stop", "Stop an active Intruder attack"},
	{"GET", "/api/intruder/state", "Current attack progress + results. results is always at most the bounded head (2000) of the run — while running and after finishing — with partialResults=true when more exist; page the rest via /api/intruder/results. A state poll therefore stays a fixed size at any run length"},
	{"GET", "/api/intruder/results", "Page through the current/last attack's results from the disk-backed result log. Query: offset (default 0), limit (1..5000, default 500). Response: {results, total, offset, limit}"},
	{"GET", "/api/codecs", "List project-scoped Starlark message codecs (id, source, meta, compile error)"},
	{"GET", "/api/codecs/reference", "Message-codec authoring reference (Starlark API, markdown)"},
	{"POST", "/api/codecs/test", "Compile + match/decode a codec against a flow without saving. Body: {source?, id?, flowId?, side?}"},
	{"POST", "/api/codecs/encode", "Re-encode edited plaintext to a wire body. Body: {source?, id?, flowId?, side?, plaintext, rawBody?}"},
	{"GET", "/api/codecs/{id}", "Read a project message codec's source + meta"},
	{"PUT", "/api/codecs/{id}", "Create/update a project message codec (must compile). Body: {source}"},
	{"DELETE", "/api/codecs/{id}", "Delete a project message codec"},
	{"GET", "/api/findings", "List curated findings (optional ?severity=&status=&tag=; view=summary returns a bounded lightweight projection)"},
	{"GET", "/api/findings/tags", "List tags in use on findings with counts (and optional colors from tag_meta)"},
	{"GET", "/api/findings/report", "Curated findings as Markdown/HTML/PDF/JSON/SARIF (?format=html|pdf|json|sarif; ?ids=12,41 exports only those findings, in report order, in any format (one id exports a single finding; a malformed id is 400, ids matching nothing is 404); ?tag=; ?groupBy=tag; ?omitTags=; ?tagOrder=; ?includeBodies=0; ?audit=1 appends the revision audit trail without values; ?maskHeaders=1 masks Authorization/Cookie/Set-Cookie/Proxy-Authorization values in attached raw evidence). format=pdf prints the HTML report with a headless Chrome and returns 503 naming INTERSEPTOR_CHROME when none is installed; format=sarif is a SARIF 2.1.0 log. White-label settings from /api/report-branding apply to the title, cover and (HTML/PDF) logos"},
	{"POST", "/api/findings", "Create an evidence-first finding. Body: {title, summary?, severity?, status?, confidence?, target?, targets?, proofReview?, claims?, notExecuted?, relatedFindings?, impact?, why?, cwe?, environment?, fix?, retest?, cvss?, cvssV3?, verificationInstructions?, blocks?|body?, flowIds?, tags?, detail?, evidence?} — title required, but always attach evidence (a flow or image) in the same run — a title-only stub is an intermediate step, not a finished finding; send blocks or legacy body, not both. Keep prose terse: summary one sentence <=140 chars, impact <=120, no background or hedging (see docs/agents.md)"},
	{"GET", "/api/finding-export/{id}", "One finding shaped for an external system: ?format=hackerone|bugcrowd|jira|sarif (required), ?mode=final applies the same readiness gate as a final report, ?includeBodies=0 omits raw evidence; credential headers are masked by default (?maskHeaders=0 keeps them verbatim). The body is what that system accepts minus the identifiers only the caller holds — a Jira project key, a HackerOne weakness id, a Bugcrowd VRT id are omitted rather than guessed. A false_positive finding returns 409"},
	{"GET", "/api/findings/{id}", "Get one canonical finding with typed blocks, proof/provenance, PoC flows, tags, structured readiness, and legacy ready/missing compatibility"},
	{"PATCH", "/api/findings/{id}", "Update only sent finding fields. Accepts summary/confidence/retest, ordered targets, proofReview, claims (per-claim verdicts), notExecuted, relatedFindings, CVSS v4 vector, optional cvssV3 (CVSS:3.1 vector for v3.1 platforms; empty clears), and structured blocks; send blocks or legacy body, not both"},
	{"DELETE", "/api/findings/{id}", "Permanently delete a finding"},
	{"POST", "/api/findings/{id}/flows", "Attach a captured flow as evidence. Body: {flowId, role?, note?, proof?, position?}; role identifies reproduction purpose and proof states exactly what the flow establishes"},
	{"DELETE", "/api/findings/{id}/flows/{flowId}", "Detach a PoC flow from a finding"},
	{"POST", "/api/findings/{id}/images", "Validate, store, and atomically attach screenshot evidence. Body: {data, mime?, caption?, role?, proof?, source?, sourceFlowId?, position?}; max 5 MiB"},
	{"POST", "/api/findings/{id}/images/{hash}/classify", "Reviewer relabel of an attached image without re-upload. Body: {source: browser_screenshot|device_screenshot|operator_upload|tool_output|other, reason?}; ingestion metadata is kept, the classifier is recorded, generated previews cannot be relabelled"},
	{"POST", "/api/findings/{id}/retest", "Replay a finding's attached evidence and report what the application does now. Body: {flowIds?, session?: flow|current, allowUnsafeMethods?, attach?} — defaults to every retained attached flow (max 10), replayed exactly as captured; non-idempotent methods are skipped unless allowUnsafeMethods is set. Response: {observation: unchanged|changed|inconclusive, conclusion, flows:[{evidenceFlowId, retestFlowId, recorded, observed, changes, skipped?, error?, attached}], status}. A differing response is reported as a difference, never as a fix: the finding's status is not modified, and each replay is recorded as a new retest evidence block (a new revision, never an edit of the original)"},
	{"POST", "/api/findings/{id}/flow-preview", "Render and atomically attach a labeled HTTP PNG with source=flow_preview and sourceFlowId. Body: {flowId, side?, pretty?, layout?, theme?, caption?, role?, proof?, position?, focus? (string or array), regex?, focusSide?, lines?, context?, mode?, mask? (default true: credential header values are masked in the stored image, since it becomes report evidence), scale? (1..3)}. Focus params work as on preview.png; the focused image is stored with sourceRef flow:<id>:focus:<text|regex|lines>, the default caption records the focus, and the X-Interseptor-Focus-* headers report matches"},
	{"POST", "/api/findings/{id}/browser-render", "Render the flow's captured response in a real headless Chrome, then atomically attach the screenshot with source=browser_screenshot, sourceFlowId and sourceRef flow:<id>:browser, plus one text evidence block summarizing the browser-side evidence (dialogs, console, exceptions, warnings, title, final URL, blocked HTTP requests). Unlike flow-preview and evidence-render this is real browser proof: what ran in the browser, not a drawing of recorded data. Body: {flowId, caption?, role?, proof?, position?, timeoutMs?, width?, height?, fullPage?, dom?, console?} (max 64 KiB; flowId required; render knobs default as on GET /api/flows/{id}/browser-render). The default caption is \"Browser render of flow <id>\", with the first dialog appended when one fired. When the render produces no screenshot nothing is attached and the answer is 422 carrying navigationError/warnings; a screenshot over the 5 MiB finding image limit is 422 asking for a smaller render. Masking is impossible here: a real screenshot shows whatever the page showed, which is why the default caption says so"},
	{"POST", "/api/findings/{id}/evidence-render", "Render and atomically attach a generated evidence PNG with source=evidence_render and a server-stamped sourceRef (never counts as real visual proof). Body: {kind: timeline|distribution|race|strip (attackId|runId, mask?) | authz (runId) | flow-diff (a,b) | flow-waterfall (flowIds, max 50) | finding-chain (findingId? defaults to this finding), caption?, role?, proof?, position?, width?}; caption falls back to the generated alt text; max 64 KiB"},
	{"GET", "/api/intruder/attacks", "List persisted finished Intruder runs (newest first, last 20 kept): {attacks:[{runId,startedTs,finishedTs,attack,size}],latest}"},
	{"GET", "/api/intruder/attacks/{id}", "One finished Intruder run record (state with per-request seq/worker/startUs/endUs/bodyHash/rlHeaders, plus spec summary); id may be 'latest'. A very long run is persisted as a bounded head+tail with capped=true and a note explaining the cut (never error: the run finished)"},
	{"GET", "/api/intruder/attacks/{id}/render.png", "Evidence PNG of a finished run (?kind=timeline|distribution|race|strip default timeline, width=0|640..1600, payloads and extracted values are masked unless unmask=1 (mask=0), expected=N adds the race baseline, format=json returns {alt,summary,kind,width,height,sourceRef} instead of the image and png=1 adds the base64 PNG up to 1 MiB; the image response carries X-Render-Alt and X-Render-Summary). Drawn from recorded data only; id may be 'latest'"},
	{"GET", "/api/intruder/attacks/{id}/render", "Alias of /api/intruder/attacks/{id}/render.png (used by the MCP render_intruder_preview tool); same query parameters"},
	{"GET", "/api/evidence-render", "Single-endpoint evidence PNG for the MCP render_evidence tool: ?kind=timeline|distribution|race|strip|authz_matrix|flow_diff|flow_compare|flow_waterfall|finding_chain + runId, flowIdA/flowIdB, flowIds (max 50), findingIds (first is the chain root), width, unmask, includeBody (flow_diff body lines, off by default), labelA/labelB and ignoreVolatile (flow_compare), expected, format=json, png=1"},
	{"GET", "/api/render/authz/{runId}", "Authz differential matrix PNG for a run returned by POST /api/authz/run (runId in its response; kept in memory for the last 20 runs; optional .png suffix, ?width=, ?format=json)"},
	{"GET", "/api/render/flow-diff.png", "Flow-vs-flow diff PNG (?a=&b= flow ids, width=, includeBody=1 for redacted body lines, format=json); credentials redacted"},
	{"GET", "/api/render/flow-compare.png", "Same-response evidence PNG: a 2x2 grid (A|B columns, request above response) of two flows, with the differing span highlighted and a line marker. Query: a=&b= (two different flow ids, required), labelA=&labelB= (side labels, <=60 chars), ignore=0 to compare volatile values instead of ignoring them (default ignores Date, CSRF and request-id values), side=both|req|res, scale=1..3, width=, format=json. The verdict band states SAME RESPONSE (byte-identical body hash), EQUIVALENT RESPONSE (body equal after ignoring volatile values) or DIFFERENT RESPONSE (status/body differ). Credential header values are masked; secret request changes are shown as [len N #digest]. SourceRef is flow-compare:<a>-<b>"},
	{"GET", "/api/render/flow-waterfall.png", "Flow timing waterfall PNG (?ids=1,2,3 max 50, width=, format=json); only total duration is recorded"},
	{"GET", "/api/render/finding-chain.png", "Finding relation chain PNG (?findingId=, width=, format=json) from relatedFindings, max 12 nodes"},
	{"GET", "/api/findings/images/{hash}", "Serve a content-addressed finding image by sha256 hash"},
	{"GET", "/api/views", "List saved history views"},
	{"POST", "/api/views", "Save the current filters as a named view. Body: {name, data} — data is an arbitrary JSON filter-state blob"},
	{"DELETE", "/api/views/{id}", "Delete a saved view"},
	{"GET", "/api/scope", "List target-scope rules. Each rule also carries pathKind (any|prefix|regex) and, when a plain-looking path is read as an unanchored regex, pathWarning"},
	{"POST", "/api/scope", "Add a scope rule. Body: {action, enabled?, host?, path?, scheme?, port?} — enabled defaults to false when omitted, and a disabled rule matches nothing, so send enabled:true; action is include|exclude; host is trimmed and lowercased, a pasted URL is split into scheme/host/port/path and host:port into the port field, and a host that can never match (spaces, other invalid characters) answers 400; needs at least one of host/path/scheme/port; scheme is http|https (empty: any), port 1-65535 (0: any). An identical existing rule answers 409 with {error, rule}"},
	{"PUT", "/api/scope/{id}", "Update a scope rule. Body: same shape as POST /api/scope (omitting enabled disables the rule)"},
	{"DELETE", "/api/scope/{id}", "Delete a scope rule (404 when it does not exist)"},
	{"GET", "/api/settings", "Get proxy/intercept settings"},
	{"PUT", "/api/settings", "Update settings (rebinds proxy/control listeners). Body: any subset of {proxyAddr, proxyAddrs, controlAddr, upstreamProxy, upstreamProxyCA, dnsServer, dnsViaProxy, oobEnabled, captureScopeOnly, suppressBrowserTelemetry, suppressAndroidTelemetry, invisibleProxy, findingsUIEditing, originTLSVerify, tlsBypassHosts, originTLSVerifyBypassHosts, autoBypassOnPinFailure, proxyAuthEnabled, proxyAuthUser, proxyAuthPassword, upstreamProxyKeepPassword} — dnsServer is an optional IP[:port] (default 53; blank delegates DNS to the upstream proxy) and dnsViaProxy sends lookups through the upstream proxy (requires one; clear it before removing the proxy) — only fields present are changed; saved passwords are write-only (GET returns upstreamProxy without its password plus upstreamProxyPasswordSet/proxyAuthPasswordSet; omit proxyAuthPassword or send upstreamProxyKeepPassword:true to keep the saved one); proxy auth is optional listener basic auth (default off) and is not an API key; suppressBrowserTelemetry is the compatibility name for known browser-background capture suppression"},
	{"GET", "/api/network/hosts", "List bindable network hosts with suggested LAN IP"},
	{"GET", "/api/proxy/device-endpoint", "Resolved device-facing proxy endpoint (auto/manual)"},
	{"POST", "/api/proxy/device-endpoint", "Set device proxy mode and optional manual host. Body: {mode, host?} — mode is auto|manual"},
	{"GET", "/api/sysproxy", "System-proxy status (supported/enabled)"},
	{"POST", "/api/sysproxy", "Enable/disable the OS system proxy (macOS). Body: {enabled}"},
	{"GET", "/api/test-browser", "Test browser availability and target proxy"},
	{"POST", "/api/test-browser/launch", "Launch isolated test browser pointing to proxy"},
	{"GET", "/api/chrome", "Chrome/Chromium availability and managed install status"},
	{"POST", "/api/chrome/install", "Download and install Chrome for Testing automatically"},
	{"GET", "/api/android/status", "ADB availability, connected devices, and device proxy state"},
	{"POST", "/api/android/proxy", "Route a USB-connected Android device through Interseptor (adb reverse + global proxy). Body: {serial?, proxyMode?, wifiHost?} — proxyMode is usb (default) or wifi"},
	{"POST", "/api/android/unproxy", "Clear the Android device global proxy and adb reverse. Body: {serial?, removeSystemCA?}"},
	{"POST", "/api/android/install-ca", "Install the Interseptor CA on Android. Body: {serial?, mode?} — mode is user|system|auto (default user)"},
	{"POST", "/api/android/setup", "One-click Android setup: proxy + CA. Body: {serial?, proxyMode?, caMode?, wifiHost?} — proxyMode usb|wifi (default usb), caMode user|system|auto (default auto)"},
	{"GET", "/api/ios/status", "iOS simulators + USB devices, simctl/idevice availability, profile path"},
	{"GET", "/api/ios/profile.mobileconfig", "Configuration profile: Interseptor CA + global HTTP proxy (?host=&port=)"},
	{"POST", "/api/ios/setup", "One-click iOS setup: simctl CA + profile (simulator) or profile URL (device). Body: {udid?, proxyMode?, wifiHost?}"},
	{"POST", "/api/ios/install-ca", "Install CA on booted iOS Simulator via simctl. Body: {udid?}"},
	{"POST", "/api/ios/open-profile", "Open profile install URL in simulator Safari. Body: {udid?, target?}"},
	{"GET", "/api/ios/ssh/status", "Jailbroken iOS SSH readiness metadata (no network probe)"},
	{"POST", "/api/ios/ssh/status", "Jailbroken iOS SSH reachability and auth check. Body: {host, port?, user, password?, keyPath?}"},
	{"POST", "/api/ios/ssh/setup", "Jailbroken iOS setup via SSH: open mobileconfig (CA + proxy) on device. Body: {host, port?, user, password?, keyPath?, proxyHost?, wifiHost?}"},
	{"POST", "/api/ios/ssh/install-ca", "Jailbroken iOS: open mobileconfig profile on device via SSH. Body: same shape as POST /api/ios/ssh/setup"},
	{"GET", "/api/session", "Get session/auth headers auto-applied to sends"},
	{"POST", "/api/session", "Set session/auth headers (auto-applied to Repeater/Intruder). Body: {enabled?, headers?, unscoped?, macro?, loginMacro?, hostHeaders?} — partial update: only fields present change; headers is \"Key: Value\" lines; hostHeaders is {hostname: \"Key: Value\\n...\"} per-host overrides"},
	{"POST", "/api/session/login/run", "Run the login macro — refresh session headers from login response (no body)"},
	{"POST", "/api/session/login/test", "Dry-run the saved login macro without applying the live session; returns status + captured headers"},
	{"POST", "/api/session/login/from-flow/{id}", "Capture a flow's request as the login macro. Body: {enabled?, refreshSecs?, reauthOn401?}"},
	{"POST", "/api/session/auth", "Verify a submitted API key and set the browser session cookie; returns granted scope"},
	{"POST", "/api/session/logout", "Clear the browser session cookie"},
	{"GET", "/api/session/access-key", "Return the current browser session's API token (cookie-authed only) so the operator can copy it again from Settings → API Keys"},
	{"GET", "/login", "Login page (embedded HTML form) for remote/cookie-authed sessions"},
	{"GET", "/api/authz", "List saved authz test identities (roles)"},
	{"POST", "/api/authz", "Save authz identities. Body: {identities: [{name, headers}], mode?: merge|replace (default merge by name — other identities are kept), owner?} — headers accepted as a \"Key: Value\" string, an array of such strings, or a {\"Key\":\"Value\"} object"},
	{"POST", "/api/authz/identity", "Add or update one authz identity by name without touching others. Body: {name, headers, owner?}"},
	{"DELETE", "/api/authz/identity/{name}", "Remove one authz identity by name (404 if absent)"},
	{"GET", "/api/authz/identities/{name}", "Identity workspace detail: {identity, auth:{type:none|cookie|bearer|basic|header, headers:[{name,masked,length}], cookies:[{name,fingerprint}], jwt:null|{alg,sub,roles,issuer,audience,iat,exp,expiresIn,expired,claims}}, usage:{count,recent:[{flowId,ts (RFC3339),method,host,path,status}]}, timeline:{source,events:[{ts,kind,actor,detail}]}} — secrets are masked/fingerprinted here; raw headers stay on GET /api/authz. Usage matches the Authorization or cookie values across the newest 5000 captured flows"},
	{"PATCH", "/api/authz/identities/{name}", "Edit one identity in place. Body: {name?, role?, notes?, headers?, broken?, brokenNote?} — only the fields present change; a rename keeps the event history and answers 409 when the name is taken"},
	{"POST", "/api/authz/identities/{name}/check", "Probe one identity's session: replays a flow as this identity and stores the verdict as lastCheck. Body: {flowId?} (defaults to the identity's source flow; 400 when there is neither). Verdict ok|expired|denied|error"},
	{"POST", "/api/authz/identities/{name}/refresh-from-flow/{id}", "Replace an identity's headers with the auth extracted from flow {id}, re-point its source and log a refreshed event. Response: {identity}"},
	{"GET", "/api/authz/runs", "Authorization-run history newest first (?limit=50). Response: {runs:[{id,ts,kind:single|bulk|differential|crosshost,actor,target,endpoints,identities,suspicious}]} — the newest 200 runs are kept"},
	{"GET", "/api/authz/runs/{id}", "One persisted authz run: {run, matrix:{identities, rows:[{flowId,method,host,path,baseline:{status,length},cells:[{identity,status,length,verdict:allowed|denied|error|same|different|expired,flowId,note}]}]}, raw} — every run kind is normalized into the same matrix"},
	{"DELETE", "/api/authz/runs/{id}", "Delete one persisted authz run (204; 404 if absent)"},
	{"GET", "/api/authz/flow-auth/{id}", "Cookie/Authorization from a flow + Set-Cookie expiry hints"},
	{"POST", "/api/authz/from-flow/{id}", "Promote a flow's captured auth headers into a saved authz identity ({name, merge?})"},
	{"POST", "/api/authz/check-sessions", "Probe one flow as each identity — detect expired sessions. Body: {flowId}"},
	{"POST", "/api/authz/run", "Run authz test. Body: {flowId?, inScope?, maxFlows?, skipStatic?} — one of flowId/inScope required; maxFlows default 30 max 100. Response: {runs:[{flowId,method,host,path,baselineStatus,results}], summary:{endpoints,flagged}, runId} — runId addresses the persisted run (GET /api/authz/runs/{id}) and the matrix PNG"},
	{"POST", "/api/authz/differential", "Differential auth test: replay ONE flow as anonymous + selected identities and classify each as auth_failure | authz_failure | validation_failure | success. Body: {flowId, identities?: [names], invalidBody?: string (probes whether auth runs before validation), sideEffectFlowId?: read-only state flow replayed before/after each context, attachToFinding?: findingId}. Response: typed evidence keeping every raw flowId: {contexts:[{name,outcome,status,flowId,sameAsBaseline,sideEffect}], invalidBodyProbe, authOrder, authNotEnforced, hypotheses, runId (the persisted run)}"},
	{"POST", "/api/authz/cross-host-replay", "Replay a JWT-bearing endpoint to every unique in-scope host — detects cross-environment token confusion. Body: {flowId, jwtFlowId?, jwt?, mode?} — mode auto|bearer|path (default auto). Response: {flowId, method, path, mode, jwtSource, jwt (truncated preview), results:[{host,scheme,port,url,status,length,accepted,flowId}], runId (the persisted run)}"},
	{"GET", "/api/readiness", "Aggregate pentest readiness checklist (proxy, traffic, capture drops, scope, TLS interception, OOB, auth identities, login macro)"},
	{"GET", "/api/tls-diagnosis", "Diagnose whether HTTPS interception is working vs simply no traffic yet"},
	{"GET", "/api/flows/{id}/analyze", "Compact AI-friendly summary of a flow"},
	{"GET", "/api/flows/diff", "Diff two flows' responses (?a=&b=, optional maxBytes, format=text): status, length, headers, body"},
	{"PUT", "/api/flows/{id}/note", "Set or clear a flow note. Body: {note} — \"\" clears it"},
	{"PUT", "/api/flows/{id}/color", "Set or clear a flow's highlight color. Body: {color} — one of red, orange, yellow, green, blue, purple, or \"\" to clear. Response: {id, color}"},
	{"POST", "/api/flows/color", "Set or clear a highlight color across many flows. Body: {ids: [], color} — valid color or \"\" to clear. Response: {changed, color}"},
	{"PUT", "/api/flows/{id}/tags", "Replace a flow's tags. Body: {tags: []}"},
	{"POST", "/api/flows/tags", "Add or remove tags on many flows. Body: {flowIds: [], add?: [], remove?: []} — at least one of add/remove required. Response: {changed} — the number of flows whose tags actually changed; more than 32 flows are announced as one payload-less flow.update event instead of one per flow"},
	{"GET", "/api/tags", "List tags in use with flow counts and colors"},
	{"PUT", "/api/tags/{tag}/color", "Set or clear a tag's display color. Body: {color} — hex like #4aa8ff, or \"\" to clear"},
	{"GET", "/api/endpoints", "Unique endpoints map (searchScope: path|headers|body|all)"},
	{"GET", "/api/interception-setup", "Interception setup record: {setup:{version, proxyAddress, caFingerprint, hosts, enablers:[{tool, scriptHash, targetLibrary, method, hosts}]}, detected:{proxyAddress, caFingerprint, deviceProxy?}}. Optional ?serial= reads the adb device proxy. Version 0 = none recorded"},
	{"PUT", "/api/interception-setup", "Replace the interception setup record (proxy, CA fingerprint, pinning-bypass enablers, applicable hosts). Version increments only when content changes and prior versions are kept for flow provenance. Response: {setup}"},
	{"PUT", "/api/flows/{id}/interception", "Mark a bodiless CONNECT status-0 flow as pinning_blocked or not_intercepted so a capture gap is not read as a finding. Body: {annotation} — \"\" clears. Response: {flowId, annotation, tags}"},
	{"GET", "/api/engagement-brief", "Project engagement brief: {version, scope, authorisation, conductRules, rateLimits, doNotTouch, credentialPolicy}. Version 0 = none recorded"},
	{"PUT", "/api/engagement-brief", "Replace the engagement brief. Body: the six text fields (each max 16 KiB). Version increments only when content changes; reports cite it. Response: the saved brief"},
	{"GET", "/api/report-branding", "White-label report settings: {version, reportTitle, companyName, clientName, companyLogo, clientLogo, engagementName, assessmentStart, assessmentEnd, leadAssessor, contact, classification, coverPage}. Version 0 = none recorded, which renders the default report"},
	{"PUT", "/api/report-branding", "Replace the white-label report settings. Body: any of the fields above; an empty body resets to the default report. Logos must be data: image URIs (png/jpeg/gif/webp, max 512 KiB each) so a delivered report fetches nothing; assessment dates are ISO YYYY-MM-DD. Version increments only when content changes. Response: the saved settings"},
	{"GET", "/api/notes", "Project markdown notebook"},
	{"PUT", "/api/notes", "Replace project notebook. Body: {notes, baseRev?} — notes is required (400 without it; \"\" clears the notebook); markdown; inline data-URL images are extracted into SQLite on save. With baseRev (the rev from GET) the save is conditional: 409 when the notebook changed since"},
	{"PATCH", "/api/notes", "Atomically append a block to the project notebook. Body: {appendText}"},
	{"POST", "/api/notes/images", "Upload an image for the notebook. Body: {mime, data} — data is raw base64 or a data: URL. Response: {id} for a markdown image ref"},
	{"GET", "/api/notes/images/{id}", "Serve a notebook image"},
	{"GET", "/api/activity", "AI/MCP activity feed"},
	{"POST", "/api/activity", "MCP-only activity transport; external HTTP requests are rejected."},
	{"DELETE", "/api/activity", "Clear activity feed"},
	{"GET", "/api/project", "Active project + switch targets. Each project includes category, createdAt, and openedAt (unix seconds). category is a display folder such as Clients/Acme and does not share data between projects. Carries startupNotice when the server opened a fallback project because the remembered folder was unavailable"},
	{"POST", "/api/project/folder", "Set or clear a project's display folder. Body: {target} or {path}, plus {category}. category is a slash-separated label of at most 3 segments; empty clears it."},
	{"POST", "/api/project/switch", "Switch to another named project (re-exec). Body: {target} (plain project name) or {path} (absolute external folder) — mutually exclusive; target rejects path-like strings"},
	{"GET", "/api/oob/state", "OOB catcher state + interactions"},
	{"POST", "/api/oob/new", "Generate a new OOB callback token (no body). Response: {token, url}"},
	{"POST", "/api/oob/base", "Set public OOB base URL. Body: {baseUrl}"},
	{"DELETE", "/api/oob/interactions", "Clear OOB interaction log"},
	{"GET", "/api/reference", "Machine-readable route catalog"},
	{"GET", "/api/mcp", "MCP tool descriptor + client config snippet"},
	{"GET", "/api/mcp/capabilities", "Live MCP contract metadata and supported finding fields"},
	{"GET", "/api/capabilities", "Alias of /api/mcp/capabilities: schemaVersion, schemaHash and supported finding fields (targetsSupported)"},
	{"POST", "/api/finding-cvss", "Evaluate a CVSS v4.0 vector without changing a finding. Body: {vector}; returns score, rating, severity (the required finding severity; NONE 0.0 maps to Info while rawRating keeps NONE), explanation and legacy (3.1) flag"},
	{"POST", "/api/redact", "Describe a secret without storing it. Body: {value}; returns {len, sha256_prefix, kind}. Paste the redacted form, never the value, into findings"},
	{"GET", "/api/flows/{id}/curl", "Reconstruct the flow's request as a runnable curl command"},
	{"GET", "/api/ui/{panel}", "Project-scoped UI state blob (panel=repeater|intruder|intruder-presets)"},
	{"PUT", "/api/ui/{panel}", "Save project-scoped UI state (JSON body)"},
	{"GET", "/api/export/har", "Export history as HAR (optional ?inScope=1)"},
	{"POST", "/api/import/har", "Import a HAR file as flows. Body: raw HAR 1.2 JSON document (not wrapped). Response: {imported: n}"},
	{"POST", "/api/import/postman", "Prepare a Postman Collection v2 JSON for Repeater. Body: raw collection or {collection, environment}; response: {name, requests, unresolved, warnings, skipped}. No History flows are created."},
	{"POST", "/api/import/burp", "Import Burp Suite Save-items XML as flows. Body: raw XML export (not native .burp). Response: {imported: n, skipped: n}"},
	{"GET", "/api/export/project", "Export a portable project (flows + rules + scope + settings)"},
	{"POST", "/api/import/project", "Import (merge) a project bundle. Body: {version, har, rules, scope, settings, notes?} — the JSON produced by GET /api/export/project. Idempotent: flows, rules and scope rules already present are skipped. Network settings (upstream proxy and its CA) are never applied; ones that differ are listed in keptLocalSettings. Response: {importedFlows, importedRules, importedScope, skippedFlows, skippedRules, skippedScope, keptLocalSettings, importedCollections}"},
	{"GET", "/api/export/full", "Download the active project as a lossless zip archive (DB + captured bodies)"},
	{"POST", "/api/import/full", "Upload a project zip and restore it as a new named project (?name=, ?overwrite=1). Response: {name, dir, credentialsNotRestored?, notice?} — the archive never carries saved passwords; credentialsNotRestored names the ones to re-enter (proxyAuthPassword, upstreamProxyPassword)"},
	{"POST", "/api/export/full/file", "Write a full-project archive to a server-side path (for the local MCP agent)"},
	{"POST", "/api/import/full/file", "Restore a full-project archive from a server-side path into a new named project"},
	{"GET", "/api/merge/status", "Last peer sync presence (direction, peer URL, label, timestamp)"},
	{"POST", "/api/merge/file", "Push receiver: ingest an uploaded project archive and merge it into the active project"},
	{"POST", "/api/merge/pull", "Download a peer's project archive and merge ({peerUrl,key,label,dryRun?}) — dryRun returns add/skip preview without writing"},
	{"POST", "/api/merge/push", "Push archive to peer ({peerUrl,key,label,dryRun?}) — dryRun previews local inventory"},
	{"GET", "/api/vault/config", "Machine-wide vault client config ({url, hasKey}) — points at an interseptor vault"},
	{"PUT", "/api/vault/config", "Save vault client config. Body: {url?, key?}"},
	{"GET", "/api/vault/remote", "List projects on the configured vault (proxied)"},
	{"POST", "/api/vault/backup", "Snapshot the active project and upload to the vault. Body: {id?, label?}"},
	{"POST", "/api/vault/import", "Download a vault project into a new local project. Body: {id, name?, rev?, overwrite?}"},
	{"POST", "/api/vault/merge", "Download a vault project and merge into the active project. Body: {id, rev?, label?, dryRun?}"},
	{"GET", "/api/ca.crt", "Download the local CA certificate"},
	{"GET", "/openapi.json", "OpenAPI 3.1 document for this REST surface, generated from the route catalog: every route with its method, path, path parameters, tag and operation id. Request/response bodies are declared permissively and query parameters are not declared — each operation description carries them as prose. The legacy route array is kept as the x-interseptor-routes extension; GET /api/reference serves it in the old shape"},
	{"GET", "/api/keys", "List API keys"},
	{"POST", "/api/keys", "Create an API key. Body: {label?, scope?, expiresIn?} — scope full (default)|read; expiresIn is seconds from now, 0/omitted = never. Response: {token, key} — the token is returned exactly once"},
	{"DELETE", "/api/keys/{id}", "Revoke an API key"},
	{"GET", "/api/allowlist", "List machine-global IP/CIDR allowlist entries + this request's clientIP (for Allow this IP)"},
	{"POST", "/api/allowlist", "Add an IP or CIDR that may access the UI/REST without an API key. Body: {cidr, label?}. /mcp still requires a key"},
	{"DELETE", "/api/allowlist/{id}", "Remove an allowlist entry"},
	{"GET", "/api/share/status", "Cloudflare quick-tunnel status (installed, running, public URL, whether an API key exists)"},
	{"POST", "/api/share/start", "Start a Cloudflare quick tunnel for remote access (refused without an API key)"},
	{"POST", "/api/share/stop", "Stop the share tunnel"},
	{"POST", "/mcp", "Streamable-HTTP MCP transport (JSON-RPC; for remote/hosted agents)"},
	{"GET", "/mcp", "Streamable-HTTP MCP transport — SSE stream for server-initiated messages"},
	{"OPTIONS", "/mcp", "CORS preflight for the Streamable-HTTP MCP transport"},
	{"GET", "/api/version", "Running version + whether a newer release is available"},
	{"GET", "/api/update", "One-click update status. Response: {current, latest, available, notes (release markdown), url, method (self|brew|scoop|desktop|dev|readonly|unavailable), command?, reason?, state:{phase (idle|downloading|verifying|installing|ready|error), done, total, error?}}"},
	{"POST", "/api/update", "Download, checksum-verify and install the latest release in the background (202 + state); progress arrives as SSE update.progress {phase, done, total, error?}. 409 while running, when already staged or up to date, and for brew/scoop/desktop/dev/readonly installs (the error carries the command or reason); 403 for AI/MCP or API-key callers — only the operator's UI may update"},
	{"POST", "/api/update/restart", "Relaunch the updated binary on the same project, flags and ports (202, then the server re-execs). 409 unless the update phase is ready; 403 for AI/MCP or API-key callers"},
	{"GET", "/api/events", "Server-Sent Events stream of live updates"},
	{"POST", "/api/flows/delete", "Delete flows by id. Body: {ids: []}; content-addressed bodies are untouched (GC separately)"},
	{"POST", "/api/flows/purge", "Prune flows by host pattern and optional filters; reclaims orphaned bodies in the background afterward (not reflected in this response). Body: {hosts: [], mode: delete|keepOnly, dryRun?: bool, methods?: [], statuses?: [], mimePrefixes?: [], pathPrefixes?: [], undoWindowMs?: n}. A dry run reports per-host counts and bytes and deletes nothing; a real run also returns pruneId and undoExpires, and keeps the batch restorable for the undo window (default 30 minutes). Response: {dryRun, mode, matched, bytes, perHost, deleted, pruneId, undoExpires}"},
	{"GET", "/api/playbooks", "List playbooks: bundled (trusted) plus the project's own (untrusted). Filters ?host=&path=&method=&param= return `matched` with the signal that matched. Bodies are omitted; fetch one with GET /api/playbooks/{id}"},
	{"GET", "/api/playbooks/{id}", "One playbook: {playbook, markdown (rendered with its trust banner), body}"},
	{"GET", "/api/playbooks/match", "Which playbooks apply to a captured flow (?flowId=): {flowId, observed, playbooks:[{...summary, matchedOn}], count}"},
	{"GET", "/api/playbooks/coverage", "Coverage ledger: {coverage:[{playbookId,host,endpoint,param,status,flowIds,note,ts}], summary:[{playbookId,considered,run,found,dismissed,lastTs}]}; ?playbookId=&host=&endpoint=&param= narrows it"},
	{"POST", "/api/playbooks/coverage", "Upsert one coverage row: {playbookId, host, endpoint, param?, status: considered|run|found|dismissed, flowIds?, note?}. Flow ids accumulate; the latest status wins"},
	{"GET", "/api/flows/suppressed", "Requests the capture filter dropped (?windowSec=900, default 15 min): {windowSec, total, hosts:[{host,reason,count,newestTs}], samples:[{ts,host,method,path,reason}]}. reason is out-of-scope | browser-telemetry | android-telemetry. A non-zero total means the proxy forwarded traffic that History does not contain"},
	{"GET", "/api/flows/prune/pending", "Prune batches still restorable, newest first: {prunes: [{id, ts, expiresTs, mode, flows, restoresInMs}]}"},
	{"POST", "/api/flows/prune/undo", "Restore a pruned batch inside its undo window. Body: {pruneId}. Response: {restored, pruneId}"},
	{"POST", "/api/flows/gc", "Reclaim orphaned body files (no flows deleted, no body). Response: {removedFiles,freedBytes}"},
	{"GET", "/api/flows/retention", "Automatic retention policy (maxAgeHours, maxFlows; 0 = off)"},
	{"PUT", "/api/flows/retention", "Set the retention policy; body {maxAgeHours, maxFlows}"},
	{"POST", "/api/flows/retention/run", "Apply the retention policy now and return {deleted}"},
	{"GET", "/api/hosts/stats", "Per-host flow counts and byte totals, sorted desc by bytes. Response: {hosts:[{host,flows,bytes}],totalFlows,totalBytes}"},
	{"GET", "/api/abilities", "List discovered Copy Abilities (global and project-scoped) with trust, enablement, quarantine, drift, and load status: {abilities:[...]}"},
	{"GET", "/api/abilities/{id}", "Get one Copy Ability by id: {ability}"},
	{"POST", "/api/abilities/install", "Install a Copy Ability from a raw .tgz/.zip body or multipart/form-data \"file\" part (max 32 MiB; ?scope=global|project, default global). UI-session only (AI/MCP/API-key callers get 403). Always installs quarantined (trusted:false, enabled:false) and returns 201 {ability}"},
	{"POST", "/api/abilities/scaffold", "Create a starter Copy Ability directory on disk, installed quarantined. UI-session only. Body: {id, name, description?, author?, scope?: global|project, group?: capture|test|recon|report|configure|abilities}. Returns 201 {ability}"},
	{"POST", "/api/abilities/reload", "Re-scan global and project ability directories, recompute SHA-256 trust/drift state, and broadcast ability.update. UI-session only. Returns {abilities}"},
	{"POST", "/api/abilities/{id}/trust", "Approve the reviewed SHA-256 digest and scope of an ability. UI-session only. Body: {digest, scope: global|project, enabled?: bool} (enabled defaults to true). Stale approval returns 409. Returns {ability}"},
	{"POST", "/api/abilities/{id}/revoke", "Revoke an ability's trust approval and disable it (returns it to quarantine). UI-session only. Returns {ability}"},
	{"POST", "/api/abilities/{id}/toggle", "Enable or disable a trusted ability. UI-session only. Body: {enabled: bool}; refuses untrusted (403) or drifted (409) abilities. Returns {ability}"},
	{"POST", "/api/abilities/{id}/actions/{action}", "Invoke a declared Starlark action on a trusted, enabled ability. Optional JSON object body (input, including optional flowId). Actions with mcp:false require an interactive UI session; non-UI callers (API keys, MCP, or AI) require mcp:true. Returns {ok:true, result}"},
	{"GET", "/api/abilities/{id}/export", "Stream a deterministic .tar.gz archive of an ability (<id>/... entries)"},
	{"DELETE", "/api/abilities/{id}", "Delete an ability directory and clear its trust record. UI-session only. Returns {ok:true, id}"},
}

func (h *metaAPI) apiReference(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"baseUrl": "http://" + r.Host, "routes": apiRoutes})
}

// ---- MCP descriptor ----

var mcpDescriptor = map[string]any{
	"name":    "interseptor",
	"version": version.String(),
	"status":  "ready",
	"note":    "Run `interseptor` first. See GET /api/mcp for Cursor (HTTP /mcp) and stdio client configs.",
	"transport": map[string]any{
		"type":    "stdio",
		"command": "interseptor",
		"args":    []string{"mcp"},
	},
	// Alternative transport for hosted/remote agents that cannot spawn the
	// stdio subcommand: POST JSON-RPC to /mcp on this control port.
	"httpTransport": map[string]any{
		"type": "streamable-http",
		"url":  "/mcp",
		"note": "Stateless Streamable-HTTP MCP. POST a JSON-RPC message (or batch) to /mcp; no session id required. Same tools as stdio. Bind localhost-only.",
	},
	// Legacy default; apiMCP overwrites with mcpHTTPClientConfig(host) per request.
	"clientConfig": mcpHTTPClientConfig("http://127.0.0.1:9966"),
	"tools": []map[string]string{
		{"name": "finding_readiness", "desc": "Actionable finding and final report completeness checks"},
		{"name": "list_finding_revisions", "desc": "Immutable finding revision metadata"},
		{"name": "get_finding_revision", "desc": "Historical finding snapshot and field-level diff"},
		{"name": "restore_finding_revision", "desc": "Restore report content as a new revision"},
		{"name": "preview_finding_targets", "desc": "Preview target cleanup while preserving evidence"},
		{"name": "normalize_finding_targets", "desc": "Apply reviewer-approved path templates to a finding's targets (dry run by default)"},
		{"name": "evaluate_finding_cvss", "desc": "Preview CVSS v4 score and severity"},
		{"name": "redact_value", "desc": "Describe a secret as {len, sha256_prefix, kind}; the value is never stored"},
		{"name": "list_flows", "desc": "List/search captured proxy flows"},
		{"name": "list_endpoints", "desc": "Deduplicated attack-surface map: one row per (method, host, path)"},
		{"name": "list_params", "desc": "Mined request parameter names per host: the injection-point inventory"},
		{"name": "get_flow", "desc": "Read a flow's raw request/response"},
		{"name": "analyze_flow", "desc": "Compact summary: headers, params, scope"},
		{"name": "audit_endpoint", "desc": "Consolidated triage: attack surfaces, auth context, next steps"},
		{"name": "flow_as_curl", "desc": "Reconstruct a flow's request as a runnable curl command"},
		{"name": "diff_flows", "desc": "Diff two flows' responses: status, length, headers, body (baseline vs exploit)"},
		{"name": "set_note", "desc": "Annotate a flow with a note (\"\" clears it)"},
		{"name": "set_flow_color", "desc": "Set or clear a highlight color on one or many flows"},
		{"name": "set_ws_frame_note", "desc": "Annotate one WebSocket frame of a flow"},
		{"name": "get_interception_setup", "desc": "Read how traffic is intercepted (proxy, CA fingerprint, pinning-bypass enablers) and its version"},
		{"name": "set_interception_setup", "desc": "Record the interception setup; version bumps only when content changes"},
		{"name": "annotate_flow_interception", "desc": "Mark a bodiless CONNECT status-0 flow pinning_blocked or not_intercepted"},
		{"name": "get_engagement_brief", "desc": "Read the project's authorisation/conduct brief (scope, rules, rate limits, do-not-touch, credential policy) and its version"},
		{"name": "set_engagement_brief", "desc": "Update the engagement brief; version bumps only when content changes"},
		{"name": "get_notes", "desc": "Read the project's shared markdown notebook"},
		{"name": "set_notes", "desc": "Replace the project's shared markdown notebook"},
		{"name": "append_notes", "desc": "Append a markdown block to the project notebook"},
		{"name": "tag_flow", "desc": "Attach tags to a flow for triage/grouping"},
		{"name": "untag_flow", "desc": "Remove tags from a flow (others kept)"},
		{"name": "list_tags", "desc": "List tags in use with flow counts"},
		{"name": "create_finding", "desc": "Create a canonical evidence-first finding with structured reproduction blocks"},
		{"name": "record_finding_from_flow", "desc": "Atomic creation of a finding with the captured flow attached as reproduction proof"},
		{"name": "list_findings", "desc": "List finding summaries and readiness; filter by severity/status/tag"},
		{"name": "get_finding", "desc": "Read one complete finding before editing its envelope or evidence"},
		{"name": "list_finding_tags", "desc": "List tags in use on findings with counts"},
		{"name": "update_finding", "desc": "Update canonical finding fields or structured blocks"},
		{"name": "add_finding_poc", "desc": "Attach a captured flow with role and proof statement"},
		{"name": "add_finding_image", "desc": "Attach a real screenshot with role, proof, and provenance"},
		{"name": "classify_finding_image", "desc": "Reviewer relabel of an attached image as a browser/device capture without re-upload"},
		{"name": "render_flow_preview", "desc": "Render a flow as a provenance-labeled HTTP PNG and optionally attach it"},
		{"name": "render_flow_browser", "desc": "Render a flow's response in a real headless Chrome and optionally attach the screenshot as browser proof, with dialogs, console and exceptions"},
		{"name": "render_intruder_preview", "desc": "Render a recorded Intruder run as a PNG (timeline, distribution, race, strip) and optionally attach it as a labeled evidence render"},
		{"name": "render_evidence", "desc": "Render recorded authz, flow-diff, flow-waterfall or finding-chain evidence as a PNG and optionally attach it"},
		{"name": "remove_finding_poc", "desc": "Detach a PoC flow from a finding"},
		{"name": "delete_finding", "desc": "Permanently delete a finding (cannot be undone)"},
		{"name": "export_report", "desc": "Export canonical findings as Markdown, self-contained HTML, JSON or SARIF, optionally with credential headers masked"},
		{"name": "export_full_project", "desc": "Write a lossless portable archive of the whole project (DB + captured bodies) to a server-side .zip path"},
		{"name": "import_full_project", "desc": "Restore a full-project .zip archive into a new named project under ~/.interseptor/projects"},
		{"name": "vault_list", "desc": "List projects on the configured project vault"},
		{"name": "vault_backup", "desc": "Snapshot the active project and upload a revision to the vault"},
		{"name": "vault_import", "desc": "Download a vault project into a new local named project"},
		{"name": "vault_merge", "desc": "Download a vault project and merge into the active project (dryRun supported)"},
		{"name": "send_request", "desc": "Replay/mutate a request (Repeater)"},
		{"name": "start_intruder", "desc": "Run Sniper/Battering/Pitchfork/Cluster/Race payload attack"},
		{"name": "intruder_state", "desc": "Attack progress + results"},
		{"name": "list_codecs", "desc": "List project message codecs (encrypt/decrypt transforms)"},
		{"name": "test_codec", "desc": "Compile + match/decode a codec against a flow (no save)"},
		{"name": "save_codec", "desc": "Create/update a project message codec"},
		{"name": "delete_codec", "desc": "Delete a project message codec"},
		{"name": "get_flow_decoded", "desc": "App-layer decoded plaintext for a flow when a codec matches"},
		{"name": "encode_codec", "desc": "Re-encode edited plaintext to a wire body via a message codec"},
		{"name": "get_intercept", "desc": "Intercept state + hold queue"},
		{"name": "set_intercept", "desc": "Toggle request interception"},
		{"name": "set_response_intercept", "desc": "Toggle response interception"},
		{"name": "forward_request", "desc": "Forward a held request (optionally edited)"},
		{"name": "drop_request", "desc": "Drop a held request"},
		{"name": "forward_response", "desc": "Forward a held response (optionally edited)"},
		{"name": "drop_response", "desc": "Drop a held response"},
		{"name": "list_rules", "desc": "List match-&-replace rules"},
		{"name": "add_rule", "desc": "Add a request or response match-&-replace rule"},
		{"name": "update_rule", "desc": "Update a match-&-replace rule"},
		{"name": "delete_rule", "desc": "Delete a match-&-replace rule"},
		{"name": "list_ws_frames", "desc": "WebSocket frames for a flow"},
		{"name": "ws_send", "desc": "WebSocket Repeater: open a socket, send a message, read replies"},
		{"name": "list_scope", "desc": "List target-scope rules"},
		{"name": "add_scope_rule", "desc": "Add an in/out-of-scope rule"},
		{"name": "scope_from_url", "desc": "Add a target URL's host/scheme to scope (self-scope)"},
		{"name": "check_readiness", "desc": "Structured pre-flight checklist (proxy, scope, traffic, capture drops, tls_intercept, OOB, auth identities, login macro)"},
		{"name": "detect_ssl_pinning", "desc": "Diagnose SSL pinning / untrusted CA vs no traffic (mobile pentest)"},
		{"name": "get_settings", "desc": "Proxy/intercept settings"},
		{"name": "set_session", "desc": "Auth headers auto-applied to every send (keeps requests authenticated)"},
		{"name": "run_login_macro", "desc": "Run login macro — refresh session from login response"},
		{"name": "get_authz", "desc": "List authz test identities (roles)"},
		{"name": "set_authz", "desc": "Save authz identities (merge by name by default; mode:replace overwrites)"},
		{"name": "list_authz", "desc": "List authz identities with updatedAt/owner"},
		{"name": "add_authz_identity", "desc": "Add or update one authz identity by name"},
		{"name": "remove_authz_identity", "desc": "Remove one authz identity by name"},
		{"name": "authz_run", "desc": "Run authorization test (flowId or inScope:true)"},
		{"name": "list_authz_runs", "desc": "List persisted authz run history (newest first)"},
		{"name": "get_authz_run", "desc": "Read one persisted authz run: summary, normalized matrix, raw response"},
		{"name": "authz_differential", "desc": "Anonymous vs low-priv vs admin differential on one flow, with typed finding evidence"},
		{"name": "auth_timeline", "desc": "Read-only login/session/CSRF/MFA timeline for a login flow (hypothesis-labelled, values hidden)"},
		{"name": "authz_check_sessions", "desc": "Probe session validity per identity on one flow"},
		{"name": "cross_host_token_replay", "desc": "Replay endpoint to all in-scope hosts with a JWT — detects cross-env token confusion"},
		{"name": "oob_state", "desc": "OOB blind-callback catcher state + hits"},
		{"name": "oob_new", "desc": "Generate a new OOB callback URL/token"},
		{"name": "oob_set_base", "desc": "Set the public OOB base URL (ngrok/VPS/LAN)"},
		{"name": "oob_enable", "desc": "Enable the OOB interaction catcher (one-click)"},
		{"name": "get_flow_auth", "desc": "Extract Cookie/Authorization/XSRF from a flow for auth setup"},
		{"name": "promote_flow_to_authz", "desc": "Promote a flow's auth headers into an authz identity"},
		{"name": "set_login_macro_from_flow", "desc": "Capture a flow as the login macro (CSRF/session refresh)"},
		{"name": "set_login_macro", "desc": "Configure login macro (raw HTTP + target URL)"},
		{"name": "test_login_macro", "desc": "Dry-run login macro without applying session"},
		{"name": "decode", "desc": "Decode/encode (base64, url, hex, html, jwt, smart)"},
		{"name": "ca_info", "desc": "How to trust the CA for HTTPS"},
		{"name": "android_status", "desc": "ADB devices, LAN host, and device proxy state"},
		{"name": "android_setup", "desc": "One-click Android intercept setup (proxy + CA via adb)"},
		{"name": "android_teardown", "desc": "Clear Android proxy and optionally remove system CA"},
		{"name": "ios_status", "desc": "iOS simulators/devices + profile path"},
		{"name": "ios_setup", "desc": "One-click iOS intercept (simulator simctl + mobileconfig profile)"},
		{"name": "ios_install_ca", "desc": "Install CA on iOS Simulator via simctl"},
		{"name": "ios_ssh_status", "desc": "Jailbroken iOS SSH reachability and auth check"},
		{"name": "ios_ssh_setup", "desc": "Jailbroken iOS intercept setup via SSH (profile CA + proxy)"},
		{"name": "ios_ssh_install_ca", "desc": "Jailbroken iOS: open mobileconfig on device via SSH"},
		{"name": "host_stats", "desc": "Per-host flow/byte breakdown — use before prune_history"},
		{"name": "prune_history", "desc": "DESTRUCTIVE: prune flows by host and optional filters; dryRun first, undo window after"},
		{"name": "prune_undo", "desc": "Restore a pruned batch inside its undo window"},
		{"name": "prune_pending", "desc": "List prune batches still restorable"},
		{"name": "list_playbooks", "desc": "Markdown test guides that apply to a host/path/param"},
		{"name": "get_playbook", "desc": "Read one playbook in full, with its trust banner"},
		{"name": "match_playbooks", "desc": "Playbooks that apply to a captured flow, with the matching signal"},
		{"name": "record_playbook_coverage", "desc": "Record considered/run/found/dismissed against a surface"},
		{"name": "playbook_coverage", "desc": "Read the coverage ledger and per-playbook rollup"},
		{"name": "list_suppressed", "desc": "Requests dropped by the capture filters, per host — explains an empty History"},
		{"name": "list_abilities", "desc": "List installed Copy Abilities and their trust, enablement, UI slots, hooks, and actions"},
		{"name": "run_ability_action", "desc": "Invoke a Starlark action declared by a trusted, enabled Copy Ability"},
	},
}

func (h *metaAPI) apiMCP(w http.ResponseWriter, r *http.Request) {
	keys, err := h.st.ListAPIKeys()
	writeJSON(w, http.StatusOK, mcpDescriptorForRequestWithAuth(r.Host, err == nil && len(keys) > 0))
}

func (h *metaAPI) apiMCPCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, mcp.New(h.loopbackControlBase()).Capabilities())
}
