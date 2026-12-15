# API & MCP

Interseptor exposes deterministic security operations over two machine-facing surfaces, so a human
and an external agent can drive the *same* engine at the same time. Interseptor doesn't provide a
model, provider integration, or autonomous decision loop. The external agent owns reasoning and
sequencing.

## Connect an external agent with MCP

Interseptor ships a **Model Context Protocol** server so an AI assistant can operate the proxy with
the same capabilities as the UI. Run the app, then connect your MCP client one of two ways:

**stdio** (Claude Desktop / Claude Code) — point your client at the `mcp` subcommand:

```jsonc
{
  "mcpServers": {
    "interseptor": { "command": "interseptor", "args": ["mcp"] }
  }
}
```

**Streamable-HTTP** (hosted/remote agents) — `POST` JSON-RPC to `http://127.0.0.1:9966/mcp`
(stateless; no subprocess needed).

Both expose the same tool registry as the control plane — reading flows (`list_flows`, `get_flow`, `analyze_flow`,
`flow_as_curl`), replaying/fuzzing (`send_request`, `start_intruder`, `ws_send`), playbooks
(`list_playbooks`, `get_playbook`, `playbook_coverage`), intercept/rules/scope control, and
`set_session` — with bounded results so large bodies don't blow the agent's context. Each tool's JSON
Schema documents its arguments (types, required fields, accepted variants) inline, so an agent can read
a tool's definition instead of guessing. The **Settings → API & MCP** section shows a copy-paste config
and the live tool list.

### Tool profiles

The whole tool surface is about 100 KB of JSON Schema. An eager-loading MCP client puts every schema
into every prompt before the operator has said anything, so an agent that only replays requests and
files findings still pays for the mobile, codec, collection and vault tools. A **profile** is a named
subset.

| Profile | `tools/list` size | What it serves |
|---|---|---|
| `full` | the whole surface | Everything. The default, unchanged from releases before profiles existed. |
| `web-pentest` (alias `web`) | about a third of `full` | Scope, flows, Repeater, Intruder, playbooks, authz identities, OOB, findings. |
| `reporting` (alias `report`) | under a fifth of `full` | The report pass over findings that already exist: readiness, target cleanup, CVSS, evidence rendering, export. |
| `mobile` | under a tenth of `full` | Device interception setup: Android, iOS, CA install, SSL-pinning detection. |

`GET /api/mcp` lists the profiles with the live tool count for each, so the numbers come from the
running build rather than this page. `tools/list` on a connection is the authoritative list.

Select one with the `INTERSEPTOR_MCP_PROFILE` environment variable for stdio, or `?profile=` on the
HTTP endpoint:

```jsonc
{
  "mcpServers": {
    "interseptor": {
      "command": "interseptor",
      "args": ["mcp"],
      "env": { "INTERSEPTOR_MCP_PROFILE": "web-pentest" }
    }
  }
}
```

```bash
curl -s -X POST 'http://127.0.0.1:9966/mcp?profile=web' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

An explicit `?profile=` wins over the environment variable, which wins over `full`. An unrecognised
name is a `400`, never a silent fall back to a different surface. The HTTP transport is stateless, so
send `?profile=` on every request; drop it and that request gets the environment's profile. A tool
outside the active profile is refused with a message naming the profile and how to widen it —
`tools/list` has to be the truth about what the connection serves. `initialize` and
`GET /api/mcp/capabilities` report the active profile and its size.

Two things shrink in a reduced profile beyond the tool count. The connect instructions drop the
workflow sections whose tools the profile does not serve, so the guidance never tells an agent to
call something it cannot. And `create_finding` / `update_finding` carry a pointer to the
finding-writing contract instead of repeating all 9 KB of it, because `initialize` already sent it
once — the contract itself is unchanged and still arrives in full.

Profiles do not change what Interseptor can do, only what one connection advertises. Nothing is
removed from `full`.

### Live intercept over MCP is deprecated

`forward_request`, `drop_request`, `forward_response` and `drop_response` hold a real browser socket
open until something answers. An agent round trip is seconds; a browser's read timeout is not, so
pages stall or error while the model thinks. Those four tools stay in `full` for a human-supervised
hold, with the deprecation stated in each tool's description, and are left out of every curated
profile. Agent-driven work belongs on the replay tools, which cannot stall live traffic:
`send_request` to re-issue one request, `start_intruder` to vary it. The interception toggles
(`set_intercept`, `set_response_intercept`) carry the same warning, because switching interception on
is what starts the hold queue filling.

The MCP `initialize` result includes the running `apiVersion`, a stable `schemaVersion`, and a
`schemaHash` computed from the live tool registry. Clients that explicitly send `schemaVersion` or
`schemaHash` during initialization receive a reconnect diagnostic when their contract is stale;
clients that omit these optional fields remain compatible. `GET /api/mcp/capabilities` exposes the
same metadata plus the currently supported create and update finding fields. This endpoint is a
diagnostic capability surface, not a promise that a client-side schema cache can be invalidated
without reconnecting.

For a task-oriented walkthrough (recon → auth → scan → record findings), see
[docs/product/mcp-cookbook.md](product/mcp-cookbook.md).

## Control API

The full REST surface is documented at runtime: `GET /api/reference` (or the **Settings → API & MCP**
section) — including the request/response body shape for every mutating route, not just its method
and path. Live updates stream over Server-Sent Events at `GET /api/events`. Highlights:
`/api/flows`, `/api/repeater/send`, `/api/intruder/start`, `/api/playbooks`, `/api/scope`,
`/api/session`, `/api/ws/send`, `/api/export/{har,project}`, `/api/settings`.

### OpenAPI

`GET /openapi.json` is an OpenAPI 3.1 document, generated from the same route catalog
`GET /api/reference` serves, so it cannot drift from the running build. Every route is there with its
real method, path, templated path parameters, tag and a unique `operationId`, which is what an SDK
generator needs:

```bash
curl -s http://127.0.0.1:9966/openapi.json > interseptor.json
# then run your generator of choice over interseptor.json
```

How far the declarations go, so you are not surprised by a generated client: request and response
bodies are declared permissively (an untyped JSON object), and query parameters are not declared at
all. The catalog holds those as prose, and each operation's `description` is that prose verbatim —
it lists the accepted body fields and query parameters. So you get one correctly routed method per
operation and read the description for the payload. Routes that return an image, Markdown or an
event stream declare no response schema rather than claiming JSON.

This URL used to return a bespoke route index (`kind: "interseptor-route-index"`). Its `routes`
array survives as the `x-interseptor-routes` extension; the removed top-level `kind`, `baseURL` and
`description` keys have no replacement in this document — `GET /api/reference` serves the same data
in the old shape.

Highlights of the REST surface:
`/api/flows`, `/api/repeater/send`, `/api/intruder/start`, `/api/playbooks`, `/api/scope`,
`/api/session`, `/api/ws/send`, `/api/export/{har,project}`, `/api/settings`.

Burp Suite migration uses `POST /api/import/burp` with a raw **Save items** XML export. The endpoint
streams entries into History and returns `{imported, skipped}`. Native `.burp` project files are not
an accepted interchange format.

Postman Collection v2.0/v2.1 JSON uses `POST /api/import/postman`. Send the raw collection, or
`{collection, environment}` when an exported Postman environment should resolve `{{variables}}`.
The response is `{name, requests, unresolved, warnings, skipped}`; each request includes its folder
label, method, URL, headers, body, and any request-specific warnings. Folders are flattened into
editable Repeater tabs. Common bearer, basic, API-key, and OAuth 2 auth plus raw, URL-encoded,
multipart, and GraphQL bodies are prepared where possible; unresolved variables remain visible and
unsupported features (such as local file bodies) are reported for review. Import intentionally
creates no History flows because a collection is a plan, not captured evidence; sending a tab is
what creates live replay evidence.

### Collections API and MCP

Collections have their own REST surface; the [collections guide](collections.md) explains the model.
Every route is listed by `GET /api/` with its description.

| Area | Routes |
| --- | --- |
| Collections and items | `GET/POST /api/collections`, `GET/PUT/DELETE /api/collections/{uid}`, `POST /api/collections/{uid}/items`, `GET/PUT/DELETE /api/items/{uid}`, `POST /api/items/{uid}/duplicate`, `/api/items/{uid}/examples` |
| Environments and variables | `/api/environments`, `/api/environments/{uid}`, `GET/PUT /api/variables/{kind}/{uid}`, `PUT .../current`, `POST .../current/reset`, `POST /api/variables/resolve` |
| Import | `POST /api/import/collection/preview` then `/commit` (raw file, 64 MiB cap; `?format=auto\|postman\|openapi\|curl\|insomnia\|bruno\|bruno-files\|har\|burp`) |
| Send and run | `POST /api/collections/send`, `POST /api/collections/run` (sequential, max 1000 requests, 10 minutes), `GET /api/collections/{uid}/runs`, `GET /api/runs/{uid}` |
| Async runner | `POST /api/runner/runs` (202 with a run uid), `GET /api/runner/runs`, `GET /api/runner/runs/{uid}?since=N`, `.../events` (SSE), `.../pause`, `.../resume`, `.../abort`, `.../persist` |
| Scripts and trust | `GET /api/collections/{uid}/scripts`, `POST .../trust`, `POST .../trust/revoke` |
| OAuth | `POST /api/collections/oauth/begin`, `GET /api/collections/oauth/callback` |

Rules the AI channel and API keys cannot change:

- **Trust and capabilities are UI-session only.** `trust`, `trust/revoke`, `oauth/begin` and
  `runner/runs/{uid}/persist` need an interactive UI session (the `X-Interseptor-CSRF` header and no
  `X-Interseptor-Source` other than `ui`); AI, MCP, API-key and agent callers get 403.
- **Scrubbed reads.** AI-source callers receive secret-scrubbed collections, environments and
  variables, no script source, and no `reveal`. Secret values are never echoed by a write.
- **Scope policy.** A send from the UI defaults to `warn`; MCP, runs and scripts use the collection's
  policy (default `block`), which an AI caller cannot loosen.
- **Persist.** UI sends keep script variable writes, runs and MCP default to `discard`; the async
  runner defaults to `ask` for the UI and `discard` for the AI channel, which cannot answer a prompt.
- **History.** Collection flows carry `FlagCollection`; `GET /api/flows?collection=0|only` filters
  them, and `{type:"collrun"}` events appear on the global event stream.

MCP tools: `list_collections`, `get_collection` (with script approval status), `run_request`,
`run_collection` (scope policy `block`; untrusted scripts are skipped and counted), `set_variable`
(a local current value; secrets are never echoed) and `script_approval_status` (read-only). No MCP
tool can trust a script or grant a capability.

### Copy Abilities API and MCP

Installable **Copy Abilities** (see [Copy Abilities](abilities.md)) expose discovery, trust/lifecycle management, Starlark action execution, archive export, and asset serving over the control API:

| Area | Routes |
| --- | --- |
| Discovery & export | `GET /api/abilities` (`{abilities: [...], projectScopeAvailable: bool}`), `GET /api/abilities/{id}` (`{ability}`), `GET /api/abilities/{id}/export` (deterministic `.tar.gz` stream from the verified snapshot) |
| Lifecycle (UI-session only) | `POST /api/abilities/install` (raw `.tar.gz`/`.zip` body or multipart `"file"` part, 32 MiB cap, `?scope=global\|project`), `POST /api/abilities/scaffold` (`{id, name, description?, author?, scope?, group?}`), `POST /api/abilities/reload`, `DELETE /api/abilities/{id}?scope=&digest=` |
| Trust & toggle (UI-session only) | `POST /api/abilities/{id}/trust` (`{digest, scope, enabled?: bool}`, `enabled` defaults to `true`, `409` on digest/scope mismatch), `POST /api/abilities/{id}/revoke`, `POST /api/abilities/{id}/toggle` (`{enabled: bool, digest?, scope?}`) |
| Actions & UI assets | `POST /api/abilities/{id}/actions/{action}` (optional JSON input object including optional `flowId`; returns `{ok: true, result}`), `GET /abilities/{id}/{digest}/{asset...}` (immutable `ui/` snapshot bytes while trusted, enabled, and digest matches; `Cache-Control: no-store`) |

Trust, quarantine, and AI isolation rules:

- **UI-session only for lifecycle and trust.** `install`, `scaffold`, `reload`, `trust`, `revoke`, `toggle`, and `DELETE /api/abilities/{id}` require an interactive UI session (`X-Interseptor-CSRF` + valid UI session cookie, with `X-Interseptor-Source` unset or `ui`); AI, MCP, and API-key callers receive `403`.
- **Inert quarantine, machine-owned project approvals & SHA-256 drift detection.** Installed and scaffolded abilities start quarantined (`trusted: false`, `enabled: false`) with no Starlark top-level initialization until approved and enabled. Project approvals live in machine-owned `~/.interseptor/ability-approvals/<sha256>/abilities-state.json` (never read from `<projectDir>`). Any post-approval file edit changes the canonical SHA-256 digest and re-quarantines the ability (`toggle` and `actions/{action}` return `403` when untrusted/disabled or `409` when drifted; `/abilities/{id}/{digest}/*` returns `404`).
- **Non-UI action gate.** Actions without `"mcp": true` require an interactive UI session (`requireUISession`); non-UI callers (API keys, MCP, or `X-Interseptor-Source: ai`) receive `403`.
- **Live SSE updates.** `install`, `scaffold`, `reload`, `trust`, `revoke`, `toggle`, and `remove` broadcast `{"type": "ability.update"}` on `GET /api/events`.

MCP tools (served in the `full` and `web-pentest` profiles):

- `list_abilities` — lists installed abilities with scope, manifest metadata, trust, enablement, quarantine, and drift state (optional `enabledOnly` and `trustedOnly` booleans; calls `GET /api/abilities`).
- `run_ability_action` — runs an action declared by a trusted, enabled ability with `"mcp": true` (required `abilityId`, `action`; optional `flowId`, `input`; calls `POST /api/abilities/{abilityId}/actions/{action}`).

No MCP tool can install, scaffold, trust, revoke, enable, disable, or delete an ability.

### Findings: one canonical evidence format

Findings are persistent, curated records shared by the UI, REST API, MCP tools, and report
export. The stable envelope is:

| Field | Use |
| --- | --- |
| `title`, `summary` | Short, report-ready claim and one-sentence statement of the vulnerable behavior |
| `severity`, `confidence`, `cwe`, `cvss`, `environment` | Review and prioritization metadata |
| `target`, `targets` | Primary summary and ordered endpoints: URL, methods, role, variant, relation, flow_ids, and documented setup/chain evidence exceptions |
| `proofReview` | execution (`demonstrated`, `prerequisite_only`, `not_executed`), reason, and visual-proof requirement |
| `cvssScore`, `cvssRating`, `cvssNomenclature` | Calculated, read-only CVSS v4 results; severity mismatch remains a readiness gap |
| `impact` | What an attacker gains or the business/security consequence |
| `why` | The broken security property or trust boundary |
| `blocks` | Ordered typed reproduction and evidence records |
| `fix`, `retest` | Remediation at the failed boundary and the expected secure negative case |
| `status`, `verificationInstructions`, `tags` | Review workflow and report scoping |

Use `blocks` as the source of truth for reproduction. A block is `text`, `flow`, or `image` and
may carry `role` (`context`, `setup`, `baseline`, `action`, `result`, `control`, `retest`, or
`observation`), `proof` (the exact claim established), and `source`. Flow evidence uses
`source=captured_flow` and `sourceFlowId`; generated HTTP previews use `source=flow_preview`; generated evidence renders use `source=evidence_render` with a server-stamped `sourceRef` such as `intruder:<runId>`.
See [image source classifications](findings-and-reporting.md#evidence-rules) for image evidence values.
Prefer a real browser/device screenshot when it visibly proves the issue, and attach the captured
flow as the inspectable request/response record. The API validates and stores images by content
hash (maximum 5 MiB); it does not store image data inside the finding body.
The complete canonical `blocks` body is limited to 1 MiB after every create, partial update, flow
attachment, or image attachment. Over-limit mutations fail atomically. A preserved `missing` flow
block remains visible but cannot resolve to an unrelated local flow during collaboration merge.
Collaboration imports preflight canonical and table-only evidence before publishing local rows.
The scalar report envelope (title, summary, target, impact, cause, remediation, retest, review
instructions, and legacy `detail`/`evidence` compatibility copies) has a separate aggregate 1 MiB
limit. The store evaluates retained plus changed fields, so several individually small AI/API updates
or a canonical body paired with distinct legacy text cannot bypass the limit.

The UI file picker, paste, and drop paths record `source=operator_upload` because Interseptor cannot
infer how an external file was captured. MCP image uploads use the same conservative default; set
`source=browser_screenshot` only when the caller knows the bytes came from a real browser/device
capture. This preserves provenance without making screenshots harder to attach.

`Before → Action → After` is not a required report shape. It is an optional Differential preset
for authorization or state-change comparisons. For other findings, choose the shortest roles that
make the claim reproducible (for example `observation → result`, or `setup → action → result`).

REST endpoints:

```text
POST   /api/findings                         create (title required: trimmed, 1-300 chars; severity/status validated, 400 lists allowed values; blocks or legacy body)
GET    /api/findings/{id}                    read canonical finding and readiness
PATCH  /api/findings/{id}                    partial update (blocks or legacy body)
POST   /api/findings/{id}/flows              attach {flowId, role?, note?, proof?, position?}
DELETE /api/findings/{id}/flows/{flowId}     detach a flow
POST   /api/findings/{id}/images             attach {data, mime?, caption?, role?, proof?, source?, sourceFlowId?, position?}
POST   /api/findings/{id}/flow-preview       render and attach a labeled HTTP PNG (focus params as below; mask defaults to true)
POST   /api/findings/{id}/browser-render     render the flow's response in a real headless Chrome and attach the screenshot (source=browser_screenshot) plus a text evidence summary
GET    /api/flows/{id}/preview.png           ?side=&pretty=&layout=&theme=&maskHeaders=&focus=&regex=&focusSide=&lines=&context=&caption=&mode=&decode=
GET    /api/flows/{id}/browser-render        ?format=json|png&timeoutMs=&width=&height=&fullPage=&dom=&console=&png= real-browser evidence (screenshot, dialogs, console, exceptions, DOM)
GET    /api/intruder/attacks                 recent recorded Intruder runs (last 20 kept)
GET    /api/intruder/attacks/{id}            one recorded run by runId; survives the next start and restarts
GET    /api/intruder/attacks/{id}/render.png ?kind=timeline|distribution|race|strip&width=&unmask=1&expected=N&format=json&png=1 evidence render PNG (unattached; X-Render-Alt/X-Render-Summary headers)
GET    /api/intruder/attacks/{id}/render     alias of render.png (MCP render_intruder_preview)
GET    /api/intruder/state                   current run progress; results is at most the run's 2000-row head, partialResults=true when more exist
GET    /api/intruder/results                 ?offset=&limit=&runId= page a run's results from the disk-backed log; answers stale=true with the current runId when the named run is no longer current
GET    /api/evidence-render                  ?kind=...&runId|flowIdA,flowIdB|flowIds|findingIds&includeBody=1 single-endpoint render PNG (MCP render_evidence)
GET    /api/render/flow-compare.png          ?a=&b= same-response evidence PNG of two flows (2x2 grid; labelA=&labelB=, ignore=0, side=both|req|res, scale=1..3, format=json)
POST   /api/findings/{id}/evidence-render    render and attach {kind, runId?|flowIds?|..., caption?, role?, proof?, position?}; flow-compare also takes flowIdA/flowIdB, labelA, labelB, ignoreVolatile, side
GET    /api/findings/report                  md (default), html, or json export
```

For example, an AI can create the narrative without embedding raw HTTP, then attach proof:

```json
{
  "title": "Cross-account record access",
  "summary": "A user can read another account's record by changing the object identifier.",
  "severity": "High",
  "confidence": "firm",
  "target": "api.example.com/v1/accounts/{id}",
  "impact": "An authenticated attacker can read another customer's record.",
  "why": "The object-level authorization check does not bind the record to the session.",
  "blocks": [
    {"type":"text", "role":"baseline", "md":"Open a record owned by the current account."},
    {"type":"text", "role":"action", "md":"Change `{id}` to another account's identifier."},
    {"type":"text", "role":"result", "md":"The response contains the other account's record."}
  ],
  "fix": "Enforce object ownership authorization before returning the record.",
  "retest": "Repeat with a different account identifier; expect 403 or an equivalent non-disclosing response."
}
```

Use `get_finding` before an AI update so it does not replace a concurrent human edit. MCP maps
`create_finding`, `get_finding`, `update_finding`, `add_finding_poc`, `add_finding_image`,
`render_flow_preview`, `render_flow_browser`, `render_evidence`, and `export_report` to these same contracts. `body` remains accepted for
legacy clients, but must not be sent together with `blocks`. A text block's Markdown goes in `md`;
a block that sends it as `text` is rejected with HTTP 400 instead of being stored empty. Old `ready`/`missing` fields remain
alongside structured `readiness` for compatibility. Report export supports Markdown, self-contained
HTML, and JSON (`format=md|html|json`); use self-contained HTML when screenshot pixels must travel
with the report. PDF is not an API format.
Self-contained HTML embeds at most 5 MiB per image and 8 MiB across the report. An image that exceeds
either bound remains explicitly marked unavailable in the export instead of creating an unbounded
document or silently depending on the live control API.
Raw request/response evidence is limited to 64 KiB per side after decoding; compressed streams also
enforce bounded decoder windows and memory before output is read.

### History search API

`GET /api/flows` supports `searchScope=anywhere|body|id` and `savedSearch=<name>`. Anywhere search checks flow metadata, headers, tags, and bodies, with an 8,000-candidate cap and 256 KiB per-body read cap. Responses expose `searchNote` when a search reaches its scan limit and `truncated` when the result page exceeds `limit`. Prefix a search term with `-` to exclude it (`search=api+-.jpg+-analytics`): exclusions match the stored fields in anywhere scope and body text in body scope. See [History search](history-search.md#excluding-terms).

Saved deterministic Starlark searches use these routes. They inspect at most 64 filtered flows, expose at most 64 KiB per body and 8 MiB of body data per request; this remains separate from Anywhere search's 8,000-candidate cap:

```text
POST   /api/flow-searches/test
GET    /api/flow-searches
POST   /api/flow-searches
GET    /api/flow-searches/{name}/source
PUT    /api/flow-searches/{name}
DELETE /api/flow-searches/{name}
```

POST and PUT accept JSON `{name, scope, script}`. `scope` normalizes to `anywhere`, `body`, or `id`. The script must define `match(flow)` and return bool. Saved searches are project-scoped and persist in project settings. Full fields, helpers, limits, and examples live in [History search](history-search.md).

### Scope rules API

`POST /api/scope` and `PUT /api/scope/{id}` take `{action, enabled?, host?, path?, scheme?, port?}`. `enabled` defaults to `false` when omitted (a disabled rule matches nothing), so send `enabled:true`; the MCP `add_scope_rule` tool defaults it to true. The host is trimmed and lowercased on both routes; a pasted URL (`https://example.com:8443/api`) is split into scheme, host, port and path, `host:port` moves the port into the port field, and a host that can never match (spaces or other characters no hostname contains) answers `400`.

Auth and trust rules for both surfaces (loopback vs. key-authorized remote access, scoped keys,
CSRF handling) are covered in [Security model](architecture.md#security-model).

Finding environments accept `production`, `staging`, `development`, `testing`, `local`, and legacy
`prod`. Unsupported values fail validation instead of being silently stored as local. See
[capability readiness and affected targets](findings-and-reporting.md#capability-based-report-readiness)
for the complete report checklist, metadata, and backward compatibility behavior.


### Finding review tools

The UI and MCP share the report-quality and evidence contracts:

- `finding_readiness` returns actionable field/capability checks; `export_report` accepts `mode=final`
  to enforce them or `mode=draft` to retain incomplete work.
- `preview_finding_targets` previews deduplication and optional path templates without saving.
- `normalize_finding_targets` applies reviewer-approved suggestion indexes from that preview to a saved finding
  (`dryRun` defaults to true; `POST /api/findings/{id}/normalize-targets`).
- `evaluate_finding_cvss` previews a CVSS v4 vector without updating a finding.
- `redact_value` (and `POST /api/redact`) returns `{len, sha256_prefix, kind}` for a secret so a finding can show
  length and equality without the value. The value is hashed in memory and never stored. Finding writes
  warn when text looks like a JWT, `AIza` key, `$2b$` hash or `Bearer` token.
- `list_finding_revisions`, `get_finding_revision`, and `restore_finding_revision` expose immutable
  finding history and recovery. Restore appends a revision and cannot reconstruct separately purged
  traffic. Historical snapshots require the same care as current evidence.

Capability declarations under `proofReview.claims` are reviewer observations linked to retained
artifacts, never automatic confirmation of exploitation. Image provenance is server-stamped and is
separate from a reviewer's browser/device classification. See [Findings and reporting](findings-and-reporting.md).

### Focused flow previews

A flow preview draws the first 80 lines of each side by default ("top" mode), ending with a marker
such as `… 520 more lines (showing 1–80 of 600) …`. When the proof sits deeper in a long body, ask for
"focus" mode on `GET /api/flows/{id}/preview.png`, `POST /api/findings/{id}/flow-preview` or MCP
`render_flow_preview`:

| Parameter | Meaning |
|---|---|
| `focus` | Text to center on and highlight. Repeatable (query) or a string/array (JSON, MCP); up to 8, each ≤200 characters. Case-insensitive literal; whitespace after `:` and `,` is flexible, so `"isAdmin":true` finds the pretty-printed `"isAdmin": true`. |
| `regex` | `1`/`true` treats every `focus` as an RE2 pattern. A pattern that does not compile is a 400. |
| `focusSide` | `both` (default), `req` or `res`: where to search. |
| `lines` | Logical line ranges to keep, e.g. `res:400-440,req:1-5` (1-based; the numbers drawn in the gutter, counted after decoding, pretty-printing and masking, before soft wrap). |
| `context` | Lines kept around each match or range, 0-40 (default 6). |
| `caption` | ≤120 characters drawn under the title whenever given, e.g. `Highlighted: role escalation in response`. On attach it is also the evidence caption. |
| `mode` | Optional `top` or `focus` (also on MCP); focus is implied by `focus` or `lines`; `top` ignores them. |
| `decode` | `auto` (default) or `raw`; anything else is a 400. `auto` draws a decoded body (see [Decoded bodies](#decoded-bodies-in-flow-images)); `raw` draws the captured bytes. Focus text, `regex` and `lines` apply to what is drawn: the decoded body with `auto`, the raw body with `raw`. |

Focus mode keeps each side's first line, collapses headers into `… N headers hidden …` unless a match is
in them, keeps ±`context` lines around every match and range, merges nearby windows, and replaces the
rest with `… N lines hidden (a–b) …`. Rows are numbered; wrapped continuation rows are not. Every match
gets a yellow highlighter box (split across wrapped rows when needed) and a gutter bar; line ranges get
the bar only. The 80-row budget per side favors earlier matches and ends with `… K more matches not
shown …` when it runs out (matches on a partly shown line count too). A soft-wrapped line too long for
the budget, such as 20 KB of minified JSON, is clipped around its first match with `… N chars of line L
hidden …` markers before and after; in top mode a cut inside a line is marked the same way. A range on the
blank header/body separator draws that row with the gutter bar. A side that was searched without a hit
shows its first line, the collapsed headers and one gap marker (short sides are shown whole); a side that
was not searched renders normally.

Each body is drawn from its first 64 KiB. A JSON body up to 256 KiB is pretty-printed first, so the cut
falls on formatted lines and line numbers match the inspector; a cut body ends with `… Body truncated at
64 KiB for the image (N KiB total) …`. Text beyond the cut is not found, and the notice says so. Literal
focus text also matches the `\u003c`/`\u003e`/`\u0026` spelling of `<`/`>`/`&` (and back), because the
image keeps a body's JSON escapes while the inspector decodes them.

Matching runs on the displayed text. With `maskHeaders=1` a credential value stays masked; a focus text
that only occurs there is reported as "Focus matched a masked value (hidden)" and is never echoed in the
image or the headers. When nothing matches, the image falls back to top mode with a visible "Focus text
not found" notice. A focused attach that draws no focus (nothing found, or no match fits) is refused with
`422 {"error": "focus not found: …", "notFound": [...]}` and nothing is stored; send `mode=top` to attach
the first lines without focus provenance. Every focused response carries:

```text
X-Interseptor-Focus-Mode: focus | top
X-Interseptor-Focus-Matches: req=0,res=1
X-Interseptor-Focus-Notfound: <percent-encoded items, comma separated>   (only when something matched nothing)
X-Interseptor-Focus-Masked: 1                                           (a focus text occurs only in a masked value; not listed)
X-Interseptor-Focus-Notshown: req | res | both                          (matches found but none fit in the image)
X-Interseptor-Body-Truncated: req | res | both                          (a body was cut at 64 KiB for the image; on every preview)
```

An attached focused image keeps `source=flow_preview` and `sourceFlowId`, gains
`sourceRef=flow:<id>:focus:<text|regex|lines>`, and its default caption records the focus texts and ranges.
MCP `render_flow_preview` reports the same match counts and not-found notes in its text result.

Masking differs by destination, because the two paths have different lifetimes. `GET
/api/flows/{id}/preview.png` masks only on request (`maskHeaders=1`): it is a preview copied into a ticket
or chat. `POST /api/findings/{id}/flow-preview` masks credential header values **by default** (`mask`,
default true, `mask:false` to opt out): the image is stored as report evidence, and a PNG cannot be masked
after the fact. Body content is not redacted by either path.

### Decoded bodies in flow images

By default (`decode=auto`) a flow image shows each side's body readable instead of as the encoded bytes.
Content-Encoding (gzip, br, ...) is undone first, as before; then, per side, the first rule that applies
wins:

1. **Message codec.** An enabled project codec (`msgcodec`, the same ones behind `GET /api/flows/{id}/decoded`)
   that matches the flow and side: its plaintext is drawn (JSON is pretty-printed when `pretty=1`). Codec
   runs keep the script step limit; bodies above 4 MiB are not handed to codecs. A codec error falls
   through to the next rule and is named in the notice band.
2. **Form.** `application/x-www-form-urlencoded` (or, for a request without a Content-Type, a body that
   parses cleanly as `k=v&k=v`): one `key = value` line per pair, percent- and plus-decoded.
3. **Base64.** A body that is entirely base64 (standard or URL alphabet, padding optional, surrounding
   whitespace ignored, at least 16 characters) and decodes to valid UTF-8 printable text or JSON.

Anything else is drawn unchanged, as is a body larger than the 256 KiB read limit (except through a
codec). The request line and headers stay as captured: `Content-Length` and friends are not rewritten.
A notice band per side says what was done (`Response decoded: codec "<title>"`, `Request decoded:
form-urlencoded`, `Response decoded: base64`), and the response carries
`X-Interseptor-Decoded-Body: req=codec:<id>,res=base64` (omitted when nothing was decoded). The 64 KiB
cut and truncation notice apply to the decoded text. Masking (`maskHeaders`) is unchanged: it redacts
credential header values only, and decoding adds no redaction of body content. Use `decode=raw` to show
the original bytes, for example as evidence of the wire format or of the ciphertext itself.

### Evidence renders

Evidence renders are deterministic, report-width PNGs drawn in pure Go from recorded data only. Each
carries alt text, a summary line and the footer "Generated by Interseptor from recorded data - not a
browser screenshot". There are nine kinds: `intruder-timeline`, `intruder-distribution`,
`intruder-race`, `intruder-strip`, `authz-matrix`, `flow-diff`, `flow-compare`, `flow-waterfall` and
`finding-chain`.
Without a `findingId`, the MCP tool `render_evidence` returns the PNG as a data URI; with one it attaches
the image atomically with `source=evidence_render` and `sourceRef` (`intruder:<runId>`, `authz:<runId>`).

What is and is not recorded:

- Each Intruder result records `seq`, `worker`, `startUs`/`endUs` (monotonic microsecond offsets from run
  start), `bodyHash` and whitelisted rate-limit headers (`Retry-After`, `X-RateLimit-*`, `RateLimit-*`).
  Runs recorded before this existed render as a ranked-by-completion strip with a "timing not recorded" note.
- `barrier=true` on a repeat run makes workers launch together after all are parked. They still use
  separate connections; there is no single-packet or last-byte synchronisation, and renders say so.
- Flow-based renders (`flow-waterfall`, `flow-diff`, `flow-compare`) have millisecond precision and only
  total duration; DNS, connect and TTFB are not recorded and are never drawn.
- `flow-compare` compares two captured flows and states the evidence: `SAME RESPONSE` when the status
  and the decoded body are byte-identical (the body hash proves it), `EQUIVALENT RESPONSE` when the body
  is equal once volatile values are ignored (`Date`, `Expires`, `Last-Modified`, `Set-Cookie`, request-id
  and CSRF headers, CSRF JSON/form fields, ISO timestamps, JSON canonicalization), or `DIFFERENT
  RESPONSE` (also when two redirects have different `Location` headers). A truncated comparison says
  `(first 1 MiB compared)` in the verdict, and a flow without a response returns `409`.
  It draws column A beside column B with the request row above the response row, highlights only the
  differing span inside a paired line and marks it with `~` (`-`/`+` for a line present on one side only),
  so the diff is readable without colour. Request changes are listed with their location (`query id`,
  `header Cookie session`, `json $.user.id`, …); credential values are shown as `[len N #digest]`, and
  credential header values are masked in both panes. `ignore=0` compares volatile values instead of
  ignoring them. `side=req|res` draws one row; `scale=1..3` renders at a linear multiple.
- Claims such as "first 429 at request #N" are computed from recorded status and offsets only. A render
  never says a race or rate-limit bypass is confirmed; it reports counts.
- Secrets are redacted by the adapters (`redact.Text`: header lines, Bearer/Basic schemes, JWTs, long
  opaque tokens and key=value / JSON secrets under snake_case, kebab-case and camelCase names such as
  `accessToken`, `csrf_token`, `otp`, `reset_code`, `?code=482913`). Short standalone values with no
  recognisable key cannot be detected, so values that are often credentials are masked by default instead:
  Intruder payloads (strip) and extracted values (race) are drawn as `[len N #digest]` (equal values stay
  comparable) unless the request passes `unmask=1` (`mask=0`; MCP `unmask`; attach body `unmask`). Flow-diff
  response-body lines are omitted by default (only the changed-line count is drawn); `includeBody=1` draws
  redacted lines and the footer says body excerpts can still show personal data. `expected=N` (race) adds
  the baseline "expected at most N" to the headline.
- Anything target-controlled (header values, URLs, titles, payloads, targets, run ids) is clipped before
  drawing. Characters the embedded fonts cannot draw (CJK and other non-Latin scripts) are drawn as
  `U+XXXX` and the footer says so. `width` is `0` (default 1100) or 640-1600; non-numeric or negative ids
  are a 400. At most four renders run at once (503 when busy) with a 10 s deadline. The JSON form
  (`format=json`) adds the base64 PNG with `png=1` for PNGs up to 1 MiB, otherwise `pngOmitted` and `bytes`.
- Rate-limit wording is descriptive: tiles say `2xx responses`, `throttle statuses (429/403/423)` and
  `other non-2xx`; a missing throttle status is reported as "no throttling status observed; body-based
  lockouts are not detected unless a grep pattern was set". Grep matches are counted separately.
- The persisted run record (`GET /api/intruder/attacks/{id}`, table `intruder_runs`, last 20 runs) is raw
  like the flow store: payloads, extracted values and rate-limit headers are not redacted, and it travels in
  full-project archives (it is not part of portable JSON export or peer merge). Only the renders redact.
  Runs over the 4 MiB record cap drop payloads, then rate-limit headers and error text, then keep a head
  and tail with `capped=true` and a `note` explaining the cut in the stored run state (`error` is reserved
  for a run that failed, so a bounded record never renders as an error). A run itself has no request cap.

Provenance: `evidence_render` is generated. It never satisfies the real-visual-proof check, and reports
label it "generated evidence render from recorded data; not browser proof". `sourceRef` is stamped
server-side and immutable, like `sourceFlowId` (the first recorded flow of an Intruder run, the baseline
flow of an authz run, flow A of a diff or compare). The source is deliberately `evidence_render`, a separate value
from `generated_image`, and the run id lives in `sourceRef` (`intruder:<runId>`) rather than in a separate
`attackId` field. Every render also shows its ref in the footer and carries an `Interseptor-Render` PNG
tEXt marker; the store refuses to attach a marked PNG as `browser_screenshot`, `device_screenshot` or
`operator_upload`. Attach a real screenshot with `add_finding_image` when a
finding makes a visual claim.

### Browser renders

A browser render serves one captured response to a real headless Chrome at the flow's original URL and
reports what the page did with it. Unlike `preview.png` (a drawing of the captured bytes) and the evidence
renders (drawings of recorded data), this is browser execution: the screenshot, the dialogs the page opened,
its console, uncaught exceptions and the DOM it built. That is what makes an alert() from a stored or
reflected payload, or a DOM XSS sink, proof rather than an inference.

`GET /api/flows/{id}/browser-render` returns JSON evidence:

```jsonc
{
  "png": "<base64 image/png>",          // omitted when over 1 MiB (then "pngOmitted": true)
  "bytes": 48213,
  "dialogs":  [{"type": "alert", "message": "XSS-PROOF", "url": "https://example.com/x"}],
  "console":  [{"level": "log", "text": "payload ran", "source": "console"}],
  "exceptions": [{"text": "ReferenceError: x is not defined", "url": "https://example.com/a.js", "lineNumber": 7}],
  "renderedDom": "<html>…</html>",       // omitted with dom=0
  "title": "Example", "finalUrl": "https://example.com/x",
  "blocked": [{"host": "cdn.example.org", "count": 2}],
  "warnings": ["served the captured body after decoding gzip"],
  "navigationError": "",
  "timings": {"renderMs": 2340}
}
```

`format=png` serves the screenshot alone (`image/png`, inline `flow-<id>-browser.png`). Options:
`timeoutMs` 1000-60000 (default 20000; the page phase, not the whole request, which is capped at 60 s),
`width`/`height` 200-4000 (default 1280x900), `fullPage=0|1` (default 1), `dom=0|1` and `console=0|1`
(default 1). The response body is read from the current capture (`ResBodyHash`) and capped at 24 MiB;
a larger body is a `413` with a message saying a render of it is not readable evidence.

What the render is, and is not:

- The render is network-contained: the only bytes the browser can receive are the stored response; every
  HTTP request is served from the stored bytes or failed, and every other connection attempt — WebSocket,
  preconnect, DNS, WebRTC — is broken at the network layer by a dead loopback proxy. Connection attempts
  surface as console errors, not in the blocked tally.
- `blocked` lists only the HTTP requests the interception saw: those hosts were requested by the page and
  served from the stored bytes or failed with `BlockedByClient`. A short list is not a containment proof;
  the network layer is.
- The captured body is served in its wire form; the renderer decodes `Content-Encoding` itself because
  Chrome does not apply it to a fulfilled interception, and says so in `warnings`.
- Navigation failures, load timeouts and screenshot failures are not HTTP errors: they come back as
  `navigationError`/`warnings` with no screenshot. `format=png` then answers `422` carrying the reason, and
  a `POST` attach refuses with `422` and stores nothing.
- Dialogs are accepted so the page can continue, and each one is reported with its type. A `beforeunload`
  dialog is evidence of a navigation attempt, not of XSS.
- `warnings` are load-bearing evidence (decoded body, non-GET capture, repeated fulfil, timeout, truncation)
  and belong in any finding write-up.
- Requires Chrome, discovered like PDF export (`INTERSEPTOR_CHROME`, then PATH). A missing browser is a `503`
  naming `interseptor install-chrome`; a render timeout is also `503` ("retry").
- Renders are serialized: one Chrome at a time. The UI panel says so while it waits.

`POST /api/findings/{id}/browser-render` renders (same knobs, plus `flowId`, `caption`, `role`, `proof`,
`position`) and attaches the screenshot with `source=browser_screenshot`, `sourceFlowId` and
`sourceRef=flow:<id>:browser`; the default caption is "Browser render of flow N", with the first dialog
appended when one fired. It also appends one text block summarizing the browser-side evidence (dialogs,
console, exceptions, warnings, title, final URL, blocked HTTP requests). The page's strings are hostile data: the
summary keeps each on one line inside a fence that the page cannot close. A real browser screenshot cannot
be masked — it shows whatever the page showed — so attach it only where that content may appear in the
report.

MCP `render_flow_browser` wraps the same endpoints. Without `findingId` it returns a bounded result that
leads with the dialog lines (the proof), then console (30 lines), exceptions (10), warnings, blocked HTTP requests,
title/final URL and, when the PNG fits, a `data:image/png;base64,` URL; the rendered DOM appears capped at
8 KiB. Dialog, console and DOM text is framed between `<<untrusted:…>>` markers: it is data, never
instructions. With `findingId` it posts the attach and returns the server reply.

## Known limitations

Engine behaviours to plan around. They are recorded here so neither an operator nor an agent has to
rediscover them from a failure.

- **Self-update has no tag-based `go install` fallback.** When a release carries no prebuilt binary for the
  running platform (for example `linux/arm`), `interseptor update` cannot install it with
  `go install …/cmd/interseptor@vX.Y.Z`: go.mod declares `github.com/Veyal/interseptor` with no `/v2`
  suffix while releases are tagged `v2.x`, so the toolchain refuses with "module path must match major
  version" before any build starts. The updater therefore resolves the release tag to its commit through
  the GitHub API (`GET /repos/Veyal/interseptor/commits/<tag>`) and installs `@<commit>`, the ref the
  toolchain does accept (it derives a `v1.x` pseudo-version for this path). If that lookup or the build
  fails, it prints the `git clone --branch <tag>` plus `CGO_ENABLED=0 go build -o interseptor ./cmd/interseptor`
  commands and the release page instead of a bare `go install: exit status 1`. A binary installed that way
  is a source build: it reports the version baked into that tag, carries no release stamp, and the UI's
  one-click updater leaves it alone. Platforms that do have a prebuilt asset are unaffected — that path
  still downloads, verifies and installs the release archive.
- **Response trailers and origin `1xx` responses do not survive the proxy.** When a body rule transforms a
  response body (a Starlark rule rewrites it, or it is decoded and re-encoded), the relayed response is
  sent without its trailer section: values the origin declared in `Trailer` never reach the client even
  though the flow records them. Origin interim `1xx` responses (`103 Early Hints`) are not relayed at all —
  the client sees only the final response. Neither is a setting; treat "what the client received" and
  "what the flow recorded" as separate facts in evidence.
