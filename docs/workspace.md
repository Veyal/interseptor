# Workspace guide

The sidebar follows the same groups as the app: Capture, Test, Recon, Report, and Configure.
On a narrow window, use the tool picker to reach the same panels. The project badge identifies
the active workspace; check it before changing stored data.

## Find the right menu

| Group | Menu | What belongs here |
|---|---|---|
| Capture | Proxy | Captured HTTP history, filters, notes, request/response inspection, and WebSocket frames. |
| Capture | Intercept | Requests and responses currently held by the proxy. |
| Test | Repeater | Editable request tabs and their response history. |
| Test | Intruder | Configured request variations and run results. |
| Recon | Playbooks | Markdown test guides the connected agent reads and executes, with a coverage ledger. |
| Recon | Map | Hosts, paths, and relationships derived from captured traffic. |
| Report | Findings | Evidence records, review state, revisions, and report export. |
| Report | Notes | The project's reference notebook: credentials, created data, access matrix. |
| Report | Activity | Recorded agent actions and their results. |
| Configure | Abilities | Installed Copy Abilities, trust approval, enable/disable toggles, and archive install/export. |
| Configure | Settings | Connections, scope, integrations, session settings, and project data. |

Use **Jump to…** in the top bar, or **Ctrl/⌘+K**, to find a panel. Context actions belong to
the selected item; global settings stay in [Settings](settings.md).

## Inspect captured traffic

Open **Proxy** and select a History row. The inspector shows the request and response for that
capture. Search and filters narrow the list without editing stored traffic. Notes and tags help
you find an observation later; see [History search](history-search.md).

**Copy as PNG** in the inspector (bottom dock) and the flow drawer (side dock) copies the selected
flow as one image, request above response, ready to paste into Notion or a report. It uses the same
server-rendered preview as Findings (`GET /api/flows/{id}/preview.png`) and follows the active UI
theme: light renders light, dark and high contrast render dark. Browsers only allow image copy on
HTTPS or `localhost`; over plain HTTP (for example a Tailscale `http://` address) the toast says so and
offers **Download** instead.

**Compare two flows as evidence:** select exactly two History rows and choose **Render image →
Compare: same response?** (also in the Diff modal and the command palette). It draws both requests and
both responses side by side, highlights what changed, and states `SAME`, `EQUIVALENT` or `DIFFERENT
RESPONSE`, so you can prove that changing a parameter (user id, cookie, tenant) still returns the same
data. Label the two sides, then download it, copy it, or attach it to a finding. See
[Same-response evidence](findings-and-reporting.md#same-response-evidence-flow-compare).

Response views show different representations of the same captured body. **Raw** preserves the
text representation, **Pretty** formats supported content, and **Render**
previews HTML. Available views depend on the response. Message codecs can add a **Decoded** view;
see [Message codecs](message-codecs.md).

Render is a sandboxed preview with scripts disabled. It does not reproduce a full interactive
browser session, authenticate to the origin, or prove that page scripts executed. Use original
browser or device captures when a finding depends on visible application behavior.

## Repeater response views

Each Repeater tab owns its request editor and send history. Selecting a previous response changes
what you inspect; switching tabs keeps responses associated with the correct request. The
response pane includes **Render** when the selected response is HTML, with the same sandbox
limitations as History.

Tab drafts are project-backed. The per-tab send list is browser-local: it survives reloads until
the tab closes, while the underlying flows remain in the project store. Exporting the project
does not preserve that browser-local grouping. See [Project boundaries](projects-and-data.md#project-boundaries).

### Sending headers as typed

By default a Repeater send builds the request with Go's HTTP client, so the bytes you typed are not
the bytes on the wire: header names are canonicalised and sorted, `User-Agent: Go-http-client/1.1`
is added when you typed none, and `Content-Length` is recomputed from the body. A notice above the
header editor lists what will change for the request in the editor; it disappears when the tab sends
as typed, when nothing differs, or when dismissed.

**Send headers as typed** (Repeater → Options, saved with the tab) writes your header lines over
HTTP/1.1 in the order and case you typed, duplicates included. Turn it on per tab, or from the
notice. In this mode:

- The header block is sent as written. A typed `Host`, `Content-Length` or `Transfer-Encoding` is used
  as typed even when it disagrees with the body, so a deliberately wrong length reaches the target and
  the target may read the remaining body bytes as a second request.
- Lines added for you: `Host`, `Content-Length` (when a body is typed and you supplied neither a length
  nor a transfer coding) and `Connection: close`. The send response lists them under
  `wire.addedHeaders`.
- Values are trimmed of surrounding spaces and one header per line is required. The request line is
  still built from the URL (the path is percent-encoded and a fragment is dropped), so this is neither
  a free-form request line nor an HTTP/2 request.
- Session headers, the CSRF token macro and the login macro are not applied: the request carries only
  what you typed. When any of them is configured, the send response lists them under
  `wire.automaticOff`.
- A header value with a NUL byte, and a header name with a space, go out as typed where the normal mode
  refuses them. A method containing a space or control character is refused by both modes, and a line
  without a name and a colon is dropped by the normal mode but refused here.

The mode is refused with a 4xx that names the reason and the way out, rather than silently sending
something else, when **Prefer HTTP/2** is on, an HTTP(S) upstream proxy is configured (a SOCKS5
upstream passes the bytes through), a saved **Identity** is selected, a header line cannot be read, or
the method cannot be written. Every send response says which mode it used (`wire.headersAsTyped`).


## Session inspector

Select one or more History rows, open the context menu, and choose **Inspect session timeline**.
The inspector organizes existing captures chronologically. You can assign Anonymous, User,
Admin, or Unassigned labels to compare observations.

Cookie observations are redacted. Status codes, response fingerprints, redirects, and candidate
transitions describe the selected captures only. The view sends no requests and cannot establish
authentication success, MFA completion, browser cookie decisions, or hidden side effects.
See [Passive session inspection](findings-and-reporting.md#passive-session-inspection).

## WebSocket frames

Captured WebSocket connections expose sent and received frames in the Proxy inspector. Read the
frame direction and timestamp before comparing payloads. The WebSocket replay editor opens inline
in that inspector; captured frames and replay results retain their own context.

## Intercept

Intercept shows traffic held by the proxy, separate from completed History captures. Its enabled
state affects whether matching traffic waits for a decision. If a browser appears to stall,
check the held-item count and current intercept state before changing network settings.

**Only hold when** narrows both directions. The same filter decides which requests and which
responses are held, so switching responses on while a filter is set does not flood the queue with
images, fonts and stylesheets. A `url` or `method` filter reads the exchange's method, host and
path. `header` and `body` read the message in front of you: the request when a request is held,
that response when a response is held. `any`, the default, matches the request line as well as the
message, so a path pattern still selects the exchanges it names.

## Playbooks and Map

Playbooks are Markdown test guides: the binary ships a curated corpus and a project can add its own.
Interseptor does not run them. You or the connected agent reads a guide over MCP or in this panel and
executes it with the ordinary tools, then records what was considered, run, found, or dismissed
against that surface. Nothing here scans captured traffic; a guide is a procedure to follow.

Map organizes observed hosts and endpoints in tree and graph views. Search, filters, and collapsed
groups affect what is visible; a sparse map does not establish that an application has no other
endpoints. Its content comes from the traffic available to the project.

## Findings

Open **Report → Findings** to search records and move between Overview, Evidence, Remediation,
and Review. You can inspect attached HTTP evidence inline, compare revisions, and recover a
deleted finding. The export dialog distinguishes Final reports from Drafts with remaining gaps.
See the [Findings guide](findings-and-reporting.md#read-and-edit-a-finding).

## Notes

Open **Report → Notes** for the project notebook. **Edit** accepts Markdown and pasted images;
**View** shows the formatted, read-only document (links and `#F-2` / `flow:123` references stay
clickable). A note with content opens in View and an empty one in Edit. Switch with the View | Edit
toggle, `Ctrl/Cmd+E`, or by double-clicking the rendered note. Leaving Edit saves pending changes.
Watch the save status before leaving the project.

The notebook is the engagement's reference sheet, not a testing log. Keep the facts you or a
teammate will need to look up later:

- Credentials and test accounts, with the role each one has, so anyone can log in.
- Data created or changed on the target (accounts, records, uploads, with their IDs), so it can
  be wiped when the engagement ends.
- The user access matrix: which role can reach which menu, feature or endpoint.
- The application's menu and feature list, environment URLs, and similar reference facts.

Request-by-request narration, payload attempts and tool output do not belong here. Record issues
in Findings; agent actions are already listed in Activity.

If autosave fails, the draft stays available with **Retry save**. Switching projects is blocked
while unresolved notes or other guarded drafts remain. Notes support investigation context;
use Findings for structured records that belong in a report.

## Activity

Open **Report → Activity** to review recorded external-agent actions. Filter by intent, open
flow-linked entries in History, or expand an entry to read its summary, result, and intent.
This is the recorded activity available to the project, not a complete audit of every action
outside Interseptor.

**Clear** permanently removes the project's activity after confirmation. Preserve required
records before clearing them.

## Decoder

Use **Decoder** from a request or response text selection in Proxy/History. Paste or load text,
choose a transformation, and inspect the separate output. Supported options include Base64,
URL, Hex, HTML, JWT, and Smart. You can copy the result or move it back into the input.

Decoder is a one-shot text utility. It does not modify captured evidence, verify JWT signatures,
or configure persistent Message codecs.

## Abilities

Open **Configure → Abilities** (`#panel-abilities`, or press `g b`) to inspect installed Copy Abilities, review their declared capabilities and SHA-256 trust digest, scaffold a starter bundle, install from a folder or archive, and trust, enable, disable, export, or remove an ability. Newly installed or modified abilities remain quarantined until a human trusts them.

Once trusted and enabled, an ability can inject:

- **Sidebar menus and panels** under an existing group or the **Abilities** group (and the mobile **All tools** picker).
- **Flow inspector tabs** in both the Proxy bottom inspector and the Flow Drawer (`req`, `res`, or `both` panes).
- **Context-menu actions** under an **Abilities** submenu on flow rows and inspector panes (`flow`, `selection`, or `workspace` targets).
- **Command-palette entries** searchable with **Ctrl/⌘+K** (`Jump to…`).

See [Copy Abilities](abilities.md) for the manifest schema, UI SDK, and quarantine rules.

## Other workspace tools

Intruder manages request variations and results. Authorization tools compare configured identity
contexts. These tools can send new traffic, unlike History, Decoder, and passive session inspection.
Their results still require human review before being represented as confirmed findings.

Message codecs add project-specific body views for History, Repeater, and Intercept.
The [feature index](../website/pages/features.html) links to the available guides. For connection problems or
stale drafts, start with [Troubleshooting](troubleshooting.md).
