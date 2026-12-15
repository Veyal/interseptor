# Findings and reporting

Findings keep a reviewed claim, affected targets, evidence, remediation, and review state in one
project record. The same record appears in the app, API, and exported reports. A draft can remain
incomplete; a Final report requires the relevant readiness checks to pass.

## Read and edit a finding

Open **Report → Findings**, search or filter the list, and select a record. Its sections stay linked
within the workspace:

- **Overview** — the claim, risk, affected targets, environment, and classification.
- **Evidence** — ordered steps, captured HTTP, and attached images with proof annotations.
- **Remediation** — the proposed fix and retest guidance.
- **Review** — verification state, readiness gaps, CVSS, and revision history.

Use the edit action for the section you want to change. Attached HTTP evidence opens inline so you
can read the request and response without leaving the finding. **Done** returns to reading mode.
A failed save keeps the draft with **Retry**; resolve it before exporting, restoring a revision,
or switching projects.

For a report, open **Export** and choose **Final** or **Draft**. Final checks apply to the findings
included in the export. Draft remains available for incomplete work. Readiness checks assess
record completeness and declared review state; they do not independently prove a vulnerability.

Continue with [readiness](#capability-based-report-readiness),
[multiple targets](#multiple-affected-targets), [screenshot provenance](#screenshot-provenance),
[PDF export](#pdf-export), [tracker adapters](#issue-tracker-and-bug-bounty-adapters),
[white-label metadata](#white-label-metadata), [retest](#retest-a-finding),
or [revision recovery](#revision-history-and-recovery).

## Canonical finding envelope

The canonical machine shape is the normal finding JSON returned by `GET /api/findings/{id}`. New
clients should send a `blocks` array and ordered `targets`. The legacy `body` JSON string remains accepted for backward
compatibility, but a request must not send both.

```json
{
  "title": "Example response needs review",
  "summary": "A recorded response contains an unexpected example field.",
  "severity": "Medium",
  "status": "needs_verification",
  "confidence": "tentative",
  "environment": "development",
  "targets": [
    {"url": "https://example.com/records", "methods": ["GET"], "role": "reader", "relation": "affected", "flow_ids": [101]},
    {"url": "https://example.com/workspace", "methods": ["GET"], "relation": "setup", "evidenceException": "Preparation only; the observation concerns the records endpoint."}
  ],
  "proofReview": {
    "execution": "prerequisite_only",
    "reason": "Only response content was observed; the claimed downstream impact has not been demonstrated.",
    "visual": false
  },
  "impact": "The current evidence establishes response content only.",
  "why": "The expected field visibility requires review.",
  "fix": "Review field visibility against the intended access policy.",
  "retest": "Record the expected response and a negative control after review.",
  "blocks": [
    {"type": "flow", "role": "action", "flowId": 101, "proof": "Records the request and response under review.", "source": "captured_flow"}
  ]
}
```

This is an intentionally incomplete, secret-free draft; flow IDs refer to existing local captures.
Do not infer a demonstrated impact or severity from this example.


Use `add_finding_image` or the screenshot upload control to create image blocks. Do not place base64,
local paths, secrets, or private target data inside block JSON.

## Capability-based report readiness

Readiness is an evidence checklist, not an automatic verification verdict. A reachable prerequisite,
permissive response, or code path alone does not prove the claimed end-to-end impact. Narrow the
claim to the observed capability or keep the finding in `needs_verification`.

Before **Report ready**, the Review pane checks these items separately:

- An annotated artifact for the triggering **action/request**.
- An annotated artifact for the **observed result** supporting the impact.
- An annotated **negative/control case** that distinguishes expected behavior.
- For a visual claim (`proofReview.visual=true`), a real browser or device screenshot of the observed result.
- An explicit `proofReview.execution=demonstrated` assessment.
- A valid **CVSS v4.0 vector**, its calculated score, and matching severity.
- Evidence for every affected target, along with claim, remediation, retest, and confidence.

If an end-to-end step was not executed, set `execution` to `not_executed` or `prerequisite_only`
and give `proofReview.reason`. Saving these states keeps status at `needs_verification`, including
later status-only edits. `verificationInstructions` records what remains to review. Use `proofReview.evidence` to map `action`, `result`, and `control` to an attached `{ "flowId": 101 }` or `{ "hash": "..." }` artifact. One capture may establish more than one check; its proof annotation must explain each. The editor exposes this under **Map evidence to checks**. Text steps describe the narrative and do not replace captured evidence.

Older findings
remain readable, but incomplete proof no longer qualifies as report ready.

Use redaction, a length, or a digest when that is sufficient to establish a confidentiality claim.
Do not publish secret values. Integrity evidence should document a bounded, reversible observed
change and retain its associated flow. Never manufacture missing execution evidence.

Visual-proof eligibility follows the [image source classifications](#evidence-rules).
Classify actual uploaded browser or device captures explicitly in the image's origin selector.
Generated artifacts cannot satisfy the visual-proof check.

CVSS scores follow the supplied vector's Base/Threat/Environmental metrics. The API returns
`cvssScore`, `cvssRating`, and `cvssNomenclature`. Severity bands are Info at 0.0, Low at 0.1–3.9,
Medium at 4.0–6.9, High at 7.0–8.9, and Critical at 9.0–10.0. Existing numeric and v3 strings remain
readable but do not satisfy the v4 readiness check. See the [FIRST CVSS v4 specification](https://www.first.org/cvss/v4.0/specification-document).

The Findings editor previews a vector through `POST /api/finding-cvss` as the operator types. Preview
does not write a finding; **Apply vector + severity** is the explicit write and sends both values together.
An invalid preview leaves the typed vector in place so it can be corrected. Existing stored vectors are
not rewritten automatically.

## Multiple affected targets

In Overview, add targets, expand a card to edit it, and move cards up or down. The first URL becomes
the primary `target` shown in the list; additional targets are shown as a count. Search matches all
URLs, methods, roles, relations, and variants. In a target card, select its annotated attached flows.
One flow or browser/device capture can support several targets. Target `image_hashes` link declared captures. Missing evidence is identified per target in Review.

Each `targets` entry stores `url`, `methods` (or the single-method input alias `method`), `role`,
`variant`, `relation`, `note`, and optional `flow_ids`. A `setup` or `chain` target can document why it
has no separate evidence in `evidenceException`; affected targets cannot use this exception. A single
visual-only target can be supported by declared browser or device captures. Replacing `targets` with `[]`
removes all targets; omitted fields are retained by PATCH. Old scalar targets appear as one target
without losing their original text. Legacy primary-target edits preserve the other targets.

Markdown, self-contained HTML, PDF, JSON reports, and full project archives preserve every target.
PDF is the HTML report printed by a headless Chrome; see [PDF export](#pdf-export). Full archive
merges remap evidence references and retain missing references as missing. The portable
project-settings JSON is not a full findings backup; use the full project archive.

Environment values are `production`, `staging`, `development`, `testing`, and `local`; legacy `prod`
is retained. Aliases `dev`, `stage`, and `stg` resolve to `development`, `staging`, and `staging`.
Unsupported new values return a validation error. Existing `local` records are not automatically
reclassified: their original intended environment cannot be recovered reliably.

## Reproduction roles

Roles describe why a step or artifact exists. They are optional on old records and required for a new
record to become reproducible.

| Role | Use |
|---|---|
| `context` | Scope or condition needed to understand later steps. |
| `setup` | Account, state, or prerequisite the tester establishes. |
| `baseline` | Expected or authorized control behavior. |
| `action` | Exact mutation, payload, request, or operator action. |
| `result` | Security-relevant outcome that supports the claim. |
| `control` | Negative or comparison case that rules out an alternative explanation. |
| `observation` | Passive state or exposure that does not need an exploit sequence. |
| `retest` | Post-remediation evidence or a verification step. |

`before` is accepted as an alias for `baseline`; `after` and `proof` are accepted as aliases for
`result`. Unknown non-empty roles are rejected so an AI typo cannot silently erase semantics. Narrative roles
organize steps; the action/result/control readiness checks require annotated artifacts or explicit
evidence mappings.

### Report proof

Agents that file findings write this story every time, in this order, in language a non-technical
reader and a developer can both follow:

1. **Normal behavior** (`baseline`) — what the application does for an ordinary authorized user.
2. **What we changed** (`action`) — the exact difference that triggers the issue.
3. **What changed** (`result`) — how the response or behavior differs, and the practical impact.

Put that explanation in each block's `proof` field. Attach the captured request when it exists.
Screenshots and generated HTTP previews belong with the part they illustrate. `setup`, `control`,
`observation`, and `retest` may follow; they do not replace the three parts. Readiness still
requires a separate negative or normal control before a finding is report-ready.

When a finding lists more than one affected target, the overview, evidence read view, and report
show **Proof of** that target. Link the captured flow or screenshot with the target's `flow_ids`
or `image_hashes`. Text that is not linked to one target stays in a shared explanation. Repeat the
three-part proof for each target you tested. A target you did not test may be listed without its
own proof; do not invent a request to fill the gap. Report-ready still asks for retained evidence
on each affected target that has no setup or chain exception.

### Presets

- **Report proof / Differential proof** — baseline → action → result. This is the story above.
  Use it for every filed finding, including IDOR/BOLA, privilege changes, and state transitions.
- **Input → Result** — action → result. Use for injection, reflection, and request-driven behavior.
- **Exposure proof** — observation → result. Use for public data, missing controls, and passive issues.
- **Control failure** — setup or baseline → observation → control/result. Use for configuration and
  policy defects.
- **Custom** — any ordered roles that accurately reproduce the issue.

Presets are authoring shortcuts. They do not change the stored schema or the exported format.

### Capability checklist before report-ready

Readiness reports these separately (`readiness.capabilities`):

- **Action** — the exact triggering request or flow.
- **Result** — the observed outcome.
- **Control** — a negative or normal-behavior request that distinguishes vulnerable behavior.
- **Visual** — a real browser/device screenshot of the executed result for browser findings. An
  operator-uploaded image counts only after a reviewer classifies it
  (`POST /api/findings/{id}/images/{hash}/classify` or MCP `classify_finding_image`); generated flow
  previews never qualify. Readiness counts `uploadedImageCount` and `generatedImageCount` apart from
  `screenshotCount`.

Test the claimed impact end to end when it is safe and in scope. When a step was not executed, set
`proofReview.execution` to `not_executed` with a `proofReview.reason`, keep the status
`needs_verification`, or narrow the impact. Keep secrets out of evidence: a length, stable hash, or
redacted prefix is enough to show access.

## Evidence rules

**Always attach evidence.** Every finding needs at least one captured flow or image, attached in the
same run that files it — an attached flow, a real browser or device screenshot, or a generated HTTP
preview all satisfy this. A title-only stub is an intermediate step, never a finished finding: create
it, then attach. If nothing could be captured, record why in `proofReview.reason` and keep
`status=needs_verification` rather than filing a bare claim.

What each artifact is *worth* as proof is a separate question. Report-readiness needs at least one
non-missing artifact, and only a real browser or device screenshot counts as visual proof; generated
previews and evidence renders never do. Screenshot evidence is preferred when the visual state itself
proves the issue. When the behavior passed through Interseptor, attach the captured flow as well so a
reviewer can inspect the actual request and response.

Each flow or image needs a short `proof` statement. A caption says what the artifact is; proof says
what it establishes. “Response screenshot” is a caption. “The response contains another tenant's
invoice number while using the current tenant's session” is proof.

Image provenance is explicit:

| Source | Meaning |
|---|---|
| `browser_screenshot` | Operator-declared capture of real browser state; not independently authenticated. |
| `device_screenshot` | Operator-declared capture of real device state; not independently authenticated. |
| `flow_preview` | Generated Interseptor rendering of HTTP evidence; retains `sourceFlowId`. |
| `evidence_render` | Generated render of recorded Intruder, authz, diff, compare, waterfall or chain data; carries `sourceRef` (for example `intruder:<runId>`), is labelled "generated evidence render from recorded data; not browser proof" in reports, and never qualifies as real visual proof. A render's PNG carries a generated-render marker, so it cannot be re-uploaded as a browser or device screenshot. |
| `generated_image` | Generated illustration or synthetic image; never qualifies as real visual proof. |
| `operator_upload` | Operator-supplied image whose capture mechanism is not otherwise recorded. |
| `tool_output` | Visual output produced by another local testing tool. |
| `other` | Evidence that does not fit the defined sources; explain it in the caption. |

A generated flow preview must never be presented as a browser screenshot. It improves report
readability; the attached flow remains the raw evidence.

### Same-response evidence (flow compare)

The classic access-control proof is one request value changing while the response stays the same: a
user id, a session cookie, a tenant or a role parameter. Attach two captured flows as one image with
`POST /api/findings/{id}/evidence-render` and `kind=flow-compare`, plus `flowIdA`, `flowIdB`, and
optionally `labelA`/`labelB` (for example "User A (owner)" and "User B (attacker)"), `side` and
`ignoreVolatile`; the same render is available as `GET /api/render/flow-compare.png?a=&b=` and through
the MCP `render_evidence` tool with `kind=flow_compare`.

In the UI, select exactly two flows in **Proxy** History (the lower id becomes A, the higher id B) and
choose **Render image → Compare: same response?**. The same render opens from **Render compare
evidence** in the Diff modal and from the command palette ("Compare two flows as evidence"). The
preview has the options **Ignore volatile values** (on by default), **Show** (requests and responses,
requests only, responses only) and **Label A** / **Label B** (up to 60 characters each), then
**Download PNG**, copy, or **+ Finding** to attach it as `evidence_render`.

The image states one of:

- `SAME RESPONSE` — same status and a byte-identical decoded body (the sha256 prefix of the body is
  printed, and the stored body hash proves identity for the whole body). When both bodies are empty,
  as for a 204 or a redirect, it says `empty body` instead of printing a hash.
- `EQUIVALENT RESPONSE` — same status and a body equal once volatile values are ignored: `Date`,
  `Expires`, `Last-Modified`, `Set-Cookie`, request-id and CSRF headers, CSRF JSON/form fields, ISO
  timestamps and JSON canonicalization (key order and whitespace). The verdict names the rules that
  actually fired; `ignoreVolatile=false` (`ignore=0`) compares them instead. JSON containing duplicate
  keys is compared as text.
- `DIFFERENT RESPONSE` — the status or the body differs; changed-line counts are shown. Two redirects
  (3xx) with different `Location` headers are `DIFFERENT` with `Location differs`, even when both
  bodies are empty.

A flow with no response (still pending, or failed upstream) cannot be compared: the request returns
`409` with `flow N has no response to compare`. Capture or replay the request again first.

The grid shows both requests and both responses. Lines that differ carry a `~` marker (or `-`/`+` when a
line exists on one side only) and only the differing span is highlighted, so an inserted header never
marks the whole message. Request changes are listed with their location (`query id 1001 → 1002`,
`header Cookie session [len 32 #digest]`, `json $.user.id 5 → 6`). Credential header values are masked in
the panes, secrets in request bodies (form and JSON passwords, tokens, one-time codes) are masked in the
request panes, and secret request values are shown as length and digest so two different tokens stay
distinguishable without leaking either. A parameter counts as secret by the same name rules as the rest
of Interseptor's redaction (for example `token`, `password`, `otp`, `code`, `sid`, `pin`, `access_key`,
`X-Auth-User`). Response-header differences are reported in a note and never change the verdict;
volatile ones are labelled as ignored. Bodies are compared up to 1 MiB each; when that limit applied,
the verdict itself ends with `(first 1 MiB compared)`, and when only one body exceeds the limit the
verdict is `DIFFERENT` (`body length differs`).

For an IDOR, use the owner requesting their own object as flow A and the other identity requesting the
same object as flow B, label the identities (for example `labelA=Owner`, `labelB=Other customer`), and
attach it with role `result`. Keep a separate `control`
flow (the denied or unauthenticated request) as the report-ready rules require; a `SAME RESPONSE`
image is only proof when the response holds data the B identity must not read.

This is generated evidence, not a screenshot: it proves what the recorded responses were, and the
attached flows remain the raw evidence a reviewer can replay.

### Proof of impact (required for every finding)

Attaching something is not the same as showing impact. The evidence must show the effect the
vulnerability class claims:

| Class | Minimum evidence of impact |
| --- | --- |
| XSS (stored or DOM) | A real browser screenshot of the dialog or the DOM change |
| XSS (reflected) | The same, plus the request that delivered the payload |
| SQL injection | Returned rows or an error proving the injected predicate took effect |
| IDOR / BOLA | Another identity's object returned by the same request, with the owning identity named |
| SSRF | An OOB interaction recorded by the catcher |
| Upload | The uploaded artefact reached an executed or readable location |
| Auth bypass | The privileged action succeeding under the bypassed session |
| Protocol exposure (SSH, SMTP/IMAP/POP3, SMB, LDAP, Redis) | The captured transcript that shows the exposed service or behaviour |

Generated previews and evidence renders never satisfy this table. A screenshot of markup the server
echoed is not execution: a stored-XSS finding is ready only when something shows the script ran. A
finding whose CWE is the XSS family (CWE-79/80/83/84/85/86/87) or that sets `proofReview.visual` gets
a `visual` gap until a `browser_screenshot` or `device_screenshot` is attached with a `proof` and the
`result` role.

Practical: an open JavaScript `alert()` blocks Playwright from closing the browser and the run hangs.
Register a `dialog` listener that leaves the dialog open, capture the OS screen first (`screencapture -x
shot.png` on macOS), then exit the process — or use a payload that paints a visible banner instead of a
modal dialog.

Every finding image, and the generated request and response preview of an attached flow, has a
**Copy image** button in the finding editor and in the report-ready proof view; the image viewer has
one too. It puts a PNG on the clipboard so you can paste the picture straight into Notion or any
editor (JPEG, WebP, GIF, AVIF and BMP sources are converted to PNG first). The clipboard needs https
or localhost: over plain http on a Tailscale address, or when the browser blocks clipboard access,
the toast explains why and offers **Download** for the same PNG instead. Only the finding's own
images are fetched.

Redact passwords, tokens, API keys, unrelated personal information, and third-party data from images
and prose. Keep original request/response evidence inside the protected project when an engagement
requires it. Uploaded images are validated, content-addressed, and served only while referenced by a
finding.

## Readiness and review

Readiness describes document completeness, not vulnerability truth:

| Stage | Meaning |
|---|---|
| `draft` | The claim/risk envelope is incomplete or no evidence is attached. |
| `evidence_attached` | Evidence exists, but impact verification, artifact roles, target links, or proof annotations remain incomplete. |
| `reproducible` | Required proof is recorded; remediation, retest, CVSS/severity, or confidence still needs review. |
| `report_ready` | Claim, risk, all targets, action/result/control evidence, applicable visual proof, demonstrated impact review, CVSS/severity, remediation, retest, and confidence are complete. |

The legacy `ready` and `missing` fields remain available to existing clients. New clients should use
the structured `readiness` object and show its gaps. `visualProofRecommended` is a recommendation,
not a false claim that every server-side issue can be proven with a screenshot.

Confidence is independent of severity:

| Confidence | Use |
|---|---|
| `tentative` | Credible lead or indirect evidence; human confirmation is still required. |
| `firm` | Reproduced with direct evidence, but an independent control or retest may remain. |
| `certain` | Direct proof and expected controls establish the claim without a material alternative explanation. |

Status continues to describe workflow: `open`, `needs_verification`, `verified`, `false_positive`,
`wont_fix`, or `fixed`. Do not mark agent output `verified` merely because it matched a pattern or a
guide's expectation.
Use `verificationInstructions` for confirming an unverified lead; use `retest` for the expected secure
behavior after remediation.

## Human workflow

1. Create a draft from Findings or attach selected History flows to a new finding.
2. Write the claim, impact, failed boundary, and exact target.
3. Choose the reproduction preset that matches the vulnerability; do not force differential steps.
4. Add a browser screenshot first when it visually proves the outcome. Paste, drop, or choose a file.
5. Attach the relevant Interseptor flow and add its proof statement.
6. Generate a labeled HTTP preview only when it improves the report. When a claim is about execution (XSS, DOM sinks, content sniffing), render the flow's response in the real browser first (`render_flow_browser` with `findingId`, or the drawer's "Browser render" panel): an alert or console line from the payload is execution proof, while a preview is only a drawing of the bytes.
7. Add remediation, expected secure behavior, confidence, and any human verification instructions.
8. Resolve readiness gaps, preview the finding, and export Markdown, self-contained HTML, or JSON.

`Inspect flow` opens the captured evidence. `Send to Repeater` loads it without sending. Missing flow
or image references remain visible rather than being silently removed.

## AI and MCP workflow

1. Call `list_findings` to avoid duplicates.
2. Call `get_finding` before changing an existing record.
3. Use `create_finding` or `update_finding` with the report envelope, ordered `targets`, `proofReview`, and a structured `blocks` array.
4. Use `add_finding_poc` for captured flows; set `role`, `note`, and `proof`.
5. Use `add_finding_image` for real screenshots, choosing the accurate [image source classification](#evidence-rules).
6. Use `render_evidence` for generated renders of recorded data (rate limit, lockout, race, authz, chain); they never replace a real screenshot. Use `render_flow_preview` with `findingId`, `role`, and `proof` for generated HTTP evidence; add `focus` (the exact proof text) or `lines` when the proof is past the first 80 lines of a side ([Focused flow previews](api-and-mcp.md#focused-flow-previews)). Use `render_flow_browser` with `findingId` when execution is the claim: it serves the captured response to a real headless Chrome, attaches the screenshot as `source=browser_screenshot`, and puts the dialog/console/exception/warning text in a text block ([Browser renders](api-and-mcp.md#browser-renders)).
7. Read the returned `readiness` gaps and correct them before treating the record as complete.

### Rating what you proved

Severity is the outcome you demonstrated, not the worst case the flaw could enable.

If the impact sentence needs a precondition you did not demonstrate — "given any injection in that
origin", "if an attacker already holds a token", "once chained with a stored XSS" — either demonstrate
that precondition or rate the finding at what you actually proved and describe the chain as the
escalation it would allow. A High that rests on an undemonstrated step is a Low with a story attached,
and a reviewer will find the gap before the client does. Writing a finding at Critical or High with a
conditional impact raises a format warning.

Think about the impact first, then score it. Only a finding with demonstrated confidentiality,
integrity, or availability impact gets a CVSS score above 0.0. Everything else is Info, or not a
finding at all:

- Username or email enumeration on its own is Info.
- A SQL error message, stack trace, framework version, or internal path in a response is Info. It
  becomes SQL injection only when you show the injected query reading or changing data, and then you
  score that outcome, for example High when it reads other users' records.
- A configuration observation with no demonstrated exploitation (a missing header, a weak cipher, a
  verbose banner, an absent hardening flag) is Info, or left out of the report. It rises only when you
  attach the step that uses it.
- A permissive response, a reachable endpoint, or a readable file is a prerequisite, not an impact.

When a weakness enables real impact, prove the impact and score that. Enumeration that feeds a
demonstrated account takeover is scored as the takeover. Info findings use a vector with
`VC:N/VI:N/VA:N/SC:N/SI:N/SA:N`, which evaluates to 0.0.

### When the finding is not an HTTP exchange

Interseptor captures traffic, so the natural evidence is a flow. Plenty of real findings live outside
that: on-device storage, application logs, a manifest or build artefact, client-side enforcement, a
debugging socket. A captured flow cannot prove any of them, and attaching a loosely related flow is
worse than attaching nothing — it looks like proof and is not.

Attach what does prove the claim, and keep the same action / result / control structure:

| The claim is about | Attach |
| --- | --- |
| Device or app state | A real device screenshot (`add_finding_image`), plus the exact path and how you read it in the action block |
| File or log contents | The smallest excerpt that shows it, as a text block naming the file and the command that produced it; redact the value and keep a length or digest |
| A static or build fact | The file, the line, and the build or package the artefact came from |
| Rendered browser behaviour | A real browser screenshot of the observed result; a generated preview never qualifies |

A transcript is evidence here, and it counts: a `text` block whose `source` is `tool_output` (a command
you ran) or `protocol_capture` (a non-HTTP conversation) with a non-empty `proof` attests the role it
names and can carry the target evidence, so an SSH or SMTP finding can reach report-ready. It never
counts as `visual`. An image with `source=operator_upload` or `tool_output` likewise evidences a role or
a target but is not a browser capture. Prose with no source still proves nothing.

The control is what makes it a finding rather than a note: the same read on a hardened build, the same
request as a different role, or the documented expectation it contradicts. A finding with no flow and no
image raises a format warning at every severity, not just High.

### One finding per root cause

The same failed control on five endpoints is one finding with five affected targets, not five findings.
Split only when the fix differs. Before filing, list the existing findings: if the cause is one you have
already filed, add the endpoint and its flows to that finding as another target. Fragmenting one issue
across endpoints inflates the count, buries the real story, and makes the report read as noise.

### House style

The reader is a working pentester triaging a list. They already know the vulnerability class: say where it
is and what you proved, nothing else. Targets: `title` <=70 chars (`<flaw> on <endpoint or parameter>`,
no "Vulnerability:" prefix, no severity word); `summary` one sentence <=140; `impact` one sentence <=120;
`why` <=100 (omit when the CWE already says it); each `blocks[].text` <=100, imperative, about 6 blocks
at most; `fix` <=160, imperative; `retest` one sentence <=100 (the observable pass condition). 180
characters per unstructured field remains the hard reject; the budgets above are the house style.

**Never write:** background or theory ("IDOR occurs when..."); a summary that restates the title; hedging
("could potentially", "may be possible", "it appears"), state what the evidence shows; narration ("we then
proceeded to"); raw HTTP, headers or payloads in prose, attach the flow; severity adjectives (severity is a
field); anything already visible in an attached flow or screenshot; padding an empty field to look
complete, leave it blank and readiness reports the gap.

AI-generated interpretation must remain distinguishable from attached raw evidence. If browser
execution, OOB interaction, or a state change was not observed, record the status as
`needs_verification`, state **NOT confirmed**, and give the human an exact verification procedure.

## Export and close-out

Markdown exports include the canonical sections, evidence roles, proof statements, provenance,
bounded raw flow data, and screenshot captions/references. Choose self-contained HTML when the
delivered report must carry the screenshot pixels offline; it embeds bounded image data and never
keeps a hidden dependency on the running control API. JSON is the lossless machine-readable handoff.
Raw HTTP is fenced safely even when a response contains Markdown delimiters. Evidence that cannot be
embedded is marked unavailable in HTML. Offline HTML embeds at most 5 MiB per image and 8 MiB across
the report; split unusually large evidence sets or deliver the original reviewed files alongside the
report when those limits are reached.

The canonical block body and the aggregate scalar report envelope are each limited to 1 MiB. The
scalar limit includes legacy `detail` and `evidence` compatibility copies even when canonical blocks
are present. Limits are enforced in the store against retained plus changed data, including
collaboration merges and evidence attachment, so partial AI/API updates cannot grow a finding without
bound. Collaboration imports preflight table-only attachments before publishing local rows. Exported
raw HTTP is capped at 64 KiB per side after decoding, with compressed decoder windows and memory
bounded before bytes are read.

### Export a subset or a single finding

By default the report covers every finding whatever its status: unverified findings are listed (and
block a final report until verified), and false positives go to their own appendix. `?statuses=`
narrows the set, and `GET /api/findings/readiness` then counts what it left out under `hidden`. To
deliver only part of an engagement, pass `?ids=` a comma-separated list of finding ids:
`GET /api/findings/report?ids=41` exports one finding, and `?ids=12,41,53` exports those three. The
selection works in every format (Markdown, HTML, PDF, JSON and SARIF) and keeps the report's own
order regardless of the order the ids are listed. A malformed id is a `400` and a selection that
matches no finding is a `404`, so a mistyped id never falls back to exporting the whole project. When
`mode=final`, the readiness gate applies to the selected findings only. `?ids=` composes with
`?tag=`, `?statuses=`, `?maskHeaders=1` and the rest. To hand a single finding to an external tracker
in that system's own shape instead, use `GET /api/finding-export/{id}`.

Exports can contain credentials, session material, and personal data from captured traffic. Review
and secure them as sensitive engagement artifacts. Follow the
[engagement close-out checklist](engagement-closeout.md) for final delivery and cleanup.

### Mask credential headers

`?maskHeaders=1` on `GET /api/findings/report` and `GET /api/finding-export/{id}` replaces the value
of every credential header in attached raw evidence with the same length-and-digest placeholder the
rest of Interseptor uses: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`,
`X-API-Key`, `X-Auth-Token`, `X-Access-Token`, `X-CSRF-Token` and `X-XSRF-Token`. It applies to
every format — Markdown, HTML, PDF, JSON and the tracker adapters — and a masked response carries
`X-Interseptor-Report-Masked: 1`.

On the report it is off by default: without it an export carries evidence exactly as captured,
which is what an internal evidence pack is for. The Report view in the UI turns it on by default for
a client deliverable. The per-finding tracker export masks by default (`?maskHeaders=0` opts out). Masking is an export-time pass: the stored finding is never rewritten, so a later
unmasked export is unchanged.

Only the header block of a raw message is rewritten. The request line, every other header and the
whole body stay as captured, because rewriting a body would damage the proof the finding rests on.
A credential that appears in a body, a URL, or finding prose is **not** masked here; the secret-lint
notice at the top of the HTML report reports those instead.

The placeholder keeps the value's byte length and a 12-character SHA-256 prefix, so a reader can
still tell whether two requests carried the same credential. That digest is a correlation handle,
not a safe publication: a short or low-entropy credential could be confirmed by guessing against it.
Treat a masked export as sanitised for a client deliverable, not as anonymised for an untrusted
audience.

### PDF export

`?format=pdf` prints the self-contained HTML report with a headless Chrome and returns
`application/pdf`. It is the HTML document printed, not a second rendering, so the two cannot drift.
The same readiness gate, tag grouping, branding and masking options apply.

Chrome is an optional external dependency, like `adb` or `cloudflared`. Interseptor looks for it in
this order:

1. `INTERSEPTOR_CHROME`, if set. A path that is not an executable file fails with that path named —
   it never falls back, because an operator who pointed at a browser should be told it was not used.
2. `google-chrome`, `google-chrome-stable`, `chromium`, `chromium-browser`, `chrome`,
   `microsoft-edge`, `msedge` on `PATH`.
3. The usual install locations for the platform (`/Applications/Google Chrome.app/…` on macOS,
   `/usr/bin/google-chrome` and friends on Linux, the Program Files paths on Windows).

With no browser the request returns **503** naming `INTERSEPTOR_CHROME` and the binaries it looked
for. A browser that fails returns **500** with the tail of what the browser printed. There is no
fallback to another format and no partially written file: a report that silently arrives as HTML, or
arrives truncated, is worse than one that did not arrive.

The print runs in a throwaway profile inside a temporary directory, with background networking,
component updates, sync, metrics and crash reporting switched off, so exporting a report does not
touch the operator's own Chrome profile or phone home. Chrome's default page header and footer are
suppressed — they would print the local temporary path into the deliverable. The sandbox stays on;
set `INTERSEPTOR_CHROME_NO_SANDBOX=1` only where it cannot start, such as a container running as
root.

Interseptor waits for the PDF, not for the browser to exit. Chrome writes the file in about a second
and then keeps running — on macOS its updater and background services outlive the print — so the
export polls for a complete PDF (`%PDF-` header, `%%EOF` trailer, a size that has stopped changing),
reads it, and then terminates the browser and every process it started.

`internal/pdfexport` is the only part of Interseptor that runs a browser. `internal/report` stays a
pure transform, and `go test ./...` never starts one; `INTERSEPTOR_PDF_LIVE_TEST=1` opts into the one
test that does.

### Issue-tracker and bug-bounty adapters

`GET /api/finding-export/{id}?format=hackerone|bugcrowd|jira|sarif` returns one finding shaped for
that system, and `GET /api/findings/report?format=sarif` returns the whole project as a SARIF 2.1.0
log. `format` is required on the per-finding endpoint: a one-click export should not land in the
wrong shape because a parameter was forgotten. A `false_positive` finding returns 409.

Each narrative is rendered by the same function that writes the engagement report, so the evidence
roles, proof statements and provenance labels — including "generated evidence render from recorded
data; not browser proof" — travel with the ticket. The internal review state (workflow status and
readiness gaps) stays out of the ticket body; check it on the readiness board before filing.
`?mode=final` applies the same readiness gate as a final report. Credential headers are masked by default here, because a ticket leaves the
engagement for a third-party platform; `?maskHeaders=0` keeps them verbatim.

A field with no honest equivalent is left out rather than guessed, because a wrong identifier files
the report against the wrong thing:

| Target | Carried | Omitted, and why |
|---|---|---|
| HackerOne | `title`, `vulnerability_information`, `impact`, `severity_rating` | `weakness_id` (HackerOne's own numeric id for a CWE — the CWE itself is stated in the narrative), `structured_scope_id` (the programme's asset id), a CVSS vector field (HackerOne scores in v3.1; the v4.0 vector and, when recorded in `cvssV3`, the v3.1 vector and score are stated in the narrative, each labelled with its version) |
| Bugcrowd | `title`, `description`, `bug_url`, `extra_info`, `severity` as P1–P5 (Critical=1 … Info=5) | `vrt_id` (Bugcrowd's own taxonomy, not derivable from a CWE, and a wrong VRT id changes triage and payout) |
| Jira | `fields.summary`, `fields.description`, `fields.issuetype` (`Bug`), `fields.priority` (Highest…Lowest), `fields.labels` | `fields.project` — add `{"project":{"key":"ABC"}}` before posting — plus reporter, assignee, components and custom fields. `issuetype` and the default priority scheme are assumptions; rewrite them for an instance with its own scheme. Post to `/rest/api/2/issue`: `description` is Jira wiki markup (raw HTTP in `{noformat}` blocks, prose `{`, `}`, `[`, `]` escaped), and Jira Cloud's v3 endpoint expects Atlassian Document Format, which Interseptor does not generate |
| SARIF 2.1.0 | one run, one rule and one result per finding, `locations` per affected target, `partialFingerprints`, and the finding's evidence with its role, kind, source classification and proof statement in `properties` | `result.kind` — SARIF's kind describes a check's outcome (pass/fail/review), Interseptor's status describes where a reviewed finding sits in a workflow; they are different questions, so status is reported in `properties` instead. Raw captured bytes: a SARIF log is an index of findings, not an evidence bundle |

SARIF severity maps to the three usable levels (Critical/High → `error`, Medium → `warning`,
Low/Info → `note`), with the exact severity, the CVSS vector and the calculated score in
`properties`. A CWE travels as `properties.cwe` and an `external/cwe/cwe-NNN` tag. A target that is
not an absolute URI becomes a location message rather than an `artifactLocation.uri`, because a load
balancer or a device path is not a URI. False positives are excluded, as they are from the report
body.

### White-label metadata

`GET`/`PUT /api/report-branding` holds the project's report identity: `reportTitle`, `companyName`,
`clientName`, `companyLogo`, `clientLogo`, `engagementName`, `assessmentStart`, `assessmentEnd`,
`leadAssessor`, `contact`, `classification`, and a `coverPage` of operator-authored Markdown. Like
the engagement brief, the version increments only when content changes, and a JSON export cites it
as `reportBrandingVersion`.

Every field is optional. Unset, the export is byte-identical to the one Interseptor produced before
white-label existed — including the `Interseptor — Engagement Report` title and no brand stylesheet.
Set, `reportTitle` replaces the title in every format, and the cover block sits directly beneath it,
above the engagement context. `coverPage` replaces the generated cover; the generated one states the
parties, engagement, assessment period, lead assessor, contact and classification, and renders only
the fields that are set.

Logos must be `data:` image URIs (`image/png`, `image/jpeg`, `image/gif`, `image/webp`, 512 KiB
each). A remote URL is refused: a delivered report must fetch nothing, and an image that loads from
the network is also a read receipt. SVG is refused because it is a document format that can carry
script. Logos appear in the HTML and PDF renders; a Markdown export omits them rather than carrying
hundreds of kilobytes of base64 in a line nobody can read. Assessment dates are ISO `YYYY-MM-DD` and
are rendered as stored, because a date in a client deliverable must not be ambiguous; a half-open
window is written as half-open rather than filled in.

## Retest a finding

`POST /api/findings/{id}/retest` replays the finding's attached evidence and reports what the
application does now. Body: `{flowIds?, session?, allowUnsafeMethods?, attach?}`. By default it
replays every retained attached flow, oldest first and at most ten, exactly as captured
(`session: "flow"`); `session: "current"` applies the active session headers.

A non-idempotent request is **skipped** unless `allowUnsafeMethods` is set. Re-sending the `POST`
that created an order, or the `DELETE` that removed a record, is not a retest — it is a second
attack — and the response says which flows were skipped and how to override it.

The result is an observation, never a verdict about remediation:

| `observation` | Meaning |
|---|---|
| `unchanged` | Every replayed request returned the same status and an identical response body as the recorded evidence. The observed behaviour has not changed. This is a replay result, not a fresh verification of the claimed impact. |
| `changed` | At least one status or response body differs. The response states exactly what differed and that a differing response is **not** proof of remediation: it may reflect a different session, a changed precondition, a rate limit, or an unrelated deployment. |
| `inconclusive` | Something could not be replayed — a purged flow, a missing request body, an unreachable target, a skipped method. Nothing is established about the current behaviour. |

Each flow result carries the `recorded` and `observed` status, body size and body hash side by side,
so a reviewer judges the comparison instead of trusting a verdict. A body-hash difference is
reported as a byte-level difference, not a behavioural one: a timestamp in a response changes the
hash too.

A retest never changes the finding's status, and it never edits the evidence it replayed. Each
replay is attached as a new `retest` evidence block carrying the new flow, with `sourceFlowId`
pointing at the evidence it replayed, which appends a finding revision. An earlier retest's own flow
stays attached as evidence but is excluded from the next retest's default set, so repeated retests
do not compound into more traffic at the target; naming it in `flowIds` still replays it. Revisions are immutable, and
a retest is a later observation rather than a correction of the earlier one. Pass `attach: false` to
observe without recording. Closing a finding stays a reviewer's decision, taken against the attached
retest flow and the `retest` pass condition the finding already states.


## Review, final export, and capability claims

`GET /api/findings/readiness` also returns a project-wide `board` (id, title, severity, status, ready,
blocking gaps; sorted by severity) and, per finding, `issues` as `{rule, field, capability, message}`.
`GET /api/finding-quality/{id}` and MCP `finding_readiness` (with `id`) return the same issues for one
finding. The final gate requires a CVSS v4.0 vector; it never modifies or redacts evidence. The Export
dialog's **Check readiness** button shows the board in the UI.

`GET /api/project/readiness` is the compact aggregate behind the engagement strip (counts only, no
bodies or titles): `scope` `{enabled, in, out}` (enabled = at least one enabled include rule), `brief`
`{target, ok}`, `evidence` `{flows, shots, ws}`, `findings` `{total, ready, items, truncated}` (at most
200 `{id, stage, gaps}` items) and `blockers`. Blockers are the project-level codes `brief_target` and
`scope` (same id as the readiness checklist) followed by the distinct server-computed finding gap codes.
It sits behind the same guard as every other `/api` route.

The export dialog defaults to **Final**, which requires every included finding to pass the same
checks returned by `GET /api/findings/readiness` and MCP `finding_readiness`. Select **Draft** to
export incomplete work. API and MCP callers opt into the gate using `mode=final`; legacy callers
without a mode retain draft export behavior. An incomplete final export returns HTTP 409 with
`quality.findings[].checks`, including the exact field and missing capability. Invalid mode values
are rejected. Missing raw message bodies, missing references, unresolved verification, and CVSS
severity mismatches prevent final readiness without rewriting the finding.

In Review, **Claim evidence** links reviewer observations to existing annotated artifacts. Claims
about browser execution, authenticated access without a required factor, account control, and state
changes require corresponding declarations under `proofReview.claims`. Obvious claim wording also
prompts review when no declaration exists. Browser execution requires a real declared browser/device
result capture; generated previews and reflected HTTP text do not qualify. State changes require
before/control and result evidence; a `server_proof` label alone cannot satisfy this check. These are
completeness checks on reviewer declarations, not independent proof that an exploit occurred. A reviewer
must still assess the raw evidence and narrow unsupported titles or impact statements.

The CVSS editor previews a vector without saving it. Expand **Metric calculator** when needed, then
use **Apply vector + severity** to save both together. Optional vector metrics are retained. Invalid
input stays editable. Existing legacy vectors and severity disagreements remain readable as drafts;
final export requires a valid v4 vector and matching rating. CVSS NONE remains available as the original
rating while the finding severity displays Info.

## Screenshot provenance

Evidence image `source` describes the reviewer's classification. The server-owned `provenance`
object separately records `ingestion`, `originalSource`, `ingestedTs`, `classifiedBy`, and
`classifiedTs`. An uploaded real screenshot can be reclassified in Evidence as a browser or device
capture without reuploading. The upload history is preserved, and the edit is recorded as a revision.
Classification identifies the writing boundary (for example API client), not a verified person's
identity. Older images have an unknown legacy ingestion time instead of an invented timestamp.
Generated previews keep their origin when their content hash is reused in another finding.

## Cleaning up affected targets

In Edit → Overview, choose **Clean up** to preview exact duplicates and suggested path templates.
Scheme, method set, role, relation, variant, query, and evidence exceptions remain distinct. Duplicate
notes and flow/image associations are combined. Legacy semicolon-separated URLs can be split; a
semicolon inside a URL is retained unless it separates another explicit HTTP URL. Shared legacy
associations remain attached to each resulting target and should be reviewed.

Numeric and UUID path segments may be proposed as `{id}`. A template is applied only after the reviewer
selects it and chooses **Apply cleaned targets**. Preview and Cancel never mutate the finding. The
same preview is available through `POST /api/finding-targets/preview` and MCP `preview_finding_targets`.

## Delete a finding

Open the finding and choose **Delete** in the header. Confirm the prompt. The finding leaves the
list. **Deleted** in the Findings toolbar restores it with its targets, tags, evidence relationships,
and verification record.

`DELETE /api/findings/{id}` and MCP `delete_finding` do the same removal.

## Revision history and recovery

Open Review → **Revision history** for append-only snapshots and field-level differences. **Restore
this version** creates a new revision; it does not rewrite history. The **Deleted** button in the
Findings toolbar restores deleted records with their targets, tags, evidence relationships, and
verification record. Legacy attachment rows are retained even when an older narrative did not contain
matching flow blocks. New edits to pre-existing findings first record a baseline. Revisions include
the writing source and timestamp; restoration can include a reason.

Revision metadata is paginated through `GET /api/finding-revisions/{id}?before=…`. Read one snapshot
at `GET /api/finding-revisions/{id}/{revisionId}` and restore it through
`POST /api/finding-revisions/{id}/{revisionId}/restore` with optional `{"reason":"…"}`.
The corresponding MCP tools are `list_finding_revisions`, `get_finding_revision`, and
`restore_finding_revision`. **Export audit summary** downloads only revision IDs, timestamps, actions,
and changed-field names, excluding snapshots, values, reasons, and actor labels.

Revisions reside in the project SQLite database and travel with full project archives. They retain
historical image blobs, including images from deleted findings. Storage therefore grows with edits;
there is no automatic revision purge. Revisions do not duplicate the entire traffic store: independently
purged raw flows remain explicitly missing when restored. Peer finding merges create local history for
imported records; they do not import the peer's complete revision lineage. Revision snapshots contain
the original report content and use the same project access controls as current findings.

## Passive session inspection

Select existing History rows and choose **Inspect session** from the context menu. Assign Anonymous,
User, or Admin labels to compare already captured observations. The inspector shows status and
response fingerprints, redacted cookie names/attributes, candidate rotations within the same observed
client and cookie scope, and redirects. Repeated role captures remain visible; the latest observation
per role drives the summary comparison.

This view sends no requests. Selected captures may be an incomplete login chain. Proxy observations
cannot establish browser cookie acceptance/rejection, authenticated state, MFA completion, validation
order, or hidden side effects. Those states remain unknown or explicitly labelled candidates. The
view also does not normalize dynamic response bodies or attach a differential run automatically.
