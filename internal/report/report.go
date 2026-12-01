// Package report renders curated findings as a human-readable Markdown report,
// ready to paste into a pentest writeup. It is a pure transform over stored
// findings — no I/O — so it is equally callable from the control API and the AI.
package report

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/Veyal/interseptor/internal/store"
)

var sevRank = map[string]int{"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

// sevOrder is the canonical severity ordering (highest first) used for summary
// lines and tables. Kept in sync with sevRank.
var sevOrder = []string{"Critical", "High", "Medium", "Low", "Info"}

// Project renders a full engagement report: an executive summary table, then the
// curated Findings (each with its status and attached PoC request/response flows)
// grouped by severity Critical→Info, then an "Excluded — False Positives" section
// for findings marked false_positive. Findings marked false_positive are kept out
// of the main body.
// Deterministic for a given input. This is the human-and-AI-shared writeup the
// operator exports.
func Project(findings []store.Finding) string {
	var b strings.Builder
	b.WriteString("# Interseptor — Engagement Report\n\n")
	titles := findingTitles(findings)
	findings = withInverseRelations(findings)
	if len(findings) == 0 {
		b.WriteString("_No findings recorded._\n")
		return b.String()
	}

	// Partition: false_positive findings are excluded from the main body and
	// listed in a clearly-labeled appendix instead.
	var active, excluded []store.Finding
	for _, f := range findings {
		if f.Status == "false_positive" {
			excluded = append(excluded, f)
		} else {
			active = append(active, f)
		}
	}

	if len(active) == 0 {
		if len(excluded) > 0 {
			b.WriteString("_No active curated findings (all recorded findings were marked false positives)._\n")
		} else {
			b.WriteString("_No curated findings recorded._\n")
		}
	} else {
		// One-line summary of the active findings.
		counts := map[string]int{}
		statusCounts := map[string]int{}
		for _, f := range active {
			counts[orVal(f.Severity, "Info")]++
			statusCounts[orVal(f.Status, "open")]++
		}
		var parts []string
		for _, sev := range sevOrder {
			if counts[sev] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[sev], sev))
			}
		}
		noun := "findings"
		if len(active) == 1 {
			noun = "finding"
		}
		b.WriteString(fmt.Sprintf("_%d %s: %s_\n", len(active), noun, strings.Join(parts, ", ")))

		// Executive summary table: counts by severity and by status.
		b.WriteString(summaryTable(len(active), counts, statusCounts))

		sorted := append([]store.Finding(nil), active...)
		sort.SliceStable(sorted, func(i, j int) bool {
			ri, rj := rank(sorted[i].Severity), rank(sorted[j].Severity)
			if ri != rj {
				return ri < rj
			}
			if sorted[i].Title != sorted[j].Title {
				return sorted[i].Title < sorted[j].Title
			}
			return sorted[i].ID < sorted[j].ID
		})

		lastSev := ""
		for n, f := range sorted {
			if f.Severity != lastSev {
				b.WriteString("\n## " + orVal(f.Severity, "Info") + "\n")
				lastSev = f.Severity
			}
			renderFinding(&b, n+1, f, titles)
		}
		renderChainsSection(&b, active)
		renderNotExecutedSection(&b, sorted)
	}

	// Excluded / false-positive findings, listed but not part of the headline body.
	if len(excluded) > 0 {
		b.WriteString("\n---\n\n## Excluded — False Positives\n\n")
		b.WriteString("_These were reviewed and dismissed as false positives; they are recorded here for completeness only._\n")
		sortedFP := append([]store.Finding(nil), excluded...)
		sort.SliceStable(sortedFP, func(i, j int) bool {
			ri, rj := rank(sortedFP[i].Severity), rank(sortedFP[j].Severity)
			if ri != rj {
				return ri < rj
			}
			if sortedFP[i].Title != sortedFP[j].Title {
				return sortedFP[i].Title < sortedFP[j].Title
			}
			return sortedFP[i].ID < sortedFP[j].ID
		})
		for n, f := range sortedFP {
			// Same neutralization as the main body (renderFindingSection): a title
			// or severity is one inline field, so a newline in it must never start
			// a new Markdown line that forges report structure.
			fmt.Fprintf(&b, "\n### %d. %s\n", n+1, sanitizeLine(f.Title))
			if f.Severity != "" {
				b.WriteString("- **Severity:** " + sanitizeLine(f.Severity) + "\n")
			}
			if f.Target != "" {
				b.WriteString("- **Target:** `" + code(f.Target) + "`\n")
			}
		}
	}
	return b.String()
}

// summaryTable renders the executive-summary Markdown table: one row per
// severity present (highest first) with its count, then a status breakdown.
// total is the active finding count; counts/statusCounts are keyed by label.
func summaryTable(total int, counts, statusCounts map[string]int) string {
	var b strings.Builder
	b.WriteString("\n## Summary\n\n")
	b.WriteString("| Severity | Count |\n")
	b.WriteString("| --- | --- |\n")
	for _, sev := range sevOrder {
		if counts[sev] > 0 {
			fmt.Fprintf(&b, "| %s | %d |\n", sev, counts[sev])
		}
	}
	fmt.Fprintf(&b, "| **Total** | **%d** |\n", total)

	// Status breakdown, in a stable, readable order.
	b.WriteString("\n| Status | Count |\n")
	b.WriteString("| --- | --- |\n")
	for _, st := range []string{"verified", "needs_verification", "open", "wont_fix", "ignored", "fixed"} {
		if statusCounts[st] > 0 {
			fmt.Fprintf(&b, "| %s | %d |\n", st, statusCounts[st])
		}
	}
	// Any other (non-standard) statuses, sorted for determinism.
	var extra []string
	for st := range statusCounts {
		switch st {
		case "verified", "needs_verification", "open", "wont_fix", "ignored", "fixed":
		default:
			extra = append(extra, st)
		}
	}
	sort.Strings(extra)
	for _, st := range extra {
		fmt.Fprintf(&b, "| %s | %d |\n", st, statusCounts[st])
	}
	return b.String()
}

// renderFinding writes one finding's section in report order:
// metadata → Claim → Impact → Why → Target → Reproduction/Evidence → Remediation/Retest.
//
// Finding content (Title, Impact, narrative text/flow-note blocks) can
// originate from untrusted proxied content — e.g. an AI pastes page content
// into a finding — so it is neutralized before being written verbatim into the
// exported report; see sanitizeLine/sanitizeBody for what each does and why.
func renderFinding(b *strings.Builder, n int, f store.Finding, titles map[int64]string) {
	renderFindingSection(b, n, f, titles, true)
}

// renderFindingSection is renderFinding with a choice about the internal review
// state (workflow status and readiness gaps): the engagement report shows it,
// a tracker or programme submission leaves it out.
func renderFindingSection(b *strings.Builder, n int, f store.Finding, titles map[int64]string, reviewState bool) {
	f.EnrichCompleteness()
	fmt.Fprintf(b, "\n### %d. %s\n", n, sanitizeLine(f.Title))
	if reviewState && f.Status != "" {
		b.WriteString("- **Status:** " + sanitizeLine(f.Status) + "\n")
	}
	if f.Confidence != "" {
		b.WriteString("- **Confidence:** " + sanitizeLine(f.Confidence) + "\n")
	}
	if f.ProofReview.Execution != "" {
		b.WriteString("- **Impact verification:** " + sanitizeLine(f.ProofReview.Execution) + "\n")
	}
	for _, role := range []string{"action", "result", "control"} {
		if ref, ok := f.ProofReview.Evidence[role]; ok {
			label := ref.Hash
			if ref.FlowID > 0 {
				label = fmt.Sprintf("flow #%d", ref.FlowID)
			}
			if ref.Missing {
				label += " (missing)"
			}
			b.WriteString("- **" + role + " evidence:** " + sanitizeLine(label) + "\n")
		}
	}
	if f.ProofReview.Reason != "" {
		b.WriteString("- **Verification limit:** " + sanitizeLine(f.ProofReview.Reason) + "\n")
	}
	if reviewState && f.Readiness != nil && len(f.Readiness.Gaps) > 0 {
		b.WriteString("- **Readiness gaps:** " + strings.Join(f.Readiness.Gaps, ", ") + "\n")
	}
	if withdrawn := withdrawnClaimIDs(f); len(withdrawn) > 0 {
		b.WriteString("- **Withdrawn claims:** " + sanitizeLine(strings.Join(withdrawn, ", ")) + "\n")
	}
	if f.VerificationInstructions != "" {
		b.WriteString("- **Verification:** " + sanitizeLine(f.VerificationInstructions) + "\n")
	}
	if f.Cvss != "" {
		b.WriteString("- **CVSS:** " + sanitizeLine(f.Cvss) + "\n")
		if f.CvssScore != nil {
			if f.CvssNomenclature == "CVSS-3.1" {
				// A legacy v3.1 vector in the v4.0 field: label its score honestly.
				fmt.Fprintf(b, "- **Calculated CVSS v3.1:** %.1f (%s)\n", *f.CvssScore, f.CvssRating)
			} else {
				fmt.Fprintf(b, "- **Calculated CVSS v4.0:** %.1f (%s, %s)\n", *f.CvssScore, f.CvssRating, f.CvssNomenclature)
			}
		}
	}
	if f.CvssV3 != "" {
		line := "- **CVSS v3.1:** " + sanitizeLine(f.CvssV3)
		if f.CvssV3Score != nil {
			line += fmt.Sprintf(" (%.1f, %s)", *f.CvssV3Score, f.CvssV3Rating)
		}
		b.WriteString(line + "\n")
	}
	if f.Cwe != "" {
		b.WriteString("- **CWE:** " + sanitizeLine(f.Cwe) + "\n")
	}
	if f.Environment != "" {
		b.WriteString("- **Environment:** " + sanitizeLine(f.Environment) + "\n")
	}
	if len(f.Tags) > 0 {
		b.WriteString("- **Tags:** " + sanitizeLine(strings.Join(f.Tags, ", ")) + "\n")
	}
	if f.Verification != nil {
		v := f.Verification
		fmt.Fprintf(b, "- **Autopilot confidence:** %d%%", v.Confidence)
		if v.VulnClass != "" {
			b.WriteString(" (" + sanitizeLine(v.VulnClass) + ")")
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")

	if f.Summary != "" {
		b.WriteString("**Summary:** " + sanitizeLine(f.Summary) + "\n\n")
	}
	if f.Impact != "" {
		b.WriteString("**Impact:** " + sanitizeLine(f.Impact) + "\n\n")
	}
	if f.Why != "" {
		b.WriteString("**Why:** " + sanitizeLine(f.Why) + "\n\n")
	}
	if f.Target != "" {
		b.WriteString("**Target:** `" + code(f.Target) + "`\n\n")
	}

	renderFindingTargets(b, f.Targets)
	renderClaims(b, f)
	renderFindingNotExecuted(b, f)
	renderRelated(b, f, titles)

	hasPoC := len(f.Blocks) > 0 || f.Detail != "" || f.Evidence != "" || len(f.Flows) > 0
	if hasPoC {
		b.WriteString("**Reproduction & Evidence:**\n\n")
	}
	// Render interleaved PoC timeline (text + flows + images in author's order).
	// Several affected targets each get the proof linked to that target.
	if len(f.Blocks) > 0 {
		hasDetailBlock, hasEvidenceBlock := renderFindingProofSections(b, n, f)
		if f.Detail != "" && !hasDetailBlock {
			b.WriteString(sanitizeBody(f.Detail) + "\n\n")
		}
		if f.Evidence != "" && !hasEvidenceBlock {
			b.WriteString("**Evidence:** " + sanitizeBodyInline(f.Evidence) + "\n\n")
		}
	} else {
		// Legacy fallback: separate detail / evidence / flows sections. These
		// fields hold the same freeform, possibly captured/AI-authored content a
		// text block does, so they get the same line-start neutralisation.
		if f.Detail != "" {
			b.WriteString(sanitizeBody(f.Detail) + "\n\n")
		}
		if f.Evidence != "" {
			b.WriteString("**Evidence:** " + sanitizeBodyInline(f.Evidence) + "\n\n")
		}
		if len(f.Flows) > 0 {
			b.WriteString("**PoC flows:**\n")
			for _, fl := range f.Flows {
				if fl.Missing {
					line := fmt.Sprintf("- ⚠ PoC flow #%d — evidence no longer in history", fl.FlowID)
					if fl.Note != "" {
						line += " — " + code(fl.Note)
					}
					b.WriteString(line + "\n")
					continue
				}
				line := fmt.Sprintf("- `%s %s%s`", orVal(fl.Method, "GET"), code(fl.Host), code(fl.Path))
				if fl.Status > 0 {
					line += fmt.Sprintf(" → %d", fl.Status)
				}
				if fl.Note != "" {
					line += " — " + code(fl.Note)
				}
				b.WriteString(line + "\n")
				renderFlowRaw(b, fl.ReqRaw, fl.ResRaw)
			}
		}
	}

	if f.Fix != "" {
		b.WriteString("**Remediation:** " + sanitizeLine(f.Fix) + "\n\n")
	}
	if f.Retest != "" {
		b.WriteString("**Retest:** " + sanitizeLine(f.Retest) + "\n\n")
	}
}

// blockRenderState carries what one finding's evidence rendering has already
// written: flows whose raw exchange is printed (a second citation of the same
// flow points back instead of repeating it) and the figure counter, numbered
// "<finding>.<n>" so captions stay stable however the report is sliced.
type blockRenderState struct {
	finding int
	figures int
	printed map[int64]bool
	// retestHeading records that the "Retest evidence" heading was written.
	retestHeading bool
}

func renderFindingProofSections(b *strings.Builder, n int, f store.Finding) (hasDetailBlock, hasEvidenceBlock bool) {
	st := &blockRenderState{finding: n, printed: map[int64]bool{}}
	if len(f.Targets) < 2 {
		return renderFindingBlocks(b, f.Blocks, f.Detail, f.Evidence, st)
	}
	perTarget := make([][]store.FindingBlock, len(f.Targets))
	var shared []store.FindingBlock
	for _, bl := range f.Blocks {
		used := false
		for i := range f.Targets {
			if findingBlockLinkedToTarget(bl, f.Targets[i]) {
				perTarget[i] = append(perTarget[i], bl)
				used = true
			}
		}
		if !used {
			shared = append(shared, bl)
		}
	}
	if len(shared) > 0 {
		b.WriteString("**Shared explanation:**\n\n")
		detail, evidence := renderFindingBlocks(b, shared, f.Detail, f.Evidence, st)
		hasDetailBlock = hasDetailBlock || detail
		hasEvidenceBlock = hasEvidenceBlock || evidence
	}
	for i, t := range f.Targets {
		fmt.Fprintf(b, "**Proof of `%s`:**\n\n", code(t.URL))
		if len(perTarget[i]) == 0 {
			b.WriteString("_No proof recorded for this target yet._\n\n")
			continue
		}
		detail, evidence := renderFindingBlocks(b, perTarget[i], f.Detail, f.Evidence, st)
		hasDetailBlock = hasDetailBlock || detail
		hasEvidenceBlock = hasEvidenceBlock || evidence
	}
	return hasDetailBlock, hasEvidenceBlock
}

func findingBlockLinkedToTarget(bl store.FindingBlock, t store.FindingTarget) bool {
	if bl.Type == "flow" && bl.FlowID > 0 {
		for _, id := range t.FlowIDs {
			if id == bl.FlowID {
				return true
			}
		}
	}
	if bl.Type == "image" && bl.Hash != "" {
		for _, hash := range t.ImageHashes {
			if hash == bl.Hash {
				return true
			}
		}
	}
	return false
}

func renderFindingBlocks(b *strings.Builder, blocks []store.FindingBlock, detail, evidence string, st *blockRenderState) (hasDetailBlock, hasEvidenceBlock bool) {
	for _, bl := range blocks {
		if bl.Role == "retest" && !st.retestHeading {
			// Retest replays answer "is it fixed?", a different question from
			// the reproduction above them; give them their own heading.
			st.retestHeading = true
			b.WriteString("**Retest evidence:**\n\n")
		}
		var metaLine string
		if meta := blockEvidenceMeta(bl); meta != "" {
			label := "Evidence"
			if bl.Type == "text" {
				label = "Step"
			}
			// A proof sentence usually ends in its own period; do not double it.
			metaLine = "_" + label + ": " + strings.TrimRight(meta, ". ") + "._\n\n"
		}
		if bl.Type == "text" && bl.MD != "" {
			b.WriteString(metaLine)
			hasDetailBlock = hasDetailBlock || bl.MD == detail
			hasEvidenceBlock = hasEvidenceBlock || bl.MD == evidence
			b.WriteString(sanitizeBody(bl.MD) + "\n\n")
		} else if bl.Type == "flow" {
			if bl.Missing {
				line := fmt.Sprintf("> ⚠ PoC flow #%d — evidence no longer in history", bl.FlowID)
				if bl.Note != "" {
					line += " — " + sanitizeBodyInline(bl.Note)
				}
				b.WriteString(line + "\n\n")
				b.WriteString(metaLine)
				continue
			}
			prefix := ""
			if bl.FlowID > 0 {
				prefix = fmt.Sprintf("Flow #%d · ", bl.FlowID)
			}
			line := fmt.Sprintf("> %s`%s %s%s`", prefix, orVal(bl.Method, "?"), code(bl.Host), code(bl.Path))
			if bl.Status > 0 {
				line += fmt.Sprintf(" → **%d**", bl.Status)
			}
			if bl.Note != "" {
				line += " — " + sanitizeBodyInline(bl.Note)
			}
			b.WriteString(line + "\n\n")
			b.WriteString(metaLine)
			if st.printed[bl.FlowID] {
				// The same exchange cited again (e.g. as both action and result):
				// keep this citation's proof, point back at the printed exchange.
				fmt.Fprintf(b, "_Same exchange as flow #%d above._\n\n", bl.FlowID)
				continue
			}
			if bl.ReqRaw != "" || bl.ResRaw != "" {
				st.printed[bl.FlowID] = true
			}
			renderFlowRaw(b, bl.ReqRaw, bl.ResRaw)
		} else if bl.Type == "image" {
			b.WriteString(metaLine)
			cap := bl.Caption
			if cap == "" {
				cap = "screenshot"
			}
			if bl.Missing {
				b.WriteString(fmt.Sprintf("> ⚠ Screenshot — evidence blob missing (`%s`)\n\n", code(bl.Hash)))
				continue
			}
			if bl.URL == "" && bl.Omitted != "" {
				// The image is in the store but not in this document. Say that, so a
				// caption is never mistaken for the evidence itself.
				b.WriteString(fmt.Sprintf("> ℹ %s (`%s`)\n\n", sanitizeLine(bl.Omitted), code(bl.Hash)))
				continue
			}
			if bl.URL != "" {
				// The caption is printed as a numbered figure line, not left in
				// the alt text where a reader of the HTML/PDF never sees it.
				st.figures++
				fig := fmt.Sprintf("Figure %d.%d: %s", st.finding, st.figures, strings.TrimSpace(sanitizeLine(orVal(bl.Caption, "Screenshot"))))
				b.WriteString(fmt.Sprintf("![%s](%s)\n\n_%s_\n\n", sanitizeLine(cap), bl.URL, fig))
			} else {
				b.WriteString(fmt.Sprintf("**Screenshot:** %s (`%s`)\n\n", sanitizeLine(cap), code(bl.Hash)))
			}
		}
	}
	return hasDetailBlock, hasEvidenceBlock
}

func proofStoryLabel(role string) string {
	switch role {
	case "baseline":
		return " (normal behavior)"
	case "control":
		return " (comparison)"
	case "action", "setup":
		return " (what we changed)"
	case "result":
		return " (what changed)"
	default:
		return ""
	}
}

func blockEvidenceMeta(bl store.FindingBlock) string {
	var parts []string
	if bl.Role != "" {
		parts = append(parts, "role="+sanitizeLine(bl.Role)+proofStoryLabel(bl.Role))
	}
	if proof := strings.TrimRight(sanitizeLine(bl.Proof), ". "); proof != "" {
		// The list supplies its own punctuation; a proof sentence's final period
		// would otherwise read "proof=…., source=…".
		parts = append(parts, "proof="+proof)
	}
	if bl.Source != "" {
		label := bl.Source
		switch bl.Source {
		case "flow_preview":
			label += " (generated HTTP preview; not browser proof)"
		case "evidence_render":
			label += " (generated evidence render from recorded data; not browser proof)"
		case "browser_screenshot":
			label += " (operator-declared browser capture)"
		case "operator_upload":
			label += " (uploaded image; capture origin not confirmed)"
		}
		parts = append(parts, "source="+sanitizeLine(label))
	}
	if bl.SourceRef != "" {
		parts = append(parts, "source ref "+sanitizeLine(bl.SourceRef))
	}
	if bl.SourceFlowID > 0 {
		parts = append(parts, fmt.Sprintf("source flow #%d", bl.SourceFlowID))
	}
	return strings.Join(parts, ", ")
}

// renderFlowRaw appends fenced HTTP request/response blocks when raw messages
// were enriched for export. Empty strings are skipped (no empty fences).
func renderFlowRaw(b *strings.Builder, reqRaw, resRaw string) {
	fence := "```"
	if n := maxBacktickRun(reqRaw, resRaw); n >= len(fence) {
		fence = strings.Repeat("`", n+1)
	}
	if reqRaw != "" {
		b.WriteString("\n**Request**\n\n" + fence + "http\n")
		b.WriteString(normalizeHTTPRaw(reqRaw))
		b.WriteString(fence + "\n")
	}
	if resRaw != "" {
		b.WriteString("\n**Response**\n\n" + fence + "http\n")
		b.WriteString(normalizeHTTPRaw(resRaw))
		b.WriteString(fence + "\n")
	}
	if reqRaw != "" || resRaw != "" {
		b.WriteString("\n")
	}
}

func maxBacktickRun(values ...string) int {
	max, run := 0, 0
	for _, s := range values {
		for _, r := range s {
			if r == '`' {
				run++
				if run > max {
					max = run
				}
			} else {
				run = 0
			}
		}
		run = 0
	}
	return max
}

// normalizeHTTPRaw converts wire CRLF to LF for Markdown fences and ensures a
// trailing newline before the closing fence.
func normalizeHTTPRaw(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return s
}

// stripTitle drops the leading "# …" heading line from a Findings() report so it
// nests cleanly under the appendix heading.
func stripTitle(md string) string {
	if strings.HasPrefix(md, "# ") {
		if i := strings.IndexByte(md, '\n'); i >= 0 {
			return strings.TrimLeft(md[i+1:], "\n")
		}
	}
	return md
}

func rank(sev string) int {
	if r, ok := sevRank[sev]; ok {
		return r
	}
	return 99
}

// code makes s safe inside an inline-code span: no backticks, single line.
func code(s string) string {
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "\r", "")
}

// sanitizeLine neutralizes s for use as a single-line metadata value (Title,
// Status, CVSS, Impact) that is written as plain inline text right after a
// "### N. " heading marker or a "- **Label:** " bullet — never inside a code
// span, so code()'s backtick-stripping isn't the right tool here. The only
// injection vector for a single inline field is a newline: without one, no
// attacker-controlled text can start a new Markdown line (a fake "## Heading"
// or "- **Status:** " bullet), so collapsing CR/LF to a space is both
// necessary and sufficient, and leaves inline formatting like `code` or
// **bold** untouched for a legitimate author.
func sanitizeLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "\r", " ")
}

// sanitizeBody neutralizes freeform multi-line finding content (a narrative
// text block's Markdown, or a PoC flow's note) before it is written verbatim
// into the report. Unlike sanitizeLine, this content legitimately wants real
// Markdown — paragraphs, lists, code blocks, bold/italic — so it is not
// flattened to one line. Instead, only the specific line-start sequences that
// could forge the report's OWN structural scaffolding are escaped:
//   - a leading "#" (would start a heading, e.g. faking "## Fake Heading")
//   - a leading "- **" (would start a metadata bullet, e.g. faking our own
//     "- **Status:** verified" line)
//   - a horizontal rule ("---", "***", "___", spaced or longer). The report
//     separates its own sections with rules, and the HTML/PDF converter ends a
//     finding card at one, so the rest of the finding would render outside it
//   - a setext underline ("===" or "-" under a text line), which makes the
//     line above it a heading
//
// A code fence the text opens and never closes is closed at the end, so it
// cannot swallow the findings that follow it.
//
// Escaping with a backslash keeps the character visible (so the author's
// intent is still legible) while stopping a Markdown renderer — and a human
// skimming the raw .md — from treating it as genuine document structure.
// Ordinary prose, code spans, and other Markdown (bullets not styled like our
// metadata lines, bold text mid-sentence, etc.) is left exactly as written.
//
// sanitizeBody is for text written at the start of a line. Text appended to a
// line the report has already begun goes through sanitizeBodyInline.
func sanitizeBody(s string) string { return sanitizeBodyAt(s, true) }

// sanitizeBodyInline is sanitizeBody for text that continues a line the report
// already started ("**Evidence:** …", a flow citation's note): its first line
// is not at a line start, so it cannot open a code fence there.
func sanitizeBodyInline(s string) string { return sanitizeBodyAt(s, false) }

func sanitizeBodyAt(s string, lineStart bool) string {
	if s == "" {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	// fence is the backtick run of the code fence the report converters are
	// inside (0 outside one). They open a fence at any line starting with three
	// or more backticks and close it only at a line of exactly that many.
	// verbatim is true while every Markdown renderer agrees it is a fence; only
	// then are rule lines left alone (a YAML "---" in a code sample).
	fence, verbatim := 0, false
	prevBlank := lineStart
	for i, line := range lines {
		// Trim what the HTML and Jira converters trim (strings.TrimSpace, i.e.
		// every Unicode space) before they look for a line marker. Trimming only
		// space and tab let a line indented with a no-break space, form feed or
		// em space pass here unescaped and still open a heading there.
		trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
		indent := line[:len(line)-len(trimmed)]
		trim := strings.TrimSpace(trimmed)
		// The first line of inline text continues a report line: it is never at
		// a line start itself, and the line under it is always under text.
		atLineStart := lineStart || i > 0
		underText := !prevBlank
		prevBlank = trim == "" && atLineStart
		run := backtickFenceLen(trim)
		if fence > 0 {
			if run == len(trim) && run == fence {
				fence = 0
				continue
			}
			if run == len(trim) && run > fence {
				// CommonMark closes a fence at a longer run; the report
				// converters do not. From here the two disagree.
				verbatim = false
			}
		} else if run >= 3 && atLineStart {
			fence = run
			verbatim = !strings.Contains(trim[run:], "`") && len(indent) <= 3 && strings.Trim(indent, " ") == ""
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "#"):
			lines[i] = indent + "\\" + trimmed
		case strings.HasPrefix(trimmed, "- **"):
			lines[i] = indent + "- \\**" + strings.TrimPrefix(trimmed, "- **")
		case fence > 0 && verbatim:
		case !atLineStart:
		case isRuleLine(trim), underText && isSetextUnderline(trim):
			lines[i] = indent + "\\" + trimmed
		}
	}
	if fence > 0 {
		lines = append(lines, strings.Repeat("`", fence))
	}
	return strings.Join(lines, "\n")
}

// isRuleLine reports whether a trimmed line is a Markdown horizontal rule:
// three or more of one of "-", "*", "_", optionally separated by whitespace.
func isRuleLine(trim string) bool {
	var marker rune
	n := 0
	for _, r := range trim {
		switch {
		case unicode.IsSpace(r):
		case (r == '-' || r == '*' || r == '_') && (marker == 0 || r == marker):
			marker = r
			n++
		default:
			return false
		}
	}
	return n >= 3
}

// isSetextUnderline reports whether a trimmed line is only "=" or only "-",
// which turns a text line directly above it into a heading.
func isSetextUnderline(trim string) bool {
	return trim != "" && (strings.Trim(trim, "=") == "" || strings.Trim(trim, "-") == "")
}

func orVal(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func FilterGroupedFindings(findings []store.Finding, omitTags []string) []store.Finding {
	omit := map[string]bool{}
	for _, tag := range store.NormalizeTags(omitTags) {
		omit[tag] = true
	}
	out := make([]store.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Status == "false_positive" || !findingOnlyOmittedTags(f, omit) {
			out = append(out, f)
		}
	}
	return out
}

// ProjectGroupedByTag is like Project but sections active findings under ## Tag: <name>
// headings. tagOrder prefers section order (e.g. cms, website, app, api); remaining
// tags follow alphabetically; untagged findings go last under ## Untagged.
// omitTags drops those tags from sections and excludes findings that only carry
// omitted tags (typical for out-of-scope).
func ProjectGroupedByTag(findings []store.Finding, tagOrder, omitTags []string) string {
	omit := map[string]bool{}
	for _, t := range store.NormalizeTags(omitTags) {
		omit[t] = true
	}
	order := store.NormalizeTags(tagOrder)

	var active, excluded []store.Finding
	for _, f := range FilterGroupedFindings(findings, omitTags) {
		if f.Status == "false_positive" {
			excluded = append(excluded, f)
			continue
		}
		active = append(active, f)
	}

	var b strings.Builder
	b.WriteString("# Interseptor — Engagement Report\n\n")
	b.WriteString("_Grouped by finding tag (report scoping)._\n\n")
	if len(active) == 0 && len(excluded) == 0 {
		b.WriteString("_No findings recorded._\n")
		return b.String()
	}

	titles := findingTitles(findings)
	active = withInverseRelations(active)
	sections := groupFindingsByTag(active, order, omit)
	for _, sec := range sections {
		b.WriteString("\n## " + sec.Title + "\n")
		sorted := append([]store.Finding(nil), sec.Findings...)
		sort.SliceStable(sorted, func(i, j int) bool {
			ri, rj := rank(sorted[i].Severity), rank(sorted[j].Severity)
			if ri != rj {
				return ri < rj
			}
			if sorted[i].Title != sorted[j].Title {
				return sorted[i].Title < sorted[j].Title
			}
			return sorted[i].ID < sorted[j].ID
		})
		for n, f := range sorted {
			renderFinding(&b, n+1, f, titles)
		}
	}
	renderChainsSection(&b, active)
	renderNotExecutedSection(&b, active)

	if len(excluded) > 0 {
		b.WriteString("\n---\n\n## Excluded — False Positives\n\n")
		for n, f := range excluded {
			fmt.Fprintf(&b, "\n### %d. %s\n", n+1, sanitizeLine(f.Title))
			if len(f.Tags) > 0 {
				b.WriteString("- **Tags:** " + sanitizeLine(strings.Join(f.Tags, ", ")) + "\n")
			}
		}
	}
	return b.String()
}

type tagSection struct {
	Title    string
	Findings []store.Finding
}

func findingOnlyOmittedTags(f store.Finding, omit map[string]bool) bool {
	if len(omit) == 0 || len(f.Tags) == 0 {
		return false
	}
	for _, t := range f.Tags {
		if !omit[t] {
			return false
		}
	}
	return true
}

func groupFindingsByTag(active []store.Finding, order []string, omit map[string]bool) []tagSection {
	byTag := map[string][]store.Finding{}
	var untagged []store.Finding
	seen := map[string]bool{}
	for _, f := range active {
		placed := false
		for _, t := range f.Tags {
			if omit[t] {
				continue
			}
			byTag[t] = append(byTag[t], f)
			seen[t] = true
			placed = true
		}
		if !placed {
			untagged = append(untagged, f)
		}
	}
	var sections []tagSection
	used := map[string]bool{}
	for _, t := range order {
		if !seen[t] || omit[t] {
			continue
		}
		sections = append(sections, tagSection{Title: "Tag: " + t, Findings: byTag[t]})
		used[t] = true
	}
	var rest []string
	for t := range byTag {
		if !used[t] {
			rest = append(rest, t)
		}
	}
	sort.Strings(rest)
	for _, t := range rest {
		sections = append(sections, tagSection{Title: "Tag: " + t, Findings: byTag[t]})
	}
	if len(untagged) > 0 {
		sections = append(sections, tagSection{Title: "Untagged", Findings: untagged})
	}
	return sections
}

// Keep endpoint details in short vertical records so long URLs remain printable.
func renderFindingTargets(b *strings.Builder, targets store.FindingTargets) {
	if len(targets) == 0 {
		return
	}
	b.WriteString("**Affected targets:**\n\n")
	for i, t := range targets {
		fmt.Fprintf(b, "%d. `%s`\n\n", i+1, code(t.URL))
		fields := [][2]string{{"Methods", strings.Join(t.Methods, ", ")}, {"Relation", t.Relation}, {"Role / prerequisite", t.Role}, {"Variant", t.Variant}, {"Note", t.Note}, {"Evidence exception", t.EvidenceException}}
		for _, field := range fields {
			if field[1] != "" {
				b.WriteString("- " + field[0] + ": " + sanitizeLine(field[1]) + "\n")
			}
		}
		if len(t.ImageHashes) > 0 {
			b.WriteString("- Browser capture hashes: " + sanitizeLine(strings.Join(t.ImageHashes, ", ")) + "\n")
		}
		if len(t.FlowIDs) > 0 {
			ids := []string{}
			for _, id := range t.FlowIDs {
				label := fmt.Sprintf("#%d", id)
				for _, missing := range t.MissingFlowIDs {
					if missing == id {
						label += " (missing)"
						break
					}
				}
				ids = append(ids, label)
			}
			b.WriteString("- Evidence flows: " + strings.Join(ids, ", ") + "\n")
		}
		b.WriteString("\n")
	}
}
