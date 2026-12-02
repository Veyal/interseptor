package report

import (
	"strings"
	"testing"

	"github.com/Veyal/interseptor/internal/store"
)

func TestProjectHTMLContainsStructure(t *testing.T) {
	findings := []store.Finding{
		{ID: 1, Severity: "High", Status: "verified", Title: "IDOR", Detail: "swap id",
			Flows: []store.FindingFlow{{FlowID: 1, Method: "GET", Host: "app.test", Path: "/u/2", Status: 200}}},
	}
	html := ProjectHTML(findings)
	for _, want := range []string{"<!DOCTYPE html>", "<h1>", "IDOR", "GET app.test/u/2", "<table>", "</html>"} {
		if !strings.Contains(html, want) {
			t.Fatalf("missing %q in html", want)
		}
	}
	if strings.Contains(html, "Appendix: Passive Scan") {
		t.Fatal("the removed passive-scanner appendix must not reappear")
	}
}

func TestMarkdownToHTMLRequiresMatchingFenceLength(t *testing.T) {
	html := markdownToHTML("````http\nHTTP/1.1 200 OK\n```\npayload continues\n````\n")
	if strings.Count(html, "<pre><code>") != 1 || !strings.Contains(html, "HTTP/1.1 200 OK\n```\npayload continues") {
		t.Fatalf("long fence closed by shorter payload delimiter: %s", html)
	}
	if strings.Contains(html, "<p>payload continues</p>") {
		t.Fatalf("payload escaped the code fence: %s", html)
	}
}

// Every evidence provenance line the report emits is wrapped in underscores and
// also contains an underscore inside ("source=captured_flow"), so an emphasis
// rule that only fires on exactly two underscores left the delimiters visible in
// the HTML and PDF deliverable.
func TestMarkdownToHTMLEmphasisesLinesContainingUnderscores(t *testing.T) {
	html := markdownToHTML("_Evidence: role=action, source=captured_flow._")
	if !strings.Contains(html, "<em>Evidence: role=action, source=captured_flow.</em>") {
		t.Fatalf("provenance line not emphasised: %s", html)
	}
	if strings.Contains(html, ">_Evidence") || strings.Contains(html, "flow._<") {
		t.Fatalf("underscore delimiters leaked into the output: %s", html)
	}
	// A plain sentence that merely contains an underscore is left alone.
	if got := markdownToHTML("source=captured_flow is the provenance"); strings.Contains(got, "<em>") {
		t.Fatalf("emphasised a line with no delimiters: %s", got)
	}
	// Markdown's own rule: a space after the opening delimiter is not emphasis.
	if got := markdownToHTML("_ not emphasis _"); strings.Contains(got, "<em>") {
		t.Fatalf("emphasised a padded delimiter: %s", got)
	}
}

// Regression (QA10): a Low finding marked false_positive rendered an INFO badge
// in the appendix card while its own Severity row said Low.
func TestProjectHTMLFalsePositiveCardKeepsItsSeverity(t *testing.T) {
	html := ProjectHTML([]store.Finding{{ID: 1, Severity: "Low", Status: "false_positive", Title: "Dismissed claim", Target: "GET /x"}})
	i := strings.Index(html, "Dismissed claim")
	if i < 0 {
		t.Fatalf("false-positive appendix missing:\n%s", html)
	}
	card := html[strings.LastIndex(html[:i], "<section"):i]
	if !strings.Contains(card, "sev-low") || strings.Contains(card, "sev-info") {
		t.Fatalf("card should carry the Low severity, got %q", card)
	}
}

func TestProjectHTMLHumanisesSnakeCaseStatusBadges(t *testing.T) {
	html := ProjectHTML([]store.Finding{{ID: 1, Severity: "High", Status: "needs_verification", Title: "Check access"}})
	if !strings.Contains(html, `st-needs-verification`) {
		t.Fatalf("expected status CSS class st-needs-verification:\n%s", html)
	}
	if !strings.Contains(html, `<span class="m-v">Needs verification</span>`) {
		t.Fatalf("expected humanised status label in badge:\n%s", html)
	}
}
