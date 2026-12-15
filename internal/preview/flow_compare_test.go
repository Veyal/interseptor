package preview

import (
	"bytes"
	"errors"
	"image/png"
	"strings"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/flowcompare"
	"github.com/Veyal/interseptor/internal/rendermark"
)

const compareVerdict = "SAME RESPONSE: status 200, body byte-identical (sha256 abc123def456) despite 2 request changes"

func compareFixture() FlowCompareInput {
	reqA := "GET /api/users?id=1001 HTTP/1.1\r\nHost: example.com\r\nCookie: session=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nAccept: application/json\r\n\r\n"
	resA := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Mon, 01 Jan 2026 00:00:00 GMT\r\n\r\n{\"id\":1001,\"role\":\"user\"}\r\n"
	b := FlowCompareSide{
		FlowID: 12, Method: "GET", URL: "https://example.com/api/users?id=1002", Status: 200,
		Req: []byte("GET /api/users?id=1002 HTTP/1.1\r\nHost: example.com\r\nCookie: session=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\r\nAccept: application/json\r\n\r\n"),
		Res: []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Tue, 02 Jan 2026 00:00:00 GMT\r\n\r\n{\"id\":1001,\"role\":\"user\"}\r\n"),
	}
	return FlowCompareInput{
		A: FlowCompareSide{FlowID: 11, Method: "GET", URL: "https://example.com/api/users?id=1001", Status: 200,
			Req: []byte(reqA), Res: []byte(resA)},
		B:           b,
		LabelA:      "User A (owner)",
		LabelB:      "User B (attacker)",
		Verdict:     compareVerdict,
		VerdictKind: flowcompare.VerdictIdentical,
		Changes: []string{
			"query id 1001 → 1002",
			"header Cookie session [len 32 #aaaaaa] → [len 32 #bbbbbb]",
		},
		Notes: []string{"Response headers differ: Date (ignored as volatile)"},
	}
}

func TestRenderFlowCompareIsDeterministic(t *testing.T) {
	a, err := RenderFlowCompare(compareFixture(), Opts{SourceRef: "flow-compare:11-12"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := RenderFlowCompare(compareFixture(), Opts{SourceRef: "flow-compare:11-12"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.PNG, b.PNG) {
		t.Fatalf("two renders of the same input differ (%d vs %d bytes)", len(a.PNG), len(b.PNG))
	}
	if a.Kind != KindFlowCompare || a.Width == 0 || a.Height == 0 {
		t.Fatalf("rendered = %+v", a)
	}
	if _, err := png.Decode(bytes.NewReader(a.PNG)); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !strings.Contains(a.Summary, "SAME RESPONSE") || !strings.Contains(a.Summary, "2 request changes") {
		t.Fatalf("summary = %q", a.Summary)
	}
	for _, want := range []string{"status 200", "User A (owner)", "SAME RESPONSE", "flow 11", "flow 12"} {
		if !strings.Contains(a.Alt, want) {
			t.Fatalf("alt %q lacks %q", a.Alt, want)
		}
	}
	text, ok := rendermark.Find(a.PNG)
	if !ok || !strings.Contains(text, "ref=flow-compare:11-12") || !strings.Contains(text, "not a browser screenshot") {
		t.Fatalf("marker = %q ok=%v", text, ok)
	}
}

func TestFlowCompareHighlightsOnlyTheChangedSpan(t *testing.T) {
	reqA := []byte("GET /api/users?id=1001 HTTP/1.1\r\nHost: example.com\r\nAccept: application/json\r\n\r\n")
	reqB := []byte("GET /api/users?id=1002 HTTP/1.1\r\nHost: example.com\r\nX-Extra: 1\r\nAccept: application/json\r\n\r\n")
	rowsA, rowsB := compareRowsFor(reqA, reqB, 100)
	if len(rowsA) == 0 || len(rowsB) == 0 {
		t.Fatal("no rows")
	}
	firstA, firstB := rowsA[0], rowsB[0]
	if !strings.HasPrefix(firstA.text, "~ ") || !strings.HasPrefix(firstB.text, "~ ") {
		t.Fatalf("changed line markers = %q / %q", firstA.text, firstB.text)
	}
	if len(firstA.hl) != 1 || len(firstB.hl) != 1 {
		t.Fatalf("highlight spans = %+v / %+v", firstA.hl, firstB.hl)
	}
	if got := firstA.text[firstA.hl[0].start:firstA.hl[0].end]; got != "1" {
		t.Fatalf("A highlight = %q, want only the differing digit", got)
	}
	if got := firstB.text[firstB.hl[0].start:firstB.hl[0].end]; got != "2" {
		t.Fatalf("B highlight = %q, want only the differing digit", got)
	}
	// The inserted header must not shift or highlight the equal header lines.
	var added string
	for _, r := range rowsB {
		if strings.HasPrefix(r.text, "+ ") {
			added = r.text
		}
	}
	if !strings.HasPrefix(added, "+ X-Extra: 1") {
		t.Fatalf("added line = %q", added)
	}
	for _, r := range rowsB {
		if strings.Contains(r.text, "Accept: application/json") && (r.match() || strings.HasPrefix(r.text, "+ ") || strings.HasPrefix(r.text, "~ ")) {
			t.Fatalf("unchanged line was marked: %q", r.text)
		}
	}
	for _, r := range rowsA {
		if strings.Contains(r.text, "X-Extra") {
			t.Fatalf("A pane shows B-only content: %q", r.text)
		}
	}
}

func TestFlowCompareShiftedEqualLinesUseTheirOwnIndex(t *testing.T) {
	filler := ""
	for i := 0; i < 8; i++ {
		filler += "X-Filler-" + string(rune('A'+i)) + ": v\r\n"
	}
	reqA := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n" + filler + "Accept: application/json\r\n\r\n")
	reqB := []byte("GET / HTTP/1.1\r\nHost: example.com\r\nAccept: application/json\r\n\r\n")
	rowsA, rowsB := compareRowsFor(reqA, reqB, 100)
	if len(rowsA) != 12 { // 11 header lines plus the blank line ending them, no body
		t.Fatalf("A rows = %d", len(rowsA))
	}
	// The equal trailing lines must be drawn from B's own indexes, not A's.
	var accepted, blank bool
	for _, r := range rowsB {
		if strings.Contains(r.text, "Accept: application/json") {
			accepted = true
		}
		if r.text == "  " {
			blank = true
		}
		if strings.Contains(r.text, "X-Filler") {
			t.Fatalf("B pane shows A-only filler: %q", r.text)
		}
	}
	if !accepted || !blank {
		t.Fatalf("B pane lost its shifted equal lines: %+v", rowsB)
	}
}

func TestFlowComparePanesStayWithinColumnWidth(t *testing.T) {
	reqA := []byte("GET /" + strings.Repeat("a", 400) + " HTTP/1.1\r\nHost: example.com\r\n\r\n")
	reqB := []byte("GET /" + strings.Repeat("a", 399) + "b HTTP/1.1\r\nHost: example.com\r\n\r\n")
	rowsA, rowsB := compareRowsFor(reqA, reqB, 40)
	for _, r := range append(rowsA, rowsB...) {
		if n := len([]rune(r.text)); n > 40 {
			t.Fatalf("row exceeds MaxCols: %d runes: %q", n, r.text)
		}
	}
}

func TestFlowCompareCapsEachPaneWithACount(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	rowsA, _ := compareRowsFor(req, req, 100)
	capped := capCompareRows(rowsA, 2)
	if len(capped) != 2 || capped[1].kind != rowMarker || !strings.Contains(capped[1].text, "hidden") {
		t.Fatalf("capped = %+v", capped)
	}
}

func TestFlowCompareSideVariantsAreSmaller(t *testing.T) {
	both, err := RenderFlowCompare(compareFixture(), Opts{})
	if err != nil {
		t.Fatal(err)
	}
	in := compareFixture()
	in.Side = SideReq
	req, err := RenderFlowCompare(in, Opts{})
	if err != nil {
		t.Fatal(err)
	}
	if req.Height >= both.Height {
		t.Fatalf("request-only image (%d) must be shorter than both rows (%d)", req.Height, both.Height)
	}
	in.Side = SideRes
	res, err := RenderFlowCompare(in, Opts{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Height >= both.Height || res.Width != both.Width {
		t.Fatalf("response-only image = %dx%d, both = %dx%d", res.Width, res.Height, both.Width, both.Height)
	}
}

func TestFlowCompareHonoursDeadline(t *testing.T) {
	_, err := RenderFlowCompare(compareFixture(), Opts{Deadline: time.Now().Add(-time.Second)})
	if !errors.Is(err, ErrRenderTimeout) {
		t.Fatalf("expired deadline must abort, got %v", err)
	}
	if _, err := RenderFlowCompare(compareFixture(), Opts{Deadline: time.Now().Add(time.Minute)}); err != nil {
		t.Fatalf("future deadline: %v", err)
	}
}

func TestFlowCompareChangesBandFoldsTheOverflow(t *testing.T) {
	in := compareFixture()
	in.Changes = []string{"query a 1 → 2", "query b 1 → 2", "query c 1 → 2", "query d 1 → 2", "query e 1 → 2"}
	got := flowCompareChanges(in.Changes)
	if !strings.Contains(got, "Changed: ") || !strings.Contains(got, "(+2 more)") {
		t.Fatalf("changes band = %q", got)
	}
	if strings.Contains(got, "query e") {
		t.Fatalf("folded change was listed: %q", got)
	}
}

func TestFlowCompareEmptyVerdictStillSummarises(t *testing.T) {
	in := compareFixture()
	in.Verdict = ""
	in.VerdictKind = flowcompare.VerdictDifferent
	in.Changes = []string{"query id 1 → 2"}
	got := flowCompareSummary(in)
	for _, want := range []string{"status 200 vs 200", "different body", "1 request change"} {
		if !strings.Contains(got, want) {
			t.Fatalf("summary %q lacks %q", got, want)
		}
	}
}

func bigLines(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "line " + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + itoa(i)
	}
	return out
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func changedOps(ops []compareOp) []compareOp {
	var out []compareOp
	for _, op := range ops {
		if op.kind != '=' {
			out = append(out, op)
		}
	}
	return out
}

func firstOp(ops []compareOp) compareOp {
	if len(ops) == 0 {
		return compareOp{}
	}
	return ops[0]
}

func TestAlignLargeIdenticalTextsHasNoChanges(t *testing.T) {
	a := bigLines(2500)
	b := append([]string(nil), a...)
	ops := alignCompareLines(a, b)
	if len(ops) != 2500 {
		t.Fatalf("ops = %d, want 2500", len(ops))
	}
	if ch := changedOps(ops); len(ch) != 0 {
		t.Fatalf("identical texts marked %d changed lines (first %+v)", len(ch), ch[0])
	}
}

func TestAlignLargeTextsMarkOnlyTheChangedMiddleLine(t *testing.T) {
	a := bigLines(2500)
	b := append([]string(nil), a...)
	b[1250] = "changed line"
	ch := changedOps(alignCompareLines(a, b))
	if len(ch) != 1 || ch[0].kind != '~' || ch[0].a != 1250 || ch[0].b != 1250 {
		t.Fatalf("%d changed ops (first %+v), want one ~ at 1250", len(ch), firstOp(ch))
	}
}

func TestPositionalFallbackKeepsEqualLines(t *testing.T) {
	// Two edits far apart keep a large differing middle that exceeds the LCS
	// bound, so the positional fallback runs; equal positions stay equal.
	a := bigLines(2500)
	b := append([]string(nil), a...)
	b[0], b[2499] = "first changed", "last changed"
	ch := changedOps(alignCompareLines(a, b))
	if len(ch) != 2 || ch[0].a != 0 || ch[1].a != 2499 {
		t.Fatalf("%d changed ops (first %+v), want only lines 0 and 2499", len(ch), firstOp(ch))
	}
}
