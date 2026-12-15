package preview

import (
	"fmt"
	"image"
	"strings"
	"unicode"

	"github.com/Veyal/interseptor/internal/flowcompare"
	"github.com/Veyal/interseptor/internal/rendermark"
	"golang.org/x/image/font"
	"golang.org/x/image/math/fixed"
)

// Flow-compare render limits. The four panes share one page: each is capped
// independently, and the retry loop halves the cap rather than the scale.
const (
	flowCompareDefaultLines = 60
	flowCompareDefaultCols  = 100
	flowCompareMaxLines     = 240
	flowCompareMaxCols      = 200
	flowCompareMaxTitle     = 120
	// Line alignment is exact up to these bounds; larger inputs are aligned
	// positionally so a hostile pair of bodies cannot cost quadratic work.
	flowCompareAlignMaxLines = 2000
	flowCompareAlignMaxCells = 1 << 20
)

// FlowCompareSide is one flow's already-masked request and response text plus
// the identity shown in the pane header.
type FlowCompareSide struct {
	FlowID int64
	Method string
	URL    string
	Status int
	Req    []byte // raw HTTP request text (headers + body), masked by the caller
	Res    []byte // raw HTTP response text (headers + body), masked by the caller
}

// FlowCompareInput is plain data for RenderFlowCompare. Verdict is the
// one-line statement the adapter worded (for example "SAME RESPONSE: ...");
// VerdictKind is one of the flowcompare.Verdict* values and only selects the
// band accent. Changes are pre-formatted request-change strings; the renderer
// clips the list and adds "+N more".
type FlowCompareInput struct {
	A, B           FlowCompareSide
	LabelA, LabelB string
	Verdict        string
	VerdictKind    string
	Changes        []string
	Notes          []string
	Side           Side // both (default) | req | res
	MaxLines       int  // rows per pane before truncation (default 60)
	MaxCols        int  // characters per row (default 100)
	Scale          int  // 1..3, like Options.Scale
	Theme          Theme
}

func (in FlowCompareInput) normalized() FlowCompareInput {
	if in.Side == "" {
		in.Side = SideBoth
	}
	if in.MaxLines <= 0 {
		in.MaxLines = flowCompareDefaultLines
	}
	if in.MaxLines > flowCompareMaxLines {
		in.MaxLines = flowCompareMaxLines
	}
	if in.MaxCols <= 0 {
		in.MaxCols = flowCompareDefaultCols
	}
	if in.MaxCols > flowCompareMaxCols {
		in.MaxCols = flowCompareMaxCols
	}
	if in.Scale < 1 {
		in.Scale = 1
	}
	if in.Scale > maxScale {
		in.Scale = maxScale
	}
	if in.Theme == "" {
		in.Theme = ThemeLight
	}
	return in
}

// compareGridRow is one row of the 2x2 grid: the A pane and the B pane.
type compareGridRow struct{ left, right pane }

// RenderFlowCompare draws a deterministic 2x2 request/response comparison:
// column A beside column B, the request row above the response row. Lines that
// differ between A and B carry a non-colour marker ("~", "-", "+") and the
// differing span is highlighted. Bands under the title state the verdict, the
// side labels, the request changes and the comparison notes.
func RenderFlowCompare(in FlowCompareInput, o Opts) (Rendered, error) {
	in = in.normalized()
	if expired(o.Deadline) {
		return Rendered{}, ErrRenderTimeout
	}
	summary := flowCompareSummary(in)
	alt := flowCompareAlt(in)
	lines := in.MaxLines
	for {
		if expired(o.Deadline) {
			return Rendered{}, ErrRenderTimeout
		}
		img, err := drawFlowCompare(in, o, lines)
		if err != nil {
			return Rendered{}, err
		}
		if expired(o.Deadline) {
			return Rendered{}, ErrRenderTimeout
		}
		data, err := encodePNG(img, MaxPNGBytes, func() bool {
			if lines <= 12 {
				return false
			}
			lines /= 2
			return true
		})
		if err == errShrink {
			continue
		}
		if err != nil {
			return Rendered{}, err
		}
		data = rendermark.Embed(data, "generated evidence render; not a browser screenshot; title="+flowCompareTitle(in)+"; ref="+o.SourceRef)
		return Rendered{
			PNG: data, Alt: alt, Summary: summary, Kind: KindFlowCompare,
			Width: img.Bounds().Dx(), Height: img.Bounds().Dy(),
		}, nil
	}
}

func flowCompareTitle(in FlowCompareInput) string {
	if in.A.FlowID > 0 || in.B.FlowID > 0 {
		return fmt.Sprintf("Flow comparison: flow %d vs flow %d", in.A.FlowID, in.B.FlowID)
	}
	return "Flow comparison"
}

func flowCompareSummary(in FlowCompareInput) string {
	if v := cleanBandText(in.Verdict, flowCompareMaxTitle*2); v != "" {
		return v
	}
	return fmt.Sprintf("Flow comparison: status %d vs %d, %s body, %s request changes",
		in.A.Status, in.B.Status, bodyRelation(in.VerdictKind), countNoun(len(in.Changes), "request change"))
}

func bodyRelation(kind string) string {
	switch kind {
	case flowcompare.VerdictIdentical:
		return "byte-identical"
	case flowcompare.VerdictEquivalent:
		return "equivalent"
	}
	return "different"
}

func flowCompareAlt(in FlowCompareInput) string {
	parts := []string{fmt.Sprintf("Flow comparison of flow %d (%s %s) against flow %d (%s %s)",
		in.A.FlowID, in.A.Method, in.A.URL, in.B.FlowID, in.B.Method, in.B.URL)}
	if v := cleanBandText(in.Verdict, flowCompareMaxTitle*2); v != "" {
		// The verdict line already states the status and the request-change
		// count, so do not repeat them.
		parts = append(parts, v)
	} else {
		parts = append(parts, fmt.Sprintf("Status %d versus %d", in.A.Status, in.B.Status))
		if n := len(in.Changes); n > 0 {
			parts = append(parts, countNoun(n, "request change"))
		} else {
			parts = append(parts, "no request changes")
		}
	}
	if s := flowCompareLabels(in); s != "" {
		parts = append(parts, s)
	}
	for _, note := range in.Notes {
		parts = append(parts, cleanBandText(note, MaxCaptionLen))
	}
	return AltFromParts(parts...)
}

// flowCompareLabels is the "A = …   B = …" band text.
func flowCompareLabels(in FlowCompareInput) string {
	var parts []string
	if a := cleanBandText(in.LabelA, 60); a != "" {
		parts = append(parts, "A = "+a)
	}
	if b := cleanBandText(in.LabelB, 60); b != "" {
		parts = append(parts, "B = "+b)
	}
	return strings.Join(parts, "   ")
}

// flowCompareBands is the band stack under the title, in reading order.
func flowCompareBands(in FlowCompareInput) []band {
	var out []band
	if v := cleanBandText(in.Verdict, flowCompareMaxTitle*2); v != "" {
		out = append(out, band{text: v, notice: in.VerdictKind == flowcompare.VerdictDifferent})
	}
	if s := flowCompareLabels(in); s != "" {
		out = append(out, band{text: s})
	}
	if s := flowCompareChanges(in.Changes); s != "" {
		out = append(out, band{text: s})
	}
	for _, n := range in.Notes {
		if n = cleanBandText(n, MaxCaptionLen); n != "" {
			out = append(out, band{text: n})
		}
	}
	return out
}

// maxCompareChangesShown is how many request changes the band lists before
// folding the rest into "+N more".
const maxCompareChangesShown = 3

func flowCompareChanges(changes []string) string {
	var shown []string
	for _, c := range changes {
		if c = cleanBandText(c, 120); c != "" {
			shown = append(shown, c)
		}
	}
	if len(shown) == 0 {
		return ""
	}
	head := shown
	more := 0
	if len(head) > maxCompareChangesShown {
		more = len(head) - maxCompareChangesShown
		head = head[:maxCompareChangesShown]
	}
	s := "Changed: " + strings.Join(head, "; ")
	if more > 0 {
		s += fmt.Sprintf("  (+%d more)", more)
	}
	return s
}

// cleanBandText flattens control characters and runs of spaces, then clips to
// n runes. It is cleanCaption with a caller-chosen bound (a verdict is longer
// than a caption).
func cleanBandText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return clipText(strings.Join(strings.Fields(s), " "), n)
}

// compareOp is one aligned line: "=" equal, "~" changed pair, "-" only in A,
// "+" only in B. a and b are 0-based source line indexes.
type compareOp struct {
	kind byte
	a, b int
}

// compareLines prepares one side's displayed lines: pretty-printed, split and
// tab-expanded so mono column maths is exact.
func compareLines(raw []byte) []string {
	lines := logicalLines(prettyHTTP(raw))
	for i := range lines {
		lines[i] = expandTabs(lines[i])
	}
	return lines
}

// compareRowsFor aligns the two messages line by line and returns each pane's
// planned rows with the differing span highlighted inside paired lines.
func compareRowsFor(a, b []byte, maxCols int) ([]planRow, []planRow) {
	la, lb := compareLines(a), compareLines(b)
	ops := alignCompareLines(la, lb)
	var spansA, spansB []span
	for _, op := range ops {
		if op.kind != '~' {
			spansA, spansB = append(spansA, span{}), append(spansB, span{})
			continue
		}
		sa, sb := changedSpans(la[op.a], lb[op.b])
		spansA, spansB = append(spansA, sa), append(spansB, sb)
	}
	return compareSideRows(la, ops, spansA, true, maxCols), compareSideRows(lb, ops, spansB, false, maxCols)
}

// alignCompareLines aligns two line lists. The common prefix and suffix are
// equal by construction and are emitted without any table, so identical and
// near-identical inputs cost O(n) whatever their size; only the differing
// middle is aligned, exactly by LCS within flowCompareAlign* and
// positionally beyond them.
func alignCompareLines(a, b []string) []compareOp {
	pre := commonPrefixLines(a, b)
	suf := commonSuffixLines(a[pre:], b[pre:])
	out := make([]compareOp, 0, max(len(a), len(b)))
	for k := 0; k < pre; k++ {
		out = append(out, compareOp{kind: '=', a: k, b: k})
	}
	for _, op := range alignMiddleLines(a[pre:len(a)-suf], b[pre:len(b)-suf]) {
		op.a += pre
		op.b += pre
		out = append(out, op)
	}
	for k := 0; k < suf; k++ {
		out = append(out, compareOp{kind: '=', a: len(a) - suf + k, b: len(b) - suf + k})
	}
	return out
}

func commonPrefixLines(a, b []string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

func commonSuffixLines(a, b []string) int {
	n := 0
	for n < len(a) && n < len(b) && a[len(a)-1-n] == b[len(b)-1-n] {
		n++
	}
	return n
}

// alignMiddleLines returns an LCS alignment bounded by flowCompareAlign*;
// larger inputs fall back to positional pairing. Indexes are 0-based within
// the slices given.
func alignMiddleLines(a, b []string) []compareOp {
	if len(a) > flowCompareAlignMaxLines || len(b) > flowCompareAlignMaxLines || len(a)*len(b) > flowCompareAlignMaxCells {
		return positionalCompareOps(a, b)
	}
	if len(a) == 0 || len(b) == 0 {
		return positionalCompareOps(a, b)
	}
	return pairCompareOps(lcsCompareOps(a, b))
}

// lcsCompareOps walks a longest-common-subsequence table into raw "=", "-"
// and "+" ops.
func lcsCompareOps(a, b []string) []compareOp {
	w := len(b) + 1
	dp := make([]int32, (len(a)+1)*w)
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i*w+j] = dp[(i+1)*w+j+1] + 1
			} else if dp[(i+1)*w+j] >= dp[i*w+j+1] {
				dp[i*w+j] = dp[(i+1)*w+j]
			} else {
				dp[i*w+j] = dp[i*w+j+1]
			}
		}
	}
	var raw []compareOp
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			raw = append(raw, compareOp{kind: '=', a: i, b: j})
			i++
			j++
		case dp[(i+1)*w+j] >= dp[i*w+j+1]:
			raw = append(raw, compareOp{kind: '-', a: i})
			i++
		default:
			raw = append(raw, compareOp{kind: '+', b: j})
			j++
		}
	}
	for ; i < len(a); i++ {
		raw = append(raw, compareOp{kind: '-', a: i})
	}
	for ; j < len(b); j++ {
		raw = append(raw, compareOp{kind: '+', b: j})
	}
	return raw
}

// positionalCompareOps pairs line k of A with line k of B: equal lines stay
// "=", differing ones become "~", and the longer side's tail is "-" or "+".
func positionalCompareOps(a, b []string) []compareOp {
	n := max(len(a), len(b))
	out := make([]compareOp, 0, n)
	for k := 0; k < n; k++ {
		switch {
		case k < len(a) && k < len(b) && a[k] == b[k]:
			out = append(out, compareOp{kind: '=', a: k, b: k})
		case k < len(a) && k < len(b):
			out = append(out, compareOp{kind: '~', a: k, b: k})
		case k < len(a):
			out = append(out, compareOp{kind: '-', a: k})
		default:
			out = append(out, compareOp{kind: '+', b: k})
		}
	}
	return pairCompareOps(out)
}

// pairCompareOps pairs a run of deletions with the following additions so a
// changed line is one "~" op with both spans instead of a delete plus an add.
func pairCompareOps(raw []compareOp) []compareOp {
	out := make([]compareOp, 0, len(raw))
	for i := 0; i < len(raw); {
		if raw[i].kind != '-' {
			out = append(out, raw[i])
			i++
			continue
		}
		var dels, adds []compareOp
		for i < len(raw) && raw[i].kind == '-' {
			dels = append(dels, raw[i])
			i++
		}
		for i < len(raw) && raw[i].kind == '+' {
			adds = append(adds, raw[i])
			i++
		}
		n := max(len(dels), len(adds))
		for k := 0; k < n; k++ {
			switch {
			case k < len(dels) && k < len(adds):
				out = append(out, compareOp{kind: '~', a: dels[k].a, b: adds[k].b})
			case k < len(dels):
				out = append(out, dels[k])
			default:
				out = append(out, adds[k])
			}
		}
	}
	return out
}

// changedSpans returns the differing middle of a paired line on each side
// (common prefix and suffix removed), in byte offsets for planRow.hl.
func changedSpans(a, b string) (span, span) {
	ra, rb := []rune(a), []rune(b)
	p := 0
	for p < len(ra) && p < len(rb) && ra[p] == rb[p] {
		p++
	}
	s := 0
	for s < len(ra)-p && s < len(rb)-p && ra[len(ra)-1-s] == rb[len(rb)-1-s] {
		s++
	}
	if p >= len(ra) && p >= len(rb) {
		return span{}, span{}
	}
	return span{byteAtRune(a, p), byteAtRune(a, len(ra)-s)}, span{byteAtRune(b, p), byteAtRune(b, len(rb)-s)}
}

// byteAtRune converts a rune index to a byte offset, clamped to the string.
func byteAtRune(s string, n int) int {
	if n <= 0 {
		return 0
	}
	count := 0
	for i := range s {
		if count == n {
			return i
		}
		count++
	}
	return len(s)
}

// compareSideRows turns aligned ops into planned rows for one column. left
// renders A (equalities, changes and deletions); the right pane renders B
// (equalities, changes and additions).
func compareSideRows(lines []string, ops []compareOp, spans []span, left bool, maxCols int) []planRow {
	var rows []planRow
	for k, op := range ops {
		switch {
		case op.kind == '=':
			// Equal lines have the same text on both sides but not the same
			// index once an inserted line shifts one pane; use this side's index.
			idx := op.a
			if !left {
				idx = op.b
			}
			rows = append(rows, compareLineRows(lines[idx], idx+1, "  ", nil, maxCols)...)
		case op.kind == '~':
			if left {
				rows = append(rows, compareLineRows(lines[op.a], op.a+1, "~ ", []span{spans[k]}, maxCols)...)
			} else {
				rows = append(rows, compareLineRows(lines[op.b], op.b+1, "~ ", []span{spans[k]}, maxCols)...)
			}
		case op.kind == '-':
			if !left {
				continue
			}
			line := lines[op.a]
			rows = append(rows, compareLineRows(line, op.a+1, "- ", []span{{0, len(line)}}, maxCols)...)
		case op.kind == '+':
			if left {
				continue
			}
			line := lines[op.b]
			rows = append(rows, compareLineRows(line, op.b+1, "+ ", []span{{0, len(line)}}, maxCols)...)
		}
	}
	if len(rows) == 0 {
		return []planRow{{kind: rowMarker, text: "(empty)"}}
	}
	return rows
}

// compareLineRows wraps one source line into rows carrying the marker prefix
// and clipped highlight spans. Continuation rows repeat the prefix as spaces
// so the gutter stays aligned and the marker is not doubled.
func compareLineRows(line string, lineNo int, marker string, hits []span, maxCols int) []planRow {
	budget := maxCols - len(marker)
	if budget < 1 {
		budget = 1
	}
	segs := wrapSegments(line, budget)
	rows := make([]planRow, 0, len(segs))
	for k, seg := range segs {
		prefix := marker
		kind := rowLine
		if k > 0 {
			prefix = strings.Repeat(" ", len(marker))
			kind = rowCont
		}
		hl := clipSpans(hits, seg)
		for i := range hl {
			hl[i].start += len(prefix)
			hl[i].end += len(prefix)
		}
		rows = append(rows, planRow{
			kind: kind, lineNo: lineNo,
			text: prefix + line[seg.start:seg.end],
			hl:   hl, off: seg.start,
		})
	}
	return rows
}

// capCompareRows bounds one pane and ends it with an explicit count marker.
func capCompareRows(rows []planRow, maxRows int) []planRow {
	if maxRows < 2 {
		maxRows = 2
	}
	if len(rows) <= maxRows {
		return rows
	}
	shown := rows[:maxRows-1]
	hidden := len(rows) - len(shown)
	return append(shown, markerRow("%s hidden", countNoun(hidden, "line")))
}

// drawFlowCompare lays the four panes out and paints the frame.
func drawFlowCompare(in FlowCompareInput, o Opts, maxLines int) (*image.RGBA, error) {
	glyphMu.Lock()
	defer glyphMu.Unlock()
	face, err := monoFaceLocked(in.Scale)
	if err != nil {
		return nil, err
	}
	m := drawMetrics{face: face, metrics: face.Metrics(), scale: in.Scale}
	m.lineH = (m.metrics.Ascent + m.metrics.Descent).Ceil() + m.px(lineGap)
	m.charW = font.MeasureString(face, "M").Ceil()
	if m.charW < 1 {
		m.charW = 7
	}
	pal := themePalette(in.Theme)
	if o.Dark {
		pal = themePalette(ThemeDark)
	}

	var grid []compareGridRow
	if in.Side == SideBoth || in.Side == SideReq {
		a, b := compareRowsFor(in.A.Req, in.B.Req, in.MaxCols)
		grid = append(grid, compareGridRow{
			left:  pane{label: "A Request", rows: capCompareRows(a, maxLines), bg: pal.reqTint},
			right: pane{label: "B Request", rows: capCompareRows(b, maxLines), bg: pal.reqTint},
		})
	}
	if in.Side == SideBoth || in.Side == SideRes {
		a, b := compareRowsFor(in.A.Res, in.B.Res, in.MaxCols)
		grid = append(grid, compareGridRow{
			left:  pane{label: "A Response", rows: capCompareRows(a, maxLines), bg: pal.resTint},
			right: pane{label: "B Response", rows: capCompareRows(b, maxLines), bg: pal.resTint},
		})
	}
	if len(grid) == 0 {
		grid = append(grid, compareGridRow{
			left:  pane{label: "A", rows: []planRow{{kind: rowMarker, text: "(no content)"}}, bg: pal.bg},
			right: pane{label: "B", rows: []planRow{{kind: rowMarker, text: "(no content)"}}, bg: pal.bg},
		})
	}
	panes := make([]pane, 0, len(grid)*2)
	for _, row := range grid {
		panes = append(panes, row.left, row.right)
	}
	m.numCols = gutterCols(panes)
	m.gutterW = m.px(gutterBarW) + m.px(6) + m.numCols*m.charW + m.px(8)

	title := flowCompareTitle(in)
	bands := flowCompareBands(in)
	colW := m.gutterW + in.MaxCols*m.charW + m.px(padX)
	gridW := m.px(padX)/2 + colW + m.px(paneGap) + colW + m.px(padX)/2
	contentW := max(gridW, chromeMinWidth(m, title, "Interseptor", bands))
	chromeH := chromeHeight(m, bands)
	footerH := m.lineH + m.px(padY)

	height := chromeH + m.px(padY)/2
	for i, row := range grid {
		if i > 0 {
			height += m.px(paneGap)
		}
		height += compareGridRowHeight(m, row)
	}
	height += m.px(padY) + footerH

	img := image.NewRGBA(image.Rect(0, 0, contentW, height))
	drawChrome(img, contentW, m, title, "Interseptor", bands, pal)

	d := &font.Drawer{Dst: img, Face: m.face}
	x0 := m.px(padX) / 2
	x1 := x0 + colW
	x2 := x1 + m.px(paneGap)
	x3 := x2 + colW
	y := chromeH + m.px(padY)/2
	for _, row := range grid {
		h := compareGridRowHeight(m, row)
		drawPane(img, d, m, row.left, x0, y, x1, h, pal)
		drawPane(img, d, m, row.right, x2, y, x3, h, pal)
		y += h + m.px(paneGap)
	}
	drawCompareFooter(img, m, contentW, height, o.SourceRef, pal)
	return img, nil
}

func compareGridRowHeight(m drawMetrics, row compareGridRow) int {
	rows := max(len(row.left.rows), len(row.right.rows))
	return m.px(paneHeaderH) + rows*m.lineH + m.px(padY)/2
}

// drawCompareFooter draws the mandatory provenance line plus the source ref.
func drawCompareFooter(img *image.RGBA, m drawMetrics, w, h int, sourceRef string, pal palette) {
	y := h - m.lineH - m.px(padY)
	fillRect(img, image.Rect(0, y, w, h), pal.paneHdr)
	fillRect(img, image.Rect(0, y, w, y+1), pal.border)
	text := FooterText
	if ref := strings.TrimSpace(sourceRef); ref != "" {
		text += "  |  ref " + ref
	}
	text = fitMonoText(m, clipText(text, 200), w-m.px(padX))
	d := &font.Drawer{Dst: img, Src: image.NewUniform(pal.muted), Face: m.face}
	d.Dot = fixed.P(m.px(padX)/2, y+m.px(padY)/2+m.metrics.Ascent.Ceil())
	d.DrawString(text)
}

// fitMonoText elides s when it would not fit maxW pixels.
func fitMonoText(m drawMetrics, s string, maxW int) string {
	if maxW <= 0 || font.MeasureString(m.face, s).Ceil() <= maxW {
		return s
	}
	r := []rune(s)
	for n := len(r) - 1; n > 0; n-- {
		cand := string(r[:n]) + "…"
		if font.MeasureString(m.face, cand).Ceil() <= maxW {
			return cand
		}
	}
	return "…"
}
