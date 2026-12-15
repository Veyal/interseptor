package control

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/flowcompare"
	"github.com/Veyal/interseptor/internal/preview"
	"github.com/Veyal/interseptor/internal/store"
)

type compareFixtureFlows struct {
	same, sameB   int64 // byte-identical response bodies
	equiv, equivB int64 // bodies differ only in a volatile timestamp
	diff, diffB   int64 // status and body differ
	reqA, resA    []byte
	reqB, resB    []byte
	secretCookie  string
}

// seedCompareFixtures inserts three flow pairs: same response despite changed
// query/cookie, equivalent response (only a timestamp differs), and a different
// response.
func seedCompareFixtures(t *testing.T, s *store.Store) compareFixtureFlows {
	t.Helper()
	const secret = "SESSIONSECRET0123456789abcdef"
	base := time.UnixMilli(1700000000000)
	insert := func(path string, status int, req, res []byte, cookie, date string) int64 {
		t.Helper()
		f := &store.Flow{
			TS: base, Method: "GET", Scheme: "https", Host: "example.com", HTTPVersion: "HTTP/1.1",
			Path: path, Status: status, DurationMs: 12,
			ReqHeaders: map[string][]string{"Accept": {"application/json"}, "Cookie": {"session=" + cookie}},
			ResHeaders: map[string][]string{"Content-Type": {"application/json"}, "Date": {date}},
		}
		if len(req) > 0 {
			f.ReqBodyHash = putTestBody(t, s, req)
			f.ReqLen = int64(len(req))
		}
		if len(res) > 0 {
			f.ResBodyHash = putTestBody(t, s, res)
			f.ResLen = int64(len(res))
		}
		id, err := s.InsertFlow(f)
		if err != nil {
			t.Fatalf("insert flow: %v", err)
		}
		return id
	}
	out := compareFixtureFlows{secretCookie: secret}
	out.reqA = []byte("GET /api/users?id=1001 HTTP/1.1\r\nHost: example.com\r\nCookie: session=" + secret + "\r\n\r\n")
	out.reqB = []byte("GET /api/users?id=1002 HTTP/1.1\r\nHost: example.com\r\nCookie: session=OTHERSECRET0987654321fedcba\r\n\r\n")
	sameBody := []byte(`{"id":1001,"role":"user","name":"A"}`)
	out.resA, out.resB = sameBody, sameBody
	out.same = insert("/api/users?id=1001", 200, nil, sameBody, secret, "Mon, 01 Jan 2026 00:00:00 GMT")
	out.sameB = insert("/api/users?id=1002", 200, nil, sameBody, "OTHERSECRET0987654321fedcba", "Tue, 02 Jan 2026 00:00:00 GMT")

	out.equiv = insert("/api/users?id=1001", 200, nil, []byte(`{"id":1001,"updated":"2026-01-01T10:00:00Z"}`), secret, "Mon, 01 Jan 2026 00:00:00 GMT")
	out.equivB = insert("/api/users?id=1002", 200, nil, []byte(`{"id":1001,"updated":"2026-06-01T11:00:00Z"}`), "OTHERSECRET0987654321fedcba", "Tue, 02 Jan 2026 00:00:00 GMT")

	out.diff = insert("/api/users?id=1001", 200, nil, []byte("a\nb\n"), secret, "Mon, 01 Jan 2026 00:00:00 GMT")
	out.diffB = insert("/api/users?id=1002", 403, nil, []byte("a\nc\nd\n"), "OTHERSECRET0987654321fedcba", "Tue, 02 Jan 2026 00:00:00 GMT")
	return out
}

type compareJSON struct {
	Alt       string `json:"alt"`
	Summary   string `json:"summary"`
	Kind      string `json:"kind"`
	SourceRef string `json:"sourceRef"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
}

func getCompareJSON(t *testing.T, base string, a, b int64, extra string) compareJSON {
	t.Helper()
	u := fmt.Sprintf("%s/api/render/flow-compare.png?a=%d&b=%d&format=json%s", base, a, b, extra)
	resp, body := getBytes(t, u)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s = %d: %s", u, resp.StatusCode, body)
	}
	var out compareJSON
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return out
}

func TestFlowCompareRenderVerdicts(t *testing.T) {
	h, s, _ := newHub(t)
	fx := seedCompareFixtures(t, s)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	same := getCompareJSON(t, ts.URL, fx.same, fx.sameB, "&labelA=User+A+(owner)&labelB=User+B+(attacker)")
	if same.Kind != preview.KindFlowCompare || same.SourceRef != fmt.Sprintf("flow-compare:%d-%d", fx.same, fx.sameB) {
		t.Fatalf("kind/sourceRef = %q/%q", same.Kind, same.SourceRef)
	}
	if !strings.Contains(same.Summary, "SAME RESPONSE") || !strings.Contains(same.Summary, "2 request changes") {
		t.Fatalf("same summary = %q", same.Summary)
	}
	if !strings.Contains(same.Summary, "sha256 ") {
		t.Fatalf("same summary must carry the body digest: %q", same.Summary)
	}
	for _, want := range []string{"User A (owner)", "User B (attacker)", "status 200"} {
		if !strings.Contains(same.Alt, want) {
			t.Fatalf("alt %q lacks %q", same.Alt, want)
		}
	}
	for _, secret := range []string{fx.secretCookie, "OTHERSECRET0987654321fedcba"} {
		if strings.Contains(same.Alt, secret) || strings.Contains(same.Summary, secret) {
			t.Fatalf("render text leaks the cookie: %q / %q", same.Alt, same.Summary)
		}
	}

	equiv := getCompareJSON(t, ts.URL, fx.equiv, fx.equivB, "")
	if !strings.Contains(equiv.Summary, "EQUIVALENT RESPONSE") || !strings.Contains(equiv.Summary, "iso timestamps") {
		t.Fatalf("equivalent summary = %q", equiv.Summary)
	}
	if strings.Contains(equiv.Summary, "SAME RESPONSE") {
		t.Fatalf("different timestamps must not claim byte identity: %q", equiv.Summary)
	}
	strict := getCompareJSON(t, ts.URL, fx.equiv, fx.equivB, "&ignore=0")
	if !strings.Contains(strict.Summary, "DIFFERENT RESPONSE") {
		t.Fatalf("ignore=0 must compare volatile values: %q", strict.Summary)
	}

	diff := getCompareJSON(t, ts.URL, fx.diff, fx.diffB, "")
	for _, want := range []string{"DIFFERENT RESPONSE", "status 200→403", "+2/-1 lines"} {
		if !strings.Contains(diff.Summary, want) {
			t.Fatalf("different summary %q lacks %q", diff.Summary, want)
		}
	}

	// The image variant carries the alt/summary as headers and is a valid PNG.
	u := fmt.Sprintf("%s/api/render/flow-compare.png?a=%d&b=%d&labelA=User+A+(owner)&labelB=User+B+(attacker)", ts.URL, fx.same, fx.sameB)
	resp, png := getBytes(t, u)
	requirePNG(t, resp, png)
	alt, err := url.PathUnescape(resp.Header.Get("X-Render-Alt"))
	if err != nil || !strings.Contains(alt, "User A (owner)") {
		t.Fatalf("X-Render-Alt = %q (%v)", resp.Header.Get("X-Render-Alt"), err)
	}
	sum, err := url.PathUnescape(resp.Header.Get("X-Render-Summary"))
	if err != nil || !strings.Contains(sum, "SAME RESPONSE") {
		t.Fatalf("X-Render-Summary = %q (%v)", resp.Header.Get("X-Render-Summary"), err)
	}
}

func TestFlowCompareViaEvidenceRenderEndpoint(t *testing.T) {
	h, s, _ := newHub(t)
	fx := seedCompareFixtures(t, s)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()
	u := fmt.Sprintf("%s/api/evidence-render?kind=flow_compare&flowIdA=%d&flowIdB=%d&format=json", ts.URL, fx.diff, fx.diffB)
	resp, body := getBytes(t, u)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s = %d: %s", u, resp.StatusCode, body)
	}
	var out compareJSON
	if err := json.Unmarshal(body, &out); err != nil || !strings.Contains(out.Summary, "DIFFERENT RESPONSE") {
		t.Fatalf("evidence-render summary = %q err=%v", out.Summary, err)
	}
	// The alias form and side/scale parameters are accepted too.
	for _, q := range []string{"kind=compare", "kind=flow-compare", "side=req", "side=res", "scale=2"} {
		u := fmt.Sprintf("%s/api/evidence-render?kind=flow_compare&flowIdA=%d&flowIdB=%d&%s&format=json", ts.URL, fx.same, fx.sameB, q)
		if resp, body := getBytes(t, u); resp.StatusCode != http.StatusOK {
			t.Errorf("%s = %d (%s)", u, resp.StatusCode, body)
		}
	}
}

func TestFlowCompareInputValidation(t *testing.T) {
	h, s, _ := newHub(t)
	fx := seedCompareFixtures(t, s)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()
	cases := map[string]int{
		"/api/render/flow-compare.png":                                                     400,
		"/api/render/flow-compare.png?a=" + strconv.FormatInt(fx.same, 10):                 400,
		"/api/render/flow-compare.png?a=abc&b=2":                                           400,
		"/api/render/flow-compare.png?a=1&b=-4":                                            400,
		"/api/render/flow-compare.png?a=9999&b=9998":                                       404,
		fmt.Sprintf("/api/render/flow-compare.png?a=%d&b=%d", fx.same, fx.same):            400,
		fmt.Sprintf("/api/render/flow-compare.png?a=%d&b=%d&side=up", fx.same, fx.sameB):   400,
		fmt.Sprintf("/api/render/flow-compare.png?a=%d&b=%d&scale=9", fx.same, fx.sameB):   400,
		fmt.Sprintf("/api/render/flow-compare.png?a=%d&b=%d&scale=0", fx.same, fx.sameB):   200,
		fmt.Sprintf("/api/render/flow-compare.png?a=%d&b=%d&width=200", fx.same, fx.sameB): 400,
	}
	for u, want := range cases {
		if resp, body := getBytes(t, ts.URL+u); resp.StatusCode != want {
			t.Errorf("%s = %d (%s), want %d", u, resp.StatusCode, body, want)
		}
	}
}

func TestAttachFlowCompareRender(t *testing.T) {
	h, s, _ := newHub(t)
	fx := seedCompareFixtures(t, s)
	fid := newFindingID(t, s)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()
	attach := ts.URL + "/api/findings/" + strconv.FormatInt(fid, 10) + "/evidence-render"

	payload := fmt.Sprintf(`{"kind":"flow-compare","flowIdA":%d,"flowIdB":%d,"labelA":"User A (owner)","labelB":"User B (attacker)","role":"result","ignoreVolatile":false}`,
		fx.equiv, fx.equivB)
	resp, body := evPost(t, attach, payload)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("attach %d: %s", resp.StatusCode, body)
	}
	got, err := s.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	var img *store.FindingBlock
	for i := range got.Blocks {
		if got.Blocks[i].Type == "image" {
			img = &got.Blocks[i]
		}
	}
	if img == nil {
		t.Fatalf("no image block: %+v", got.Blocks)
	}
	if img.Source != evidenceRenderSource || img.SourceRef != fmt.Sprintf("flow-compare:%d-%d", fx.equiv, fx.equivB) {
		t.Fatalf("image provenance = %q/%q", img.Source, img.SourceRef)
	}
	if !strings.Contains(img.Caption, "DIFFERENT RESPONSE") {
		t.Fatalf("ignoreVolatile=false must be honoured (caption %q)", img.Caption)
	}

	// The default (volatile ignored) attach of the same pair is equivalent.
	resp, body = evPost(t, attach, fmt.Sprintf(`{"kind":"flow-compare","flowIdA":%d,"flowIdB":%d}`, fx.equiv, fx.equivB))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("attach default %d: %s", resp.StatusCode, body)
	}
	got, _ = s.GetFinding(fid)
	var captions []string
	for _, b := range got.Blocks {
		if b.Type == "image" {
			captions = append(captions, b.Caption)
		}
	}
	found := false
	for _, c := range captions {
		if strings.Contains(c, "EQUIVALENT RESPONSE") {
			found = true
		}
	}
	if !found {
		t.Fatalf("default attach captions = %v", captions)
	}
}

func TestCompareInputMasksSecretsAndLabels(t *testing.T) {
	h, s, _ := newHub(t)
	fx := seedCompareFixtures(t, s)
	ev := newEvidenceAPI(h)
	fa, err := s.GetFlow(fx.same)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := s.GetFlow(fx.sameB)
	if err != nil {
		t.Fatal(err)
	}
	longLabel := strings.Repeat("label ", 30) + " token=SHOULDNOTLEAK"
	q := evidenceRequest{Kind: preview.KindFlowCompare, A: fx.same, B: fx.sameB, LabelA: compareLabel(longLabel), LabelB: " " + compareLabel("User B (attacker)") + " "}
	in, ref, err := ev.compareInput(fa, fb, q, preview.SideBoth, 1)
	if err != nil {
		t.Fatal(err)
	}
	if ref != fmt.Sprintf("flow-compare:%d-%d", fx.same, fx.sameB) {
		t.Fatalf("ref = %q", ref)
	}
	if n := len([]rune(in.LabelA)); n > maxCompareLabelRunes {
		t.Fatalf("label not clipped: %d runes", n)
	}
	if strings.Contains(in.LabelB, "  ") || in.LabelB != strings.TrimSpace(in.LabelB) {
		t.Fatalf("label not trimmed: %q", in.LabelB)
	}
	if strings.Contains(in.LabelA, "SHOULDNOTLEAK") {
		t.Fatalf("label leaked a credential: %q", in.LabelA)
	}
	joined := strings.Join(in.Changes, "; ")
	for _, secret := range []string{fx.secretCookie, "OTHERSECRET0987654321fedcba"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("change list leaks %q: %s", secret, joined)
		}
	}
	if !strings.Contains(joined, "query id 1001 → 1002") {
		t.Fatalf("query change missing: %s", joined)
	}
	if !strings.Contains(joined, "[len ") {
		t.Fatalf("secret change must show length+digest: %s", joined)
	}
	for _, raw := range []string{string(in.A.Req), string(in.B.Req)} {
		if strings.Contains(raw, fx.secretCookie) || strings.Contains(raw, "OTHERSECRET0987654321fedcba") {
			t.Fatalf("pane text leaks a cookie: %q", raw)
		}
		if !strings.Contains(raw, "[redacted") {
			t.Fatalf("cookie header should be masked in the pane: %q", raw)
		}
	}
}

func TestFlowCompareRejectsEqualAndMissingIDsBeforeLookup(t *testing.T) {
	h, _, _ := newHub(t)
	ev := newEvidenceAPI(h)
	for _, q := range []evidenceRequest{
		{Kind: preview.KindFlowCompare, A: 5, B: 5},
		{Kind: preview.KindFlowCompare, A: 5},
		{Kind: preview.KindFlowCompare, B: 5},
	} {
		_, err := ev.renderLimited(q)
		var se *evidenceStatusError
		if err == nil || !isStatus(err, &se, http.StatusBadRequest) {
			t.Fatalf("%+v = %v, want 400", q, err)
		}
	}
}

// isStatus reports whether err is an evidenceStatusError with code.
func isStatus(err error, target **evidenceStatusError, code int) bool {
	se, ok := err.(*evidenceStatusError)
	if !ok {
		return false
	}
	*target = se
	return se.code == code
}

func TestCompareVerdictLineStatusOnlyDifference(t *testing.T) {
	got := compareVerdictLine(flowcompare.Result{
		Verdict: flowcompare.VerdictDifferent, StatusA: 200, StatusB: 403, BodyIdentical: true,
	}, 1)
	for _, want := range []string{"DIFFERENT RESPONSE", "status 200→403", "body byte-identical", "despite 1 request change"} {
		if !strings.Contains(got, want) {
			t.Fatalf("verdict %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "+0/-0") {
		t.Fatalf("a status-only difference must not claim a body delta: %q", got)
	}
}

// compareSecretNames are names redact treats as secret keys or credential
// headers; the change band once drew their values raw.
var compareSecretNames = []string{"otp", "code", "sid", "pin", "access_key", "X-Access-Key", "private_key", "passcode", "X-Auth-User", "session_id"}

// insertCompareFlow stores one GET/POST flow with the given path, request
// headers and request body.
func insertCompareFlow(t *testing.T, s *store.Store, method, path string, reqHeaders map[string][]string, reqBody []byte, status int, resHeaders map[string][]string, resBody []byte) int64 {
	t.Helper()
	f := &store.Flow{
		TS: time.UnixMilli(1700000000000), Method: method, Scheme: "https", Host: "example.com", HTTPVersion: "HTTP/1.1",
		Path: path, Status: status, DurationMs: 5, ReqHeaders: reqHeaders, ResHeaders: resHeaders,
	}
	if len(reqBody) > 0 {
		f.ReqBodyHash = putTestBody(t, s, reqBody)
		f.ReqLen = int64(len(reqBody))
	}
	if len(resBody) > 0 {
		f.ResBodyHash = putTestBody(t, s, resBody)
		f.ResLen = int64(len(resBody))
	}
	id, err := s.InsertFlow(f)
	if err != nil {
		t.Fatalf("insert flow: %v", err)
	}
	return id
}

func TestFlowCompareSecretNamesNeverLeak(t *testing.T) {
	h, s, _ := newHub(t)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()
	ev := newEvidenceAPI(h)
	const rawA, rawB = "123456", "654321"
	res := map[string][]string{"Content-Type": {"text/plain"}}
	for _, name := range compareSecretNames {
		type pair struct{ a, b int64 }
		pairs := map[string]pair{
			"query": {
				insertCompareFlow(t, s, "GET", "/x?"+name+"="+rawA, map[string][]string{"Accept": {"*/*"}}, nil, 200, res, []byte("ok")),
				insertCompareFlow(t, s, "GET", "/x?"+name+"="+rawB, map[string][]string{"Accept": {"*/*"}}, nil, 200, res, []byte("ok")),
			},
			"form": {
				insertCompareFlow(t, s, "POST", "/x", map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(name+"="+rawA), 200, res, []byte("ok")),
				insertCompareFlow(t, s, "POST", "/x", map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(name+"="+rawB), 200, res, []byte("ok")),
			},
			"json": {
				insertCompareFlow(t, s, "POST", "/x", map[string][]string{"Content-Type": {"application/json"}}, []byte(`{"`+name+`":"`+rawA+`"}`), 200, res, []byte("ok")),
				insertCompareFlow(t, s, "POST", "/x", map[string][]string{"Content-Type": {"application/json"}}, []byte(`{"`+name+`":"`+rawB+`"}`), 200, res, []byte("ok")),
			},
			"header": {
				insertCompareFlow(t, s, "GET", "/x", map[string][]string{name: {rawA}}, nil, 200, res, []byte("ok")),
				insertCompareFlow(t, s, "GET", "/x", map[string][]string{name: {rawB}}, nil, 200, res, []byte("ok")),
			},
		}
		for where, p := range pairs {
			ctx := where + " " + name
			fa, _ := s.GetFlow(p.a)
			fb, _ := s.GetFlow(p.b)
			in, _, err := ev.compareInput(fa, fb, evidenceRequest{Kind: preview.KindFlowCompare, A: p.a, B: p.b}, preview.SideBoth, 1)
			if err != nil {
				t.Fatalf("%s: %v", ctx, err)
			}
			joined := strings.Join(in.Changes, "; ")
			if !strings.Contains(joined, "[len 6 #") {
				t.Errorf("%s: change must be drawn as [len N #digest]: %s", ctx, joined)
			}
			out := getCompareJSON(t, ts.URL, p.a, p.b, "")
			resp, png := getBytes(t, fmt.Sprintf("%s/api/render/flow-compare.png?a=%d&b=%d", ts.URL, p.a, p.b))
			requirePNG(t, resp, png)
			altH, _ := url.PathUnescape(resp.Header.Get("X-Render-Alt"))
			sumH, _ := url.PathUnescape(resp.Header.Get("X-Render-Summary"))
			for label, text := range map[string]string{"changes": joined, "alt": out.Alt, "summary": out.Summary, "X-Render-Alt": altH, "X-Render-Summary": sumH} {
				if strings.Contains(text, rawA) || strings.Contains(text, rawB) {
					t.Errorf("%s: %s leaks the raw value: %q", ctx, label, text)
				}
			}
		}
	}
}

func TestMaskSecretQueryValues(t *testing.T) {
	got := maskSecretQueryValues("https://example.com/x?id=7&X-Auth-User=alice&session_state=abc123&flag")
	for _, leak := range []string{"alice", "abc123"} {
		if strings.Contains(got, leak) {
			t.Fatalf("display URL leaks %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "id=7") || !strings.Contains(got, "&flag") {
		t.Fatalf("non-secret query parts must stay: %s", got)
	}
}

func TestCompareRequestPanesMaskBodySecrets(t *testing.T) {
	h, s, _ := newHub(t)
	ev := newEvidenceAPI(h)
	res := map[string][]string{"Content-Type": {"text/plain"}}
	form := map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}}
	js := map[string][]string{"Content-Type": {"application/json"}}
	cases := []struct {
		name   string
		hdr    map[string][]string
		a, b   string
		secret []string
	}{
		{"form", form, "user=alice&password=Hunter2pw", "user=bob&password=Hunter3pw", []string{"Hunter2pw", "Hunter3pw"}},
		{"json", js, `{"user":"alice","token":"tok_A1b2C3d4"}`, `{"user":"bob","token":"tok_Z9y8X7w6"}`, []string{"tok_A1b2C3d4", "tok_Z9y8X7w6"}},
	}
	for _, c := range cases {
		a := insertCompareFlow(t, s, "POST", "/login", c.hdr, []byte(c.a), 200, res, []byte("ok"))
		b := insertCompareFlow(t, s, "POST", "/login", c.hdr, []byte(c.b), 200, res, []byte("ok"))
		fa, _ := s.GetFlow(a)
		fb, _ := s.GetFlow(b)
		in, _, err := ev.compareInput(fa, fb, evidenceRequest{Kind: preview.KindFlowCompare, A: a, B: b}, preview.SideBoth, 1)
		if err != nil {
			t.Fatal(err)
		}
		panes := string(in.A.Req) + "\n" + string(in.B.Req)
		for _, secret := range c.secret {
			if strings.Contains(panes, secret) {
				t.Errorf("%s: request pane leaks %q: %q", c.name, secret, panes)
			}
		}
		if !strings.Contains(panes, "alice") || !strings.Contains(panes, "bob") {
			t.Errorf("%s: non-secret body values must stay visible: %q", c.name, panes)
		}
	}
}

func TestCompareVerdictLineStatesTruncation(t *testing.T) {
	cases := []flowcompare.Result{
		{Verdict: flowcompare.VerdictEquivalent, StatusA: 200, StatusB: 200, StatusSame: true, BodyEquivalent: true, Truncated: true},
		{Verdict: flowcompare.VerdictEquivalent, StatusA: 200, StatusB: 200, StatusSame: true, BodyEquivalent: true, Truncated: true, IgnoredRules: []string{"iso timestamps"}},
		{Verdict: flowcompare.VerdictDifferent, StatusA: 200, StatusB: 200, StatusSame: true, Truncated: true},
	}
	for _, r := range cases {
		got := compareVerdictLine(r, 0)
		if !strings.HasSuffix(got, " (first 1 MiB compared)") {
			t.Errorf("truncated verdict must say so: %q", got)
		}
		if len(r.IgnoredRules) == 0 && strings.Contains(got, "after ignoring volatile values") {
			t.Errorf("no rule fired, so nothing was ignored: %q", got)
		}
	}
	if got := compareVerdictLine(flowcompare.Result{Verdict: flowcompare.VerdictIdentical, StatusA: 200, StatusB: 200, StatusSame: true, BodyIdentical: true, BodySHA256A: "abc", BodySHA256B: "abc"}, 0); strings.Contains(got, "1 MiB") {
		t.Errorf("an untruncated verdict must not mention the bound: %q", got)
	}
}

func TestFlowCompareRedirectsCompareLocation(t *testing.T) {
	h, s, _ := newHub(t)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()
	hdr := map[string][]string{"Accept": {"*/*"}}
	a := insertCompareFlow(t, s, "GET", "/admin", hdr, nil, 302, map[string][]string{"Location": {"/dashboard"}}, nil)
	b := insertCompareFlow(t, s, "GET", "/admin", hdr, nil, 302, map[string][]string{"Location": {"/login"}}, nil)
	c := insertCompareFlow(t, s, "GET", "/admin", hdr, nil, 302, map[string][]string{"Location": {"/dashboard"}}, nil)
	diff := getCompareJSON(t, ts.URL, a, b, "")
	if !strings.Contains(diff.Summary, "DIFFERENT RESPONSE") || !strings.Contains(diff.Summary, "Location differs") {
		t.Fatalf("302 /dashboard vs /login summary = %q", diff.Summary)
	}
	same := getCompareJSON(t, ts.URL, a, c, "")
	if !strings.Contains(same.Summary, "SAME RESPONSE") || !strings.Contains(same.Summary, "empty body") {
		t.Fatalf("same redirect summary = %q", same.Summary)
	}
	if strings.Contains(same.Summary, "byte-identical") || strings.Contains(same.Summary, "sha256") {
		t.Fatalf("an empty body must not be called byte-identical: %q", same.Summary)
	}
}

func TestFlowCompareRejectsFlowsWithoutResponse(t *testing.T) {
	h, s, _ := newHub(t)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()
	hdr := map[string][]string{"Accept": {"*/*"}}
	ok := insertCompareFlow(t, s, "GET", "/x", hdr, nil, 200, nil, []byte("ok"))
	pending := insertCompareFlow(t, s, "GET", "/x", hdr, nil, 0, nil, nil)
	failed := &store.Flow{TS: time.UnixMilli(1700000000000), Method: "GET", Scheme: "https", Host: "example.com",
		HTTPVersion: "HTTP/1.1", Path: "/x", Status: 502, Error: "dial tcp: connection refused", ReqHeaders: hdr}
	failedID, err := s.InsertFlow(failed)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ a, b, bad int64 }{{ok, pending, pending}, {pending, ok, pending}, {ok, failedID, failedID}} {
		u := fmt.Sprintf("%s/api/render/flow-compare.png?a=%d&b=%d&format=json", ts.URL, c.a, c.b)
		resp, body := getBytes(t, u)
		want := fmt.Sprintf("flow %d has no response to compare", c.bad)
		if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), want) {
			t.Errorf("%s = %d %s, want 409 %q", u, resp.StatusCode, body, want)
		}
	}
}

func TestCompareHashShortcutRequiresSameContentEncoding(t *testing.T) {
	h, s, _ := newHub(t)
	ev := newEvidenceAPI(h)
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write([]byte(`{"role":"admin"}`))
	_ = w.Close()
	hdr := map[string][]string{"Accept": {"*/*"}}
	// Same stored bytes (same hash), but A's are gzip-decoded for display and
	// B's are raw: the decoded bodies differ, so the hash proves nothing.
	a := insertCompareFlow(t, s, "GET", "/x", hdr, nil, 200, map[string][]string{"Content-Encoding": {"gzip"}}, gz.Bytes())
	b := insertCompareFlow(t, s, "GET", "/x", hdr, nil, 200, map[string][]string{"Content-Type": {"application/octet-stream"}}, gz.Bytes())
	fa, _ := s.GetFlow(a)
	fb, _ := s.GetFlow(b)
	if fa.ResBodyHash != fb.ResBodyHash {
		t.Fatalf("fixture needs equal stored hashes")
	}
	in, _, err := ev.compareInput(fa, fb, evidenceRequest{Kind: preview.KindFlowCompare, A: a, B: b}, preview.SideBoth, 1)
	if err != nil {
		t.Fatal(err)
	}
	if in.VerdictKind != flowcompare.VerdictDifferent {
		t.Fatalf("different Content-Encoding must not reuse the hash shortcut: %s (%s)", in.VerdictKind, in.Verdict)
	}
}
