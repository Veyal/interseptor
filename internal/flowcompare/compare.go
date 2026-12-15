// Package flowcompare compares two captured flows to prove access-control
// evidence: which request values changed, and whether the responses are the
// same, equivalent after ignoring volatile values, or different. It is pure:
// bodies and headers come in, a decision and a change list go out. Secret
// values are masked through the caller-supplied Options.Mask callback; the
// package never copies a raw secret into Result.
package flowcompare

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Veyal/interseptor/internal/redact"
)

// Verdicts. Identical means same status and a byte-identical body; Equivalent
// means same status and a body equal once volatile values (timestamps, CSRF
// tokens, JSON key order) are ignored; anything else is Different.
const (
	VerdictIdentical  = "identical"
	VerdictEquivalent = "equivalent"
	VerdictDifferent  = "different"
)

// shaPrefixLen is how many hex characters of the body digest are reported.
const shaPrefixLen = 12

// Side is one flow's request and response, already decoded and bounded by the
// caller. ResBodyHashSame says the store recorded the same content hash for
// both bodies, which proves they are byte-identical even when only a prefix
// was loaded. Truncated says the body was cut before the comparison limit.
type Side struct {
	Method          string
	URL             string
	ReqHeaders      map[string][]string
	ReqBody         []byte
	ReqContentType  string
	Status          int
	ResHeaders      map[string][]string
	ResBody         []byte
	ResBodyHashSame bool
	Truncated       bool
}

// Change is one differing request value. Where is method, url, path, query,
// form, json, header, cookie or body. Secret values are already masked (via
// Options.Mask, or "[redacted]" without a callback).
type Change struct {
	Where  string `json:"where"`
	Name   string `json:"name"`
	A      string `json:"a"`
	B      string `json:"b"`
	Secret bool   `json:"secret,omitempty"`
}

// HeaderDelta names one response header whose value differs. Volatile marks
// values the equivalence rules ignore (Date, Set-Cookie, request ids, CSRF).
type HeaderDelta struct {
	Name     string `json:"name"`
	Volatile bool   `json:"volatile"`
}

// Options controls the comparison. Mask is the caller's masking function (the
// control adapter passes maskedValue, which keeps length and digest only).
type Options struct {
	IgnoreVolatile bool
	Mask           func(string) string
}

// Result is the deterministic outcome of comparing two sides.
type Result struct {
	Verdict              string        `json:"verdict"`
	StatusA              int           `json:"statusA"`
	StatusB              int           `json:"statusB"`
	StatusSame           bool          `json:"statusSame"`
	BodyIdentical        bool          `json:"bodyIdentical"`
	BodyEquivalent       bool          `json:"bodyEquivalent"`
	IgnoredRules         []string      `json:"ignoredRules,omitempty"`
	RequestChanges       []Change      `json:"requestChanges"`
	ResponseHeaderDeltas []HeaderDelta `json:"responseHeaderDeltas,omitempty"`
	BodyAdded            int           `json:"bodyAdded"`
	BodyRemoved          int           `json:"bodyRemoved"`
	BodySHA256A          string        `json:"bodySha256A"`
	BodySHA256B          string        `json:"bodySha256B"`
	Truncated            bool          `json:"truncated,omitempty"`
	// TruncatedOneSide says exactly one body was cut at the comparison limit
	// (and the stored hashes differ): the full bodies differ in length, so the
	// verdict is Different whatever the compared prefixes show.
	TruncatedOneSide bool `json:"truncatedOneSide,omitempty"`
	// LocationDiffers says both responses are redirects (3xx) whose Location
	// headers differ: the redirect target is the response, so it decides the
	// verdict like the body does.
	LocationDiffers bool `json:"locationDiffers,omitempty"`
	// BodyEmpty says both response bodies are empty (204, HEAD, redirects), so
	// a body match carries no evidence by itself.
	BodyEmpty bool `json:"bodyEmpty,omitempty"`
}

// Compare compares two sides. It never returns an error: malformed input is
// evidence too, and the verdict then rests on the bytes that were recorded.
func Compare(a, b Side, o Options) Result {
	r := Result{
		StatusA:              a.Status,
		StatusB:              b.Status,
		StatusSame:           a.Status == b.Status,
		BodySHA256A:          shaPrefix(a.ResBody),
		BodySHA256B:          shaPrefix(b.ResBody),
		RequestChanges:       requestChanges(a, b, o.Mask),
		ResponseHeaderDeltas: responseHeaderDeltas(a.ResHeaders, b.ResHeaders),
	}
	r.Truncated = (a.Truncated || b.Truncated) && !a.ResBodyHashSame
	r.TruncatedOneSide = a.Truncated != b.Truncated && !a.ResBodyHashSame
	r.LocationDiffers = redirectLocationDiffers(a, b)
	r.BodyEmpty = len(a.ResBody) == 0 && len(b.ResBody) == 0 && !a.Truncated && !b.Truncated && !a.ResBodyHashSame
	compareResponseBody(&r, a, b, o)
	r.Verdict = verdict(&r)
	return r
}

func verdict(r *Result) string {
	switch {
	case !r.StatusSame, r.LocationDiffers:
		return VerdictDifferent
	case r.BodyIdentical:
		return VerdictIdentical
	case r.BodyEquivalent:
		return VerdictEquivalent
	}
	return VerdictDifferent
}

// redirectLocationDiffers reports whether both responses are redirects whose
// Location headers differ.
func redirectLocationDiffers(a, b Side) bool {
	if !isRedirect(a.Status) || !isRedirect(b.Status) {
		return false
	}
	return headerJoined(a.ResHeaders, "Location") != headerJoined(b.ResHeaders, "Location")
}

func isRedirect(status int) bool { return status >= 300 && status < 400 }

func headerJoined(h map[string][]string, name string) string {
	var vals []string
	for k, v := range h {
		if strings.EqualFold(k, name) {
			vals = append(vals, v...)
		}
	}
	return strings.TrimSpace(strings.Join(vals, ", "))
}

func shaPrefix(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])[:shaPrefixLen]
}

// ---- response body equivalence --------------------------------------------

func compareResponseBody(r *Result, a, b Side, o Options) {
	if r.TruncatedOneSide {
		// One body exceeds the limit and the other does not: they differ in
		// length, so equal prefixes prove nothing.
		r.BodyAdded, r.BodyRemoved = lineDeltaCounts(string(a.ResBody), string(b.ResBody))
		return
	}
	equal := a.ResBodyHashSame || bytes.Equal(a.ResBody, b.ResBody)
	if equal {
		r.BodyEquivalent = true
		r.BodyIdentical = !r.Truncated
		return
	}
	added, removed := lineDeltaCounts(string(a.ResBody), string(b.ResBody))
	r.BodyAdded, r.BodyRemoved = added, removed
	if !o.IgnoreVolatile {
		return
	}
	eq, rules := equivalentBodies(a.ResBody, b.ResBody)
	r.BodyEquivalent = eq
	if eq {
		r.IgnoredRules = rules
	}
}

// normalRule mirrors the UI diff's DEFAULT_NORMALIZE_RULES (diff.js) so the
// image and the drawer ignore exactly the same values.
type normalRule struct {
	name string
	re   *regexp.Regexp
	to   string
}

var normalizeRules = []normalRule{
	{"date headers", regexp.MustCompile(`(?im)^(Date|Expires|Last-Modified):.*$`), "$1: <date>"},
	{"cookie header", regexp.MustCompile(`(?im)^(Cookie):.*$`), "$1: <cookie>"},
	{"set-cookie value", regexp.MustCompile(`(?im)^(Set-Cookie):\s*([^=;\s]+)=[^;\r\n]*`), "$1: $2=<cookie>"},
	{"request ids", regexp.MustCompile(`(?im)^(X-Request-Id|X-Correlation-Id|X-Trace-Id|Request-Id|X-Amzn-Trace-Id|CF-Ray):.*$`), "$1: <id>"},
	{"csrf headers", regexp.MustCompile(`(?im)^(X-CSRF-Token|X-XSRF-Token):.*$`), "$1: <csrf>"},
	{"csrf json", regexp.MustCompile(`(?i)("(?:csrf|xsrf)[\w-]*"\s*:\s*")[^"]*(")`), "$1<csrf>$2"},
	{"csrf form", regexp.MustCompile(`(?i)((?:csrf|xsrf)[\w-]*=)[^&\s]*`), "$1<csrf>"},
	{"iso timestamps", regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`), "<timestamp>"},
}

// normalizeText applies the volatile rules and reports which ones fired.
func normalizeText(text string) (string, map[string]bool) {
	fired := map[string]bool{}
	for _, rule := range normalizeRules {
		out := rule.re.ReplaceAllString(text, rule.to)
		if out != text {
			fired[rule.name] = true
			text = out
		}
	}
	return text, fired
}

// equivalentBodies reports whether the bodies are equal after normalization.
// JSON bodies are canonicalized (keys sorted) before the volatile rules run;
// rule names are returned in rule order for the notes band.
func equivalentBodies(a, b []byte) (bool, []string) {
	fired := map[string]bool{}
	na, fa := normalizeText(string(a))
	nb, fb := normalizeText(string(b))
	for k := range fa {
		fired[k] = true
	}
	for k := range fb {
		fired[k] = true
	}
	if na == nb {
		return true, ruleNames(fired)
	}
	ca, okA := canonicalJSON(a)
	cb, okB := canonicalJSON(b)
	if !okA || !okB {
		return false, nil
	}
	if !bytes.Equal(ca, cb) {
		na, fa = normalizeText(string(ca))
		nb, fb = normalizeText(string(cb))
		for k := range fa {
			fired[k] = true
		}
		for k := range fb {
			fired[k] = true
		}
		if na != nb {
			return false, nil
		}
	}
	fired[ruleJSONCanonical] = true
	return true, ruleNames(fired)
}

// ruleJSONCanonical names the JSON re-encoding step: it ignores key order
// and insignificant whitespace, so the label claims neither alone.
const ruleJSONCanonical = "json canonicalization"

func ruleNames(fired map[string]bool) []string {
	var out []string
	for _, rule := range normalizeRules {
		if fired[rule.name] {
			out = append(out, rule.name)
		}
	}
	if fired[ruleJSONCanonical] {
		out = append(out, ruleJSONCanonical)
	}
	return out
}

// canonicalJSON re-encodes any JSON value with object keys sorted (encoding/json
// does that for maps) and two-space indent, matching JSON.stringify's shape
// closely enough to compare. It rejects trailing garbage, and documents with a
// duplicate object key: decoding keeps only the last duplicate, which would
// hide a value a first-wins parser reads.
func canonicalJSON(b []byte) ([]byte, bool) {
	t := bytes.TrimSpace(b)
	if len(t) == 0 || (t[0] != '{' && t[0] != '[') {
		return nil, false
	}
	if hasDuplicateJSONKeys(t) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, false
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), true
}

// hasDuplicateJSONKeys walks the token stream and reports whether any object
// repeats a key. Malformed input reports false; the decode that follows
// rejects it.
func hasDuplicateJSONKeys(b []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	type frame struct {
		object    bool
		expectKey bool
		keys      map[string]bool
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		top := (*frame)(nil)
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if top != nil && top.object {
					top.expectKey = true
				}
				stack = append(stack, &frame{object: d == '{', expectKey: d == '{', keys: map[string]bool{}})
			case '}', ']':
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					return false
				}
			}
			continue
		}
		if top == nil {
			return false
		}
		if !top.object {
			continue
		}
		if top.expectKey {
			key, _ := tok.(string)
			if top.keys[key] {
				return true
			}
			top.keys[key] = true
			top.expectKey = false
			continue
		}
		top.expectKey = true
	}
}

// ---- response headers ------------------------------------------------------

// volatileHeaders are the header names whose value the UI diff ignores.
var volatileHeaders = map[string]bool{
	"date": true, "expires": true, "last-modified": true, "set-cookie": true, "cookie": true,
	"x-request-id": true, "x-correlation-id": true, "x-trace-id": true, "request-id": true,
	"x-amzn-trace-id": true, "cf-ray": true, "x-csrf-token": true, "x-xsrf-token": true,
}

func responseHeaderDeltas(a, b map[string][]string) []HeaderDelta {
	ca, cb := canonHeaders(a), canonHeaders(b)
	names := map[string]bool{}
	for k := range ca {
		names[k] = true
	}
	for k := range cb {
		names[k] = true
	}
	sorted := make([]string, 0, len(names))
	for k := range names {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	var out []HeaderDelta
	for _, name := range sorted {
		if strings.EqualFold(name, "Content-Length") {
			// Derived from the body: when the body differs this necessarily
			// differs too, and the body delta already says so.
			continue
		}
		va, okA := ca[name]
		vb, okB := cb[name]
		if okA == okB && va == vb {
			continue
		}
		out = append(out, HeaderDelta{Name: name, Volatile: volatileHeaders[strings.ToLower(name)]})
	}
	return out
}

func canonHeaders(h map[string][]string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[httpCanonical(k)] = strings.Join(v, ", ")
	}
	return out
}

// httpCanonical upper-cases the first letter of each dash-separated segment,
// the canonical form HTTP header names are compared and displayed in.
func httpCanonical(name string) string {
	var b strings.Builder
	up := true
	for _, r := range strings.TrimSpace(name) {
		switch {
		case r == '-':
			up = true
			b.WriteRune(r)
		case up && r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
			up = false
		default:
			b.WriteRune(r)
			up = false
		}
	}
	return b.String()
}

// ---- request changes -------------------------------------------------------

func requestChanges(a, b Side, mask func(string) string) []Change {
	var out []Change
	if !strings.EqualFold(strings.TrimSpace(a.Method), strings.TrimSpace(b.Method)) {
		out = append(out, Change{Where: "method", Name: "method", A: a.Method, B: b.Method})
	}
	out = append(out, targetChanges(a.URL, b.URL)...)
	out = append(out, queryChanges(a.URL, b.URL, mask)...)
	consumed := false
	if form, ok := formChanges(a, b, mask); ok {
		out = append(out, form...)
		consumed = true
	} else if json, ok := jsonChanges(a.ReqBody, b.ReqBody, mask); ok {
		out = append(out, json...)
		consumed = true
	}
	out = append(out, headerChanges(a.ReqHeaders, b.ReqHeaders, mask)...)
	out = append(out, cookieChanges(a.ReqHeaders, b.ReqHeaders, mask)...)
	if !consumed && !bytes.Equal(a.ReqBody, b.ReqBody) {
		out = append(out, Change{Where: "body", Name: "body", A: describeBody(a.ReqBody), B: describeBody(b.ReqBody)})
	}
	return out
}

// target is the parsed request URL split into the parts compared separately.
type target struct {
	origin, path string
	query        url.Values
	ok           bool
}

func parseTarget(raw string) target {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return target{}
	}
	origin := ""
	if u.Scheme != "" || u.Host != "" {
		origin = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		q = url.Values{}
	}
	return target{origin: origin, path: path, query: q, ok: true}
}

func targetChanges(urlA, urlB string) []Change {
	ta, tb := parseTarget(urlA), parseTarget(urlB)
	if !ta.ok || !tb.ok {
		if strings.TrimSpace(urlA) != strings.TrimSpace(urlB) {
			return []Change{{Where: "path", Name: "url", A: urlA, B: urlB}}
		}
		return nil
	}
	var out []Change
	if ta.origin != tb.origin {
		out = append(out, Change{Where: "url", Name: "origin", A: ta.origin, B: tb.origin})
	}
	if ta.path != tb.path {
		out = append(out, Change{Where: "path", Name: "path", A: ta.path, B: tb.path})
	}
	return out
}

func queryChanges(urlA, urlB string, mask func(string) string) []Change {
	ta, tb := parseTarget(urlA), parseTarget(urlB)
	if !ta.ok || !tb.ok {
		return nil
	}
	return paramChanges("query", ta.query, tb.query, mask)
}

// paramChanges compares two ordered-by-name value sets. Values within one
// parameter are joined, so a repeated parameter reports as one change.
func paramChanges(where string, a, b url.Values, mask func(string) string) []Change {
	names := map[string]bool{}
	for k := range a {
		names[k] = true
	}
	for k := range b {
		names[k] = true
	}
	sorted := make([]string, 0, len(names))
	for k := range names {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	var out []Change
	for _, name := range sorted {
		va, vb := strings.Join(a[name], ", "), strings.Join(b[name], ", ")
		if len(a[name]) == len(b[name]) && va == vb {
			continue
		}
		c := Change{Where: where, Name: name, A: present(va, a[name]), B: present(vb, b[name])}
		c.Secret = nameHasSecretWord(name)
		if c.Secret {
			c.A, c.B = maskValue(mask, c.A), maskValue(mask, c.B)
		}
		out = append(out, c)
	}
	return out
}

func present(joined string, vals []string) string {
	if vals == nil {
		return "(absent)"
	}
	return joined
}

func formChanges(a, b Side, mask func(string) string) ([]Change, bool) {
	formA, formB := mediaType(a.ReqContentType) == "application/x-www-form-urlencoded", mediaType(b.ReqContentType) == "application/x-www-form-urlencoded"
	if !formA && !formB {
		return nil, false
	}
	va, okA := parseForm(a.ReqBody)
	vb, okB := parseForm(b.ReqBody)
	if !okA || !okB {
		return nil, false
	}
	return paramChanges("form", va, vb, mask), true
}

func parseForm(body []byte) (url.Values, bool) {
	v, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, false
	}
	return v, true
}

func mediaType(contentType string) string {
	mt, _, err := mime.ParseMediaType(contentType)
	if err == nil {
		return strings.ToLower(mt)
	}
	mt = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	return mt
}

// jsonChanges compares request JSON bodies leaf by leaf, reporting each value
// at its path ("$.user.id", "$.items[0]"). Both sides must parse; otherwise
// the caller reports one body change instead.
func jsonChanges(a, b []byte, mask func(string) string) ([]Change, bool) {
	va, okA := parseJSONBody(a)
	vb, okB := parseJSONBody(b)
	if !okA || !okB {
		return nil, false
	}
	la, lb := leaves{}, leaves{}
	flattenJSON(va, "$", "", la)
	flattenJSON(vb, "$", "", lb)
	paths := map[string]bool{}
	for p := range la {
		paths[p] = true
	}
	for p := range lb {
		paths[p] = true
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	var out []Change
	for _, p := range sorted {
		x, okX := la[p]
		y, okY := lb[p]
		if okX && okY && x.value == y.value {
			continue
		}
		c := Change{Where: "json", Name: p, A: leafPresent(x, okX), B: leafPresent(y, okY)}
		c.Secret = (okX && x.secret) || (okY && y.secret)
		if c.Secret {
			c.A, c.B = maskValue(mask, c.A), maskValue(mask, c.B)
		}
		out = append(out, c)
	}
	return out, true
}

func parseJSONBody(body []byte) (any, bool) {
	t := bytes.TrimSpace(body)
	if len(t) == 0 || (t[0] != '{' && t[0] != '[') {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return v, true
}

type leaf struct {
	value  string
	secret bool
}

type leaves map[string]leaf

// flattenJSON records one entry per scalar and per empty container.
func flattenJSON(v any, path, key string, out leaves) {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 0 {
			out[path] = leaf{value: "{}", secret: nameHasSecretWord(key)}
			return
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			flattenJSON(t[k], path+"."+k, k, out)
		}
	case []any:
		if len(t) == 0 {
			out[path] = leaf{value: "[]", secret: nameHasSecretWord(key)}
			return
		}
		for i, child := range t {
			flattenJSON(child, path+"["+strconv.Itoa(i)+"]", key, out)
		}
	case nil:
		out[path] = leaf{value: "null", secret: nameHasSecretWord(key)}
	case string:
		out[path] = leaf{value: t, secret: nameHasSecretWord(key)}
	case json.Number:
		out[path] = leaf{value: t.String(), secret: nameHasSecretWord(key)}
	case bool:
		out[path] = leaf{value: strconv.FormatBool(t), secret: nameHasSecretWord(key)}
	default:
		out[path] = leaf{value: fmt.Sprint(t), secret: nameHasSecretWord(key)}
	}
}

func leafPresent(l leaf, ok bool) string {
	if !ok {
		return "(absent)"
	}
	return l.value
}

func headerChanges(a, b map[string][]string, mask func(string) string) []Change {
	ca, cb := canonHeaders(a), canonHeaders(b)
	names := map[string]bool{}
	for k := range ca {
		if skipRequestHeader(k) {
			continue
		}
		names[k] = true
	}
	for k := range cb {
		if skipRequestHeader(k) {
			continue
		}
		names[k] = true
	}
	sorted := make([]string, 0, len(names))
	for k := range names {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	var out []Change
	for _, name := range sorted {
		va, okA := ca[name]
		vb, okB := cb[name]
		if okA == okB && va == vb {
			continue
		}
		c := Change{Where: "header", Name: name, A: headerValue(va, okA), B: headerValue(vb, okB)}
		c.Secret = nameHasSecretWord(name)
		if c.Secret {
			c.A, c.B = maskValue(mask, c.A), maskValue(mask, c.B)
		}
		out = append(out, c)
	}
	return out
}

func headerValue(v string, ok bool) string {
	if !ok {
		return "(absent)"
	}
	return v
}

// skipRequestHeader drops headers compared elsewhere (Host is the URL, Cookie
// is compared per cookie name) or carrying no request semantics.
func skipRequestHeader(name string) bool {
	switch strings.ToLower(name) {
	case "host", "cookie", "content-length":
		return true
	}
	return false
}

func cookieChanges(a, b map[string][]string, mask func(string) string) []Change {
	ca, cb := cookieValues(a), cookieValues(b)
	names := map[string]bool{}
	for k := range ca {
		names[k] = true
	}
	for k := range cb {
		names[k] = true
	}
	sorted := make([]string, 0, len(names))
	for k := range names {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	var out []Change
	for _, name := range sorted {
		va, okA := ca[name]
		vb, okB := cb[name]
		if okA == okB && va == vb {
			continue
		}
		c := Change{Where: "cookie", Name: name, A: headerValue(va, okA), B: headerValue(vb, okB), Secret: true}
		c.A, c.B = maskValue(mask, c.A), maskValue(mask, c.B)
		out = append(out, c)
	}
	return out
}

func cookieValues(headers map[string][]string) map[string]string {
	out := map[string]string{}
	for name, values := range headers {
		if !strings.EqualFold(name, "Cookie") {
			continue
		}
		for _, line := range values {
			for _, part := range strings.Split(line, ";") {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				k, v, _ := strings.Cut(part, "=")
				k = strings.TrimSpace(k)
				if k == "" {
					continue
				}
				if _, seen := out[k]; !seen {
					out[k] = v
				}
			}
		}
	}
	return out
}

func describeBody(body []byte) string {
	return fmt.Sprintf("%d lines / %d bytes", lineCount(body), len(body))
}

func lineCount(body []byte) int {
	if len(body) == 0 {
		return 0
	}
	n := bytes.Count(body, []byte("\n"))
	if body[len(body)-1] != '\n' {
		n++
	}
	return n
}

// maskValue masks one secret value, defaulting to a fixed placeholder so a
// caller that forgot the callback still gets no leak.
func maskValue(mask func(string) string, v string) string {
	if v == "" || v == "(absent)" {
		return v
	}
	if mask != nil {
		return mask(v)
	}
	return "[redacted]"
}

// nameHasSecretWord reports whether a parameter, header, cookie or JSON key
// name marks its value as a credential. It is the local word list OR the
// redact package's own key and credential-header rules, so a name redact.Text
// would mask (otp, code, sid, pin, access_key, X-Auth-User, ...) is never drawn
// raw in a change line, where the "name a → b" form has no separator Text
// recognises. The header rule applies in every position: a parameter named
// like a credential header is masked too, the safe direction.
func nameHasSecretWord(name string) bool {
	return SecretName(name)
}

// SecretName is the exported form of the change-list secret rule, so a caller
// drawing the same names elsewhere (the alt-text URL) masks exactly the same
// values.
func SecretName(name string) bool {
	return localSecretWord(name) || redact.IsSecretKey(name) || redact.IsCredentialHeaderName(name)
}

func localSecretWord(name string) bool {
	n := strings.ToLower(name)
	n = strings.NewReplacer("-", "", "_", "", ".", "", " ", "").Replace(n)
	for _, frag := range []string{
		"authorization", "cookie", "token", "secret", "password", "passwd", "pwd",
		"apikey", "session", "csrf", "xsrf", "credential", "signature",
	} {
		if strings.Contains(n, frag) {
			return true
		}
	}
	return n == "auth" || strings.HasSuffix(n, "auth")
}

// lineDeltaCounts counts added and removed lines between two bodies. Small
// bodies use an exact LCS; very large or very different inputs fall back to a
// multiset difference so the renderer stays bounded.
func lineDeltaCounts(a, b string) (added, removed int) {
	if a == b {
		return 0, 0
	}
	la, lb := splitLines(a), splitLines(b)
	if len(la) == 0 && len(lb) == 0 {
		return 0, 0
	}
	const maxCells = 1 << 20
	if len(la)*len(lb) <= maxCells {
		return lcsDeltaCounts(la, lb)
	}
	return multisetDeltaCounts(la, lb)
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

// lcsDeltaCounts walks a longest-common-subsequence table and counts the
// lines outside it, which is exactly the added/removed line count.
func lcsDeltaCounts(a, b []string) (added, removed int) {
	w := len(b) + 1
	dp := make([]int, (len(a)+1)*w)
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
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			i++
			j++
		case dp[(i+1)*w+j] >= dp[i*w+j+1]:
			removed++
			i++
		default:
			added++
			j++
		}
	}
	removed += len(a) - i
	added += len(b) - j
	return added, removed
}

func multisetDeltaCounts(a, b []string) (added, removed int) {
	counts := make(map[string]int, len(a))
	for _, line := range a {
		counts[line]++
	}
	for _, line := range b {
		if counts[line] > 0 {
			counts[line]--
			continue
		}
		added++
	}
	for _, n := range counts {
		removed += n
	}
	return added, removed
}
