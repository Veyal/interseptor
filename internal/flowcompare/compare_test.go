package flowcompare

import (
	"encoding/json"
	"strings"
	"testing"
)

func side(method, url string, reqBody []byte, reqCT string, status int, resBody []byte) Side {
	return Side{
		Method: method, URL: url,
		ReqHeaders:     map[string][]string{"Accept": {"application/json"}},
		ReqBody:        reqBody,
		ReqContentType: reqCT,
		Status:         status,
		ResHeaders:     map[string][]string{"Content-Type": {"application/json"}},
		ResBody:        resBody,
	}
}

func decodeAll(t *testing.T, raw string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatalf("invalid JSON fixture %q: %v", raw, err)
	}
	return v
}

func TestIdenticalRequestsAndResponses(t *testing.T) {
	a := side("GET", "https://example.com/api/users?id=1001", nil, "", 200, []byte(`{"id":1001}`))
	r := Compare(a, a, Options{IgnoreVolatile: true})
	if r.Verdict != VerdictIdentical || !r.StatusSame || !r.BodyIdentical || !r.BodyEquivalent {
		t.Fatalf("verdict = %+v", r)
	}
	if len(r.RequestChanges) != 0 {
		t.Fatalf("identical requests must have no changes: %+v", r.RequestChanges)
	}
	if len(r.IgnoredRules) != 0 || len(r.ResponseHeaderDeltas) != 0 {
		t.Fatalf("nothing should be ignored: %+v", r)
	}
	if r.BodySHA256A == "" || r.BodySHA256A != r.BodySHA256B || len(r.BodySHA256A) != shaPrefixLen {
		t.Fatalf("sha prefixes = %q %q", r.BodySHA256A, r.BodySHA256B)
	}
}

func TestQueryChangeIsReportedWithMasking(t *testing.T) {
	a := side("GET", "https://example.com/api/users?id=1001&token=abc123", nil, "", 200, []byte(`{"id":1001}`))
	b := side("GET", "https://example.com/api/users?id=1002&token=def456", nil, "", 200, []byte(`{"id":1002}`))
	mask := func(string) string { return "[masked]" }
	r := Compare(a, b, Options{IgnoreVolatile: true, Mask: mask})
	if len(r.RequestChanges) != 2 {
		t.Fatalf("changes = %+v", r.RequestChanges)
	}
	byName := map[string]Change{}
	for _, c := range r.RequestChanges {
		byName[c.Name] = c
	}
	id := byName["id"]
	if id.Where != "query" || id.A != "1001" || id.B != "1002" || id.Secret {
		t.Fatalf("id change = %+v", id)
	}
	tok := byName["token"]
	if !tok.Secret || tok.A != "[masked]" || tok.B != "[masked]" {
		t.Fatalf("token change must not leak or repeat the raw value: %+v", tok)
	}
	if strings.Contains(string(mustJSON(t, r)), "abc123") || strings.Contains(string(mustJSON(t, r)), "def456") {
		t.Fatal("secret query values must never appear in the result")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestJSONLeafChanges(t *testing.T) {
	a := side("POST", "https://example.com/api/users", []byte(`{"user":{"id":5},"tags":["a","b"]}`), "application/json", 200, []byte(`{"ok":true}`))
	b := side("POST", "https://example.com/api/users", []byte(`{"user":{"id":6},"tags":["a","c"]}`), "application/json", 200, []byte(`{"ok":true}`))
	r := Compare(a, b, Options{IgnoreVolatile: true})
	want := map[string][2]string{
		"$.tags[1]": {"b", "c"},
		"$.user.id": {"5", "6"},
	}
	if len(r.RequestChanges) != len(want) {
		t.Fatalf("changes = %+v", r.RequestChanges)
	}
	for _, c := range r.RequestChanges {
		if c.Where != "json" {
			t.Fatalf("where = %q", c.Where)
		}
		w, ok := want[c.Name]
		if !ok || c.A != w[0] || c.B != w[1] {
			t.Fatalf("change %+v, want %v", c, w)
		}
	}
}

func TestFormParamChanges(t *testing.T) {
	a := side("POST", "https://example.com/login", []byte("user=5&role=user&csrf=aaa"), "application/x-www-form-urlencoded", 200, []byte("ok"))
	b := side("POST", "https://example.com/login", []byte("user=6&role=user&csrf=bbb"), "application/x-www-form-urlencoded", 200, []byte("ok"))
	mask := func(string) string { return "[masked]" }
	r := Compare(a, b, Options{IgnoreVolatile: true, Mask: mask})
	var user, csrf *Change
	for i := range r.RequestChanges {
		switch r.RequestChanges[i].Name {
		case "user":
			user = &r.RequestChanges[i]
		case "csrf":
			csrf = &r.RequestChanges[i]
		}
	}
	if user == nil || user.Where != "form" || user.A != "5" || user.B != "6" || user.Secret {
		t.Fatalf("user change = %+v", user)
	}
	if csrf == nil || !csrf.Secret || csrf.A != "[masked]" {
		t.Fatalf("csrf change = %+v", csrf)
	}
}

func TestHeaderAndCookieChangesAreMasked(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, nil)
	b := side("GET", "https://example.com/", nil, "", 200, nil)
	a.ReqHeaders = map[string][]string{
		"Authorization": {"Bearer AAA111"},
		"Cookie":        {"session=abc123; theme=dark"},
		"User-Agent":    {"test"},
	}
	b.ReqHeaders = map[string][]string{
		"Authorization": {"Bearer BBB222"},
		"Cookie":        {"session=def456; theme=dark"},
		"User-Agent":    {"test"},
	}
	r := Compare(a, b, Options{IgnoreVolatile: true, Mask: func(string) string { return "[masked]" }})
	if len(r.RequestChanges) != 2 {
		t.Fatalf("changes = %+v", r.RequestChanges)
	}
	for _, c := range r.RequestChanges {
		if !c.Secret || c.A != "[masked]" || c.B != "[masked]" {
			t.Fatalf("credential change must be masked: %+v", c)
		}
	}
	raw := string(mustJSON(t, r))
	for _, secret := range []string{"AAA111", "BBB222", "abc123", "def456"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("result leaks %q: %s", secret, raw)
		}
	}
}

func TestNonParseableBodiesReportOneChangeWithLineCounts(t *testing.T) {
	a := side("POST", "https://example.com/upload", []byte("a\nb\n"), "text/plain", 200, []byte("same"))
	b := side("POST", "https://example.com/upload", []byte("a\nb\nc\n"), "text/plain", 200, []byte("same"))
	r := Compare(a, b, Options{IgnoreVolatile: true})
	if len(r.RequestChanges) != 1 {
		t.Fatalf("changes = %+v", r.RequestChanges)
	}
	c := r.RequestChanges[0]
	if c.Where != "body" || c.Name != "body" || c.A != "2 lines / 4 bytes" || c.B != "3 lines / 6 bytes" {
		t.Fatalf("body change = %+v", c)
	}
}

func TestVolatileResponseBodyIsEquivalent(t *testing.T) {
	a := side("GET", "https://example.com/api/users?id=1", nil, "", 200, []byte(`{"id":1,"updated":"2026-01-01T10:00:00Z","csrfToken":"aaa"}`))
	b := side("GET", "https://example.com/api/users?id=2", nil, "", 200, []byte(`{"id":1,"updated":"2026-06-01T11:00:00Z","csrfToken":"bbb"}`))
	r := Compare(a, b, Options{IgnoreVolatile: true})
	if r.Verdict != VerdictEquivalent || !r.StatusSame || r.BodyIdentical || !r.BodyEquivalent {
		t.Fatalf("verdict = %+v", r)
	}
	got := strings.Join(r.IgnoredRules, ",")
	for _, want := range []string{"iso timestamps", "csrf json"} {
		if !strings.Contains(got, want) {
			t.Fatalf("ignored rules = %v, want %s", r.IgnoredRules, want)
		}
	}
	if r.BodySHA256A == r.BodySHA256B {
		t.Fatal("different raw bodies need different sha prefixes")
	}
}

func TestEquivalentWithoutVolatileOptionIsDifferent(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, []byte(`{"at":"2026-01-01T10:00:00Z"}`))
	b := side("GET", "https://example.com/", nil, "", 200, []byte(`{"at":"2026-06-01T11:00:00Z"}`))
	r := Compare(a, b, Options{IgnoreVolatile: false})
	if r.Verdict != VerdictDifferent || r.BodyEquivalent {
		t.Fatalf("verdict = %+v", r)
	}
}

func TestJSONKeyOrderOnlyIsEquivalent(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, []byte(`{"b":2,"a":1}`))
	b := side("GET", "https://example.com/", nil, "", 200, []byte(`{"a":1,"b":2}`))
	r := Compare(a, b, Options{IgnoreVolatile: true})
	if r.Verdict != VerdictEquivalent || !r.BodyEquivalent {
		t.Fatalf("verdict = %+v", r)
	}
	if strings.Join(r.IgnoredRules, ",") != "json canonicalization" {
		t.Fatalf("ignored rules = %v", r.IgnoredRules)
	}
}

func TestDifferentResponseCountsBodyLines(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, []byte("alpha\nbeta\n"))
	b := side("GET", "https://example.com/", nil, "", 200, []byte("alpha\ngamma\ndelta\n"))
	r := Compare(a, b, Options{IgnoreVolatile: true})
	if r.Verdict != VerdictDifferent || r.BodyIdentical || r.BodyEquivalent {
		t.Fatalf("verdict = %+v", r)
	}
	if r.BodyAdded != 2 || r.BodyRemoved != 1 {
		t.Fatalf("body delta = +%d/-%d, want +2/-1", r.BodyAdded, r.BodyRemoved)
	}
}

func TestStatusChangeMakesDifferent(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, []byte("same"))
	b := side("GET", "https://example.com/", nil, "", 403, []byte("same"))
	r := Compare(a, b, Options{IgnoreVolatile: true})
	if r.Verdict != VerdictDifferent || r.StatusSame {
		t.Fatalf("verdict = %+v", r)
	}
}

func TestSameBodyHashCountsAsIdenticalWithoutBodies(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, nil)
	b := side("GET", "https://example.com/", nil, "", 200, nil)
	a.ResBodyHashSame, b.ResBodyHashSame = true, true
	r := Compare(a, b, Options{IgnoreVolatile: true})
	if r.Verdict != VerdictIdentical || !r.BodyIdentical {
		t.Fatalf("verdict = %+v", r)
	}
}

func TestTruncatedBodyIsNotCalledIdentical(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, []byte(`{"a":1}`))
	b := side("GET", "https://example.com/", nil, "", 200, []byte(`{"a":1}`))
	a.Truncated, b.Truncated = true, true
	r := Compare(a, b, Options{IgnoreVolatile: true})
	if r.Verdict != VerdictEquivalent || r.BodyIdentical {
		t.Fatalf("verdict = %+v", r)
	}
	if !r.Truncated {
		t.Fatal("truncation must be visible in the result")
	}
}

func TestResponseHeaderDeltasCarryVolatility(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, []byte("same"))
	b := side("GET", "https://example.com/", nil, "", 200, []byte("same"))
	a.ResHeaders = map[string][]string{"Date": {"Mon"}, "Content-Type": {"application/json"}}
	b.ResHeaders = map[string][]string{"Date": {"Tue"}, "Content-Type": {"text/html"}}
	r := Compare(a, b, Options{IgnoreVolatile: true})
	if r.Verdict != VerdictIdentical {
		t.Fatalf("header differences must not change the verdict: %+v", r)
	}
	if len(r.ResponseHeaderDeltas) != 2 {
		t.Fatalf("deltas = %+v", r.ResponseHeaderDeltas)
	}
	got := map[string]bool{}
	for _, d := range r.ResponseHeaderDeltas {
		got[d.Name] = d.Volatile
	}
	if got["Content-Type"] || !got["Date"] {
		t.Fatalf("volatility = %+v", got)
	}
}

func TestSameMethodCaseIsNotAChange(t *testing.T) {
	a := side("get", "https://example.com/a", nil, "", 200, []byte("x"))
	b := side("GET", "https://example.com/a", nil, "", 200, []byte("x"))
	if r := Compare(a, b, Options{IgnoreVolatile: true}); len(r.RequestChanges) != 0 {
		t.Fatalf("method case only: %+v", r.RequestChanges)
	}
}

func TestChangeOrderIsDeterministic(t *testing.T) {
	a := side("POST", "https://example.com/x?z=1&a=1", []byte(`{"z":1,"a":1}`), "application/json", 200, nil)
	b := side("PUT", "https://api.example.com/y?z=2&a=2", []byte(`{"z":2,"a":2}`), "application/json", 200, nil)
	r := Compare(a, b, Options{IgnoreVolatile: true})
	var got []string
	for _, c := range r.RequestChanges {
		got = append(got, c.Where+":"+c.Name)
	}
	want := []string{"method:method", "url:origin", "path:path", "query:a", "query:z", "json:$.a", "json:$.z"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("order = %v, want %v", got, want)
	}
}

func TestEmptyBodyHashSameIsNotIdentical(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, nil)
	b := side("GET", "https://example.com/", nil, "", 200, nil)
	a.ResBody, b.ResBody = nil, []byte("x")
	if r := Compare(a, b, Options{IgnoreVolatile: true}); r.Verdict == VerdictIdentical {
		t.Fatalf("an empty body must not equal a non-empty one: %+v", r)
	}
}

// secretNames are key names the redact package treats as secrets but the old
// local word list missed; each must be masked in every request position.
var secretNames = []string{"otp", "code", "sid", "pin", "access_key", "X-Access-Key", "private_key", "passcode", "X-Auth-User", "session_id"}

func TestSecretNamesSharedWithRedactAreMaskedEverywhere(t *testing.T) {
	const rawA, rawB = "123456", "654321"
	mask := func(v string) string { return "[masked " + strconvLen(v) + "]" }
	for _, name := range secretNames {
		positions := map[string][2]Side{
			"query": {
				side("GET", "https://example.com/x?"+name+"="+rawA, nil, "", 200, nil),
				side("GET", "https://example.com/x?"+name+"="+rawB, nil, "", 200, nil),
			},
			"form": {
				side("POST", "https://example.com/x", []byte(name+"="+rawA), "application/x-www-form-urlencoded", 200, nil),
				side("POST", "https://example.com/x", []byte(name+"="+rawB), "application/x-www-form-urlencoded", 200, nil),
			},
			"json": {
				side("POST", "https://example.com/x", []byte(`{"`+name+`":"`+rawA+`"}`), "application/json", 200, nil),
				side("POST", "https://example.com/x", []byte(`{"`+name+`":"`+rawB+`"}`), "application/json", 200, nil),
			},
		}
		ha := side("GET", "https://example.com/x", nil, "", 200, nil)
		hb := side("GET", "https://example.com/x", nil, "", 200, nil)
		ha.ReqHeaders = map[string][]string{name: {rawA}}
		hb.ReqHeaders = map[string][]string{name: {rawB}}
		positions["header"] = [2]Side{ha, hb}
		for where, pair := range positions {
			r := Compare(pair[0], pair[1], Options{IgnoreVolatile: true, Mask: mask})
			if len(r.RequestChanges) != 1 {
				t.Fatalf("%s %s: changes = %+v", where, name, r.RequestChanges)
			}
			c := r.RequestChanges[0]
			if !c.Secret || c.A != mask(rawA) || c.B != mask(rawB) {
				t.Errorf("%s %s: change not masked: %+v", where, name, c)
			}
			raw := string(mustJSON(t, r))
			if strings.Contains(raw, rawA) || strings.Contains(raw, rawB) {
				t.Errorf("%s %s: result leaks the raw value: %s", where, name, raw)
			}
		}
	}
}

func strconvLen(v string) string { return strings.Repeat("*", len(v)) }

func TestOneSideTruncatedIsDifferent(t *testing.T) {
	// The prefixes are equal, but only A was cut: the full bodies differ in
	// length, so they cannot be the same or equivalent.
	a := side("GET", "https://example.com/", nil, "", 200, []byte("same prefix"))
	b := side("GET", "https://example.com/", nil, "", 200, []byte("same prefix"))
	a.Truncated = true
	r := Compare(a, b, Options{IgnoreVolatile: true})
	if r.Verdict != VerdictDifferent || r.BodyEquivalent || r.BodyIdentical {
		t.Fatalf("verdict = %+v", r)
	}
	if !r.Truncated {
		t.Fatal("truncation must be visible in the result")
	}
	b.Truncated, a.Truncated = true, false
	if r := Compare(a, b, Options{IgnoreVolatile: true}); r.Verdict != VerdictDifferent {
		t.Fatalf("B truncated only: verdict = %+v", r)
	}
}

func TestOneSideTruncatedWithSameStoredHashStaysIdentical(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, []byte("x"))
	b := side("GET", "https://example.com/", nil, "", 200, []byte("x"))
	a.Truncated, a.ResBodyHashSame, b.ResBodyHashSame = true, true, true
	if r := Compare(a, b, Options{IgnoreVolatile: true}); r.Verdict != VerdictIdentical {
		t.Fatalf("a stored hash match proves identity: %+v", r)
	}
}

func redirect(location string) Side {
	s := side("GET", "https://example.com/admin", nil, "", 302, nil)
	s.ResHeaders = map[string][]string{"Location": {location}}
	return s
}

func TestRedirectLocationDifferenceIsDifferent(t *testing.T) {
	r := Compare(redirect("/dashboard"), redirect("/login"), Options{IgnoreVolatile: true})
	if r.Verdict != VerdictDifferent || !r.LocationDiffers {
		t.Fatalf("verdict = %+v", r)
	}
	same := Compare(redirect("/dashboard"), redirect("/dashboard"), Options{IgnoreVolatile: true})
	if same.Verdict != VerdictIdentical || same.LocationDiffers || !same.BodyEmpty {
		t.Fatalf("same redirect = %+v", same)
	}
}

func TestLocationOnNonRedirectDoesNotChangeVerdict(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 201, []byte("x"))
	b := side("GET", "https://example.com/", nil, "", 201, []byte("x"))
	a.ResHeaders = map[string][]string{"Location": {"/items/1"}}
	b.ResHeaders = map[string][]string{"Location": {"/items/2"}}
	if r := Compare(a, b, Options{IgnoreVolatile: true}); r.Verdict != VerdictIdentical || r.LocationDiffers {
		t.Fatalf("201 Location is a header delta, not the verdict: %+v", r)
	}
}

func TestJSONWhitespaceOnlyIsLabelledCanonicalization(t *testing.T) {
	a := side("GET", "https://example.com/", nil, "", 200, []byte(`{"a":1,"b":[1,2]}`))
	b := side("GET", "https://example.com/", nil, "", 200, []byte("{\n  \"a\": 1,\n  \"b\": [1, 2]\n}"))
	r := Compare(a, b, Options{IgnoreVolatile: true})
	if r.Verdict != VerdictEquivalent || strings.Join(r.IgnoredRules, ",") != "json canonicalization" {
		t.Fatalf("verdict = %s rules = %v", r.Verdict, r.IgnoredRules)
	}
}

func TestJSONDuplicateKeysSkipCanonicalization(t *testing.T) {
	// encoding/json keeps the last duplicate, so canonicalizing would call
	// these equal although a first-wins parser reads role=admin from A.
	a := side("GET", "https://example.com/", nil, "", 200, []byte(`{"role":"admin","role":"user"}`))
	b := side("GET", "https://example.com/", nil, "", 200, []byte(`{"role":"user"}`))
	if r := Compare(a, b, Options{IgnoreVolatile: true}); r.Verdict != VerdictDifferent {
		t.Fatalf("duplicate keys must fall back to text compare: %+v", r)
	}
	nested := side("GET", "https://example.com/", nil, "", 200, []byte(`{"x":[{"k":1,"k":2}],"y":1}`))
	other := side("GET", "https://example.com/", nil, "", 200, []byte(`{"y":1,"x":[{"k":2}]}`))
	if r := Compare(nested, other, Options{IgnoreVolatile: true}); r.Verdict != VerdictDifferent {
		t.Fatalf("nested duplicate keys must fall back to text compare: %+v", r)
	}
}
