package sender

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The Repeater sends the same typed request through two paths:
//   - normal: a header map (httplines.ToMap output) handed to net/http, which
//     canonicalises names, sorts them, adds its own User-Agent and frames the
//     body itself;
//   - verbatim: SendOptions.RawHeaders, written by buildRawRequest in the typed
//     order.
//
// These tests pin both sides against a raw TCP origin that records the bytes it
// receives, so the editor's promises (js/repeater-wire-model.js) are backed by
// what actually goes out.

// rawWireCaptured is one request as the origin socket received it: the header
// block up to and including the blank line, and whatever the client wrote after
// it (drained, not cut to Content-Length, so a wrong length stays visible).
type rawWireCaptured struct {
	head string
	body string
}

type rawWireOrigin struct {
	addr     string
	captured chan rawWireCaptured
}

// newRawWireOrigin listens on a loopback port and serves exactly one request:
// it records the received bytes and answers 200 with an empty body.
func newRawWireOrigin(t *testing.T) *rawWireOrigin {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	o := &rawWireOrigin{addr: ln.Addr().String(), captured: make(chan rawWireCaptured, 1)}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return // no request: the channel stays empty
		}
		defer c.Close()
		br := bufio.NewReader(c)
		var head bytes.Buffer
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			head.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		// The client may write a payload its own framing headers do not
		// describe — that is exactly what the verbatim path allows — so drain
		// what arrived instead of trusting Content-Length.
		var body bytes.Buffer
		_ = c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		_, _ = io.Copy(&body, br)
		_ = c.SetReadDeadline(time.Time{})
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		o.captured <- rawWireCaptured{head: head.String(), body: body.String()}
	}()
	return o
}

func (o *rawWireOrigin) wait(t *testing.T) rawWireCaptured {
	t.Helper()
	select {
	case c := <-o.captured:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("origin received no request")
		return rawWireCaptured{}
	}
}

// expectNoBytes asserts the origin got no request bytes at all (a connection
// with nothing written counts: net/http dials before it rejects a header).
func (o *rawWireOrigin) expectNoBytes(t *testing.T) {
	t.Helper()
	select {
	case c := <-o.captured:
		if c.head != "" || c.body != "" {
			t.Fatalf("origin received %q / %q, want nothing", c.head, c.body)
		}
	case <-time.After(600 * time.Millisecond):
	}
}

// typedRepeaterHeaders is a header block as an operator types it in the
// Repeater: mixed case, a duplicate, deliberately not alphabetical.
func typedRepeaterHeaders() []RawHeader {
	return []RawHeader{
		{Name: "x-request-Id", Value: "abc"},
		{Name: "Zeta", Value: "last"},
		{Name: "Alpha", Value: "first"},
		{Name: "x-dup", Value: "one"},
		{Name: "x-dup", Value: "two"},
	}
}

// typedRepeaterMap is what the same block becomes on the normal path
// (httplines.ToMap): one map key per spelling, duplicates under one key.
func typedRepeaterMap() map[string][]string {
	return map[string][]string{
		"x-request-Id": {"abc"},
		"Zeta":         {"last"},
		"Alpha":        {"first"},
		"x-dup":        {"one", "two"},
	}
}

func wireHead(lines ...string) string { return strings.Join(lines, "\r\n") + "\r\n\r\n" }

// headerLines returns the field lines of a captured head: the request line and
// the blank line are dropped, so a test compares headers without Go's fixed
// Host/User-Agent positions hiding a reordering.
func headerLines(head string) []string {
	lines := strings.Split(strings.TrimSuffix(head, "\r\n\r\n"), "\r\n")
	if len(lines) == 0 {
		return nil
	}
	return lines[1:]
}

func TestWireRepeaterVerbatimKeepsTypedHeaders(t *testing.T) {
	o := newRawWireOrigin(t)
	snd := newOptSender(t)
	body := []byte(`{"a":1}`)
	_, err := snd.Send(Request{
		Method: "POST",
		URL:    "http://" + o.addr + "/a/b?x=1",
		Body:   body,
		Options: &SendOptions{
			RawHeaders: typedRepeaterHeaders(),
		},
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	c := o.wait(t)
	// Host, Content-Length and Connection are added because the typed block
	// carries none: Host goes first, the other two after the typed lines.
	want := wireHead(
		"POST /a/b?x=1 HTTP/1.1",
		"Host: "+o.addr,
		"x-request-Id: abc",
		"Zeta: last",
		"Alpha: first",
		"x-dup: one",
		"x-dup: two",
		"Content-Length: 7",
		"Connection: close",
	)
	if c.head != want {
		t.Fatalf("verbatim wire = %q\nwant %q", c.head, want)
	}
	if c.body != string(body) {
		t.Fatalf("verbatim body = %q, want %q", c.body, body)
	}
	if strings.Contains(c.head, "User-Agent") {
		t.Fatalf("verbatim send must not add a User-Agent: %q", c.head)
	}
}

func TestWireRepeaterVerbatimKeepsTypedHostAndFramingInPlace(t *testing.T) {
	o := newRawWireOrigin(t)
	snd := newOptSender(t)
	hdrs := []RawHeader{
		{Name: "alpha", Value: "1"},
		{Name: "Host", Value: "vhost.example"},
		{Name: "Connection", Value: "keep-alive"},
		{Name: "content-length", Value: "2"},
	}
	if _, err := snd.Send(Request{
		Method: "POST", URL: "http://" + o.addr + "/", Body: []byte("hi"),
		Options: &SendOptions{RawHeaders: hdrs},
	}); err != nil {
		t.Fatalf("send: %v", err)
	}
	c := o.wait(t)
	want := wireHead(
		"POST / HTTP/1.1",
		"alpha: 1",
		"Host: vhost.example",
		"Connection: keep-alive",
		"content-length: 2",
	)
	if c.head != want {
		t.Fatalf("verbatim wire = %q\nwant %q", c.head, want)
	}
	if strings.Count(c.head, "Host:") != 1 || strings.Count(c.head, "Connection:") != 1 {
		t.Fatalf("typed Host/Connection must not be duplicated: %q", c.head)
	}
}

func TestWireRepeaterNormalRewritesHeaders(t *testing.T) {
	o := newRawWireOrigin(t)
	snd := newOptSender(t)
	// The Repeater's normal path: splitHostHeader then a header map.
	headers := typedRepeaterMap()
	host, headers := splitTestHost(headers)
	if host != "" {
		t.Fatalf("no Host typed, got %q", host)
	}
	flow, err := snd.Send(Request{
		Method: "POST", URL: "http://" + o.addr + "/a/b?x=1", Headers: headers, Body: []byte(`{"a":1}`),
	})
	if err != nil || flow.Status != 200 {
		t.Fatalf("send: %v %+v", err, flow)
	}
	c := o.wait(t)
	if !strings.HasPrefix(c.head, "POST /a/b?x=1 HTTP/1.1\r\n") {
		t.Fatalf("request line = %q", c.head)
	}
	// Names are canonicalised, sorted, and Go's own User-Agent is added.
	if !strings.Contains(c.head, "\r\nUser-Agent: Go-http-client/1.1\r\n") {
		t.Fatalf("normal send must carry Go's default User-Agent: %q", c.head)
	}
	got := headerLines(c.head)
	want := []string{
		"Host: " + o.addr,
		"User-Agent: Go-http-client/1.1",
		"Content-Length: 7",
		"Alpha: first",
		"X-Dup: one",
		"X-Dup: two",
		"X-Request-Id: abc",
		"Zeta: last",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("normal wire headers =\n%v\nwant\n%v", got, want)
	}
	// The stored flow records what was written, not what was typed.
	if len(flow.ReqHeaders["X-Dup"]) != 2 {
		t.Fatalf("flow headers = %v", flow.ReqHeaders)
	}
}

// splitTestHost mirrors control.splitHostHeader for the map path; the control
// package owns the real one, but the sender test must not import it.
func splitTestHost(headers map[string][]string) (string, map[string][]string) {
	host := ""
	out := make(map[string][]string, len(headers))
	for k, vs := range headers {
		if strings.EqualFold(k, "Host") {
			if host == "" && len(vs) > 0 {
				host = vs[0]
			}
			continue
		}
		out[k] = append([]string(nil), vs...)
	}
	return host, out
}

func TestWireRepeaterContentLengthMismatch(t *testing.T) {
	body := []byte(`{"a":1}`) // 7 bytes, the typed header says 3
	t.Run("verbatim sends the typed length", func(t *testing.T) {
		o := newRawWireOrigin(t)
		snd := newOptSender(t)
		if _, err := snd.Send(Request{
			Method: "POST", URL: "http://" + o.addr + "/", Body: body,
			Options: &SendOptions{RawHeaders: []RawHeader{
				{Name: "Content-Length", Value: "3"},
				{Name: "Content-Type", Value: "application/json"},
			}},
		}); err != nil {
			t.Fatalf("send: %v", err)
		}
		c := o.wait(t)
		if !strings.Contains(c.head, "\r\nContent-Length: 3\r\n") {
			t.Fatalf("typed Content-Length must be written as typed: %q", c.head)
		}
		// Documented consequence: the body bytes are all written although the
		// header understates them, so the origin reads 3 and takes "1}" as a
		// pipelined request.
		if c.body != string(body) {
			t.Fatalf("body = %q, want %q", c.body, body)
		}
	})
	t.Run("normal corrects it", func(t *testing.T) {
		o := newRawWireOrigin(t)
		snd := newOptSender(t)
		if _, err := snd.Send(Request{
			Method: "POST", URL: "http://" + o.addr + "/", Body: body,
			Headers: map[string][]string{"Content-Length": {"3"}, "Content-Type": {"application/json"}},
		}); err != nil {
			t.Fatalf("send: %v", err)
		}
		c := o.wait(t)
		if strings.Contains(c.head, "Content-Length: 3\r\n") || !strings.Contains(c.head, "\r\nContent-Length: 7\r\n") {
			t.Fatalf("normal send must frame the body by its real length: %q", c.head)
		}
	})
}

func TestWireRepeaterContentLengthWithChunkedEncoding(t *testing.T) {
	body := []byte(`{"a":1}`)
	t.Run("verbatim writes both as typed", func(t *testing.T) {
		o := newRawWireOrigin(t)
		snd := newOptSender(t)
		if _, err := snd.Send(Request{
			Method: "POST", URL: "http://" + o.addr + "/", Body: body,
			Options: &SendOptions{RawHeaders: []RawHeader{
				{Name: "transfer-encoding", Value: "chunked"},
				{Name: "content-length", Value: "7"},
			}},
		}); err != nil {
			t.Fatalf("send: %v", err)
		}
		c := o.wait(t)
		want := wireHead(
			"POST / HTTP/1.1",
			"Host: "+o.addr,
			"transfer-encoding: chunked",
			"content-length: 7",
			"Connection: close",
		)
		if c.head != want {
			t.Fatalf("verbatim wire = %q\nwant %q", c.head, want)
		}
		if c.body != string(body) {
			t.Fatalf("body = %q, want %q", c.body, body)
		}
	})
	t.Run("normal drops Transfer-Encoding and frames by length", func(t *testing.T) {
		o := newRawWireOrigin(t)
		snd := newOptSender(t)
		if _, err := snd.Send(Request{
			Method: "POST", URL: "http://" + o.addr + "/", Body: body,
			Headers: map[string][]string{"Transfer-Encoding": {"chunked"}, "Content-Length": {"7"}},
		}); err != nil {
			t.Fatalf("send: %v", err)
		}
		c := o.wait(t)
		if strings.Contains(c.head, "Transfer-Encoding") {
			t.Fatalf("normal send must drop the typed Transfer-Encoding: %q", c.head)
		}
		if !strings.Contains(c.head, "\r\nContent-Length: 7\r\n") {
			t.Fatalf("normal send frames by length: %q", c.head)
		}
	})
}

func TestWireRepeaterRejectsMethodWithSpace(t *testing.T) {
	for _, mode := range []string{"normal", "verbatim"} {
		t.Run(mode, func(t *testing.T) {
			o := newRawWireOrigin(t)
			snd := newOptSender(t)
			r := Request{Method: "GE T", URL: "http://" + o.addr + "/"}
			if mode == "verbatim" {
				r.Options = &SendOptions{RawHeaders: []RawHeader{{Name: "A", Value: "b"}}}
			}
			if _, err := snd.Send(r); err == nil || !strings.Contains(err.Error(), "invalid method") {
				t.Fatalf("%s: err = %v, want invalid method", mode, err)
			}
			o.expectNoBytes(t)
		})
	}
}

func TestWireRepeaterHeaderValueWithNUL(t *testing.T) {
	t.Run("verbatim writes the NUL byte", func(t *testing.T) {
		o := newRawWireOrigin(t)
		snd := newOptSender(t)
		if _, err := snd.Send(Request{
			Method: "GET", URL: "http://" + o.addr + "/",
			Options: &SendOptions{RawHeaders: []RawHeader{{Name: "X-Probe", Value: "a\x00b"}}},
		}); err != nil {
			t.Fatalf("send: %v", err)
		}
		c := o.wait(t)
		if !strings.Contains(c.head, "X-Probe: a\x00b\r\n") {
			t.Fatalf("verbatim wire = %q", c.head)
		}
	})
	t.Run("normal refuses it", func(t *testing.T) {
		o := newRawWireOrigin(t)
		snd := newOptSender(t)
		flow, err := snd.Send(Request{
			Method: "GET", URL: "http://" + o.addr + "/",
			Headers: map[string][]string{"X-Probe": {"a\x00b"}},
		})
		if err != nil {
			t.Fatalf("send must record a failed flow, not return an error: %v", err)
		}
		if flow.Status != 502 || !strings.Contains(flow.Error, "invalid header field value") {
			t.Fatalf("flow = %+v", flow)
		}
		o.expectNoBytes(t)
	})
}

// A verbatim send whose typed block carries no header lines still must not be
// rewritten: RawWire selects the wire path even with an empty RawHeaders list.
func TestWireRepeaterVerbatimWithNoTypedHeaders(t *testing.T) {
	o := newRawWireOrigin(t)
	snd := newOptSender(t)
	if _, err := snd.Send(Request{
		Method: "GET", URL: "http://" + o.addr + "/", Options: &SendOptions{RawWire: true},
	}); err != nil {
		t.Fatalf("send: %v", err)
	}
	c := o.wait(t)
	want := wireHead("GET / HTTP/1.1", "Host: "+o.addr, "Connection: close")
	if c.head != want {
		t.Fatalf("verbatim wire = %q\nwant %q", c.head, want)
	}
	if strings.Contains(c.head, "User-Agent") {
		t.Fatalf("verbatim send must not add a User-Agent: %q", c.head)
	}
}

// Two spellings of one name are one header to net/http: the values merge under
// the canonical name, in map-iteration order.
func TestWireRepeaterDuplicateSpellingsMerge(t *testing.T) {
	o := newRawWireOrigin(t)
	snd := newOptSender(t)
	if _, err := snd.Send(Request{
		Method: "GET", URL: "http://" + o.addr + "/",
		Headers: map[string][]string{"x-dup": {"one"}, "X-Dup": {"two"}},
	}); err != nil {
		t.Fatalf("send: %v", err)
	}
	c := o.wait(t)
	var got []string
	for _, line := range headerLines(c.head) {
		if strings.HasPrefix(line, "X-Dup: ") {
			got = append(got, strings.TrimPrefix(line, "X-Dup: "))
		}
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "one,two" {
		t.Fatalf("merged duplicate spellings = %v (wire %q)", got, c.head)
	}
	if strings.Contains(c.head, "x-dup:") {
		t.Fatalf("the typed spelling must not survive: %q", c.head)
	}
}

// A typed Content-Length with no body: net/http frames the empty body itself.
func TestWireRepeaterTypedContentLengthOnEmptyBody(t *testing.T) {
	for _, method := range []string{"GET", "POST"} {
		t.Run("normal "+method, func(t *testing.T) {
			o := newRawWireOrigin(t)
			snd := newOptSender(t)
			if _, err := snd.Send(Request{
				Method: method, URL: "http://" + o.addr + "/",
				Headers: map[string][]string{"Content-Length": {"5"}},
			}); err != nil {
				t.Fatalf("send: %v", err)
			}
			c := o.wait(t)
			post := method == "POST"
			if post && !strings.Contains(c.head, "\r\nContent-Length: 0\r\n") {
				t.Fatalf("POST with an empty body must carry Content-Length: 0: %q", c.head)
			}
			if !post && strings.Contains(c.head, "Content-Length") {
				t.Fatalf("GET with an empty body must carry no Content-Length: %q", c.head)
			}
			if strings.Contains(c.head, "Content-Length: 5") {
				t.Fatalf("the typed content length must not survive: %q", c.head)
			}
		})
		t.Run("verbatim "+method, func(t *testing.T) {
			o := newRawWireOrigin(t)
			snd := newOptSender(t)
			if _, err := snd.Send(Request{
				Method: method, URL: "http://" + o.addr + "/",
				Options: &SendOptions{RawHeaders: []RawHeader{{Name: "Content-Length", Value: "5"}}},
			}); err != nil {
				t.Fatalf("send: %v", err)
			}
			c := o.wait(t)
			if !strings.Contains(c.head, "\r\nContent-Length: 5\r\n") {
				t.Fatalf("verbatim must keep the typed Content-Length: %q", c.head)
			}
		})
	}
}

// A header name with a space is rejected by net/http; the hand-written path
// puts it on the wire, which is the point of sending as typed.
func TestWireRepeaterHeaderNameWithSpace(t *testing.T) {
	t.Run("verbatim writes it", func(t *testing.T) {
		o := newRawWireOrigin(t)
		snd := newOptSender(t)
		if _, err := snd.Send(Request{
			Method: "GET", URL: "http://" + o.addr + "/",
			Options: &SendOptions{RawHeaders: []RawHeader{{Name: "X Y", Value: "1"}}},
		}); err != nil {
			t.Fatalf("send: %v", err)
		}
		c := o.wait(t)
		if !strings.Contains(c.head, "X Y: 1\r\n") {
			t.Fatalf("verbatim wire = %q", c.head)
		}
	})
	t.Run("normal refuses it", func(t *testing.T) {
		o := newRawWireOrigin(t)
		snd := newOptSender(t)
		flow, err := snd.Send(Request{Method: "GET", URL: "http://" + o.addr + "/",
			Headers: map[string][]string{"X Y": {"1"}}})
		if err != nil {
			t.Fatalf("send must record a failed flow, not return an error: %v", err)
		}
		if flow.Status != 502 || !strings.Contains(flow.Error, "invalid header field name") {
			t.Fatalf("flow = %+v", flow)
		}
		o.expectNoBytes(t)
	})
}

// The request line is still rebuilt from the URL in verbatim mode: the path is
// re-encoded by net/url and a fragment never reaches the origin.
func TestWireRepeaterVerbatimStillRebuildsTheRequestLine(t *testing.T) {
	o := newRawWireOrigin(t)
	snd := newOptSender(t)
	if _, err := snd.Send(Request{
		Method: "GET", URL: "http://" + o.addr + "/a b//c/./d?q=1#frag",
		Options: &SendOptions{RawHeaders: []RawHeader{{Name: "X-Probe", Value: "1"}}},
	}); err != nil {
		t.Fatalf("send: %v", err)
	}
	c := o.wait(t)
	if !strings.HasPrefix(c.head, "GET /a%20b//c/./d?q=1 HTTP/1.1\r\n") {
		t.Fatalf("request line = %q", firstLine(c.head))
	}
}

func firstLine(head string) string {
	if i := strings.Index(head, "\r\n"); i >= 0 {
		return head[:i]
	}
	return head
}

// Verbatim sends must not execute login or token macros, rewrite body
// placeholders, or inject/record macro headers.
func TestWireRepeaterVerbatimSkipsMacros(t *testing.T) {
	for _, mode := range []string{"placeholder", "header"} {
		t.Run(mode, func(t *testing.T) {
			var macroCalls, loginCalls atomic.Int32
			macroSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/macro":
					macroCalls.Add(1)
					_, _ = w.Write([]byte("t=fresh_tok"))
				case "/login":
					loginCalls.Add(1)
					w.WriteHeader(http.StatusOK)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer macroSrv.Close()

			o := newRawWireOrigin(t)
			snd := newOptSender(t)
			snd.SetSessionScope(func(string, string, int, string) bool { return true })
			snd.SetMacro(Macro{
				Enabled:    true,
				Target:     macroSrv.URL,
				Request:    "GET /macro HTTP/1.1\r\nHost: x\r\n\r\n",
				Extract:    `t=(\w+)`,
				InjectMode: mode,
				InjectName: map[string]string{"placeholder": "§CSRF§", "header": "X-Macro-Token"}[mode],
			})
			if err := snd.SetLoginMacro(LoginMacro{
				Enabled:     true,
				RefreshSecs: 60,
				Target:      macroSrv.URL,
				Request:     "GET /login HTTP/1.1\r\nHost: x\r\n\r\n",
			}); err != nil {
				t.Fatal(err)
			}

			flow, err := snd.Send(Request{
				Method: "POST",
				URL:    "http://" + o.addr + "/submit",
				Body:   []byte("token=§CSRF§"),
				Options: &SendOptions{
					RawHeaders: []RawHeader{{Name: "X-Typed", Value: "1"}},
				},
			})
			if err != nil {
				t.Fatalf("send: %v", err)
			}
			c := o.wait(t)
			if macroCalls.Load() != 0 {
				t.Fatalf("token macro called %d times, want 0", macroCalls.Load())
			}
			if loginCalls.Load() != 0 {
				t.Fatalf("login macro called %d times, want 0", loginCalls.Load())
			}
			if c.body != "token=§CSRF§" {
				t.Fatalf("wire body = %q, want untouched placeholder", c.body)
			}
			if strings.Contains(c.head, "X-Macro-Token") || len(flow.ReqHeaders["X-Macro-Token"]) != 0 {
				t.Fatalf("macro header leaked into wire=%q or flow.ReqHeaders=%v", c.head, flow.ReqHeaders)
			}
		})
	}
}
