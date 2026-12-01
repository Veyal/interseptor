package control

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/sender"
)

// rawRepeaterOrigin serves exactly one request and records its exact bytes:
// the header block, then whatever the client wrote after it.
type rawRepeaterOrigin struct {
	addr string
	got  chan string
}

func newRawRepeaterOrigin(t *testing.T) *rawRepeaterOrigin {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	o := &rawRepeaterOrigin{addr: ln.Addr().String(), got: make(chan string, 1)}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		var wire bytes.Buffer
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			wire.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		_ = c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		_, _ = io.Copy(&wire, br)
		_ = c.SetReadDeadline(time.Time{})
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		o.got <- wire.String()
	}()
	return o
}

func (o *rawRepeaterOrigin) wait(t *testing.T) string {
	t.Helper()
	select {
	case w := <-o.got:
		return w
	case <-time.After(5 * time.Second):
		t.Fatal("origin received no request")
		return ""
	}
}

func (o *rawRepeaterOrigin) expectNoRequest(t *testing.T) {
	t.Helper()
	select {
	case w := <-o.got:
		t.Fatalf("origin received %q, want nothing", w)
	case <-time.After(500 * time.Millisecond):
	}
}

// postRepeaterJSON drives the real HTTP handler, as the UI and the MCP bridge
// do, and returns the raw body (the other helper decodes into a map).
func postRepeaterJSON(t *testing.T, h *Hub, body any) (int, string) {
	t.Helper()
	api := httptest.NewServer(h.Handler())
	t.Cleanup(api.Close)
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", api.URL+"/api/repeater/send", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/repeater/send: %v", err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

// repeaterSendReply is the part of the response these tests read.
type repeaterSendReply struct {
	ID     int64               `json:"id"`
	Status int                 `json:"status"`
	Error  string              `json:"error"`
	Wire   *repeaterWireReply  `json:"wire"`
	Req    map[string][]string `json:"reqHeaders"`
}

type repeaterWireReply struct {
	HeadersAsTyped bool     `json:"headersAsTyped"`
	AutomaticOff   []string `json:"automaticOff"`
	AddedHeaders   []string `json:"addedHeaders"`
}

func TestRepeaterSendHeadersAsTyped(t *testing.T) {
	o := newRawRepeaterOrigin(t)
	h, _, _ := newHub(t)
	// Configured but skipped in this mode: the response must say so.
	h.snd.SetSession(true, []sender.Header{{Key: "X-Session", Value: "s1"}})

	typed := "x-Request-Id: abc\nZeta: last\nAlpha: first\nX-Dup: one\nX-Dup: two"
	code, body := postRepeaterJSON(t, h, map[string]any{
		"method": "POST", "url": "http://" + o.addr + "/p?q=1",
		"headers": typed, "body": `{"a":1}`, "rawHeaders": true,
	})
	if code != http.StatusOK {
		t.Fatalf("send = %d %s", code, body)
	}
	wire := o.wait(t)
	want := "POST /p?q=1 HTTP/1.1\r\n" +
		"Host: " + o.addr + "\r\n" +
		"x-Request-Id: abc\r\n" +
		"Zeta: last\r\n" +
		"Alpha: first\r\n" +
		"X-Dup: one\r\n" +
		"X-Dup: two\r\n" +
		"Content-Length: 7\r\n" +
		"Connection: close\r\n\r\n" +
		`{"a":1}`
	if wire != want {
		t.Fatalf("verbatim wire = %q\nwant %q", wire, want)
	}
	if strings.Contains(wire, "User-Agent") {
		t.Fatalf("verbatim send must not add a User-Agent: %q", wire)
	}
	if strings.Contains(wire, "X-Session") {
		t.Fatalf("verbatim send must not inject session headers: %q", wire)
	}

	var reply repeaterSendReply
	if err := json.Unmarshal([]byte(body), &reply); err != nil {
		t.Fatalf("decode response: %v (%s)", err, body)
	}
	if reply.Status != 200 || reply.ID == 0 {
		t.Fatalf("reply = %+v", reply)
	}
	if reply.Wire == nil || !reply.Wire.HeadersAsTyped {
		t.Fatalf("reply must name the mode it sent in: %s", body)
	}
	if strings.Join(reply.Wire.AutomaticOff, ",") != "sessionHeaders" {
		t.Fatalf("automaticOff = %v, want the configured session headers", reply.Wire.AutomaticOff)
	}
	if strings.Join(reply.Wire.AddedHeaders, ",") != "Host: "+o.addr+",Content-Length: 7,Connection: close" {
		t.Fatalf("addedHeaders = %v", reply.Wire.AddedHeaders)
	}
	// The stored flow records what was written, duplicates included.
	if len(reply.Req["X-Dup"]) != 2 {
		t.Fatalf("stored request headers = %v", reply.Req)
	}
	if got := reply.Req["Content-Length"]; len(got) != 1 || got[0] != "7" {
		t.Fatalf("stored Content-Length = %v", got)
	}
}

func TestRepeaterSendNormalModeIsUnchanged(t *testing.T) {
	o := newRawRepeaterOrigin(t)
	h, _, _ := newHub(t)
	code, body := postRepeaterJSON(t, h, map[string]any{
		"method": "POST", "url": "http://" + o.addr + "/p",
		"headers": "x-Request-Id: abc\nnot-a-header\nZeta: last\nAlpha: first",
		"body":    `{"a":1}`,
	})
	if code != http.StatusOK {
		t.Fatalf("send = %d %s", code, body)
	}
	wire := o.wait(t)
	if !strings.Contains(wire, "\r\nUser-Agent: Go-http-client/1.1\r\n") {
		t.Fatalf("normal mode keeps Go's default User-Agent: %q", wire)
	}
	if !strings.Contains(wire, "Alpha: first\r\nX-Request-Id: abc\r\nZeta: last") {
		t.Fatalf("normal mode canonicalises and sorts: %q", wire)
	}
	// A line without a colon is dropped by the map path and refused by the
	// verbatim path: the editor model reports both halves of that difference.
	if strings.Contains(wire, "not-a-header") {
		t.Fatalf("normal mode drops a line without a colon: %q", wire)
	}
	var reply repeaterSendReply
	if err := json.Unmarshal([]byte(body), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Wire != nil {
		t.Fatalf("normal mode must not claim verbatim wire notes: %s", body)
	}
}

func TestRepeaterSendHeadersAsTypedRefusals(t *testing.T) {
	typedURL := func(o *rawRepeaterOrigin) string { return "http://" + o.addr + "/" }
	cases := []struct {
		name   string
		setup  func(t *testing.T, h *Hub)
		fields func(o *rawRepeaterOrigin) map[string]any
		want   []string
	}{
		{
			name: "http2 requested",
			fields: func(o *rawRepeaterOrigin) map[string]any {
				return map[string]any{"method": "GET", "url": typedURL(o), "rawHeaders": true, "http2": true}
			},
			want: []string{"HTTP/2", "http2"},
		},
		{
			name: "through an HTTP upstream proxy",
			setup: func(t *testing.T, h *Hub) {
				t.Helper()
				if err := h.snd.SetUpstreamProxy("http://127.0.0.1:9"); err != nil {
					t.Fatal(err)
				}
			},
			fields: func(o *rawRepeaterOrigin) map[string]any {
				return map[string]any{"method": "GET", "url": typedURL(o), "rawHeaders": true}
			},
			want: []string{"upstream proxy", "127.0.0.1:9", "SOCKS5"},
		},
		{
			name: "method with a space",
			fields: func(o *rawRepeaterOrigin) map[string]any {
				return map[string]any{"method": "GE T", "url": typedURL(o), "rawHeaders": true}
			},
			want: []string{"GE T", "method", "token characters"},
		},
		{
			name: "header line without a colon",
			fields: func(o *rawRepeaterOrigin) map[string]any {
				return map[string]any{"method": "GET", "url": typedURL(o), "rawHeaders": true, "headers": "A: b\nnot-a-header"}
			},
			want: []string{"line 2", "not-a-header", "Name: Value"},
		},
		{
			name: "header value with a line break (object form)",
			fields: func(o *rawRepeaterOrigin) map[string]any {
				return map[string]any{"method": "GET", "url": typedURL(o), "rawHeaders": true,
					"headers": map[string]string{"A": "b\r\nInjected: 1"}}
			},
			want: []string{"line break"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := newRawRepeaterOrigin(t)
			h, _, _ := newHub(t)
			if tc.setup != nil {
				tc.setup(t, h)
			}
			code, body := postRepeaterJSON(t, h, tc.fields(o))
			if code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", code, body)
			}
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Fatalf("refusal %q must mention %q", body, want)
				}
			}
			o.expectNoRequest(t)
		})
	}
}

func TestRepeaterSendHeadersAsTypedKeepsGuards(t *testing.T) {
	t.Run("own listener", func(t *testing.T) {
		h, _, _ := newHub(t)
		h.SetSelfAddr("127.0.0.1:9966")
		code, body := postRepeaterJSON(t, h, map[string]any{
			"method": "GET", "url": "http://127.0.0.1:9966/api/keys", "rawHeaders": true,
		})
		if code != http.StatusForbidden {
			t.Fatalf("own listener = %d %s", code, body)
		}
	})
	t.Run("AI scope", func(t *testing.T) {
		f := newAIScopeFixture(t)
		code, body := f.do(t, "POST", "/api/repeater/send", map[string]any{
			"method": "GET", "url": "http://localhost:" + f.port + "/oos", "rawHeaders": true,
		}, true)
		if code != http.StatusForbidden || !strings.Contains(body, "out_of_scope") {
			t.Fatalf("AI out-of-scope verbatim send = %d %s", code, body)
		}
	})
}

func TestRepeaterSendHeadersAsTypedRefusesDecodedBodyMode(t *testing.T) {
	o := newRawRepeaterOrigin(t)
	h, _, _ := newHub(t)
	h.ProjectDir = t.TempDir()
	if err := os.MkdirAll(h.CodecsDir(), 0o700); err != nil {
		t.Fatalf("mkdir codecs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.CodecsDir(), "signed.star"), []byte(signingCodec), 0o600); err != nil {
		t.Fatalf("write codec: %v", err)
	}

	code, body := postRepeaterJSON(t, h, map[string]any{
		"method":     "POST",
		"url":        "http://" + o.addr + "/pay",
		"headers":    "Content-Type: application/json",
		"body":       `{"qty":2}`,
		"bodyMode":   "decoded",
		"codecId":    "signed",
		"rawHeaders": true,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", code, body)
	}
	if !strings.Contains(body, "decoded") || !strings.Contains(body, "rawHeaders") {
		t.Fatalf("refusal %q must name decoded mode and rawHeaders", body)
	}
	o.expectNoRequest(t)
}
