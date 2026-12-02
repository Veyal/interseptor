package control

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A GET is a safe method: a browser will issue one from another page (an <img>
// tag needs no Origin and no preflight), so the status route must never open a
// TCP connection on GET. The probe lives on POST with an explicit body.
func TestIOSSSHStatusGETNeverDials(t *testing.T) {
	// Given: a listener that records every accepted connection.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var accepted atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	hub, _, _ := newHub(t)

	// When
	req := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("http://127.0.0.1/api/ios/ssh/status?host=127.0.0.1&port=%d", port), nil)
	rec := httptest.NewRecorder()
	hub.Handler().ServeHTTP(rec, req)

	// Then: refused, pointing at the POST route, and nothing was dialled.
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body %s)", rec.Code, rec.Body.String())
	}
	time.Sleep(300 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("TCP accepts = %d, want 0 — the GET handler must not dial", n)
	}
}

func TestIOSSSHStatusMetadataCarriesNoProbeResult(t *testing.T) {
	// Given
	hub, _, _ := newHub(t)

	// When
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/ios/ssh/status", nil)
	rec := httptest.NewRecorder()
	hub.Handler().ServeHTTP(rec, req)

	// Then
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	var rep map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode metadata: %v (body %s)", err, rec.Body.String())
	}
	if _, ok := rep["reachable"]; ok {
		t.Fatalf("metadata must not carry a reachability result: %s", rec.Body.String())
	}
}
