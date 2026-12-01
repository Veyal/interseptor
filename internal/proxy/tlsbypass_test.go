package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/capture"
	"github.com/Veyal/interseptor/internal/store"
	"github.com/Veyal/interseptor/internal/tlsca"
)

// A host on the bypass list must be tunneled raw: the client completes TLS with
// the REAL origin certificate (not a MITM leaf), so pinning would succeed. We
// prove this by trusting only the origin's cert — if the proxy had MITM'd, the
// handshake would fail.
func TestTLSBypassPassthrough(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ORIGIN-OK")
	}))
	defer origin.Close()
	ou, _ := url.Parse(origin.URL)
	host, port := splitHostPort(ou.Host, 443)

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	ca, err := tlsca.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("CA: %v", err)
	}
	srv := New(st, capture.New(st), ca, nil, nil)
	srv.SetTLSBypassHosts([]string{host}) // 127.0.0.1

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go srv.Serve(ln)

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(raw, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", host, port, host, port)
	cr, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: "CONNECT"})
	if err != nil || cr.StatusCode != 200 {
		t.Fatalf("CONNECT: %v / %v", err, cr)
	}

	// Trust ONLY the origin's real certificate. A MITM leaf would fail here.
	pool := x509.NewCertPool()
	pool.AddCert(origin.Certificate())
	tc := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("passthrough handshake (should see real origin cert): %v", err)
	}
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	resp, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("read origin response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ORIGIN-OK" {
		t.Fatalf("body = %q, want ORIGIN-OK", body)
	}

	// The passthrough should be recorded once as an informational bypass flow.
	// It is intentionally status-less (an opaque tunnel), so poll for the flag
	// directly rather than waitFlows (which expects a terminal status/error).
	deadline := time.Now().Add(2 * time.Second)
	for {
		flows, _ := st.QueryFlows(10)
		if len(flows) == 1 && flows[0].Flags&store.FlagTLSBypassed != 0 &&
			flows[0].Host == host && flows[0].Method == "CONNECT" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected one FlagTLSBypassed CONNECT flow, got %+v", flows)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTLSBypassSuppressionDoesNotConsumeDedupMarker(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	srv := New(st, capture.New(st), nil, nil, nil)
	host := "merino.services.mozilla.com"
	req := httptest.NewRequest(http.MethodConnect, "https://"+host+":443", nil)

	srv.SetSuppressBrowserTelemetry(true)
	suppressed := srv.snapshotSuppression()
	srv.SetSuppressBrowserTelemetry(false)
	srv.recordBypassOnce(host, 443, "127.0.0.1:12345", req, suppressed)
	if _, seen := srv.bypassSeen.Load(host); seen {
		t.Fatal("suppressed bypass consumed the informational-flow dedup marker")
	}
	if flows, err := st.QueryFlows(10); err != nil {
		t.Fatalf("query suppressed bypass: %v", err)
	} else if len(flows) != 0 {
		t.Fatalf("suppressed bypass created %d history rows", len(flows))
	}

	visible := srv.snapshotSuppression()
	srv.SetSuppressBrowserTelemetry(true)
	srv.recordBypassOnce(host, 443, "127.0.0.1:12345", req, visible)
	srv.recordBypassOnce(host, 443, "127.0.0.1:12345", req, visible)
	flows, err := st.QueryFlows(10)
	if err != nil {
		t.Fatalf("query visible bypass: %v", err)
	}
	if len(flows) != 1 || flows[0].Flags&store.FlagTLSBypassed == 0 {
		t.Fatalf("visible bypass flows=%+v, want one deduplicated informational row", flows)
	}
}

func TestSuppressedTLSBypassNeverClaimsDedupMarker(t *testing.T) {
	srv := &Server{}
	host := "merino.services.mozilla.com"

	if srv.claimBypassRecord(host, suppressionSnapshot{browser: true}) {
		t.Fatal("suppressed bypass claimed the informational-flow dedup marker")
	}
	if _, seen := srv.bypassSeen.Load(host); seen {
		t.Fatal("suppressed bypass left an informational-flow dedup marker")
	}
	if !srv.claimBypassRecord(host, suppressionSnapshot{}) {
		t.Fatal("visible bypass could not claim the informational-flow dedup marker")
	}
}

// With auto-bypass on, a failed MITM handshake (pinning) must add the host to
// the bypass list and fire OnBypassAdded with the updated list.
func TestAutoBypassOnPinFailure(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	ca, err := tlsca.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("CA: %v", err)
	}
	srv := New(st, capture.New(st), ca, nil, nil)
	srv.SetAutoBypassOnPinFailure(true)
	added := make(chan []string, 1)
	srv.OnBypassAdded = func(list []string) { added <- list }

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go srv.Serve(ln)

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	target := "pinned.example.com:443"
	fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	cr, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: "CONNECT"})
	if err != nil || cr.StatusCode != 200 {
		t.Fatalf("CONNECT: %v / %v", err, cr)
	}
	// Client rejects the MITM leaf (default RootCAs don't trust our CA).
	tc := tls.Client(raw, &tls.Config{ServerName: "pinned.example.com"})
	_ = tc.Handshake() // expected to fail

	select {
	case list := <-added:
		if !contains(list, "pinned.example.com") {
			t.Fatalf("OnBypassAdded list %v missing host", list)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("OnBypassAdded was not fired after pinning failure")
	}
	if !srv.shouldBypassTLS("pinned.example.com") {
		t.Fatal("host was not added to the runtime bypass list")
	}
}

func TestConcurrentAutoBypassDoesNotLoseHosts(t *testing.T) {
	srv := New(nil, nil, nil, nil, nil)
	var addedMu sync.Mutex
	var added [][]string
	srv.OnBypassAdded = func(list []string) {
		// Re-entering the update mutex proves callbacks run outside it.
		srv.bypassMu.Lock()
		//lint:ignore SA2001 the lock is taken only to prove the callback runs outside it
		srv.bypassMu.Unlock()
		addedMu.Lock()
		added = append(added, append([]string(nil), list...))
		addedMu.Unlock()
	}

	// Hold the update mutex until both goroutines are ready, then release them
	// together. A correct read-modify-write serializes both additions.
	srv.bypassMu.Lock()
	ready := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for _, host := range []string{"one.example.com", "two.example.com"} {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			ready <- struct{}{}
			srv.addBypassHost(host)
		}(host)
	}
	<-ready
	<-ready
	srv.bypassMu.Unlock()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent additions deadlocked; notifier may have run under the lock")
	}

	got := srv.TLSBypassHosts()
	if !contains(got, "one.example.com") || !contains(got, "two.example.com") {
		t.Fatalf("concurrent additions lost a host: %v", got)
	}
	addedMu.Lock()
	var sawComplete bool
	for _, list := range added {
		if contains(list, "one.example.com") && contains(list, "two.example.com") {
			sawComplete = true
		}
	}
	addedMu.Unlock()
	if !sawComplete {
		t.Fatal("notifier never received the complete bypass list")
	}
}

func TestConcurrentAutoBypassCallbacksCannotPersistStaleList(t *testing.T) {
	srv := New(nil, nil, nil, nil, nil)
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var firstStartedOnce sync.Once
	var persistedMu sync.Mutex
	var persisted []string
	srv.OnBypassAdded = func(list []string) {
		if len(list) == 1 {
			firstStartedOnce.Do(func() { close(firstStarted) })
			<-releaseFirst
		}
		persistedMu.Lock()
		persisted = append([]string(nil), list...)
		persistedMu.Unlock()
	}

	firstDone := make(chan struct{})
	go func() {
		srv.addBypassHost("one.example.com")
		close(firstDone)
	}()
	<-firstStarted

	secondDone := make(chan struct{})
	go func() {
		srv.addBypassHost("two.example.com")
		close(secondDone)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for len(srv.TLSBypassHosts()) != 2 {
		if time.Now().After(deadline) {
			t.Fatal("second bypass host was not added")
		}
		time.Sleep(time.Millisecond)
	}
	close(releaseFirst)
	for name, done := range map[string]<-chan struct{}{
		"first addition":  firstDone,
		"second addition": secondDone,
	} {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not finish after releasing callback", name)
		}
	}

	persistedMu.Lock()
	got := append([]string(nil), persisted...)
	persistedMu.Unlock()
	if !contains(got, "one.example.com") || !contains(got, "two.example.com") {
		t.Fatalf("last persisted callback lost a host: %v", got)
	}
}

func TestShouldBypassTLSPatterns(t *testing.T) {
	srv := New(nil, nil, nil, nil, nil)
	srv.SetTLSBypassHosts([]string{" *.Pinned.COM ", "exact.test", ""})
	cases := map[string]bool{
		"pinned.com":     true,
		"api.pinned.com": true,
		"exact.test":     true,
		"notexact.test":  false,
		"other.com":      false,
	}
	for host, want := range cases {
		if got := srv.shouldBypassTLS(host); got != want {
			t.Fatalf("shouldBypassTLS(%q) = %v, want %v", host, got, want)
		}
	}
	// Normalization: dedupe + trim + lowercase.
	if got := srv.TLSBypassHosts(); len(got) != 2 {
		t.Fatalf("expected 2 normalized patterns, got %v", got)
	}
}

func TestOriginTLSVerifyBypassHosts(t *testing.T) {
	// Given
	srv := New(nil, nil, nil, nil, nil)
	srv.SetOriginTLSVerify(true)
	srv.SetOriginTLSVerifyBypassHosts([]string{" *.untrusted.test ", "exact.test", "*.untrusted.test"})

	// When
	matched := srv.originTLSConfig("api.untrusted.test")
	exact := srv.originTLSConfig("exact.test")
	strict := srv.originTLSConfig("other.test")
	upstream := srv.upstreamProxyTLSConfig("api.untrusted.test")

	// Then
	if !matched.InsecureSkipVerify || !exact.InsecureSkipVerify {
		t.Fatal("matching origin hosts must bypass certificate verification")
	}
	if strict.InsecureSkipVerify {
		t.Fatal("non-matching origin host must keep certificate verification")
	}
	if upstream.InsecureSkipVerify {
		t.Fatal("HTTPS upstream proxy verification must remain strict")
	}
	if matched.ServerName != "api.untrusted.test" {
		t.Fatalf("origin SNI = %q, want logical host", matched.ServerName)
	}
	if got := srv.OriginTLSVerifyBypassHosts(); len(got) != 2 || !contains(got, "*.untrusted.test") || !contains(got, "exact.test") {
		t.Fatalf("normalized origin exception hosts = %v", got)
	}
}
func TestOriginTLSVerifyPolicyDefaultsAndOverridesTransportConfig(t *testing.T) {
	srv := New(nil, nil, nil, nil, nil)
	if srv.OriginTLSVerify() {
		t.Fatal("origin TLS verification default = true, want false")
	}
	roots := x509.NewCertPool()
	srv.tr.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: true,
		RootCAs:            roots,
		NextProtos:         []string{"custom"},
	}
	if cfg := srv.originTLSConfig("origin.example"); !cfg.InsecureSkipVerify || cfg.RootCAs != roots || !contains(cfg.NextProtos, "custom") {
		t.Fatalf("default origin TLS config = %+v, want skip verification with cloned roots and custom ALPN", cfg)
	}

	srv.SetOriginTLSVerify(true)
	if !srv.OriginTLSVerify() {
		t.Fatal("OriginTLSVerify() = false after enabling policy")
	}
	if cfg := srv.originTLSConfig("origin.example"); cfg.InsecureSkipVerify || cfg.RootCAs != roots || !contains(cfg.NextProtos, "custom") {
		t.Fatalf("strict origin TLS config = %+v, want verification with cloned roots and custom ALPN", cfg)
	}

	srv.SetOriginTLSVerifyBypassHosts([]string{"origin.example"})
	if cfg := srv.originTLSConfig("origin.example"); !cfg.InsecureSkipVerify {
		t.Fatal("matching origin exception did not override strict policy")
	}
	if cfg := srv.originTLSConfig("other.example"); cfg.InsecureSkipVerify {
		t.Fatal("nonmatching origin exception weakened strict policy")
	}
}

func TestOriginTLSVerificationErrorExplainsIPHostnameMismatch(t *testing.T) {
	err := x509.HostnameError{
		Certificate: &x509.Certificate{DNSNames: []string{"weblelang.example.com"}},
		Host:        "10.243.234.33",
	}
	got := originTLSVerificationError("10.243.234.33", err).Error()
	for _, want := range []string{
		"cannot validate certificate for 10.243.234.33",
		"strict origin TLS verification rejected 10.243.234.33",
		"Settings → TLS / CA → Origin TLS verification exceptions",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("actionable TLS error = %q, want %q", got, want)
		}
	}
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
