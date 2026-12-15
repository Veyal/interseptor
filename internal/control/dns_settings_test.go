package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Veyal/interseptor/internal/dnsroute"
)

func dnsSettingsMap(t *testing.T, h *Hub) map[string]any {
	t.Helper()
	rec := putSettingsBody(t, h, `{}`)
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDNSSettingsPersistApplyAndPartialUpdate(t *testing.T) {
	h, st, _ := newHub(t)
	var got []dnsroute.Config
	h.DNS = func(c dnsroute.Config) { got = append(got, c) }
	if rec := putSettingsBody(t, h, `{"upstreamProxy":"http://proxy.example.com:3128","dnsServer":" 1.1.1.1 ","dnsViaProxy":true}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	m := dnsSettingsMap(t, h)
	if m["dnsServer"] != "1.1.1.1:53" || m["dnsViaProxy"] != true {
		t.Fatalf("settings = %v", m)
	}
	if len(got) != 1 || got[0].Server != "1.1.1.1:53" || !got[0].ViaProxy {
		t.Fatalf("applied = %+v", got)
	}
	// partial: only the server changes, via flag kept
	if rec := putSettingsBody(t, h, `{"dnsServer":"9.9.9.9:5353"}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if v, _, _ := st.GetSetting(dnsViaProxyKey); v != "1" {
		t.Fatalf("via = %q", v)
	}
	// blank server allowed with via
	if rec := putSettingsBody(t, h, `{"dnsServer":""}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestDNSSettingsRejectInvalidCombinations(t *testing.T) {
	cases := map[string]string{
		"via without upstream": `{"dnsViaProxy":true}`,
		"bad server":           `{"dnsServer":"not a dns"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			h, st, _ := newHub(t)
			called := false
			h.DNS = func(dnsroute.Config) { called = true }
			if rec := putSettingsBody(t, h, body); rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d %s", rec.Code, rec.Body)
			}
			if v, ok, _ := st.GetSetting(dnsServerKey); ok || v != "" || called {
				t.Fatalf("persisted/applied: %q %v", v, called)
			}
		})
	}
}

func TestDNSRemovingUpstreamWhileViaProxyRejected(t *testing.T) {
	h, st, _ := newHub(t)
	if rec := putSettingsBody(t, h, `{"upstreamProxy":"http://proxy.example.com:3128","dnsViaProxy":true}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec := putSettingsBody(t, h, `{"upstreamProxy":""}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "dnsViaProxy") {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if v, _, _ := st.GetSetting("upstream.proxy"); v == "" {
		t.Fatal("upstream cleared by rejected request")
	}
	if rec := putSettingsBody(t, h, `{"upstreamProxy":"","dnsViaProxy":false}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestDNSNotAppliedWhenPersistenceFails(t *testing.T) {
	h, _, _ := newHub(t)
	called := false
	h.DNS = func(dnsroute.Config) { called = true }
	h.setSettings = func(map[string]string) error { return http.ErrAbortHandler }
	if rec := putSettingsBody(t, h, `{"dnsServer":"1.1.1.1"}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d", rec.Code)
	}
	if called {
		t.Fatal("DNS applied before persistence succeeded")
	}
}

func TestMalformedStoredDNSViaProxyFailsClosed(t *testing.T) {
	h, st, _ := newHub(t)
	_ = st.SetSetting("upstream.proxy", "http://proxy.example.com:3128")
	_ = st.SetSetting(dnsViaProxyKey, "garbage")
	if _, err := LoadDNSRoute(st.GetSetting); err == nil {
		t.Fatal("garbage accepted at load")
	}
	if rec := putSettingsBody(t, h, `{"dnsServer":"1.1.1.1"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestLoadDNSRouteFailsClosed(t *testing.T) {
	h, st, _ := newHub(t)
	_ = h
	_ = st.SetSetting(dnsViaProxyKey, "1")
	if _, err := LoadDNSRoute(st.GetSetting); err == nil {
		t.Fatal("via without upstream accepted")
	}
	_ = st.SetSetting("upstream.proxy", "http://proxy.example.com:3128")
	_ = st.SetSetting(dnsServerKey, "bogus host")
	if _, err := LoadDNSRoute(st.GetSetting); err == nil {
		t.Fatal("bad server accepted")
	}
	_ = st.SetSetting(dnsServerKey, "1.1.1.1:53")
	if c, err := LoadDNSRoute(st.GetSetting); err != nil || !c.ViaProxy {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestEmptyStoredDNSViaProxyFailsClosed(t *testing.T) {
	h, st, _ := newHub(t)
	_ = st.SetSetting("upstream.proxy", "http://proxy.example.com:3128")
	_ = st.SetSetting(dnsViaProxyKey, "")
	if _, err := LoadDNSRoute(st.GetSetting); err == nil {
		t.Fatal("present-but-empty flag accepted at load")
	}
	if rec := putSettingsBody(t, h, `{"dnsServer":"1.1.1.1"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("partial PUT status %d", rec.Code)
	}
	// an explicit dnsViaProxy in the request repairs it
	if rec := putSettingsBody(t, h, `{"dnsViaProxy":false}`); rec.Code != http.StatusOK {
		t.Fatalf("repair status %d %s", rec.Code, rec.Body)
	}
}

func TestPrepareRouteBlockedPersistenceLeavesLiveRouteUnchanged(t *testing.T) {
	const secret = "s3cr3tpw"
	h, st, _ := newHub(t)
	published := 0
	var gotRaw string
	var gotCfg dnsroute.Config
	h.PrepareRoute = func(raw string, ca []byte, cfg dnsroute.Config) (func(), error) {
		gotRaw, gotCfg = raw, cfg
		return func() { published++ }, nil
	}
	entered, release := make(chan struct{}), make(chan struct{})
	h.setSettings = func(map[string]string) error {
		close(entered)
		<-release
		return http.ErrAbortHandler
	}
	done := make(chan int)
	go func() {
		done <- putSettingsBody(t, h, `{"upstreamProxy":"http://u:`+secret+`@proxy.example.com:3128","dnsServer":"1.1.1.1","dnsViaProxy":true}`).Code
	}()
	<-entered
	if published != 0 {
		t.Fatal("route published before persistence")
	}
	close(release)
	if code := <-done; code != http.StatusInternalServerError {
		t.Fatalf("status %d", code)
	}
	if published != 0 {
		t.Fatal("route published after failed persistence")
	}
	if gotCfg.Server != "1.1.1.1:53" || !gotCfg.ViaProxy || gotRaw == "" {
		t.Fatalf("prepared tuple %q %+v", gotRaw, gotCfg)
	}
	if v, ok, _ := st.GetSetting("upstream.proxy"); ok && v != "" {
		t.Fatal("upstream persisted")
	}
}

func TestPrepareRouteErrorRejectsWithoutSecretOrPersist(t *testing.T) {
	const secret = "s3cr3tpw"
	h, st, _ := newHub(t)
	h.PrepareRoute = func(raw string, ca []byte, cfg dnsroute.Config) (func(), error) {
		return nil, fmt.Errorf("bad %s", raw)
	}
	rec := putSettingsBody(t, h, `{"upstreamProxy":"http://u:`+secret+`@proxy.example.com:3128"}`)
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if _, ok, _ := st.GetSetting("upstream.proxy"); ok {
		t.Fatal("persisted")
	}
}

func TestPrepareRoutePublishesOnceAfterPersistence(t *testing.T) {
	h, st, _ := newHub(t)
	published := 0
	h.PrepareRoute = func(string, []byte, dnsroute.Config) (func(), error) {
		return func() { published++ }, nil
	}
	if rec := putSettingsBody(t, h, `{"upstreamProxy":"http://proxy.example.com:3128","dnsServer":"1.1.1.1","dnsViaProxy":true}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if published != 1 {
		t.Fatalf("published %d", published)
	}
	if v, _, _ := st.GetSetting(dnsServerKey); v != "1.1.1.1:53" {
		t.Fatalf("dns %q", v)
	}
	// removing the proxy while via stays on is still rejected on this path
	if rec := putSettingsBody(t, h, `{"upstreamProxy":""}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d", rec.Code)
	}
}
