package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/Veyal/interseptor/internal/dnsroute"
	"github.com/Veyal/interseptor/internal/store"
)

type fakeRoute struct {
	prepared, applied int
	raw               string
	ca                []byte
	cfg               dnsroute.Config
	err               error
}

func (f *fakeRoute) prepare(raw string, ca []byte, cfg dnsroute.Config) (func(), error) {
	f.prepared++
	f.raw, f.ca, f.cfg = raw, ca, cfg
	if f.err != nil {
		return nil, f.err
	}
	return func() { f.applied++ }, nil
}

func openT(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestRestoreRouteAppliesWholeTupleToAllTargets(t *testing.T) {
	st := openT(t)
	_ = st.SetSettings(map[string]string{"upstream.proxy": "http://proxy.example.com:3128", "upstream.proxyCA": " pem ",
		"upstream.dnsServer": "1.1.1.1:53", "upstream.dnsViaProxy": "1"})
	a, b := &fakeRoute{}, &fakeRoute{}
	if err := restoreRoute(st, a.prepare, b.prepare); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*fakeRoute{a, b} {
		if f.applied != 1 || f.raw != "http://proxy.example.com:3128" || string(f.ca) != "pem" || f.cfg.Server != "1.1.1.1:53" || !f.cfg.ViaProxy {
			t.Fatalf("%+v", f)
		}
	}
}

func TestRestoreRouteFailsClosedWithoutPublishingOrLeaking(t *testing.T) {
	const secret = "s3cr3tpw"
	st := openT(t)
	_ = st.SetSetting("upstream.proxy", "ftp://u:"+secret+"@proxy.example.com:21")
	a := &fakeRoute{}
	b := &fakeRoute{err: errors.New("bad ftp://u:" + secret + "@proxy.example.com:21")}
	err := restoreRoute(st, a.prepare, b.prepare)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("err = %v", err)
	}
	if a.applied != 0 {
		t.Fatal("first target published although second failed")
	}
}

func TestRestoreRouteRejectsInvalidDNSStored(t *testing.T) {
	for name, kv := range map[string]map[string]string{
		"via without upstream": {"upstream.dnsViaProxy": "1"},
		"empty flag":           {"upstream.proxy": "http://proxy.example.com:3128", "upstream.dnsViaProxy": ""},
		"garbage flag":         {"upstream.dnsViaProxy": "garbage"},
		"bad server":           {"upstream.dnsServer": "bogus host"},
	} {
		t.Run(name, func(t *testing.T) {
			st := openT(t)
			_ = st.SetSettings(kv)
			f := &fakeRoute{}
			if err := restoreRoute(st, f.prepare); err == nil || f.prepared != 0 {
				t.Fatalf("err=%v prepared=%d", err, f.prepared)
			}
		})
	}
}

func TestRestoreRouteReadErrorPropagates(t *testing.T) {
	st := openT(t)
	st.Close()
	f := &fakeRoute{}
	if err := restoreRoute(st, f.prepare); err == nil || f.prepared != 0 {
		t.Fatalf("err=%v", err)
	}
}

func TestCLINewSenderFailsOnInvalidStoredUpstream(t *testing.T) {
	st := openT(t)
	_ = st.SetSetting("upstream.proxy", "ftp://proxy.example.com:21")
	if _, err := (&collCLI{st: st}).newSender(); err == nil {
		t.Fatal("invalid stored upstream accepted")
	}
}
