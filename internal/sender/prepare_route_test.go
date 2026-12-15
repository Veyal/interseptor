package sender

import (
	"strings"
	"sync"
	"testing"

	"github.com/Veyal/interseptor/internal/dnsroute"
)

func TestPrepareRouteNoMutationUntilApplied(t *testing.T) {
	s := newDNSSender(t)
	before := s.curRoute()
	cfg := mustDNS(t, "127.0.0.1:5353", true)
	apply, err := s.PrepareRoute("http://user:pw@127.0.0.1:3128", nil, cfg)
	if err != nil || apply == nil {
		t.Fatalf("PrepareRoute: %v", err)
	}
	if s.curRoute() != before {
		t.Fatal("route mutated before the closure ran")
	}
	apply()
	r := s.curRoute()
	if r.id != before.id+1 {
		t.Fatalf("id %d -> %d, want one generation", before.id, r.id)
	}
	if r.up == nil || r.up.Host != "127.0.0.1:3128" || r.dns != cfg {
		t.Fatalf("route not published whole: %+v", r)
	}
}

func TestPrepareRouteValidationFailureHasNoEffectOrSecrets(t *testing.T) {
	s := newDNSSender(t)
	before := s.curRoute()
	for _, tc := range []struct {
		raw string
		ca  []byte
	}{
		{"ftp://u:topsecret@h:1", nil},
		{"://u:topsecret@", nil},
		{"http://u:topsecret@h:1", []byte("not a pem")},
	} {
		apply, err := s.PrepareRoute(tc.raw, tc.ca, dnsroute.Config{})
		if err == nil || apply != nil {
			t.Fatalf("%q: want error, got %v", tc.raw, err)
		}
		if strings.Contains(err.Error(), "topsecret") {
			t.Fatalf("error leaks credentials: %v", err)
		}
	}
	if s.curRoute() != before {
		t.Fatal("failed prepare mutated the route")
	}
}

func TestPrepareRouteEmptyClearsAndInvalidatesOnce(t *testing.T) {
	s := newDNSSender(t)
	if err := s.SetUpstreamProxy("http://127.0.0.1:3128"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.clientFor(&SendOptions{}, s.curRoute()); err != nil {
		t.Fatal(err)
	}
	id := s.curRoute().id
	apply, err := s.PrepareRoute("  ", nil, dnsroute.Config{})
	if err != nil {
		t.Fatal(err)
	}
	apply()
	r := s.curRoute()
	if r.up != nil || r.id != id+1 {
		t.Fatalf("route %+v", r)
	}
	s.optCl.mu.Lock()
	n := len(s.optCl.m)
	s.optCl.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d cached clients survive", n)
	}
}

func TestPrepareRouteConcurrentApply(t *testing.T) {
	s := newDNSSender(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		apply, err := s.PrepareRoute("socks5://127.0.0.1:1080", nil, dnsroute.Config{ViaProxy: true})
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() { defer wg.Done(); apply(); s.curRoute() }()
	}
	wg.Wait()
}
