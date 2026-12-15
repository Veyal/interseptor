package sender

import (
	"strings"
	"testing"
)

func TestDelegatedPlainHTTPRejectsMismatchedHostOverride(t *testing.T) {
	for name, opts := range map[string]*SendOptions{"default": nil, "options": {}} {
		t.Run(name, func(t *testing.T) {
			fwd, seen := forwardProxy(t)
			s := newDNSSender(t)
			if err := s.SetUpstreamProxy(fwd.URL); err != nil {
				t.Fatal(err)
			}
			s.SetDNS(mustDNS(t, "", true))
			s.SetOwnPorts(func() []int { return []int{9966} })
			for _, host := range []string{"localhost:9966", "localhost", "bad host:80", "a.example.com:80/x", "other.example.com:80"} {
				f, _ := s.Send(Request{Method: "GET", URL: "http://target.example.com:80/", Host: host, Options: opts})
				if f == nil || f.Error == "" {
					t.Fatalf("Host %q reached the proxy: %+v", host, f)
				}
			}
			// IDN: both names pass a plain case-fold but encode to different wire authorities.
			f, _ := s.Send(Request{Method: "GET", URL: "http://b\u00fccher.example.com/", Host: "B\u00dcCHER.example.com", Options: opts})
			if f == nil || f.Error == "" {
				t.Fatalf("IDN authority mismatch reached the proxy: %+v", f)
			}
			if got := seen(); len(got) != 0 {
				t.Fatalf("proxy saw %v", got)
			}
			// Matching authority (case, default port) is allowed.
			for _, host := range []string{"", "TARGET.example.com", "target.example.com:80", "target.example.com"} {
				f, err := s.Send(Request{Method: "GET", URL: "http://target.example.com/", Host: host, Options: opts})
				if err != nil || f.Status != 200 || strings.Contains(f.Error, "Host") {
					t.Fatalf("Host %q: %v %+v", host, err, f)
				}
			}
		})
	}
}

func TestNonDelegatedHostOverrideUnchanged(t *testing.T) {
	fwd, seen := forwardProxy(t)
	s := newDNSSender(t)
	s.SetUpstreamProxy(fwd.URL)
	f, _ := s.Send(Request{Method: "GET", URL: "http://target.example.com/", Host: "vhost.example.com"})
	if f == nil || f.Status != 200 || len(seen()) != 1 {
		t.Fatalf("default behaviour changed: %+v", f)
	}
}
