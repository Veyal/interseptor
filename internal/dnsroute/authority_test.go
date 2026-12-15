package dnsroute

import "testing"

func TestSameAuthority(t *testing.T) {
	ok := [][2]string{
		{"a.example.com", "A.Example.com"},
		{"a.example.com", "a.example.com:80"},
		{"a.example.com:80", "a.example.com"},
		{"a.example.com:8080", "A.example.com:8080"},
		{"[::1]:8080", "[::1]:8080"},
		{"[::1]", "[::1]:80"},
		{"b\u00fccher.example.com", "b\u00fccher.example.com"},
		{"b\u00fccher.example.com", "xn--bcher-kva.example.com"},
	}
	for _, c := range ok {
		if err := SameAuthority(c[0], c[1]); err != nil {
			t.Errorf("SameAuthority(%q,%q) = %v, want nil", c[0], c[1], err)
		}
	}
	bad := [][2]string{
		{"a.example.com", "b.example.com"},
		{"a.example.com", "a.example.com:81"},
		{"b\u00fccher.example.com", "B\u00dcCHER.example.com"}, // encodes to a different wire name
		{"a.example.com", "a.example.com/x"},
		{"a.example.com", "bad host"},
		{"a.example.com", "[a.example.com]"},
		{"a.example.com", "a.example.com:x"},
		{"[::1]", "[::2]"},
		{"[::1]", "::1"},
		{"a.example.com", "[::1"},
		{"a.example.com", "a@b.example.com"},
	}
	for _, c := range bad {
		if err := SameAuthority(c[0], c[1]); err == nil {
			t.Errorf("SameAuthority(%q,%q) accepted", c[0], c[1])
		}
	}
}
