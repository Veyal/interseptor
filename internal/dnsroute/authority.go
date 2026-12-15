package dnsroute

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// SameAuthority reports nil when two HTTP authorities (host[:port], default
// port 80) name the same wire target. net/http writes the absolute-form request
// line with httpguts.PunycodeHostPort, so each side is encoded that way first
// (a plain case-fold would equate names that encode differently), then compared
// ASCII case-insensitively. Malformed authorities (spaces, path/userinfo
// characters, stray brackets, bad ports) are rejected.
func SameAuthority(a, b string) error {
	ah, ap, err := wireAuthority(a)
	if err != nil {
		return err
	}
	bh, bp, err := wireAuthority(b)
	if err != nil {
		return err
	}
	if !strings.EqualFold(ah, bh) || ap != bp {
		return fmt.Errorf("authority %q does not match %q", a, b)
	}
	return nil
}

func wireAuthority(s string) (host string, port int, err error) {
	bad := func() (string, int, error) { return "", 0, fmt.Errorf("malformed authority %q", s) }
	if s == "" || strings.ContainsAny(s, " \t\r\n/\\?#@%") {
		return bad()
	}
	enc, err := httpguts.PunycodeHostPort(s)
	if err != nil {
		return bad()
	}
	hostPart, portPart := enc, ""
	if strings.HasPrefix(enc, "[") {
		end := strings.LastIndex(enc, "]")
		if end < 0 {
			return bad()
		}
		hostPart = enc[1:end]
		rest := enc[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return bad()
			}
			portPart = rest[1:]
		}
		ip, perr := netip.ParseAddr(hostPart)
		if perr != nil || !ip.Is6() {
			return bad()
		}
		hostPart = ip.String()
	} else {
		if i := strings.LastIndex(enc, ":"); i >= 0 {
			hostPart, portPart = enc[:i], enc[i+1:]
		}
		if hostPart == "" || strings.ContainsAny(hostPart, ":[]") {
			return bad()
		}
		hostPart = strings.TrimSuffix(hostPart, ".")
	}
	port = 80
	if portPart != "" {
		n, perr := strconv.Atoi(portPart)
		if perr != nil || n < 1 || n > 65535 {
			return bad()
		}
		port = n
	} else if strings.HasSuffix(enc, ":") {
		return bad()
	}
	return strings.ToLower(hostPart), port, nil
}
