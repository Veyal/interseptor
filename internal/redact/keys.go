package redact

import "regexp"

// IsSecretKey reports whether a parameter, form field or JSON key name alone
// marks its value as a secret under the same key rules Text applies to
// key=value text (keyedLong, keyedShort, numericCode). Callers that draw a
// value next to its name without a separator Text recognises (for example a
// "name a → b" change line) use it to mask the value themselves, so the two
// can never disagree about which names count.
func IsSecretKey(name string) bool {
	if name == "" {
		return false
	}
	return keyMatches(keyedLong, name+"=x") ||
		keyMatches(keyedShort, name+"=x") ||
		keyMatches(numericCode, name+"=1234")
}

// keyMatches reports whether re's key group (group 1) matches the whole name
// at the start of probe; a key merely ending in a secret word elsewhere in a
// longer name is not enough.
func keyMatches(re *regexp.Regexp, probe string) bool {
	loc := re.FindStringSubmatchIndex(probe)
	if len(loc) < 4 || loc[2] != 0 {
		return false
	}
	return probe[loc[3]] == '='
}

// IsCredentialHeaderName reports whether an HTTP header name carries a
// credential: one of CredentialHeaderNames, or any name with a credential
// segment (X-Auth-User, X-Access-Key) that is not protocol evidence such as
// WWW-Authenticate or a CORS policy header. CredentialHeaders masks exactly
// these headers.
func IsCredentialHeaderName(name string) bool {
	return isCredentialHeaderName(name)
}
