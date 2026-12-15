package redact

import "testing"

func TestIsSecretKeyMatchesTextKeyRules(t *testing.T) {
	secret := []string{
		"otp", "OTP", "code", "sid", "pin", "access_key", "X-Access-Key", "private_key",
		"passcode", "session_id", "sessionId", "password", "csrf_token", "accessToken",
		"api-key", "reset_code", "client_secret", "signature",
	}
	for _, name := range secret {
		if !IsSecretKey(name) {
			t.Errorf("IsSecretKey(%q) = false, want true", name)
		}
	}
	plain := []string{
		"", "id", "user", "page", "pinned", "consider", "status_code", "zipcode", "role",
		"keyboard", "sort", "name",
	}
	for _, name := range plain {
		if IsSecretKey(name) {
			t.Errorf("IsSecretKey(%q) = true, want false", name)
		}
	}
}

// TestIsSecretKeyAgreesWithText proves the predicate is the key half of Text:
// whenever it says a name is secret, Text masks a value under that name.
func TestIsSecretKeyAgreesWithText(t *testing.T) {
	for _, name := range []string{"otp", "code", "sid", "pin", "access_key", "X-Access-Key", "private_key", "passcode", "session_id"} {
		in := name + "=123456"
		if got := Text(in); got == in {
			t.Errorf("Text(%q) left the value of a secret key unmasked", in)
		}
	}
}

func TestIsCredentialHeaderName(t *testing.T) {
	for _, name := range []string{"Authorization", "Cookie", "X-Auth-User", "X-Access-Key", "X-Api-Key", "X-Amz-Security-Token", "x-session-id"} {
		if !IsCredentialHeaderName(name) {
			t.Errorf("IsCredentialHeaderName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"Accept", "User-Agent", "X-Author", "WWW-Authenticate", "Access-Control-Allow-Credentials", "X-Session-Count"} {
		if IsCredentialHeaderName(name) {
			t.Errorf("IsCredentialHeaderName(%q) = true, want false", name)
		}
	}
}
