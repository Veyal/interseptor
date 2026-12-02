package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Veyal/interseptor/internal/intercept"
	"github.com/Veyal/interseptor/internal/store"
	"github.com/Veyal/interseptor/internal/tlsca"
)

// settingsCAPath reads caCertPath from GET /api/settings; present reports
// whether the key was in the payload at all.
func settingsCAPath(t *testing.T, hub *Hub) (path string, present bool) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/settings", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	hub.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/settings: status %d: %s", rec.Code, rec.Body.String())
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	raw, ok := body["caCertPath"]
	if !ok {
		return "", false
	}
	if err := json.Unmarshal(raw, &path); err != nil {
		t.Fatalf("caCertPath is not a string: %s", raw)
	}
	return path, true
}

// The setup wizard prints `curl --cacert <file>` as a no-install proof of
// HTTPS interception. The file must be the CA this instance signs with, so the
// path is reported only while the file on disk is that certificate.
func TestSettingsReportTheCAFileThisInstanceSignsWith(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	dataDir := t.TempDir()
	ca, err := tlsca.LoadOrCreate(filepath.Join(dataDir, "ca"))
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	hub := New(st, intercept.New(), ca, nil, nil)
	hub.GlobalDir = dataDir
	want := filepath.Join(dataDir, "ca", "ca.crt")

	got, present := settingsCAPath(t, hub)
	if !present {
		t.Fatal("GET /api/settings has no caCertPath field")
	}
	if got != want {
		t.Fatalf("caCertPath = %q, want %q", got, want)
	}

	// A different certificate at that path would make curl reject the proxy and
	// read as "interception is broken": do not offer it.
	other, err := tlsca.LoadOrCreate(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("LoadOrCreate (other): %v", err)
	}
	if err := os.WriteFile(want, other.CertPEM(), 0o600); err != nil {
		t.Fatalf("replace ca.crt: %v", err)
	}
	if got, _ := settingsCAPath(t, hub); got != "" {
		t.Fatalf("caCertPath = %q for a file that is not the CA in use, want empty", got)
	}

	if err := os.Remove(want); err != nil {
		t.Fatalf("remove ca.crt: %v", err)
	}
	if got, _ := settingsCAPath(t, hub); got != "" {
		t.Fatalf("caCertPath = %q for a missing file, want empty", got)
	}
}

func TestSettingsCAPathIsEmptyWithoutADataDirOrCA(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	dataDir := t.TempDir()
	ca, err := tlsca.LoadOrCreate(filepath.Join(dataDir, "ca"))
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}

	noDir := New(st, intercept.New(), ca, nil, nil)
	if got, present := settingsCAPath(t, noDir); !present || got != "" {
		t.Fatalf("without a data dir: caCertPath = %q (present %v), want an empty field", got, present)
	}

	noCA := New(st, intercept.New(), nil, nil, nil)
	noCA.GlobalDir = dataDir
	if got, present := settingsCAPath(t, noCA); !present || got != "" {
		t.Fatalf("without a CA: caCertPath = %q (present %v), want an empty field", got, present)
	}
}
