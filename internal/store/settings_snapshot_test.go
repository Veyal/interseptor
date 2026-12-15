package store

import "testing"

func TestGetSettingsReturnsPresentKeysOnly(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SetSettings(map[string]string{"a": "1", "b": ""}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSettings("a", "b", "c")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["a"] != "1" {
		t.Fatalf("got %v", got)
	}
	if v, ok := got["b"]; !ok || v != "" {
		t.Fatalf("present-but-empty key lost: %v", got)
	}
}
