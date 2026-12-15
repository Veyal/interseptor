package renderbrowser

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCapDOMLeavesShortDocumentsAlone(t *testing.T) {
	const short = "<html></html>"
	if got, removed := capDOM(short); got != short || removed != 0 {
		t.Fatalf("capDOM = (%q, %d), want the document untouched", got, removed)
	}
}

func TestCapDOMCutsOnARuneBoundary(t *testing.T) {
	// "é" is two bytes, so a naive cut at maxDOMBytes lands inside a rune.
	doc := strings.Repeat("é", maxDOMBytes)
	got, removed := capDOM(doc)
	if removed == 0 {
		t.Fatal("capDOM did not truncate an oversized document")
	}
	if len(got)+removed != len(doc) {
		t.Fatalf("kept %d + removed %d != %d", len(got), removed, len(doc))
	}
	if !utf8.ValidString(got) {
		t.Fatal("capDOM produced invalid UTF-8")
	}
	if len(got) > maxDOMBytes {
		t.Fatalf("kept %d bytes, over the cap", len(got))
	}
}

func TestFormatRemoteObject(t *testing.T) {
	tests := []struct {
		name string
		obj  remoteObject
		want string
	}{
		{"string", remoteObject{Type: "string", Value: json.RawMessage(`"hi"`)}, `"hi"`},
		{"number", remoteObject{Type: "number", Value: json.RawMessage(`42`)}, "42"},
		{"bool", remoteObject{Type: "boolean", Value: json.RawMessage(`false`)}, "false"},
		{"null", remoteObject{Type: "object", Value: json.RawMessage(`null`)}, "null"},
		{"object description", remoteObject{Type: "object", Description: "Object"}, "Object"},
		{"unserializable", remoteObject{Type: "number", UnserializableValue: "NaN"}, "NaN"},
		{"undefined", remoteObject{Type: "undefined"}, "undefined"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatRemoteObject(tc.obj); got != tc.want {
				t.Fatalf("formatRemoteObject(%+v) = %q, want %q", tc.obj, got, tc.want)
			}
		})
	}
}

func TestSortedBlockedIsDeterministic(t *testing.T) {
	got := sortedBlocked(map[string]int{
		"b.example.com": 1,
		"a.example.com": 1,
		"c.example.com": 3,
	})
	want := []BlockedRequest{
		{Host: "c.example.com", Count: 3},
		{Host: "a.example.com", Count: 1},
		{Host: "b.example.com", Count: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sortedBlocked = %+v, want %+v", got, want)
	}
	if got := sortedBlocked(nil); got != nil {
		t.Fatalf("sortedBlocked(nil) = %+v, want nil", got)
	}
}

func TestHostKeyNormalisesDefaultPorts(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"https://example.com/x", "example.com"},
		{"https://example.com:443/x", "example.com"},
		{"https://example.com:8443/x", "example.com:8443"},
		{"http://EXAMPLE.com/x", "example.com"},
		{"http://example.com:80/x", "example.com"},
	}
	for _, tc := range tests {
		if got := hostKey(mustURL(t, tc.raw)); got != tc.want {
			t.Fatalf("hostKey(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
