package audit

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestLogger_LogJSON(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	l.Log(Event{
		Identity:   "eespinoza",
		AuthMethod: "mtls",
		SourceIP:   "198.51.100.7",
		Target:     "host.example.org:22",
		Outcome:    "allow",
		Detail:     "verified",
	})

	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal(%q) error = %v", buf.String(), err)
	}
	for k, want := range map[string]string{
		"identity":    "eespinoza",
		"auth_method": "mtls",
		"source_ip":   "198.51.100.7",
		"target":      "host.example.org:22",
		"outcome":     "allow",
		"detail":      "verified",
	} {
		if got[k] != want {
			t.Errorf("field %q = %v, want %q", k, got[k], want)
		}
	}
	if ts, ok := got["timestamp"].(string); !ok || ts == "" {
		t.Errorf("expected non-empty timestamp, got %v", got["timestamp"])
	}
}
