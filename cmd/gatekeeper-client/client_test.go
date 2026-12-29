package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadClientExampleConfigs(t *testing.T) {
	files := []string{
		"config.yaml.example",
		"config.active-standby.yaml.example",
	}
	for _, name := range files {
		p := filepath.Join("..", "..", "configs", "client", name)
		cfg, err := loadClientConfig(p, "/home/tester")
		if err != nil {
			t.Fatalf("loadClientConfig(%s): %v", name, err)
		}
		if len(cfg.Servers) == 0 {
			t.Fatalf("%s parsed 0 active servers", name)
		}
	}
}

func TestDialWithFailover_ActiveBeforeBackupAndFailFast(t *testing.T) {
	var visited []string
	res, err := dialWithOrder([]string{"a1", "a2"}, []string{"b1"}, func(s string) (string, error) {
		visited = append(visited, s)
		if s == "b1" {
			return "ok", nil
		}
		return "", errors.New("connection refused")
	})
	if err != nil || res != "ok" {
		t.Fatalf("got (%q, %v), want (ok, nil)", res, err)
	}
	want := []string{"a1", "a2", "b1"}
	if !reflect.DeepEqual(visited, want) {
		t.Fatalf("visited = %v, want %v", visited, want)
	}

	// Fail fast on HTTP 401.
	visited = nil
	_, err = dialWithOrder([]string{"a1", "a2"}, []string{"b1"}, func(s string) (string, error) {
		visited = append(visited, s)
		return "", &httpStatusError{Code: http.StatusUnauthorized, Body: "unauthorized"}
	})
	if err == nil || len(visited) != 1 {
		t.Fatalf("expected fail-fast on 401, visited=%v err=%v", visited, err)
	}

	// Fail fast on expired client certificate.
	visited = nil
	_, err = dialWithOrder([]string{"a1", "a2"}, []string{"b1"}, func(s string) (string, error) {
		visited = append(visited, s)
		return "", errors.New("remote error: tls: expired certificate")
	})
	if err == nil || len(visited) != 1 {
		t.Fatalf("expected fail-fast on expired certificate, visited=%v err=%v", visited, err)
	}
}

func TestNormalizeServerAddr(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"relay.example.org", "relay.example.org:8022"},
		{"relay.example.org:8443", "relay.example.org:8443"},
		{"127.0.0.1", "127.0.0.1:8022"},
		{"::1", "[::1]:8022"},
		{"[::1]:9000", "[::1]:9000"},
	}
	for _, tc := range cases {
		if got := normalizeServerAddr(tc.in); got != tc.want {
			t.Errorf("normalizeServerAddr(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRunInteractiveSetup_ExistingConfigRequiresReconfigure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(cfgPath, []byte("servers:\n  - relay.example.org:8022\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runInteractiveSetup(cfgPath, dir, false)
	if err == nil || !strings.Contains(err.Error(), "-reconfigure") {
		t.Fatalf("expected error mentioning -reconfigure, got %v", err)
	}
}
