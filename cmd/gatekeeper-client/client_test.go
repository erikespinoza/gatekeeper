package main

import (
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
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
	res, err := dialWithFailover([]string{"a1", "a2"}, []string{"b1"}, func(s string) (string, error) {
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
	_, err = dialWithFailover([]string{"a1", "a2"}, []string{"b1"}, func(s string) (string, error) {
		visited = append(visited, s)
		return "", &httpStatusError{Code: http.StatusUnauthorized, Body: "unauthorized"}
	})
	if err == nil || len(visited) != 1 {
		t.Fatalf("expected fail-fast on 401, visited=%v err=%v", visited, err)
	}

	// Fail fast on expired client certificate.
	visited = nil
	_, err = dialWithFailover([]string{"a1", "a2"}, []string{"b1"}, func(s string) (string, error) {
		visited = append(visited, s)
		return "", errors.New("remote error: tls: expired certificate")
	})
	if err == nil || len(visited) != 1 {
		t.Fatalf("expected fail-fast on expired certificate, visited=%v err=%v", visited, err)
	}
}
