// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMirrorFlags(t *testing.T) {
	required := []string{"-secret=homes/grants", "-dir=/grants", "-address=10.0.0.2"}
	cfg, err := parseMirrorFlags(required, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.namespace != "homes" || cfg.name != "grants" || cfg.listen != ":18091" || cfg.readyAfter != 5*time.Minute {
		t.Errorf("flags = %+v", cfg)
	}
	for _, args := range [][]string{required[1:], required[:2], {"-secret=grants", "-dir=/grants", "-address=10.0.0.2"}} {
		if _, err := parseMirrorFlags(args, io.Discard); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}

func TestMirrorReadinessSaysWhatItWaitsFor(t *testing.T) {
	waiting := errors.New("grant-1 is cold")
	handler := mirrorReadiness(func() error { return waiting })
	ask := func() *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return response
	}
	if response := ask(); response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "grant-1") {
		t.Errorf("answered %d %q while waiting", response.Code, response.Body)
	}
	waiting = nil
	if response := ask(); response.Code != http.StatusOK {
		t.Errorf("answered %d when ready", response.Code)
	}
}
