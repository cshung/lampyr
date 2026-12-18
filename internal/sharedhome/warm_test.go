// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package sharedhome

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestRouterWarm(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		query := request.URL.Query()
		if request.URL.Path != WarmPath || query.Get("home") != "home.svc" || !slices.Equal(query["uid"], []string{"a", "b"}) {
			t.Errorf("asked %s", request.URL)
		}
		w.WriteHeader(status)
		w.Write([]byte(`{"homes":{"10.0.0.1":[],"10.0.0.2":["b"]}}`))
	}))
	defer server.Close()
	router := Router{URL: server.URL + "/"}
	warm, err := router.Warm(context.Background(), "home.svc", "a", "b")
	if err != nil {
		t.Fatal(err)
	}
	if warm.Anywhere("a") || !warm.Anywhere("b") {
		t.Errorf("answer = %+v, want only b warm", warm)
	}
	// Not knowing is never read as nothing being warm.
	status = http.StatusServiceUnavailable
	if _, err := router.Warm(context.Background(), "home.svc", "a", "b"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("a 503 gave %v", err)
	}
	server.Close()
	if _, err := router.Warm(context.Background(), "home.svc", "a", "b"); err == nil {
		t.Error("an unreachable router gave no error")
	}
}
