// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package agentcontrol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testSource(endpoint string) Source {
	return Source{
		Endpoint:   endpoint,
		AgentName:  "defenseclaw",
		TargetType: "log_stream",
		TargetID:   "0b6c1a52-4f1e-4d6b-9c5e-1f2a3b4c5d6e",
		APIKey:     "secret-key",
	}
}

func TestRequestURLAsksForEnabledRenderedControls(t *testing.T) {
	got, err := testSource("https://api.example.com/agent-control/api/").RequestURL()
	if err != nil {
		t.Fatalf("RequestURL: %v", err)
	}
	want := "https://api.example.com/agent-control/api/api/v1/agents/defenseclaw/controls?" +
		"enabled_state=enabled&rendered_state=rendered&target_id=0b6c1a52-4f1e-4d6b-9c5e-1f2a3b4c5d6e&target_type=log_stream"
	if got != want {
		t.Fatalf("URL\n got %s\nwant %s", got, want)
	}
	source := testSource("https://api.example.com")
	source.AgentName = "  DefenseClaw-Desk:01  "
	got, err = source.RequestURL()
	if err != nil || !strings.Contains(got, "/agents/defenseclaw-desk:01/controls") {
		t.Fatalf("URL %q (%v) does not carry the agent name as Agent Control normalizes it", got, err)
	}
}

func TestAgentNameFollowsAgentControlRules(t *testing.T) {
	for _, name := range []string{"nobody", "team/agent-one", "agent name x", "défenseclaw", strings.Repeat("a", 256)} {
		if _, err := NormalizeAgentName(name); err == nil {
			t.Errorf("agent name %q accepted; Agent Control refuses it", name)
		}
	}
	for _, name := range []string{"defenseclaw", "DefenseClaw", "desk:amd-it_01"} {
		if _, err := NormalizeAgentName(name); err != nil {
			t.Errorf("agent name %q refused: %v", name, err)
		}
	}
}

func TestRequestURLRefusesUnsafeSources(t *testing.T) {
	cases := map[string]func(*Source){
		"plain http":       func(s *Source) { s.Endpoint = "http://api.example.com" },
		"user info":        func(s *Source) { s.Endpoint = "https://user:pw@api.example.com" },
		"query":            func(s *Source) { s.Endpoint = "https://api.example.com/?x=1" },
		"relative":         func(s *Source) { s.Endpoint = "/agent-control" },
		"ftp":              func(s *Source) { s.Endpoint = "ftp://api.example.com" },
		"no agent":         func(s *Source) { s.AgentName = " " },
		"control in agent": func(s *Source) { s.AgentName = "a\nb" },
		"target type":      func(s *Source) { s.TargetType = "logstream" },
		"target id":        func(s *Source) { s.TargetID = "../x" },
		"empty target id":  func(s *Source) { s.TargetID = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			source := testSource("https://api.example.com")
			mutate(&source)
			if _, err := source.RequestURL(); err == nil {
				t.Fatal("RequestURL accepted the source")
			}
		})
	}
	for _, endpoint := range []string{"http://127.0.0.1:8000", "http://localhost:8000", "http://[::1]:8000"} {
		if _, err := testSource(endpoint).RequestURL(); err != nil {
			t.Errorf("loopback %s refused: %v", endpoint, err)
		}
	}
}

func TestFetchSendsTheKeyInTheHeader(t *testing.T) {
	var seen atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get("Splunk-AO-API-Key") + "|" + r.URL.Path)
		_, _ = w.Write([]byte(`{"controls": []}`))
	}))
	defer server.Close()
	source := testSource(server.URL)
	source.APIKeyHeader = "Splunk-AO-API-Key"
	got, err := Fetch(context.Background(), NewHTTPClient(5*time.Second), source)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(got) != `{"controls": []}` {
		t.Fatalf("body %q", got)
	}
	if seen.Load() != "secret-key|/api/v1/agents/defenseclaw/controls" {
		t.Fatalf("request %q", seen.Load())
	}
}

func TestFetchMapsFailures(t *testing.T) {
	for status, code := range map[int]string{
		http.StatusUnauthorized:        "unauthorized",
		http.StatusForbidden:           "forbidden",
		http.StatusNotFound:            "agent_not_found",
		http.StatusUnprocessableEntity: "request_invalid",
		http.StatusInternalServerError: "http_status",
		http.StatusFound:               "redirect_refused",
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if status == http.StatusFound {
					http.Redirect(w, r, "https://elsewhere.example.com/", status)
					return
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte("secret-key should never be echoed"))
			}))
			defer server.Close()
			_, err := Fetch(context.Background(), NewHTTPClient(5*time.Second), testSource(server.URL))
			if got := errorCode(t, err); got != code {
				t.Fatalf("code %q, want %q", got, code)
			}
			if strings.Contains(err.Error(), "secret-key") {
				t.Fatalf("error %q holds the key or the body", err)
			}
		})
	}
}

func TestFetchDoesNotFollowRedirectsWithTheKey(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"controls": []}`))
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	if _, err := Fetch(context.Background(), NewHTTPClient(5*time.Second), testSource(server.URL)); err == nil {
		t.Fatal("Fetch followed a redirect")
	}
	if hits.Load() != 0 {
		t.Fatal("the redirect target received the request")
	}
}

func TestFetchBoundsTheResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat(" ", MaxResponseBytes+1)))
	}))
	defer server.Close()
	_, err := Fetch(context.Background(), NewHTTPClient(5*time.Second), testSource(server.URL))
	if got := errorCode(t, err); got != "response_too_large" {
		t.Fatalf("code %q, want response_too_large", got)
	}
}

func TestFetchTimesOut(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer server.Close()
	defer close(release)
	_, err := Fetch(context.Background(), NewHTTPClient(100*time.Millisecond), testSource(server.URL))
	if got := errorCode(t, err); got != "timeout" {
		t.Fatalf("code %q, want timeout", got)
	}
}

func TestFetchRefusesBadCredentials(t *testing.T) {
	source := testSource("https://api.example.com")
	source.APIKey = ""
	if _, err := Fetch(context.Background(), nil, source); errorCode(t, err) != "credential_missing" {
		t.Fatalf("got %v, want credential_missing", err)
	}
	source.APIKey = "key\r\nX-Injected: 1"
	if _, err := Fetch(context.Background(), nil, source); errorCode(t, err) != "credential_invalid" {
		t.Fatalf("got %v, want credential_invalid", err)
	}
	source.APIKey = "key"
	source.APIKeyHeader = "Bad Header"
	if _, err := Fetch(context.Background(), nil, source); errorCode(t, err) != "credential_invalid" {
		t.Fatalf("got %v, want credential_invalid", err)
	}
}
