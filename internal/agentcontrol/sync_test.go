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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	policyassets "github.com/defenseclaw/defenseclaw/policies"
)

// defaultPackDir writes the embedded default rule pack to a temporary
// folder: the base pack a synced file joins.
func defaultPackDir(t *testing.T) string {
	t.Helper()
	files, err := policyassets.Files()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	written := 0
	for _, file := range files {
		rel, ok := strings.CutPrefix(file.Path, "guardrail/default/")
		if !ok || rel == "" {
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, file.Data, 0o600); err != nil {
			t.Fatal(err)
		}
		written++
	}
	if written == 0 {
		t.Fatal("no embedded default pack")
	}
	return root
}

// controlServer serves whatever body or status the test sets.
type controlServer struct {
	mu     sync.Mutex
	body   []byte
	status int
	*httptest.Server
}

func newControlServer(t *testing.T, body []byte) *controlServer {
	t.Helper()
	server := &controlServer{body: body, status: http.StatusOK}
	server.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.mu.Lock()
		defer server.mu.Unlock()
		if r.Header.Get(DefaultAPIKeyHeader) != "secret-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(server.status)
		_, _ = w.Write(server.body)
	}))
	t.Cleanup(server.Close)
	return server
}

func (s *controlServer) set(status int, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.body = status, body
}

func syncOptions(t *testing.T, server *controlServer, base string) Options {
	t.Helper()
	dir := t.TempDir()
	return Options{
		Source:      testSource(server.URL),
		BasePackDir: base,
		OutPath:     filepath.Join(dir, RuleFileName),
		StatePath:   filepath.Join(dir, "state.json"),
		Client:      NewHTTPClient(5 * time.Second),
		Now:         func() time.Time { return time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC) },
	}
}

// loadsWith checks that the base pack with the synced file loads as the
// gateway loads it, and that the synced rules are in it.
func loadsWith(t *testing.T, base, synced string, wantIDs ...string) {
	t.Helper()
	pack := filepath.Join(t.TempDir(), "pack")
	if err := copyPack(base, pack); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(synced)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pack, "rules", RuleFileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	rp, err := guardrail.LoadRulePack(pack)
	if err != nil {
		t.Fatalf("the pack with the synced file does not load: %v", err)
	}
	found := map[string]bool{}
	for _, file := range rp.RuleFiles {
		if file != nil && file.Category == Category {
			for _, rule := range file.Rules {
				found[rule.ID] = true
			}
		}
	}
	for _, id := range wantIDs {
		if !found[id] {
			t.Errorf("rule %s is not in the loaded pack", id)
		}
	}
}

func TestSyncWritesALoadableRuleFileThenStaysUnchanged(t *testing.T) {
	base := defaultPackDir(t)
	server := newControlServer(t, body(t, testControl(4, testRule("AC-WIRE"), testRule("AC-EXTERNAL-SEND")), otherControl(5)))
	options := syncOptions(t, server, base)

	result := Sync(context.Background(), options)
	if result.Result != ResultChanged || result.Rules != 2 || result.MatchingControls != 1 || result.IgnoredControls != 1 {
		t.Fatalf("first sync %+v", result)
	}
	loadsWith(t, base, options.OutPath, "AC-WIRE", "AC-EXTERNAL-SEND")
	info, err := os.Stat(options.OutPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", info.Mode().Perm())
	}

	again := Sync(context.Background(), options)
	if again.Result != ResultUnchanged || again.Digest != result.Digest {
		t.Fatalf("second sync %+v, want unchanged with digest %s", again, result.Digest)
	}
	state, err := ReadState(options.StatePath)
	if err != nil || state == nil {
		t.Fatalf("state %v %v", state, err)
	}
	if state.LastResult != ResultUnchanged || state.Digest != result.Digest || state.PreviousSuccesses != 2 ||
		state.LastSuccess != "2026-12-11T10:00:00Z" {
		t.Fatalf("state %+v", state)
	}
}

func TestSyncKeepsTheLastGoodFileOnEveryFailure(t *testing.T) {
	base := defaultPackDir(t)
	server := newControlServer(t, body(t, testControl(4, testRule("AC-WIRE"))))
	options := syncOptions(t, server, base)
	if result := Sync(context.Background(), options); result.Result != ResultChanged {
		t.Fatalf("first sync %+v", result)
	}
	good, err := os.ReadFile(options.OutPath)
	if err != nil {
		t.Fatal(err)
	}

	badPattern := testRule("AC-BROKEN")
	badPattern["pattern"] = "(unclosed"
	disabled := testControl(6, testRule("AC-OTHER"))
	definition(disabled)["enabled"] = false
	cases := []struct {
		name   string
		status int
		body   []byte
		result string
		code   string
	}{
		{"server error", http.StatusInternalServerError, nil, ResultFailed, "http_status"},
		{"not found", http.StatusNotFound, nil, ResultFailed, "agent_not_found"},
		{"garbage", http.StatusOK, []byte("<html>"), ResultRejected, "response_invalid"},
		{"envelope", http.StatusOK, body(t, disabled), ResultRejected, "control_envelope"},
		{"pattern does not compile", http.StatusOK, body(t, testControl(7, badPattern)), ResultRejected, "pack_invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server.set(tc.status, tc.body)
			result := Sync(context.Background(), options)
			if result.Result != tc.result || result.Error == nil || result.Error.Code != tc.code {
				t.Fatalf("result %+v, want %s [%s]", result, tc.result, tc.code)
			}
			now, err := os.ReadFile(options.OutPath)
			if err != nil || string(now) != string(good) {
				t.Fatal("a failed sync changed the synced rule file")
			}
			state, _ := ReadState(options.StatePath)
			if state == nil || state.LastResult != tc.result || state.LastSuccess == "" || state.Rules != 1 {
				t.Fatalf("state %+v keeps no record of the last success", state)
			}
		})
	}

	server.set(http.StatusOK, body(t, testControl(4, testRule("AC-WIRE"))))
	options.Source.APIKey = "wrong"
	if result := Sync(context.Background(), options); result.Error == nil || result.Error.Code != "unauthorized" {
		t.Fatalf("result %+v, want unauthorized", result)
	}
}

func TestSyncRejectsARuleThatCollidesWithTheBasePack(t *testing.T) {
	base := defaultPackDir(t)
	collision := "version: 1\ncategory: site-rules\nrules:\n  - id: AC-WIRE\n    pattern: 'x'\n    title: Site rule\n" +
		"    severity: LOW\n    confidence: 0.5\n    tags: [site]\n"
	if err := os.WriteFile(filepath.Join(base, "rules", "site.yaml"), []byte(collision), 0o600); err != nil {
		t.Fatal(err)
	}
	server := newControlServer(t, body(t, testControl(4, testRule("AC-WIRE"))))
	options := syncOptions(t, server, base)
	result := Sync(context.Background(), options)
	if result.Result != ResultRejected || result.Error.Code != "pack_invalid" ||
		!strings.Contains(result.Error.Reason, "duplicate_rule_id") {
		t.Fatalf("result %+v, want a duplicate_rule_id rejection", result)
	}
	if _, err := os.Stat(options.OutPath); !os.IsNotExist(err) {
		t.Fatal("a rejected sync wrote the rule file")
	}
}

func TestSyncReplacesAnEarlierSyncedFileInTheBasePack(t *testing.T) {
	// A base pack built with the last synced file (as GAS builds its pack)
	// is checked with the new file in its place, not with both.
	base := defaultPackDir(t)
	server := newControlServer(t, body(t, testControl(4, testRule("AC-WIRE"))))
	options := syncOptions(t, server, base)
	if result := Sync(context.Background(), options); result.Result != ResultChanged {
		t.Fatalf("first sync %+v", result)
	}
	data, _ := os.ReadFile(options.OutPath)
	if err := os.WriteFile(filepath.Join(base, "rules", RuleFileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	changed := testRule("AC-WIRE")
	changed["severity"] = "CRITICAL"
	server.set(http.StatusOK, body(t, testControl(4, changed)))
	if result := Sync(context.Background(), options); result.Result != ResultChanged {
		t.Fatalf("second sync %+v, want changed", result)
	}
}

func TestSyncRemovesTheFileWhenNoDefenseClawRulesAreBound(t *testing.T) {
	base := defaultPackDir(t)
	server := newControlServer(t, body(t, testControl(4, testRule("AC-WIRE"))))
	options := syncOptions(t, server, base)
	if result := Sync(context.Background(), options); result.Result != ResultChanged {
		t.Fatalf("first sync %+v", result)
	}
	server.set(http.StatusOK, body(t, otherControl(5)))
	if result := Sync(context.Background(), options); result.Result != ResultRemoved {
		t.Fatalf("result %+v, want removed", result)
	}
	if _, err := os.Stat(options.OutPath); !os.IsNotExist(err) {
		t.Fatal("the synced file is still there")
	}
	if result := Sync(context.Background(), options); result.Result != ResultUnchanged {
		t.Fatalf("result %+v, want unchanged", result)
	}
}

// Agent Control matches a binding's target type exactly. A sync configured
// with the other spelling gets a valid empty snapshot; it must not remove
// the rules in force.
func TestSyncRefusesAnEmptySnapshotWhenTheOtherTargetTypeHasControls(t *testing.T) {
	base := defaultPackDir(t)
	var failOther bool
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Query().Get("target_type") {
		case "log_stream":
			if failOther {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write(body(t, testControl(4, testRule("AC-WIRE")), otherControl(5)))
		default:
			_, _ = w.Write(body(t, otherControl(5)))
		}
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	options := Options{
		Source:      testSource(server.URL),
		BasePackDir: base,
		OutPath:     filepath.Join(dir, RuleFileName),
		Client:      NewHTTPClient(5 * time.Second),
	}
	if result := Sync(context.Background(), options); result.Result != ResultChanged {
		t.Fatalf("log_stream sync %+v", result)
	}
	good, _ := os.ReadFile(options.OutPath)

	options.Source.TargetType = "agent_stream"
	result := Sync(context.Background(), options)
	if result.Result != ResultRejected || result.Error == nil || result.Error.Code != "target_type_mismatch" {
		t.Fatalf("agent_stream sync %+v, want target_type_mismatch", result)
	}
	if now, err := os.ReadFile(options.OutPath); err != nil || string(now) != string(good) {
		t.Fatal("the mismatched sync changed the synced rule file")
	}

	mu.Lock()
	failOther = true
	mu.Unlock()
	result = Sync(context.Background(), options)
	if result.Result != ResultFailed || result.Error == nil || result.Error.Code != "target_check_failed" {
		t.Fatalf("sync %+v, want target_check_failed when the other spelling cannot be checked", result)
	}
	if _, err := os.Stat(options.OutPath); err != nil {
		t.Fatal("an unchecked empty snapshot removed the synced rule file")
	}
}

func TestSyncDryRunWritesNothing(t *testing.T) {
	base := defaultPackDir(t)
	server := newControlServer(t, body(t, testControl(4, testRule("AC-WIRE"))))
	options := syncOptions(t, server, base)
	options.DryRun = true
	result := Sync(context.Background(), options)
	if result.Result != ResultChanged || !result.DryRun || result.Digest == "" {
		t.Fatalf("result %+v", result)
	}
	for _, path := range []string{options.OutPath, options.StatePath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("dry run wrote %s", path)
		}
	}
}

func TestSyncRefusesABasePackWithALink(t *testing.T) {
	base := defaultPackDir(t)
	if err := os.Symlink("/etc/passwd", filepath.Join(base, "rules", "linked.yaml")); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	server := newControlServer(t, body(t, testControl(4, testRule("AC-WIRE"))))
	result := Sync(context.Background(), syncOptions(t, server, base))
	if result.Result != ResultRejected || result.Error.Code != "base_pack_invalid" {
		t.Fatalf("result %+v, want base_pack_invalid", result)
	}
}

func TestSyncRequiresAnOutputAndABasePack(t *testing.T) {
	server := newControlServer(t, body(t))
	options := syncOptions(t, server, "")
	if result := Sync(context.Background(), options); result.Error == nil || result.Error.Code != "base_pack_invalid" {
		t.Fatalf("result %+v", result)
	}
	options.BasePackDir = defaultPackDir(t)
	options.OutPath = ""
	if result := Sync(context.Background(), options); result.Error == nil || result.Error.Code != "out_invalid" {
		t.Fatalf("result %+v", result)
	}
}
