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

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/agentcontrol"
)

func resetAgentControlFlags(t *testing.T) {
	t.Helper()
	saved := agentControlSyncFn
	t.Cleanup(func() {
		agentControlSyncFn = saved
		agentControlEndpoint, agentControlAgentName, agentControlTargetID = "", "", ""
		agentControlTargetType = "log_stream"
		agentControlAPIKeyEnv = agentcontrol.DefaultAPIKeyEnv
		agentControlAPIKeyHeader = agentcontrol.DefaultAPIKeyHeader
		agentControlBasePack, agentControlOut, agentControlState = "", "", ""
		agentControlTimeout = agentcontrol.DefaultTimeout
		agentControlDryRun, agentControlJSON = false, false
		agentControlStatusPath, agentControlStatusJSON = "", false
	})
}

func agentControlTestCommand() (*cobra.Command, *bytes.Buffer) {
	cmd := &cobra.Command{}
	out := &bytes.Buffer{}
	cmd.SetOut(out)
	cmd.SetErr(out)
	cmd.SetContext(context.Background())
	return cmd, out
}

func TestAgentControlCommandsAreRegistered(t *testing.T) {
	for _, path := range [][]string{{"agent-control", "sync"}, {"agent-control", "status"}} {
		found, _, err := rootCmd.Find(path)
		if err != nil || found.Name() != path[1] {
			t.Errorf("%v is not a gateway command: %v", path, err)
		}
	}
}

func TestAgentControlSyncPassesTheSourceAndKeyEnv(t *testing.T) {
	resetAgentControlFlags(t)
	t.Setenv("TEST_AO_KEY", "secret-key")
	var got agentcontrol.Options
	agentControlSyncFn = func(_ context.Context, options agentcontrol.Options) agentcontrol.Result {
		got = options
		return agentcontrol.Result{WireVersion: 1, Kind: "agent_control_sync", Result: agentcontrol.ResultChanged,
			Rules: 2, MatchingControls: 1, Digest: strings.Repeat("a", 64)}
	}
	agentControlEndpoint = "https://api.example.com/agent-control/api"
	agentControlAgentName = "defenseclaw"
	agentControlTargetID = "stream-1"
	agentControlAPIKeyEnv = "TEST_AO_KEY"
	agentControlBasePack = t.TempDir()
	agentControlOut = filepath.Join(t.TempDir(), "agent-control.yaml")

	cmd, out := agentControlTestCommand()
	if err := runAgentControlSync(cmd, nil); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if got.Source.APIKey != "secret-key" || got.Source.TargetType != "log_stream" || got.BasePackDir != agentControlBasePack ||
		got.StatePath != agentControlOut+".state.json" {
		t.Fatalf("options %+v", got)
	}
	if !strings.Contains(out.String(), "changed: 2 rules from 1 DefenseClaw controls") || strings.Contains(out.String(), "secret-key") {
		t.Fatalf("output %q", out.String())
	}
}

func TestAgentControlSyncFailsOnARejectedSnapshot(t *testing.T) {
	resetAgentControlFlags(t)
	agentControlSyncFn = func(context.Context, agentcontrol.Options) agentcontrol.Result {
		return agentcontrol.Result{WireVersion: 1, Kind: "agent_control_sync", Result: agentcontrol.ResultRejected,
			Error: &agentcontrol.ErrorInfo{Code: "control_envelope", Reason: "control 4 must be enabled"}}
	}
	agentControlOut = filepath.Join(t.TempDir(), "agent-control.yaml")
	agentControlBasePack = t.TempDir()
	agentControlJSON = true

	cmd, out := agentControlTestCommand()
	err := runAgentControlSync(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "control_envelope") || !strings.Contains(err.Error(), "unchanged") {
		t.Fatalf("error %v, want a rejection that says the rules in force are unchanged", err)
	}
	var result agentcontrol.Result
	if jsonErr := json.Unmarshal(out.Bytes(), &result); jsonErr != nil || result.Result != agentcontrol.ResultRejected {
		t.Fatalf("JSON %q: %v", out.String(), jsonErr)
	}
}

func TestAgentControlSyncRefusesBadFlags(t *testing.T) {
	resetAgentControlFlags(t)
	agentControlSyncFn = func(context.Context, agentcontrol.Options) agentcontrol.Result {
		t.Fatal("sync ran with bad flags")
		return agentcontrol.Result{}
	}
	cmd, _ := agentControlTestCommand()
	if err := runAgentControlSync(cmd, nil); err == nil || !strings.Contains(err.Error(), "--out") {
		t.Fatalf("error %v, want --out is required", err)
	}
	agentControlOut = filepath.Join(t.TempDir(), "x.yaml")
	agentControlAPIKeyEnv = "NOT A NAME"
	if err := runAgentControlSync(cmd, nil); err == nil || !strings.Contains(err.Error(), "--api-key-env") {
		t.Fatalf("error %v, want an --api-key-env refusal", err)
	}
}

func TestAgentControlStatusPrintsTheLastSuccess(t *testing.T) {
	resetAgentControlFlags(t)
	path := filepath.Join(t.TempDir(), "state.json")
	state := agentcontrol.State{WireVersion: 1, LastAttempt: "2026-12-11T10:05:00Z", LastResult: agentcontrol.ResultFailed,
		LastError:   &agentcontrol.ErrorInfo{Code: "timeout", Reason: "Agent Control did not answer in time"},
		LastSuccess: "2026-12-11T10:00:00Z", Digest: strings.Repeat("b", 64), Rules: 3}
	data, _ := json.Marshal(state)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	agentControlStatusPath = path
	cmd, out := agentControlTestCommand()
	if err := runAgentControlStatus(cmd, nil); err != nil {
		t.Fatalf("status: %v", err)
	}
	for _, want := range []string{"failed", "[timeout]", "last success: 2026-12-11T10:00:00Z, 3 rules"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status output lacks %q:\n%s", want, out.String())
		}
	}
	agentControlStatusPath = filepath.Join(t.TempDir(), "missing.json")
	if err := runAgentControlStatus(cmd, nil); err == nil {
		t.Fatal("status succeeded without a state file")
	}
}
