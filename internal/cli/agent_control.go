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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/agentcontrol"
)

var agentControlCmd = &cobra.Command{
	Use:   "agent-control",
	Short: "Pull DefenseClaw rule-pack controls from Agent Control",
	Long: `Read the DefenseClaw rule-pack controls that Agent Control attaches to an agent
and write them as one rule file of a DefenseClaw rule pack. Agent Control
authors and distributes the rules; DefenseClaw's own levels decide block or
alert. A pattern-only rule can block a prompt or content; on a tool call its
match is detection-only.

This command does not start a service and does not change config.yaml. The
caller schedules it and adds the file to the pack it selects.`,
	PersistentPreRunE: func(_ *cobra.Command, _ []string) error { return nil },
	PersistentPostRun: func(_ *cobra.Command, _ []string) {},
}

var agentControlSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Fetch, validate and write the synced rule file once",
	Long: `Fetch the agent's enabled, rendered controls for one target, validate every
DefenseClaw control, check the synced rules inside a copy of the base pack as
the gateway would load them, and replace --out atomically when they changed.
A valid snapshot with no DefenseClaw rules removes --out.

Any failure (Agent Control unreachable, a rejected control, a rule that does
not load) leaves --out exactly as it was, so the rules already in force stay
in force. The API key is read from the variable --api-key-env names and is
never printed.

Results: unchanged, changed or removed (exit status 0); rejected or failed
(exit status 1).

Example:
  SPLUNK_AO_API_KEY=... defenseclaw-gateway agent-control sync \
    --endpoint https://api.example.com/agent-control \
    --agent-name defenseclaw --target-type log_stream --target-id <log stream id> \
    --base-pack ~/.defenseclaw/policies/guardrail/amd \
    --out ~/.defenseclaw/agent-control/agent-control.yaml`,
	Args: cobra.NoArgs,
	RunE: runAgentControlSync,
}

var agentControlStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the last sync attempt and the last success",
	Args:  cobra.NoArgs,
	RunE:  runAgentControlStatus,
}

var (
	agentControlEndpoint     string
	agentControlAgentName    string
	agentControlTargetType   string
	agentControlTargetID     string
	agentControlAPIKeyEnv    string
	agentControlAPIKeyHeader string
	agentControlBasePack     string
	agentControlOut          string
	agentControlState        string
	agentControlTimeout      time.Duration
	agentControlDryRun       bool
	agentControlJSON         bool
	agentControlStatusPath   string
	agentControlStatusJSON   bool

	// agentControlSyncFn is replaced by tests.
	agentControlSyncFn = agentcontrol.Sync
)

func init() {
	flags := agentControlSyncCmd.Flags()
	flags.StringVar(&agentControlEndpoint, "endpoint", "", "Agent Control base URL, as the SDK's server_url (https, or http on loopback)")
	flags.StringVar(&agentControlAgentName, "agent-name", "", "agent name an administrator registered in Agent Control")
	flags.StringVar(&agentControlTargetType, "target-type", "log_stream", "binding target type, spelled as the binding was created: log_stream or agent_stream")
	flags.StringVar(&agentControlTargetID, "target-id", "", "binding target ID (the log stream ID)")
	flags.StringVar(&agentControlAPIKeyEnv, "api-key-env", agentcontrol.DefaultAPIKeyEnv, "environment variable that holds the API key")
	flags.StringVar(&agentControlAPIKeyHeader, "api-key-header", agentcontrol.DefaultAPIKeyHeader, "HTTP header the API key is sent in")
	flags.StringVar(&agentControlBasePack, "base-pack", "", "rule pack the synced file joins (empty checks against the embedded default pack)")
	flags.StringVar(&agentControlOut, "out", "", "synced rule file to write (required)")
	flags.StringVar(&agentControlState, "state", "", "state file (default: --out with .state.json appended)")
	flags.DurationVar(&agentControlTimeout, "timeout", agentcontrol.DefaultTimeout, "time limit for the fetch")
	flags.BoolVar(&agentControlDryRun, "dry-run", false, "check everything and write nothing")
	flags.BoolVar(&agentControlJSON, "json", false, "emit a versioned machine-readable result")
	agentControlStatusCmd.Flags().StringVar(&agentControlStatusPath, "state", "", "state file to read (required)")
	agentControlStatusCmd.Flags().BoolVar(&agentControlStatusJSON, "json", false, "print the state file as JSON")
	agentControlCmd.AddCommand(agentControlSyncCmd, agentControlStatusCmd)
	rootCmd.AddCommand(agentControlCmd)
}

func runAgentControlSync(cmd *cobra.Command, _ []string) error {
	if agentControlOut == "" {
		return errors.New("--out is required")
	}
	if !agentcontrol.ValidEnvName(agentControlAPIKeyEnv) {
		return errors.New("--api-key-env must name an environment variable")
	}
	if agentControlTimeout <= 0 || agentControlTimeout > 5*time.Minute {
		return errors.New("--timeout must be more than 0 and at most 5m")
	}
	basePack := agentControlBasePack
	if basePack == "" {
		shipped, cleanup, err := shippedDefaultRulePackDir()
		if err != nil {
			return fmt.Errorf("the embedded default rule pack could not be read: %w", err)
		}
		defer cleanup()
		basePack = shipped
	}
	statePath := agentControlState
	if statePath == "" {
		statePath = agentControlOut + ".state.json"
	}
	result := agentControlSyncFn(cmd.Context(), agentcontrol.Options{
		Source: agentcontrol.Source{
			Endpoint:     agentControlEndpoint,
			AgentName:    agentControlAgentName,
			TargetType:   agentControlTargetType,
			TargetID:     agentControlTargetID,
			APIKey:       os.Getenv(agentControlAPIKeyEnv),
			APIKeyHeader: agentControlAPIKeyHeader,
		},
		BasePackDir: basePack,
		OutPath:     agentControlOut,
		StatePath:   statePath,
		DryRun:      agentControlDryRun,
		Client:      agentcontrol.NewHTTPClient(agentControlTimeout),
	})
	if err := writeAgentControlResult(cmd.OutOrStdout(), result, agentControlJSON); err != nil {
		return err
	}
	if !result.OK() {
		code := "internal"
		if result.Error != nil {
			code = result.Error.Code
		}
		return fmt.Errorf("agent-control sync %s [%s]; the rules already in force are unchanged", result.Result, code)
	}
	return nil
}

func writeAgentControlResult(w io.Writer, result agentcontrol.Result, asJSON bool) error {
	if asJSON {
		encoder := json.NewEncoder(w)
		encoder.SetEscapeHTML(false)
		return encoder.Encode(result)
	}
	prefix := "agent-control sync"
	if result.DryRun {
		prefix += " (dry run)"
	}
	if result.Error != nil {
		_, err := fmt.Fprintf(w, "%s: %s [%s]: %s\n", prefix, result.Result, result.Error.Code, result.Error.Reason)
		return err
	}
	digest := result.Digest
	if len(digest) > 12 {
		digest = digest[:12]
	}
	if digest == "" {
		digest = "none"
	}
	_, err := fmt.Fprintf(w, "%s: %s: %d rules from %d DefenseClaw controls (%d other controls ignored), digest %s\n",
		prefix, result.Result, result.Rules, result.MatchingControls, result.IgnoredControls, digest)
	return err
}

func runAgentControlStatus(cmd *cobra.Command, _ []string) error {
	if agentControlStatusPath == "" {
		return errors.New("--state is required")
	}
	state, err := agentcontrol.ReadState(agentControlStatusPath)
	if err != nil {
		return fmt.Errorf("the state file cannot be read: %w", err)
	}
	if state == nil {
		return errors.New("no sync has run yet: the state file does not exist")
	}
	if agentControlStatusJSON {
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetEscapeHTML(false)
		return encoder.Encode(state)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "last attempt: %s (%s)\n", state.LastAttempt, state.LastResult)
	if state.LastError != nil {
		fmt.Fprintf(out, "last error:   [%s] %s\n", state.LastError.Code, state.LastError.Reason)
	}
	if state.LastSuccess == "" {
		fmt.Fprintln(out, "last success: never")
		return nil
	}
	digest := state.Digest
	if digest == "" {
		digest = "none (no DefenseClaw rules bound)"
	}
	fmt.Fprintf(out, "last success: %s, %d rules, digest %s\n", state.LastSuccess, state.Rules, digest)
	return nil
}
