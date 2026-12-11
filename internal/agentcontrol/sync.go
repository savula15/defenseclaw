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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// Results of one sync. Changed, Removed and Unchanged leave a valid rule
// file (or none, for an empty snapshot); every other result leaves the
// previous file exactly as it was.
const (
	ResultUnchanged = "unchanged"
	ResultChanged   = "changed"
	ResultRemoved   = "removed"
	ResultRejected  = "rejected"
	ResultFailed    = "failed"
)

// StateWireVersion versions the state file and the --json result.
const StateWireVersion = 1

const (
	maxBasePackBytes = 64 << 20
	maxBasePackFiles = 4096
	maxStateBytes    = 64 << 10
)

// Options configure one sync.
type Options struct {
	Source Source
	// BasePackDir is the rule pack the synced file joins. The synced file is
	// checked in a copy of it, as the gateway would load it.
	BasePackDir string
	// OutPath is the synced rule file. A failed sync never touches it.
	OutPath string
	// StatePath records the last attempt and the last success. Empty skips
	// the state file.
	StatePath string
	// DryRun checks everything and writes nothing.
	DryRun bool
	Client *http.Client
	Now    func() time.Time
}

// ErrorInfo is a value-free failure description.
type ErrorInfo struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// Result is the outcome of one sync, as printed by --json.
type Result struct {
	WireVersion      int        `json:"wire_version"`
	Kind             string     `json:"kind"`
	Result           string     `json:"result"`
	DryRun           bool       `json:"dry_run,omitempty"`
	Digest           string     `json:"digest,omitempty"`
	Rules            int        `json:"rules"`
	MatchingControls int        `json:"matching_controls"`
	IgnoredControls  int        `json:"ignored_controls"`
	Error            *ErrorInfo `json:"error,omitempty"`
}

// OK reports whether the sync left a valid, current rule file.
func (r Result) OK() bool {
	return r.Result == ResultUnchanged || r.Result == ResultChanged || r.Result == ResultRemoved
}

// State is the state file: the last attempt and the last success.
type State struct {
	WireVersion       int        `json:"wire_version"`
	LastAttempt       string     `json:"last_attempt"`
	LastResult        string     `json:"last_result"`
	LastError         *ErrorInfo `json:"last_error,omitempty"`
	LastSuccess       string     `json:"last_success,omitempty"`
	Digest            string     `json:"digest,omitempty"`
	Rules             int        `json:"rules"`
	Endpoint          string     `json:"endpoint,omitempty"`
	AgentName         string     `json:"agent_name,omitempty"`
	TargetType        string     `json:"target_type,omitempty"`
	TargetID          string     `json:"target_id,omitempty"`
	OutPath           string     `json:"out_path,omitempty"`
	PreviousSuccesses int        `json:"successes"`
}

// Sync fetches the effective controls, validates them, checks the synced
// rule file inside a copy of the base pack, and replaces OutPath atomically
// when it changed. An empty valid snapshot removes OutPath. Any failure
// leaves OutPath untouched.
func Sync(ctx context.Context, options Options) Result {
	result := Result{WireVersion: StateWireVersion, Kind: "agent_control_sync", DryRun: options.DryRun}
	finish := func(r Result) Result {
		if !options.DryRun && options.StatePath != "" {
			if err := recordState(options, r); err != nil && r.OK() {
				r.Result = ResultFailed
				r.Error = &ErrorInfo{Code: "state_write_failed", Reason: "the rule file is current but the state file could not be written"}
			}
		}
		return r
	}
	failWith := func(kind string, err error) Result {
		result.Result = kind
		var syncErr *Error
		if errors.As(err, &syncErr) {
			result.Error = &ErrorInfo{Code: syncErr.Code, Reason: syncErr.Reason}
		} else {
			result.Error = &ErrorInfo{Code: "internal", Reason: "the sync failed unexpectedly"}
		}
		return finish(result)
	}

	if options.OutPath == "" {
		return failWith(ResultFailed, fail("out_invalid", "no output file was given"))
	}
	if options.BasePackDir == "" {
		return failWith(ResultFailed, fail("base_pack_invalid", "no base rule pack was given"))
	}
	body, err := Fetch(ctx, options.Client, options.Source)
	if err != nil {
		return failWith(ResultFailed, err)
	}
	snapshot, err := ParseSnapshot(body)
	if err != nil {
		return failWith(ResultRejected, err)
	}
	result.MatchingControls = snapshot.MatchingControls
	result.IgnoredControls = snapshot.IgnoredControls
	result.Rules = len(snapshot.Rules)

	// A binding's target type must match exactly, so a configured type
	// spelled differently from the binding returns a valid empty snapshot
	// and would remove every synced rule. Before trusting an empty
	// snapshot, check that the other spelling binds no DefenseClaw control.
	if snapshot.MatchingControls == 0 {
		other := options.Source
		other.TargetType = AlternateTargetType(other.TargetType)
		otherBody, err := Fetch(ctx, options.Client, other)
		if err != nil {
			return failWith(ResultFailed, fail("target_check_failed",
				"no DefenseClaw controls are bound with target type %s, and target type %s could not be checked",
				options.Source.TargetType, other.TargetType))
		}
		otherSnapshot, err := ParseSnapshot(otherBody)
		if err != nil || otherSnapshot.MatchingControls > 0 {
			return failWith(ResultRejected, fail("target_type_mismatch",
				"no DefenseClaw controls are bound with target type %s, but some are bound with %s; set --target-type %s",
				options.Source.TargetType, other.TargetType, other.TargetType))
		}
	}

	existing, readErr := os.ReadFile(options.OutPath)
	exists := readErr == nil
	if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
		return failWith(ResultFailed, fail("out_unreadable", "the current synced rule file cannot be read"))
	}

	if len(snapshot.Rules) == 0 {
		if err := checkInBasePack(options.BasePackDir, nil); err != nil {
			return failWith(ResultRejected, err)
		}
		if !exists {
			result.Result = ResultUnchanged
			return finish(result)
		}
		result.Result = ResultRemoved
		if !options.DryRun {
			if err := os.Remove(options.OutPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return failWith(ResultFailed, fail("write_failed", "the synced rule file could not be removed"))
			}
		}
		return finish(result)
	}

	rendered, err := RenderRuleFile(snapshot)
	if err != nil {
		return failWith(ResultRejected, err)
	}
	result.Digest = Digest(rendered)
	if err := checkInBasePack(options.BasePackDir, rendered); err != nil {
		return failWith(ResultRejected, err)
	}
	if exists && bytes.Equal(existing, rendered) {
		result.Result = ResultUnchanged
		return finish(result)
	}
	result.Result = ResultChanged
	if !options.DryRun {
		if err := writeAtomic(options.OutPath, rendered, 0o600); err != nil {
			return failWith(ResultFailed, fail("write_failed", "the synced rule file could not be written"))
		}
	}
	return finish(result)
}

// checkInBasePack copies the base pack to a private folder, puts the synced
// rule file (or none) in its rules/ folder in place of any earlier one, and
// loads it as the gateway does. A duplicate rule ID or category, a bad
// pattern, or a pack limit rejects the snapshot.
func checkInBasePack(baseDir string, ruleFile []byte) error {
	info, err := os.Lstat(baseDir)
	if err != nil || !info.IsDir() {
		return fail("base_pack_invalid", "the base rule pack is not a readable folder")
	}
	work, err := os.MkdirTemp("", "defenseclaw-agent-control-")
	if err != nil {
		return fail("internal", "a private working folder could not be made")
	}
	defer os.RemoveAll(work)
	pack := filepath.Join(work, "pack")
	if err := copyPack(baseDir, pack); err != nil {
		return err
	}
	target := filepath.Join(pack, "rules", RuleFileName)
	if err := os.Remove(target); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail("internal", "the working copy could not be prepared")
	}
	if ruleFile != nil {
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return fail("internal", "the working copy could not be prepared")
		}
		if err := os.WriteFile(target, ruleFile, 0o600); err != nil {
			return fail("internal", "the working copy could not be prepared")
		}
	}
	if _, err := guardrail.LoadRulePack(pack); err != nil {
		var packErr *guardrail.RulePackError
		if errors.As(err, &packErr) {
			return fail("pack_invalid", "the rule pack with the synced rules does not load [%s] at %s: %s",
				packErr.Code, boundedValue(packErr.Path), boundedValue(packErr.Reason))
		}
		return fail("pack_invalid", "the rule pack with the synced rules does not load")
	}
	return nil
}

// copyPack copies regular files and folders only. A link or special file in
// the base pack refuses the copy rather than following it.
func copyPack(src, dst string) error {
	var total int64
	files := 0
	return filepath.WalkDir(src, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fail("base_pack_invalid", "the base rule pack cannot be read")
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return fail("base_pack_invalid", "the base rule pack cannot be read")
		}
		target := filepath.Join(dst, rel)
		switch {
		case entry.IsDir():
			return os.MkdirAll(target, 0o700)
		case entry.Type().IsRegular():
		default:
			return fail("base_pack_invalid", "the base rule pack holds a link or special file at %s", boundedValue(filepath.ToSlash(rel)))
		}
		files++
		if files > maxBasePackFiles {
			return fail("base_pack_invalid", "the base rule pack holds more than %d files", maxBasePackFiles)
		}
		in, err := os.Open(path)
		if err != nil {
			return fail("base_pack_invalid", "the base rule pack cannot be read")
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fail("internal", "the working copy could not be written")
		}
		written, copyErr := io.Copy(out, io.LimitReader(in, maxBasePackBytes-total+1))
		closeErr := out.Close()
		total += written
		if total > maxBasePackBytes {
			return fail("base_pack_invalid", "the base rule pack is larger than %d bytes", maxBasePackBytes)
		}
		if copyErr != nil || closeErr != nil {
			return fail("internal", "the working copy could not be written")
		}
		return nil
	})
}

// writeAtomic replaces path with data: a temporary file in the same folder,
// synced, then renamed over it.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	cleanup := func() { _ = os.Remove(name) }
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		cleanup()
		return err
	}
	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		cleanup()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(name, path); err != nil {
		cleanup()
		return err
	}
	if handle, err := os.Open(dir); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
	return nil
}

func recordState(options Options, r Result) error {
	now := time.Now
	if options.Now != nil {
		now = options.Now
	}
	previous, _ := ReadState(options.StatePath)
	state := State{
		WireVersion: StateWireVersion,
		LastAttempt: now().UTC().Format(time.RFC3339),
		LastResult:  r.Result,
		LastError:   r.Error,
		Endpoint:    options.Source.Endpoint,
		AgentName:   options.Source.AgentName,
		TargetType:  options.Source.TargetType,
		TargetID:    options.Source.TargetID,
		OutPath:     options.OutPath,
	}
	if previous != nil {
		state.LastSuccess = previous.LastSuccess
		state.Digest = previous.Digest
		state.Rules = previous.Rules
		state.PreviousSuccesses = previous.PreviousSuccesses
	}
	if r.OK() {
		state.LastSuccess = state.LastAttempt
		state.Digest = r.Digest
		state.Rules = r.Rules
		state.PreviousSuccesses++
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(options.StatePath, append(data, '\n'), 0o600)
}

// ReadState reads a state file. A missing file is (nil, nil).
func ReadState(path string) (*State, error) {
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxStateBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxStateBytes {
		return nil, fmt.Errorf("the state file is larger than %d bytes", maxStateBytes)
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("the state file is not valid JSON")
	}
	return &state, nil
}
