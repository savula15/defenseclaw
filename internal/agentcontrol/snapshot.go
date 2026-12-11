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

// Package agentcontrol reads the DefenseClaw rule-pack controls that Agent
// Control attaches to an agent and turns them into one rule file of a
// DefenseClaw rule pack. Agent Control authors and distributes the rules;
// DefenseClaw decides block or alert with its own levels. A snapshot is taken
// whole or not at all: any control this package cannot apply exactly rejects
// it, and the caller keeps the rules it already has.
package agentcontrol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// RulePackEvaluator is the Agent Control evaluator that carries a
	// DefenseClaw rule pack (agent-control evaluators/contrib/defenseclaw).
	RulePackEvaluator = "defenseclaw.rule_pack"
	// OPAPolicyEvaluator is the other DefenseClaw evaluator. This release
	// does not apply it, so a bound OPA control rejects the snapshot.
	OPAPolicyEvaluator = "defenseclaw.opa_policy"
	// Category is the rule-file category of every synced rule. No shipped
	// pack uses it, so the synced file adds rules and never replaces some.
	Category = "agent-control"
	// RuleIDPrefix starts every synced rule ID, so a finding names its
	// source and cannot collide with a shipped rule. Agent Control does not
	// require it, so an authored ID without it gains it.
	RuleIDPrefix = "AC-"
	// ProvenanceTag marks every synced rule; ProvenanceTagPrefix plus the
	// control ID names each control that carries it.
	ProvenanceTag       = "agent-control"
	ProvenanceTagPrefix = "agent-control:"

	MaxControls      = 1000
	MaxRules         = 1000
	MaxRulePackBytes = 1 << 20
	// MaxPatternBytes is DefenseClaw's limit on a fallback regex.
	MaxPatternBytes = 2048
	MaxTitleChars   = 512
	// MaxRuleIDChars bounds a rule ID with its prefix, the length of
	// DefenseClaw's safe rule-ID form.
	MaxRuleIDChars     = 64
	MaxTags            = 64
	MaxTagChars        = 128
	maxTraversalDepth  = 64
	maxTraversalNodes  = 10_000
	maxProvenanceTags  = 32
	defenseClawPrefix  = "defenseclaw."
	selectorAllPaths   = "*"
	observeDecision    = "observe"
	sdkExecution       = "sdk"
	configSchemaV1     = 1
	rulePackVersionV1  = 1
	ruleFileVersionV1  = 1
	maxReasonValueSize = 80
)

var ruleIDPattern = regexp.MustCompile(`^AC-[A-Za-z0-9][A-Za-z0-9._:-]{0,60}$`)

var severities = map[string]bool{"LOW": true, "MEDIUM": true, "HIGH": true, "CRITICAL": true}

// observeDecisions are the decisions Agent Control treats as observe
// (agent_control_models.actions).
var observeDecisions = map[string]bool{"observe": true, "allow": true, "warn": true, "log": true}

var scopeFields = map[string]bool{"step_types": true, "step_names": true, "step_name_regex": true, "stages": true}

var conditionFields = map[string]bool{
	"selector": true, "evaluator": true,
	"and": true, "or": true, "not": true,
	"and_": true, "or_": true, "not_": true,
}

// Error is a rejected snapshot or a failed sync step. Code is a stable,
// value-free identifier; Reason never holds a credential or a rule pattern.
type Error struct {
	Code   string
	Reason string
}

func (e *Error) Error() string { return e.Code + ": " + e.Reason }

func fail(code, format string, args ...any) *Error {
	return &Error{Code: code, Reason: fmt.Sprintf(format, args...)}
}

// Rule is one validated rule and the IDs of the controls that carry it.
type Rule struct {
	ID         string
	Pattern    string
	Title      string
	Severity   string
	Confidence float64
	Tags       []string
	ControlIDs []int64
}

// Snapshot is the validated set of rules of one effective-controls response.
type Snapshot struct {
	// Rules are sorted by ID.
	Rules []Rule
	// MatchingControls carry a DefenseClaw rule pack. IgnoredControls carry
	// no DefenseClaw evaluator and belong to some other consumer.
	MatchingControls int
	IgnoredControls  int
}

// ParseSnapshot validates a GET /api/v1/agents/{agent}/controls response
// body ({"controls": [...]}) and returns its rules. Controls without a
// DefenseClaw evaluator are ignored. A DefenseClaw control is applied only
// if it is enabled, runs in the SDK, has an empty scope, observes, and has
// one selector/evaluator leaf that selects every path with the rule-pack
// evaluator. Anything else rejects the whole snapshot.
func ParseSnapshot(body []byte) (*Snapshot, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var root map[string]any
	if err := decoder.Decode(&root); err != nil {
		return nil, fail("response_invalid", "the response is not a JSON object")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, fail("response_invalid", "the response has data after its JSON object")
	}
	rawControls, ok := root["controls"].([]any)
	if !ok {
		return nil, fail("response_invalid", "the response has no controls list")
	}
	if len(rawControls) > MaxControls {
		return nil, fail("too_many_controls", "the snapshot has %d controls, more than %d", len(rawControls), MaxControls)
	}

	snapshot := &Snapshot{}
	byID := map[string]*Rule{}
	for index, raw := range rawControls {
		item, ok := raw.(map[string]any)
		if !ok {
			return nil, fail("control_envelope", "control[%d] is not an object", index)
		}
		control, _ := item["control"].(map[string]any)
		evaluators, err := defenseClawEvaluators(control)
		if err != nil {
			return nil, fail("control_envelope", "control[%d]: %s", index, err.Error())
		}
		if len(evaluators) == 0 {
			snapshot.IgnoredControls++
			continue
		}
		snapshot.MatchingControls++
		controlID, err := controlIdentity(item, index)
		if err != nil {
			return nil, err
		}
		for _, name := range evaluators {
			if name != RulePackEvaluator {
				return nil, fail("unsupported_evaluator",
					"control %d uses %s, which this release does not apply; unbind it or use %s",
					controlID, boundedValue(name), RulePackEvaluator)
			}
		}
		config, err := validateEnvelope(control, controlID)
		if err != nil {
			return nil, err
		}
		rules, err := validateRulePackConfig(config, controlID)
		if err != nil {
			return nil, err
		}
		for _, rule := range rules {
			existing, seen := byID[rule.ID]
			if !seen {
				r := rule
				r.ControlIDs = []int64{controlID}
				byID[rule.ID] = &r
				continue
			}
			if !sameRule(*existing, rule) {
				return nil, fail("conflicting_rule_id",
					"rule %s has different content in control %d and control %d", rule.ID, existing.ControlIDs[0], controlID)
			}
			if !containsID(existing.ControlIDs, controlID) {
				existing.ControlIDs = append(existing.ControlIDs, controlID)
			}
		}
	}
	if len(byID) > MaxRules {
		return nil, fail("too_many_rules", "the snapshot has %d rules, more than %d", len(byID), MaxRules)
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rule := *byID[id]
		sort.Slice(rule.ControlIDs, func(i, j int) bool { return rule.ControlIDs[i] < rule.ControlIDs[j] })
		if len(rule.ControlIDs) > maxProvenanceTags {
			return nil, fail("too_many_controls", "rule %s is carried by %d controls, more than %d", id, len(rule.ControlIDs), maxProvenanceTags)
		}
		snapshot.Rules = append(snapshot.Rules, rule)
	}
	return snapshot, nil
}

// defenseClawEvaluators returns the distinct DefenseClaw evaluator names
// found anywhere in a control, so a DefenseClaw evaluator nested in a
// composite condition is found and then rejected by the envelope check.
func defenseClawEvaluators(control map[string]any) ([]string, error) {
	if control == nil {
		return nil, nil
	}
	type frame struct {
		value any
		depth int
	}
	found := map[string]bool{}
	stack := []frame{{control, 0}}
	nodes := 0
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		nodes++
		if current.depth > maxTraversalDepth || nodes > maxTraversalNodes {
			return nil, errors.New("the control is nested too deeply to inspect")
		}
		switch value := current.value.(type) {
		case map[string]any:
			if evaluator, ok := value["evaluator"].(map[string]any); ok {
				if name, ok := evaluator["name"].(string); ok && strings.HasPrefix(name, defenseClawPrefix) {
					found[name] = true
				}
			}
			for _, child := range value {
				stack = append(stack, frame{child, current.depth + 1})
			}
		case []any:
			for _, child := range value {
				stack = append(stack, frame{child, current.depth + 1})
			}
		}
	}
	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func controlIdentity(item map[string]any, index int) (int64, error) {
	number, ok := item["id"].(json.Number)
	if !ok {
		return 0, fail("control_envelope", "control[%d] has no numeric id", index)
	}
	id, err := number.Int64()
	if err != nil || id < 0 {
		return 0, fail("control_envelope", "control[%d] id is not a non-negative integer", index)
	}
	return id, nil
}

// validateEnvelope applies #457's closed envelope and returns the
// evaluator config.
func validateEnvelope(control map[string]any, id int64) (map[string]any, error) {
	// enabled defaults to true in Agent Control, so an absent field is on.
	if rawEnabled, present := control["enabled"]; present {
		if enabled, ok := rawEnabled.(bool); !ok || !enabled {
			return nil, fail("control_envelope", "control %d must be enabled", id)
		}
	}
	if control["execution"] != sdkExecution {
		return nil, fail("control_envelope", "control %d execution must be %q", id, sdkExecution)
	}
	if rawScope, present := control["scope"]; present && rawScope != nil {
		scope, ok := rawScope.(map[string]any)
		if !ok {
			return nil, fail("control_envelope", "control %d scope must be an object", id)
		}
		for key, value := range scope {
			if !scopeFields[key] || !emptyScopeValue(value) {
				return nil, fail("control_envelope", "control %d scope must be empty: DefenseClaw applies the rules to every step", id)
			}
		}
	}
	action, ok := control["action"].(map[string]any)
	decision, _ := action["decision"].(string)
	if !ok || !observeDecisions[decision] {
		return nil, fail("control_envelope",
			"control %d action must be %q: DefenseClaw's own levels decide block or alert", id, observeDecision)
	}
	for key, value := range action {
		if key != "decision" && (key != "steering_context" || value != nil) {
			return nil, fail("control_envelope", "control %d action must hold only its decision", id)
		}
	}
	condition, ok := control["condition"].(map[string]any)
	if !ok {
		return nil, fail("control_envelope", "control %d has no condition", id)
	}
	for key, value := range condition {
		if !conditionFields[key] {
			return nil, fail("control_envelope", "control %d condition has an unknown field", id)
		}
		if key != "selector" && key != "evaluator" && value != nil {
			return nil, fail("control_envelope", "control %d condition must be one selector/evaluator leaf", id)
		}
	}
	selector, ok := condition["selector"].(map[string]any)
	if !ok || len(selector) != 1 || selector["path"] != selectorAllPaths {
		return nil, fail("control_envelope", "control %d selector path must be %q", id, selectorAllPaths)
	}
	evaluator, ok := condition["evaluator"].(map[string]any)
	if !ok || len(evaluator) != 2 || evaluator["name"] != RulePackEvaluator {
		return nil, fail("control_envelope", "control %d evaluator must hold only the %s name and its config", id, RulePackEvaluator)
	}
	config, ok := evaluator["config"].(map[string]any)
	if !ok {
		return nil, fail("control_envelope", "control %d evaluator config must be an object", id)
	}
	return config, nil
}

func emptyScopeValue(value any) bool {
	if value == nil {
		return true
	}
	list, ok := value.([]any)
	return ok && len(list) == 0
}

// validateRulePackConfig follows DefenseClawRulePackConfig in agent-control
// (evaluators/contrib/defenseclaw/.../rule_pack/config.py): no extra
// fields, and schema_version, version and category default to 1, 1 and
// agent-control. Agent Control validates the config but stores it as sent,
// so a default can be absent here.
func validateRulePackConfig(config map[string]any, id int64) ([]Rule, error) {
	if err := allowedKeys(config, []string{"rule_pack"}, "schema_version"); err != nil {
		return nil, fail("rule_invalid", "control %d config %s", id, err.Error())
	}
	if value, present := config["schema_version"]; present && !isInt(value, configSchemaV1) {
		return nil, fail("rule_invalid", "control %d config schema_version must be %d", id, configSchemaV1)
	}
	pack, ok := config["rule_pack"].(map[string]any)
	if !ok {
		return nil, fail("rule_invalid", "control %d rule_pack must be an object", id)
	}
	if err := allowedKeys(pack, []string{"rules"}, "version", "category"); err != nil {
		return nil, fail("rule_invalid", "control %d rule_pack %s", id, err.Error())
	}
	if value, present := pack["version"]; present && !isInt(value, rulePackVersionV1) {
		return nil, fail("rule_invalid", "control %d rule_pack version must be %d", id, rulePackVersionV1)
	}
	if value, present := pack["category"]; present && value != Category {
		return nil, fail("rule_invalid", "control %d rule_pack category must be %q", id, Category)
	}
	rawRules, ok := pack["rules"].([]any)
	if !ok || len(rawRules) == 0 {
		return nil, fail("rule_invalid", "control %d rule_pack must hold at least one rule", id)
	}
	if len(rawRules) > MaxRules {
		return nil, fail("too_many_rules", "control %d holds %d rules, more than %d", id, len(rawRules), MaxRules)
	}
	rules := make([]Rule, 0, len(rawRules))
	seen := map[string]bool{}
	for index, raw := range rawRules {
		rule, err := validateRule(raw, id, index)
		if err != nil {
			return nil, err
		}
		if seen[rule.ID] {
			return nil, fail("conflicting_rule_id", "control %d holds rule %s twice", id, rule.ID)
		}
		seen[rule.ID] = true
		rules = append(rules, rule)
	}
	return rules, nil
}

func validateRule(raw any, id int64, index int) (Rule, error) {
	where := fmt.Sprintf("control %d rule %d", id, index)
	fields, ok := raw.(map[string]any)
	if !ok {
		return Rule{}, fail("rule_invalid", "%s is not an object", where)
	}
	if err := exactKeys(fields, "id", "pattern", "title", "severity", "confidence", "tags"); err != nil {
		return Rule{}, fail("rule_invalid", "%s %s", where, err.Error())
	}
	// Agent Control strips surrounding whitespace from these strings
	// (NonEmptyString) but stores the config as sent, so strip them here.
	authoredID, err := boundedString(fields["id"], MaxRuleIDChars)
	authoredID = strings.TrimSpace(authoredID)
	if err != nil || authoredID == "" {
		return Rule{}, fail("rule_id", "%s id must be 1 to %d characters", where, MaxRuleIDChars)
	}
	ruleID := authoredID
	if !strings.HasPrefix(ruleID, RuleIDPrefix) {
		ruleID = RuleIDPrefix + ruleID
	}
	if !ruleIDPattern.MatchString(ruleID) {
		return Rule{}, fail("rule_id",
			"%s id %s must be at most %d characters with the %s prefix and use only letters, digits, '.', '_', ':' and '-'",
			where, boundedValue(authoredID), MaxRuleIDChars, RuleIDPrefix)
	}
	where = fmt.Sprintf("control %d rule %s", id, ruleID)
	rawPattern, _ := fields["pattern"].(string)
	pattern := strings.TrimSpace(rawPattern)
	if _, err := boundedString(rawPattern, MaxPatternBytes); err != nil || pattern == "" || len(pattern) > MaxPatternBytes {
		return Rule{}, fail("rule_invalid", "%s pattern must be 1 to %d bytes", where, MaxPatternBytes)
	}
	title, err := boundedString(fields["title"], MaxTitleChars)
	title = strings.TrimSpace(title)
	if err != nil || title == "" {
		return Rule{}, fail("rule_invalid", "%s title must be 1 to %d characters and not blank", where, MaxTitleChars)
	}
	severity, _ := fields["severity"].(string)
	if !severities[severity] {
		return Rule{}, fail("rule_invalid", "%s severity must be LOW, MEDIUM, HIGH or CRITICAL", where)
	}
	number, ok := fields["confidence"].(json.Number)
	if !ok {
		return Rule{}, fail("rule_invalid", "%s confidence must be a number", where)
	}
	confidence, err := number.Float64()
	if err != nil || math.IsNaN(confidence) || math.IsInf(confidence, 0) || confidence < 0 || confidence > 1 {
		return Rule{}, fail("rule_invalid", "%s confidence must be between 0 and 1", where)
	}
	rawTags, ok := fields["tags"].([]any)
	if !ok || len(rawTags) > MaxTags {
		return Rule{}, fail("rule_invalid", "%s tags must be a list of at most %d entries", where, MaxTags)
	}
	tags := make([]string, 0, len(rawTags)+2)
	seenTags := map[string]bool{}
	for tagIndex, rawTag := range rawTags {
		tag, err := boundedString(rawTag, MaxTagChars)
		tag = strings.TrimSpace(tag)
		if err != nil || tag == "" {
			return Rule{}, fail("rule_invalid", "%s tag %d must be 1 to %d characters and not blank", where, tagIndex, MaxTagChars)
		}
		if strings.HasPrefix(tag, ProvenanceTagPrefix) {
			return Rule{}, fail("rule_invalid", "%s tag %d uses the reserved %s prefix", where, tagIndex, ProvenanceTagPrefix)
		}
		if seenTags[tag] {
			return Rule{}, fail("rule_invalid", "%s tags must be unique", where)
		}
		seenTags[tag] = true
		tags = append(tags, tag)
	}
	return Rule{ID: ruleID, Pattern: pattern, Title: title, Severity: severity, Confidence: confidence, Tags: tags}, nil
}

// allowedKeys requires every key in required and allows the optional ones.
func allowedKeys(value map[string]any, required []string, optional ...string) error {
	allowed := make(map[string]bool, len(required)+len(optional))
	for _, key := range required {
		allowed[key] = true
		if _, ok := value[key]; !ok {
			return fmt.Errorf("is missing %s", key)
		}
	}
	for _, key := range optional {
		allowed[key] = true
	}
	for key := range value {
		if !allowed[key] {
			return fmt.Errorf("has an unsupported field %s", boundedValue(key))
		}
	}
	return nil
}

func exactKeys(value map[string]any, keys ...string) error {
	want := make(map[string]bool, len(keys))
	for _, key := range keys {
		want[key] = true
		if _, ok := value[key]; !ok {
			return fmt.Errorf("is missing %s", key)
		}
	}
	for key := range value {
		if !want[key] {
			return fmt.Errorf("has an unsupported field %s", boundedValue(key))
		}
	}
	return nil
}

func boundedString(value any, maxChars int) (string, error) {
	text, ok := value.(string)
	if !ok || !utf8.ValidString(text) {
		return "", errors.New("not a string")
	}
	if utf8.RuneCountInString(text) > maxChars {
		return "", errors.New("too long")
	}
	for _, character := range text {
		if character == 0 {
			return "", errors.New("holds a NUL character")
		}
	}
	return text, nil
}

func isInt(value any, want int64) bool {
	number, ok := value.(json.Number)
	if !ok {
		return false
	}
	got, err := number.Int64()
	return err == nil && got == want
}

func sameRule(a, b Rule) bool {
	if a.ID != b.ID || a.Pattern != b.Pattern || a.Title != b.Title || a.Severity != b.Severity ||
		a.Confidence != b.Confidence || len(a.Tags) != len(b.Tags) {
		return false
	}
	for i := range a.Tags {
		if a.Tags[i] != b.Tags[i] {
			return false
		}
	}
	return true
}

func containsID(ids []int64, id int64) bool {
	for _, existing := range ids {
		if existing == id {
			return true
		}
	}
	return false
}

// boundedValue keeps a server-supplied name short and printable in a reason.
func boundedValue(value string) string {
	var builder strings.Builder
	for _, character := range value {
		if builder.Len() >= maxReasonValueSize {
			builder.WriteString("…")
			break
		}
		if character < 0x20 || character == 0x7f {
			character = '?'
		}
		builder.WriteRune(character)
	}
	return builder.String()
}
