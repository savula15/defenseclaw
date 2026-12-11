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
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// testRule is one rule as Agent Control's rule-pack form stores it.
func testRule(id string) map[string]any {
	return map[string]any{
		"id":         id,
		"pattern":    `(?i)\bwire\s+transfer\b`,
		"title":      "Wire transfer request",
		"severity":   "HIGH",
		"confidence": 0.9,
		"tags":       []any{"finance"},
	}
}

// testControl is one effective control as GET /agents/{agent}/controls
// returns it, valid by default; mutate edits it before encoding.
func testControl(id int, rules ...map[string]any) map[string]any {
	ruleList := make([]any, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, rule)
	}
	return map[string]any{
		"id":   id,
		"name": "control",
		"control": map[string]any{
			"description": "synced to DefenseClaw",
			"enabled":     true,
			"execution":   "sdk",
			"scope":       map[string]any{},
			"action":      map[string]any{"decision": "observe"},
			"tags":        []any{},
			"condition": map[string]any{
				"selector": map[string]any{"path": "*"},
				"evaluator": map[string]any{
					"name": RulePackEvaluator,
					"config": map[string]any{
						"schema_version": 1,
						"rule_pack": map[string]any{
							"version":  1,
							"category": Category,
							"rules":    ruleList,
						},
					},
				},
			},
		},
	}
}

func otherControl(id int) map[string]any {
	return map[string]any{
		"id":   id,
		"name": "other",
		"control": map[string]any{
			"enabled":   true,
			"execution": "server",
			"action":    map[string]any{"decision": "deny"},
			"condition": map[string]any{
				"selector":  map[string]any{"path": "input"},
				"evaluator": map[string]any{"name": "regex", "config": map[string]any{"pattern": "x"}},
			},
		},
	}
}

func body(t *testing.T, controls ...map[string]any) []byte {
	t.Helper()
	list := make([]any, 0, len(controls))
	for _, control := range controls {
		list = append(list, control)
	}
	data, err := json.Marshal(map[string]any{"controls": list})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func definition(control map[string]any) map[string]any { return control["control"].(map[string]any) }

func condition(control map[string]any) map[string]any {
	return definition(control)["condition"].(map[string]any)
}

func rulePack(control map[string]any) map[string]any {
	config := condition(control)["evaluator"].(map[string]any)["config"].(map[string]any)
	return config["rule_pack"].(map[string]any)
}

func firstRule(control map[string]any) map[string]any {
	return rulePack(control)["rules"].([]any)[0].(map[string]any)
}

func errorCode(t *testing.T, err error) string {
	t.Helper()
	var syncErr *Error
	if !errors.As(err, &syncErr) {
		t.Fatalf("error %v is not an *Error", err)
	}
	return syncErr.Code
}

func TestParseSnapshotAcceptsRulePackControls(t *testing.T) {
	snapshot, err := ParseSnapshot(body(t,
		testControl(7, testRule("AC-WIRE"), testRule("AC-ALPHA")),
		otherControl(8),
	))
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	if snapshot.MatchingControls != 1 || snapshot.IgnoredControls != 1 {
		t.Fatalf("matching %d ignored %d, want 1 and 1", snapshot.MatchingControls, snapshot.IgnoredControls)
	}
	if len(snapshot.Rules) != 2 || snapshot.Rules[0].ID != "AC-ALPHA" || snapshot.Rules[1].ID != "AC-WIRE" {
		t.Fatalf("rules %+v, want AC-ALPHA then AC-WIRE", snapshot.Rules)
	}
	if got := snapshot.Rules[1].ControlIDs; len(got) != 1 || got[0] != 7 {
		t.Fatalf("control IDs %v, want [7]", got)
	}
}

func TestParseSnapshotMergesIdenticalRulesAcrossControls(t *testing.T) {
	snapshot, err := ParseSnapshot(body(t, testControl(9, testRule("AC-WIRE")), testControl(3, testRule("AC-WIRE"))))
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	if len(snapshot.Rules) != 1 {
		t.Fatalf("rules %d, want 1", len(snapshot.Rules))
	}
	if got := snapshot.Rules[0].ControlIDs; len(got) != 2 || got[0] != 3 || got[1] != 9 {
		t.Fatalf("control IDs %v, want [3 9]", got)
	}
}

func TestParseSnapshotWithNoDefenseClawControlsIsEmpty(t *testing.T) {
	// A control with no condition, like one for another consumer, carries
	// no DefenseClaw evaluator and is not DefenseClaw's to apply.
	noCondition := testControl(2, testRule("AC-WIRE"))
	delete(definition(noCondition), "condition")
	snapshot, err := ParseSnapshot(body(t, otherControl(1), noCondition))
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	if len(snapshot.Rules) != 0 || snapshot.IgnoredControls != 2 {
		t.Fatalf("snapshot %+v, want no rules and two ignored controls", snapshot)
	}
}

func TestParseSnapshotRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
		code   string
	}{
		{"disabled", func(c map[string]any) { definition(c)["enabled"] = false }, "control_envelope"},
		{"server execution", func(c map[string]any) { definition(c)["execution"] = "server" }, "control_envelope"},
		{"scoped", func(c map[string]any) { definition(c)["scope"] = map[string]any{"step_names": []any{"x"}} }, "control_envelope"},
		{"unknown scope field", func(c map[string]any) { definition(c)["scope"] = map[string]any{"agents": nil} }, "control_envelope"},
		{"deny action", func(c map[string]any) { definition(c)["action"] = map[string]any{"decision": "deny"} }, "control_envelope"},
		{"steering context", func(c map[string]any) {
			definition(c)["action"] = map[string]any{"decision": "observe", "steering_context": map[string]any{"message": "x"}}
		}, "control_envelope"},
		{"condition not an object", func(c map[string]any) {
			definition(c)["condition"] = []any{condition(c)}
		}, "control_envelope"},
		{"composite condition", func(c map[string]any) {
			leaf := condition(c)
			definition(c)["condition"] = map[string]any{"and": []any{leaf, leaf}}
		}, "control_envelope"},
		{"not alongside leaf", func(c map[string]any) { condition(c)["not"] = map[string]any{} }, "control_envelope"},
		{"narrow selector", func(c map[string]any) { condition(c)["selector"] = map[string]any{"path": "input"} }, "control_envelope"},
		{"evaluator extra field", func(c map[string]any) { condition(c)["evaluator"].(map[string]any)["version"] = 2 }, "control_envelope"},
		{"config extra field", func(c map[string]any) {
			condition(c)["evaluator"].(map[string]any)["config"].(map[string]any)["mode"] = "x"
		}, "rule_invalid"},
		{"schema version 2", func(c map[string]any) {
			condition(c)["evaluator"].(map[string]any)["config"].(map[string]any)["schema_version"] = 2
		}, "rule_invalid"},
		{"other category", func(c map[string]any) { rulePack(c)["category"] = "commands" }, "rule_invalid"},
		{"no rules", func(c map[string]any) { rulePack(c)["rules"] = []any{} }, "rule_invalid"},
		{"rule id with space", func(c map[string]any) { firstRule(c)["id"] = "AC-a b" }, "rule_id"},
		{"rule id too long", func(c map[string]any) { firstRule(c)["id"] = "AC-" + strings.Repeat("a", 62) }, "rule_id"},
		{"rule id too long once prefixed", func(c map[string]any) { firstRule(c)["id"] = strings.Repeat("a", 62) }, "rule_id"},
		{"blank rule id", func(c map[string]any) { firstRule(c)["id"] = "  " }, "rule_id"},
		{"schema version 0", func(c map[string]any) {
			condition(c)["evaluator"].(map[string]any)["config"].(map[string]any)["schema_version"] = 0
		}, "rule_invalid"},
		{"rule pack version 2", func(c map[string]any) { rulePack(c)["version"] = 2 }, "rule_invalid"},
		{"no rule_pack", func(c map[string]any) {
			delete(condition(c)["evaluator"].(map[string]any)["config"].(map[string]any), "rule_pack")
		}, "rule_invalid"},
		{"enabled not a bool", func(c map[string]any) { definition(c)["enabled"] = "true" }, "control_envelope"},
		{"steer action", func(c map[string]any) { definition(c)["action"] = map[string]any{"decision": "steer"} }, "control_envelope"},
		{"rule expression", func(c map[string]any) { firstRule(c)["expression"] = "true" }, "rule_invalid"},
		{"rule missing tags", func(c map[string]any) { delete(firstRule(c), "tags") }, "rule_invalid"},
		{"empty pattern", func(c map[string]any) { firstRule(c)["pattern"] = "" }, "rule_invalid"},
		{"long pattern", func(c map[string]any) { firstRule(c)["pattern"] = strings.Repeat("a", MaxPatternBytes+1) }, "rule_invalid"},
		{"long pattern in bytes", func(c map[string]any) { firstRule(c)["pattern"] = strings.Repeat("é", MaxPatternBytes/2+1) }, "rule_invalid"},
		{"blank pattern", func(c map[string]any) { firstRule(c)["pattern"] = "   " }, "rule_invalid"},
		{"blank title", func(c map[string]any) { firstRule(c)["title"] = "   " }, "rule_invalid"},
		{"bad severity", func(c map[string]any) { firstRule(c)["severity"] = "high" }, "rule_invalid"},
		{"confidence above 1", func(c map[string]any) { firstRule(c)["confidence"] = 1.5 }, "rule_invalid"},
		{"confidence string", func(c map[string]any) { firstRule(c)["confidence"] = "0.9" }, "rule_invalid"},
		{"reserved tag", func(c map[string]any) { firstRule(c)["tags"] = []any{"agent-control:12"} }, "rule_invalid"},
		{"duplicate tags", func(c map[string]any) { firstRule(c)["tags"] = []any{"a", "a"} }, "rule_invalid"},
		{"blank tag", func(c map[string]any) { firstRule(c)["tags"] = []any{" "} }, "rule_invalid"},
		{"rule twice in one control", func(c map[string]any) {
			rulePack(c)["rules"] = []any{testRule("AC-WIRE"), testRule("AC-WIRE")}
		}, "conflicting_rule_id"},
		{"opa policy", func(c map[string]any) {
			condition(c)["evaluator"].(map[string]any)["name"] = OPAPolicyEvaluator
		}, "unsupported_evaluator"},
		{"non-numeric id", func(c map[string]any) { c["id"] = "seven" }, "control_envelope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			control := testControl(1, testRule("AC-WIRE"))
			tc.mutate(control)
			_, err := ParseSnapshot(body(t, control))
			if err == nil {
				t.Fatal("ParseSnapshot accepted the control")
			}
			if got := errorCode(t, err); got != tc.code {
				t.Fatalf("code %q (%v), want %q", got, err, tc.code)
			}
		})
	}
}

// Agent Control validates a rule-pack config with defaults and stripping
// (DefenseClawRulePackConfig) but stores and returns it as the author sent
// it, and defaults enabled to true. Those stored shapes are applied as
// Agent Control reads them.
func TestParseSnapshotFollowsAgentControlDefaults(t *testing.T) {
	control := testControl(4, testRule("WIRE-1"))
	config := condition(control)["evaluator"].(map[string]any)["config"].(map[string]any)
	delete(config, "schema_version")
	delete(rulePack(control), "version")
	delete(rulePack(control), "category")
	delete(definition(control), "enabled")
	definition(control)["action"] = map[string]any{"decision": "warn"}
	rule := firstRule(control)
	rule["id"] = "  WIRE-1  "
	rule["pattern"] = "  wire\\s+transfer  "
	rule["title"] = " Wire transfer "
	rule["tags"] = []any{}

	snapshot, err := ParseSnapshot(body(t, control))
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	got := snapshot.Rules[0]
	if got.ID != "AC-WIRE-1" || got.Pattern != `wire\s+transfer` || got.Title != "Wire transfer" || len(got.Tags) != 0 {
		t.Fatalf("rule %+v, want the stripped rule with the AC- prefix", got)
	}
}

func TestParseSnapshotTreatsAPrefixedAndUnprefixedIDAsOne(t *testing.T) {
	snapshot, err := ParseSnapshot(body(t, testControl(1, testRule("WIRE")), testControl(2, testRule("AC-WIRE"))))
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	if len(snapshot.Rules) != 1 || snapshot.Rules[0].ID != "AC-WIRE" || len(snapshot.Rules[0].ControlIDs) != 2 {
		t.Fatalf("rules %+v, want one AC-WIRE from both controls", snapshot.Rules)
	}
	_, err = ParseSnapshot(body(t, testControl(1, testRule("WIRE"), testRule("AC-WIRE"))))
	if got := errorCode(t, err); got != "conflicting_rule_id" {
		t.Fatalf("code %q, want conflicting_rule_id for WIRE and AC-WIRE in one control", got)
	}
}

func TestParseSnapshotRejectsConflictingRulesAcrossControls(t *testing.T) {
	changed := testRule("AC-WIRE")
	changed["severity"] = "CRITICAL"
	_, err := ParseSnapshot(body(t, testControl(1, testRule("AC-WIRE")), testControl(2, changed)))
	if got := errorCode(t, err); got != "conflicting_rule_id" {
		t.Fatalf("code %q, want conflicting_rule_id", got)
	}
}

func TestParseSnapshotRejectsMalformedResponses(t *testing.T) {
	for name, input := range map[string]string{
		"not json":      "<html>",
		"no controls":   `{"items": []}`,
		"controls null": `{"controls": null}`,
		"trailing data": `{"controls": []} {}`,
		"array":         `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSnapshot([]byte(input))
			if got := errorCode(t, err); got != "response_invalid" {
				t.Fatalf("code %q, want response_invalid", got)
			}
		})
	}
}

func TestParseSnapshotBoundsControlsAndNesting(t *testing.T) {
	controls := make([]map[string]any, MaxControls+1)
	for i := range controls {
		controls[i] = otherControl(i)
	}
	if _, err := ParseSnapshot(body(t, controls...)); errorCode(t, err) != "too_many_controls" {
		t.Fatalf("got %v, want too_many_controls", err)
	}

	deep := map[string]any{}
	node := deep
	for range maxTraversalDepth + 2 {
		child := map[string]any{}
		node["next"] = child
		node = child
	}
	node["evaluator"] = map[string]any{"name": RulePackEvaluator}
	control := map[string]any{"id": 1, "control": deep}
	if _, err := ParseSnapshot(body(t, control)); errorCode(t, err) != "control_envelope" {
		t.Fatalf("got %v, want control_envelope", err)
	}
}

func TestRenderRuleFileIsStableAndTagged(t *testing.T) {
	snapshot, err := ParseSnapshot(body(t, testControl(9, testRule("AC-WIRE")), testControl(3, testRule("AC-WIRE"))))
	if err != nil {
		t.Fatal(err)
	}
	first, err := RenderRuleFile(snapshot)
	if err != nil {
		t.Fatalf("RenderRuleFile: %v", err)
	}
	second, _ := RenderRuleFile(snapshot)
	if string(first) != string(second) {
		t.Fatal("the same snapshot rendered different bytes")
	}
	text := string(first)
	for _, want := range []string{"category: agent-control", "id: AC-WIRE", "- finance", "- agent-control\n",
		"- agent-control:3\n", "- agent-control:9\n", "Do not edit"} {
		if !strings.Contains(text, want) {
			t.Errorf("rule file lacks %q:\n%s", want, text)
		}
	}
	if _, err := RenderRuleFile(&Snapshot{}); err == nil {
		t.Fatal("an empty snapshot rendered a rule file")
	}
}
