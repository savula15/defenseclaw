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
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	"gopkg.in/yaml.v3"
)

// RuleFileName is the file the synced rules take in a rule pack's rules/
// folder.
const RuleFileName = "agent-control.yaml"

const ruleFileHeader = "# Written by defenseclaw-gateway agent-control sync from Agent Control.\n" +
	"# Do not edit: the next sync replaces this file.\n"

type ruleFile struct {
	Version  int        `yaml:"version"`
	Category string     `yaml:"category"`
	Rules    []ruleYAML `yaml:"rules"`
}

type ruleYAML struct {
	ID         string   `yaml:"id"`
	Pattern    string   `yaml:"pattern"`
	Title      string   `yaml:"title"`
	Severity   string   `yaml:"severity"`
	Confidence float64  `yaml:"confidence"`
	Tags       []string `yaml:"tags"`
}

// RenderRuleFile returns the rule file of a snapshot with at least one rule,
// in a stable byte form: the same snapshot always renders the same bytes.
// Each rule keeps its authored tags and gains the provenance tags.
func RenderRuleFile(snapshot *Snapshot) ([]byte, error) {
	if snapshot == nil || len(snapshot.Rules) == 0 {
		return nil, fail("rule_invalid", "an empty snapshot has no rule file")
	}
	file := ruleFile{Version: ruleFileVersionV1, Category: Category}
	for _, rule := range snapshot.Rules {
		tags := append([]string(nil), rule.Tags...)
		if !contains(tags, ProvenanceTag) {
			tags = append(tags, ProvenanceTag)
		}
		for _, id := range rule.ControlIDs {
			tags = append(tags, ProvenanceTagPrefix+strconv.FormatInt(id, 10))
		}
		file.Rules = append(file.Rules, ruleYAML{
			ID:         rule.ID,
			Pattern:    rule.Pattern,
			Title:      rule.Title,
			Severity:   rule.Severity,
			Confidence: rule.Confidence,
			Tags:       tags,
		})
	}
	var out bytes.Buffer
	out.WriteString(ruleFileHeader)
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(file); err != nil {
		return nil, fail("rule_invalid", "the rule file could not be written")
	}
	if err := encoder.Close(); err != nil {
		return nil, fail("rule_invalid", "the rule file could not be written")
	}
	if out.Len() > MaxRulePackBytes {
		return nil, fail("rule_pack_too_large", "the synced rule file is %d bytes, more than %d", out.Len(), MaxRulePackBytes)
	}
	return out.Bytes(), nil
}

// Digest is the sha256 of a rendered rule file, in hex.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
