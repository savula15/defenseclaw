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
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultAPIKeyHeader is the header a Splunk Agent Observability
	// deployment of Agent Control reads the API key from (Orbit
	// docs/deployment/.../guides/agent-control.md).
	DefaultAPIKeyHeader = "Splunk-AO-API-Key"
	// DefaultAPIKeyEnv names the variable that holds the key, as the
	// Splunk AO SDK names it.
	DefaultAPIKeyEnv = "SPLUNK_AO_API_KEY"
	// DefaultTimeout bounds one fetch, connection and body included.
	DefaultTimeout = 20 * time.Second
	// MaxResponseBytes bounds the response body read.
	MaxResponseBytes = 8 << 20

	targetLogStream   = "log_stream"
	targetAgentStream = "agent_stream"
)

var (
	headerNamePattern = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
	targetIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	envNamePattern    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	// agentNamePattern and the 10 to 255 length are Agent Control's agent
	// name rules (agent_control_models.agent.normalize_agent_name).
	agentNamePattern = regexp.MustCompile(`^[a-z0-9:_-]{10,255}$`)
)

// NormalizeAgentName applies Agent Control's normalization (trim, lower
// case) and rules, so a name Agent Control would refuse fails here first.
func NormalizeAgentName(name string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(name))
	if !agentNamePattern.MatchString(normalized) {
		return "", fail("agent_invalid",
			"the agent name must be 10 to 255 characters of lower case letters, digits, ':', '_' or '-', as Agent Control requires")
	}
	return normalized, nil
}

// AlternateTargetType is the other spelling of a log stream target type.
// Agent Control matches a binding's type exactly, while the platform
// resolves both spellings to the same log stream.
func AlternateTargetType(targetType string) string {
	if targetType == targetLogStream {
		return targetAgentStream
	}
	return targetLogStream
}

// Source names the controls to read: an agent registered in Agent Control
// and the target (a log stream) its controls are bound to.
type Source struct {
	// Endpoint is the Agent Control base URL the SDK takes as server_url,
	// for example https://api.<domain>/agent-control on a Splunk AO
	// deployment; /api/v1/... is appended. It must be https, or http on a
	// loopback address for local testing.
	Endpoint string
	// AgentName is the agent an administrator registered once. A device
	// never registers one.
	AgentName string
	// TargetType is log_stream or agent_stream, spelled as the binding was
	// created: Agent Control matches it exactly.
	TargetType string
	TargetID   string
	// APIKey is sent in APIKeyHeader; it is never logged or returned.
	APIKey       string
	APIKeyHeader string
}

// ValidEnvName reports whether name can name the API key's variable.
func ValidEnvName(name string) bool { return envNamePattern.MatchString(name) }

// RequestURL checks the source and returns the effective-controls URL. It
// asks only for rendered, enabled controls.
func (s Source) RequestURL() (string, error) {
	base, err := url.Parse(strings.TrimSpace(s.Endpoint))
	if err != nil || base.Host == "" {
		return "", fail("endpoint_invalid", "the endpoint must be an absolute URL")
	}
	if base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return "", fail("endpoint_invalid", "the endpoint must not hold a user, query or fragment")
	}
	switch base.Scheme {
	case "https":
	case "http":
		if !loopbackHost(base.Hostname()) {
			return "", fail("endpoint_invalid", "the endpoint must use https (http is allowed only on a loopback address)")
		}
	default:
		return "", fail("endpoint_invalid", "the endpoint must use https")
	}
	name, err := NormalizeAgentName(s.AgentName)
	if err != nil {
		return "", err
	}
	if s.TargetType != targetLogStream && s.TargetType != targetAgentStream {
		return "", fail("target_invalid", "the target type must be %s or %s", targetLogStream, targetAgentStream)
	}
	if !targetIDPattern.MatchString(s.TargetID) {
		return "", fail("target_invalid", "the target ID must be 1 to 128 letters, digits, '.', '_', ':' or '-'")
	}
	query := url.Values{}
	query.Set("target_type", s.TargetType)
	query.Set("target_id", s.TargetID)
	query.Set("rendered_state", "rendered")
	query.Set("enabled_state", "enabled")
	requestURL := *base
	// Path holds the decoded form and RawPath the escaped one, so an agent
	// name with "/" or spaces stays one escaped path segment.
	requestURL.Path = strings.TrimRight(base.Path, "/") + "/api/v1/agents/" + name + "/controls"
	requestURL.RawPath = strings.TrimRight(base.EscapedPath(), "/") + "/api/v1/agents/" + url.PathEscape(name) + "/controls"
	requestURL.RawQuery = query.Encode()
	return requestURL.String(), nil
}

// Fetch reads the effective-controls response body. It refuses redirects,
// bounds the body, and maps failures to value-free error codes.
func Fetch(ctx context.Context, client *http.Client, source Source) ([]byte, error) {
	requestURL, err := source.RequestURL()
	if err != nil {
		return nil, err
	}
	header := source.APIKeyHeader
	if header == "" {
		header = DefaultAPIKeyHeader
	}
	if !headerNamePattern.MatchString(header) {
		return nil, fail("credential_invalid", "the API key header name is not a valid HTTP header name")
	}
	if source.APIKey == "" {
		return nil, fail("credential_missing", "no API key was given")
	}
	if strings.ContainsAny(source.APIKey, "\r\n\x00") || !utf8.ValidString(source.APIKey) {
		return nil, fail("credential_invalid", "the API key holds characters a header cannot carry")
	}
	if client == nil {
		client = NewHTTPClient(DefaultTimeout)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, fail("endpoint_invalid", "the request could not be built")
	}
	request.Header.Set(header, source.APIKey)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return nil, fail("timeout", "Agent Control did not answer in time")
		}
		return nil, fail("request_failed", "Agent Control could not be reached")
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode >= 300 && response.StatusCode < 400:
		return nil, fail("redirect_refused", "Agent Control answered with a redirect (HTTP %d), which is not followed", response.StatusCode)
	case response.StatusCode == http.StatusUnauthorized:
		return nil, fail("unauthorized", "the API key was not accepted (HTTP 401)")
	case response.StatusCode == http.StatusForbidden:
		return nil, fail("forbidden",
			"the API key cannot read this agent's controls (HTTP 403); a project-scoped key cannot, use a user-level key")
	case response.StatusCode == http.StatusNotFound:
		return nil, fail("agent_not_found", "Agent Control has no such agent or target (HTTP 404); an administrator registers the agent")
	case response.StatusCode == http.StatusUnprocessableEntity:
		return nil, fail("request_invalid", "Agent Control refused the agent name or target as invalid (HTTP 422)")
	case response.StatusCode != http.StatusOK:
		return nil, fail("http_status", "Agent Control answered HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil {
		return nil, fail("request_failed", "the response could not be read")
	}
	if len(body) > MaxResponseBytes {
		return nil, fail("response_too_large", "the response is larger than %d bytes", MaxResponseBytes)
	}
	return body, nil
}

// NewHTTPClient returns a client with an overall timeout that never follows
// a redirect, so the key is sent only to the configured endpoint.
func NewHTTPClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
