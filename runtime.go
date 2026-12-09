package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tanguc/tosun-gateway/sdk/pluginabi"
	"github.com/tanguc/tosun-gateway/sdk/pluginapi"
)

// schema 11 is the fork's contract with ExcludeCandidates filtering and
// across-priorities candidates; older hosts are refused
const pluginSchemaVersion uint32 = 11

// bounds a scheduler.pick payload; candidate lists and headers stay far below
const maxPickBytes = 8 << 20

const pluginVersion = "0.2.0"

// logFunc receives warnings without keys, headers or bodies
type logFunc func(level, message, callbackID string, fields map[string]any)

type pluginRuntime struct {
	mu       sync.RWMutex
	policy   *policy
	degraded bool
	log      logFunc
	now      func() time.Time

	limitMu  sync.Mutex
	lastLog  map[string]time.Time
	dropped  map[string]int
	interval time.Duration
}

var runtimePlugin = newRuntime(hostLog)

func newRuntime(log logFunc) *pluginRuntime {
	return &pluginRuntime{log: log, now: time.Now, lastLog: map[string]time.Time{}, dropped: map[string]int{}, interval: time.Minute}
}

type lifecycleRequest struct {
	ConfigYAML    []byte `json:"config_yaml"`
	SchemaVersion uint32 `json:"schema_version"`
}

type registration struct {
	SchemaVersion uint32             `json:"schema_version"`
	Metadata      pluginapi.Metadata `json:"metadata"`
	Capabilities  capabilities       `json:"capabilities"`
}

type capabilities struct {
	Scheduler                 bool `json:"scheduler"`
	SchedulerAcrossPriorities bool `json:"scheduler_across_priorities"`
}

// only the fields the decision needs; provider attributes and metadata are ignored
type pickRPC struct {
	Candidates []struct {
		ID string
	}
	Options struct {
		Headers  map[string][]string
		Metadata map[string]any
	}
	HostCallbackID string `json:"host_callback_id"`
}

type envelope struct {
	OK     bool `json:"ok"`
	Result any  `json:"result,omitempty"`
}

func ok(value any) ([]byte, error) { return json.Marshal(envelope{OK: true, Result: value}) }

func pluginRegistration() registration {
	return registration{
		SchemaVersion: pluginSchemaVersion,
		Metadata: pluginapi.Metadata{
			Name:    "account-scope",
			Version: pluginVersion,
			Author:  "tanguc",
			// the host refuses registrations without a repository URL; it is
			// metadata only and never fetched
			GitHubRepository: "https://github.com/tanguc/tosun-bulkhead",
			ConfigFields: []pluginapi.ConfigField{
				{Name: "scopes", Type: pluginapi.ConfigFieldTypeObject, Description: "Scope name to credential ID globs and client key SHA-256 hashes."},
				{Name: "default_scope", Type: pluginapi.ConfigFieldTypeString, Description: "Scope for credentials and requests that match no listed scope."},
				{Name: "pins", Type: pluginapi.ConfigFieldTypeObject, Description: "Pin name to a scope, credential ID globs inside it and client key SHA-256 hashes; pinned keys only reach those credentials."},
			},
		},
		Capabilities: capabilities{Scheduler: true, SchedulerAcrossPriorities: true},
	}
}

var (
	errProtocol = errors.New("account-scope: malformed request")
	errNoPolicy = errors.New("account-scope: no valid configuration loaded")
)

func (p *pluginRuntime) handle(method string, raw []byte) ([]byte, error) {
	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		return p.configure(method, raw)
	case pluginabi.MethodPluginShutdown:
		p.mu.Lock()
		p.policy = nil
		p.degraded = false
		p.mu.Unlock()
		return ok(struct{}{})
	case pluginabi.MethodPluginQuiesce, pluginabi.MethodSchedulerPickCancel:
		return ok(struct{}{})
	case pluginabi.MethodSchedulerPick:
		return p.pick(raw)
	default:
		return nil, fmt.Errorf("account-scope: unsupported method %s", method)
	}
}

func (p *pluginRuntime) configure(method string, raw []byte) ([]byte, error) {
	var req lifecycleRequest
	if len(raw) > maxConfigBytes*2 || json.Unmarshal(raw, &req) != nil {
		return nil, errProtocol
	}
	if req.SchemaVersion < pluginSchemaVersion {
		return nil, fmt.Errorf("account-scope: host schema %d is older than %d", req.SchemaVersion, pluginSchemaVersion)
	}
	pol, err := parsePolicy(req.ConfigYAML)
	if err != nil {
		p.mu.Lock()
		// a refused reconfigure keeps the previous registration on the host;
		// keep its globs but force every request to the default scope
		if p.policy != nil {
			p.degraded = true
		}
		hadPolicy := p.policy != nil
		p.mu.Unlock()
		p.logf("warn", "account-scope: configuration refused", "", map[string]any{"method": method, "error": err.Error(), "degraded": hadPolicy})
		return nil, fmt.Errorf("account-scope: invalid configuration: %w", err)
	}
	p.mu.Lock()
	p.policy = pol
	p.degraded = false
	p.mu.Unlock()
	p.logf("info", "account-scope: configuration loaded", "", pol.summary())
	return ok(pluginRegistration())
}

func (p *pluginRuntime) pick(raw []byte) ([]byte, error) {
	var req pickRPC
	if len(raw) > maxPickBytes || json.Unmarshal(raw, &req) != nil {
		return nil, errProtocol
	}
	p.mu.RLock()
	pol, degraded := p.policy, p.degraded
	p.mu.RUnlock()
	if pol == nil {
		return nil, errNoPolicy
	}
	ids := make([]string, len(req.Candidates))
	for i, c := range req.Candidates {
		ids[i] = c.ID
	}
	principal, _ := req.Options.Metadata[pluginapi.CallerScopeMetadataKey].(string)
	d := pol.decide(req.Options.Headers, strings.TrimSpace(principal), ids, degraded)
	for _, f := range d.findings {
		message := "account-scope: credential excluded"
		if d.reject != "" {
			message = "account-scope: request rejected"
		}
		p.logf("warn", message, req.HostCallbackID, withReason(f))
	}
	if d.reject != "" {
		reason := "account-scope: the client key cannot be assigned to a single credential scope"
		if d.reject == rejectUnexcludable {
			reason = "account-scope: a credential ID cannot be excluded safely"
		}
		return ok(pluginapi.SchedulerPickResponse{Handled: true, Reject: true, RejectCode: d.reject, RejectReason: reason})
	}
	return ok(pluginapi.SchedulerPickResponse{Handled: false, ExcludeCandidates: d.exclude})
}

func withReason(f finding) map[string]any {
	out := map[string]any{"reason": f.reason}
	for k, v := range f.fields {
		out[k] = v
	}
	return out
}

// logf rate limits warnings per reason so a misbehaving client cannot flood the log
func (p *pluginRuntime) logf(level, message, callbackID string, fields map[string]any) {
	if p.log == nil {
		return
	}
	if level == "warn" {
		key, _ := fields["reason"].(string)
		if key == "" {
			key = message
		}
		p.limitMu.Lock()
		now := p.now()
		if last, seen := p.lastLog[key]; seen && now.Sub(last) < p.interval {
			p.dropped[key]++
			p.limitMu.Unlock()
			return
		}
		if n := p.dropped[key]; n > 0 {
			fields["suppressed"] = n
		}
		p.lastLog[key] = now
		p.dropped[key] = 0
		p.limitMu.Unlock()
	}
	p.log(level, message, callbackID, fields)
}
