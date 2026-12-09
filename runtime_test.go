package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tanguc/tosun-gateway/sdk/pluginabi"
	"github.com/tanguc/tosun-gateway/sdk/pluginapi"
)

type logLine struct {
	level, message string
	fields         map[string]any
}

type capture struct {
	mu    sync.Mutex
	lines []logLine
}

func (c *capture) log(level, message, _ string, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, logLine{level, message, fields})
}

func (c *capture) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for _, l := range c.lines {
		raw, _ := json.Marshal(l.fields)
		fmt.Fprintf(&b, "%s %s %s\n", l.level, l.message, raw)
	}
	return b.String()
}

func lifecycle(cfg string, schema uint32) []byte {
	raw, _ := json.Marshal(lifecycleRequest{ConfigYAML: []byte(cfg), SchemaVersion: schema})
	return raw
}

func registered(t *testing.T) (*pluginRuntime, *capture) {
	t.Helper()
	c := &capture{}
	p := newRuntime(c.log)
	out, err := p.handle(pluginabi.MethodPluginRegister, lifecycle(baseConfig(), pluginabi.SchemaVersion))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	var env struct {
		OK     bool
		Result struct {
			SchemaVersion uint32 `json:"schema_version"`
			Metadata      pluginapi.Metadata
			Capabilities  map[string]bool
		}
	}
	if json.Unmarshal(out, &env) != nil || !env.OK || !env.Result.Capabilities["scheduler"] || !env.Result.Capabilities["scheduler_across_priorities"] || env.Result.SchemaVersion != pluginSchemaVersion {
		t.Fatalf("registration %s", out)
	}
	// the host drops a registration missing any of these and then runs with
	// no scheduler at all, which would silently remove the isolation
	m := env.Result.Metadata
	if m.Name == "" || m.Version == "" || m.Author == "" || m.GitHubRepository == "" {
		t.Fatalf("metadata the host requires is missing: %+v", m)
	}
	return p, c
}

// hostPrincipal returns the caller_scope the host would attach: the first valid
// key in its order authorization, x-goog-api-key, x-api-key
func hostPrincipal(headers map[string][]string) string {
	for _, name := range []string{"authorization", "x-goog-api-key", "x-api-key"} {
		for k, values := range headers {
			if strings.EqualFold(k, name) && len(values) > 0 {
				v := strings.TrimSpace(values[0])
				if name == "authorization" {
					v = bearerToken(v)
				}
				return callerScope(v)
			}
		}
	}
	return ""
}

func pickReq(headers map[string][]string, ids ...string) []byte {
	return pickReqAs(headers, hostPrincipal(headers), ids...)
}

func pickReqAs(headers map[string][]string, principal string, ids ...string) []byte {
	meta := map[string]any{"selection_id": "x"}
	if principal != "" {
		meta[pluginapi.CallerScopeMetadataKey] = principal
	}
	req := pluginapi.SchedulerPickRequest{Model: "m", Options: pluginapi.SchedulerOptions{Headers: headers, Metadata: meta}}
	for _, id := range ids {
		req.Candidates = append(req.Candidates, pluginapi.SchedulerAuthCandidate{ID: id, Provider: "claude", Priority: 0, Attributes: map[string]string{"path": "/x"}})
	}
	raw, _ := json.Marshal(struct {
		pluginapi.SchedulerPickRequest
		HostCallbackID string `json:"host_callback_id"`
	}{req, "cb-1"})
	return raw
}

// decodePick reads the response exactly as the host does
func decodePick(t *testing.T, out []byte) pluginapi.SchedulerPickResponse {
	t.Helper()
	var env pluginabi.Envelope
	if err := json.Unmarshal(out, &env); err != nil || !env.OK {
		t.Fatalf("envelope %s", out)
	}
	var resp pluginapi.SchedulerPickResponse
	if err := json.Unmarshal(env.Result, &resp); err != nil {
		t.Fatalf("result %s: %v", env.Result, err)
	}
	return resp
}

func TestPickRoundTrip(t *testing.T) {
	p, _ := registered(t)
	out, err := p.handle(pluginabi.MethodSchedulerPick, pickReq(bearer(otherKey), allCandidateIDs...))
	if err != nil {
		t.Fatal(err)
	}
	resp := decodePick(t, out)
	if resp.Handled || resp.Reject || resp.AuthID != "" || resp.DelegateBuiltin != "" {
		t.Fatalf("plugin must only exclude: %+v", resp)
	}
	if !slices.Equal(resp.ExcludeCandidates, workIDs) {
		t.Fatalf("exclude %v", resp.ExcludeCandidates)
	}
	out, _ = p.handle(pluginabi.MethodSchedulerPick, pickReq(map[string][]string{"X-Goog-Api-Key": {workKey}}, allCandidateIDs...))
	if resp := decodePick(t, out); !slices.Equal(resp.ExcludeCandidates, personalIDs()) {
		t.Fatalf("work exclude %v", resp.ExcludeCandidates)
	}
}

func TestRegisterRefusals(t *testing.T) {
	c := &capture{}
	p := newRuntime(c.log)
	if _, err := p.handle(pluginabi.MethodPluginRegister, lifecycle("scopes: [", pluginabi.SchemaVersion)); err == nil {
		t.Fatal("invalid config registered")
	}
	if _, err := p.handle(pluginabi.MethodPluginRegister, lifecycle(baseConfig(), pluginSchemaVersion-1)); err == nil {
		t.Fatal("old host schema registered")
	}
	if _, err := p.handle(pluginabi.MethodPluginRegister, []byte("{")); err == nil {
		t.Fatal("malformed lifecycle registered")
	}
	// never registered: a pick must fail, not return an empty exclusion
	if _, err := p.handle(pluginabi.MethodSchedulerPick, pickReq(nil, workClaude)); err == nil {
		t.Fatal("pick without policy succeeded")
	}
}

func TestReconfigureInvalidDegradesThenRecovers(t *testing.T) {
	p, c := registered(t)
	if _, err := p.handle(pluginabi.MethodPluginReconfigure, lifecycle("scopes: {}\n", pluginabi.SchemaVersion)); err == nil {
		t.Fatal("invalid reconfigure accepted")
	}
	for _, h := range []map[string][]string{bearer(workKey), bearer(otherKey)} {
		out, _ := p.handle(pluginabi.MethodSchedulerPick, pickReq(h, allCandidateIDs...))
		if resp := decodePick(t, out); !resp.Handled || !resp.Reject || resp.RejectCode != rejectUnplaceable {
			t.Fatalf("degraded plugin must reject, got %+v", resp)
		}
	}
	if !strings.Contains(c.text(), reasonConfigRejected) {
		t.Fatalf("no degraded warning:\n%s", c.text())
	}
	if _, err := p.handle(pluginabi.MethodPluginReconfigure, lifecycle(baseConfig(), pluginabi.SchemaVersion)); err != nil {
		t.Fatal(err)
	}
	out, _ := p.handle(pluginabi.MethodSchedulerPick, pickReq(bearer(workKey), allCandidateIDs...))
	if resp := decodePick(t, out); resp.Reject || !slices.Equal(resp.ExcludeCandidates, personalIDs()) {
		t.Fatalf("recovered work request excluded %v", resp.ExcludeCandidates)
	}
}

func TestShutdownFailsClosed(t *testing.T) {
	p, _ := registered(t)
	if _, err := p.handle(pluginabi.MethodPluginShutdown, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := p.handle(pluginabi.MethodSchedulerPick, pickReq(nil, workClaude)); err == nil {
		t.Fatal("pick after shutdown succeeded")
	}
}

func TestMalformedPickFails(t *testing.T) {
	p, _ := registered(t)
	for _, raw := range [][]byte{nil, []byte("{"), []byte(`{"Candidates":"x"}`)} {
		if _, err := p.handle(pluginabi.MethodSchedulerPick, raw); err == nil {
			t.Fatalf("malformed pick %q succeeded", raw)
		}
	}
	if _, err := p.handle("model.route", nil); err == nil {
		t.Fatal("unsupported method succeeded")
	}
}

func TestPaddedIDRejects(t *testing.T) {
	p, _ := registered(t)
	out, _ := p.handle(pluginabi.MethodSchedulerPick, pickReq(bearer(workKey), workClaude, personalCodex+" "))
	if resp := decodePick(t, out); !resp.Handled || !resp.Reject || resp.RejectCode != rejectUnexcludable {
		t.Fatalf("want reject, got %+v", resp)
	}
}

func TestQueryKeyRejected(t *testing.T) {
	p, _ := registered(t)
	// the host authenticated ?key=<work key>; no header carries it
	out, _ := p.handle(pluginabi.MethodSchedulerPick, pickReqAs(nil, callerScope(workKey), allCandidateIDs...))
	if resp := decodePick(t, out); !resp.Handled || !resp.Reject || resp.RejectCode != rejectUnplaceable || len(resp.ExcludeCandidates) != 0 {
		t.Fatalf("want reject, got %+v", resp)
	}
}

func TestLogsCarryNoSecrets(t *testing.T) {
	p, c := registered(t)
	secretTag := "tag-value-that-must-not-appear"
	reqs := [][]byte{
		pickReq(map[string][]string{"Authorization": {"Bearer " + otherKey}, "X-Api-Key": {workKey}, "X-Tosun-Scope": {secretTag}}, allCandidateIDs...),
		pickReqAs(map[string][]string{"X-Tosun-Scope": {secretTag}}, callerScope(workKey), allCandidateIDs...),
	}
	for _, r := range reqs {
		if _, err := p.handle(pluginabi.MethodSchedulerPick, r); err != nil {
			t.Fatal(err)
		}
	}
	text := c.text()
	if !strings.Contains(text, reasonMixedKeys) || !strings.Contains(text, reasonKeyNotVisible) {
		t.Fatalf("expected both rejection reasons:\n%s", text)
	}
	for _, s := range []string{workKey, otherKey, secretTag, keyHash(workKey), callerScope(workKey), "Bearer", "@work.example"} {
		if strings.Contains(text, s) {
			t.Fatalf("log contains %q:\n%s", s, text)
		}
	}
}

func TestWarningRateLimit(t *testing.T) {
	p, c := registered(t)
	now := time.Unix(1000, 0)
	p.now = func() time.Time { return now }
	unknown := pickReqAs(nil, callerScope(workKey), personalCodex)
	count := func() int { return strings.Count(c.text(), reasonKeyNotVisible) }
	for i := 0; i < 50; i++ {
		_, _ = p.handle(pluginabi.MethodSchedulerPick, unknown)
	}
	if count() != 1 {
		t.Fatalf("want 1 warning, got %d", count())
	}
	now = now.Add(2 * time.Minute)
	_, _ = p.handle(pluginabi.MethodSchedulerPick, unknown)
	if count() != 2 || !strings.Contains(c.text(), `"suppressed":49`) {
		t.Fatalf("after interval:\n%s", c.text())
	}
}

func TestConcurrentPicksAndReconfigure(t *testing.T) {
	p, _ := registered(t)
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(work bool) {
			defer wg.Done()
			h := bearer(otherKey)
			want := workIDs
			if work {
				h, want = bearer(workKey), personalIDs()
			}
			for i := 0; i < 200; i++ {
				out, err := p.handle(pluginabi.MethodSchedulerPick, pickReq(h, allCandidateIDs...))
				if err != nil {
					errs <- err.Error()
					return
				}
				var env pluginabi.Envelope
				_ = json.Unmarshal(out, &env)
				var resp pluginapi.SchedulerPickResponse
				_ = json.Unmarshal(env.Result, &resp)
				if !slices.Equal(resp.ExcludeCandidates, want) {
					errs <- fmt.Sprintf("excluded %v", resp.ExcludeCandidates)
					return
				}
			}
		}(g%2 == 0)
	}
	for i := 0; i < 50; i++ {
		if _, err := p.handle(pluginabi.MethodPluginReconfigure, lifecycle(baseConfig(), pluginabi.SchemaVersion)); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

func TestPinPickRoundTrip(t *testing.T) {
	p, c := registered(t)
	out, err := p.handle(pluginabi.MethodPluginReconfigure, lifecycle(pinConfig(), pluginabi.SchemaVersion))
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Result struct{ Metadata pluginapi.Metadata }
	}
	if json.Unmarshal(out, &env) != nil || env.Result.Metadata.Version != "0.2.0" || !slices.ContainsFunc(env.Result.Metadata.ConfigFields, func(f pluginapi.ConfigField) bool { return f.Name == "pins" }) {
		t.Fatalf("registration %s", out)
	}
	if !strings.Contains(c.text(), `"pins":["ghost","laptop","team-a"]`) {
		t.Fatalf("summary does not list pins:\n%s", c.text())
	}
	want := map[string][]string{laptopKey: laptopIDs, teamKey: teamIDs, ghostKey: nil, otherKey: personalIDs(), workKey: workIDs}
	for key, allow := range want {
		out, err := p.handle(pluginabi.MethodSchedulerPick, pickReq(bearer(key), allCandidateIDs...))
		if err != nil {
			t.Fatal(err)
		}
		resp := decodePick(t, out)
		if resp.Handled || resp.Reject {
			t.Fatalf("plugin must only exclude: %+v", resp)
		}
		var got []string
		for _, id := range allCandidateIDs {
			if !slices.Contains(resp.ExcludeCandidates, id) {
				got = append(got, id)
			}
		}
		if !slices.Equal(got, allow) {
			t.Fatalf("allowed %v, want %v", got, allow)
		}
	}
	out, _ = p.handle(pluginabi.MethodSchedulerPick, pickReq(map[string][]string{"Authorization": {"Bearer " + laptopKey}, "X-Api-Key": {personalKey}}, allCandidateIDs...))
	if resp := decodePick(t, out); !resp.Handled || !resp.Reject || resp.RejectCode != rejectUnplaceable || len(resp.ExcludeCandidates) != 0 {
		t.Fatalf("mixed pin keys: %+v", resp)
	}
}

func TestPinLogsCarryNoSecrets(t *testing.T) {
	p, c := registered(t)
	if _, err := p.handle(pluginabi.MethodPluginReconfigure, lifecycle(pinConfig(), pluginabi.SchemaVersion)); err != nil {
		t.Fatal(err)
	}
	reqs := [][]byte{
		pickReq(map[string][]string{"Authorization": {"Bearer " + laptopKey}, "X-Api-Key": {teamKey}}, allCandidateIDs...),
		pickReq(map[string][]string{"Authorization": {"Bearer " + laptopKey}, "X-Api-Key": {otherKey}}, allCandidateIDs...),
		pickReq(bearer(laptopKey), personalClaude, personalXAI+" "),
		pickReqAs(nil, callerScope(teamKey), allCandidateIDs...),
	}
	for _, r := range reqs {
		if _, err := p.handle(pluginabi.MethodSchedulerPick, r); err != nil {
			t.Fatal(err)
		}
	}
	text := c.text()
	for _, reason := range []string{reasonMixedKeys, reasonUnexcludableCand, reasonKeyNotVisible} {
		if !strings.Contains(text, reason) {
			t.Fatalf("expected %s:\n%s", reason, text)
		}
	}
	for _, s := range []string{laptopKey, teamKey, otherKey, keyHash(laptopKey), keyHash(teamKey), callerScope(teamKey), "Bearer", "@example.org", "xai-", "claude-*", "copilot-"} {
		if strings.Contains(text, s) {
			t.Fatalf("log contains %q:\n%s", s, text)
		}
	}
}
