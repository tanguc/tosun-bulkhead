//go:build e2e

// End-to-end test against a real gateway built from the fork. Everything runs
// under /tmp/cas*, the gateway is confined to localhost by sandbox-exec, and
// every upstream is a mock in this process. Run with: go test -tags e2e ./e2e
package e2e

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	personalKey = "sk-e2e-personal-client-7f3a"
	workKey     = "sk-e2e-work-client-91bc"
	pinnedKey   = "sk-e2e-pinned-client-4d20"  // pin to personal-a inside the default scope
	nowhereKey  = "sk-e2e-nowhere-client-c81e" // pin whose globs match no credential
)

// sandbox: no outbound network except localhost, no mDNS (DNS) either
const sandboxProfile = `(version 1)(allow default)
(deny network-outbound (remote ip "*:*"))
(allow network-outbound (remote ip "localhost:*"))
(deny network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))`

type hit struct {
	group    string // path prefix, one per provider
	upstream string // upstream API key, one per credential
	session  string
}

type upstream struct {
	mu   sync.Mutex
	hits []hit
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &req)
	u.mu.Lock()
	u.hits = append(u.hits, hit{group: parts[0], upstream: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), session: r.Header.Get("X-Session-ID")})
	u.mu.Unlock()
	if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"id":"chatcmpl-e2e","object":"chat.completion","created":1,"model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"ok from %s"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}`, req.Model, parts[0])
}

func (u *upstream) snapshot() []hit {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]hit(nil), u.hits...)
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// mirrors the gateway's StableIDGenerator for an openai-compatibility key
// without proxy or connection pool; a wrong value makes the pooled checks fail
func compatID(provider, key, base string) string {
	h := sha256.New()
	h.Write([]byte("openai-compatibility:" + provider))
	for _, p := range []string{key, base, ""} {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return "openai-compatibility:" + provider + ":" + hex.EncodeToString(h.Sum(nil))[:12]
}

func goBuild(dir string, env []string, args ...string) error {
	cmd := exec.Command("go", append([]string{"build", "-trimpath"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), "GOFLAGS=-mod=readonly", "CGO_ENABLED=1"), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build %v in %s: %v\n%s", args, dir, err, out)
	}
	return nil
}

// built once for all tests
var serverBin, pluginLib string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		if _, err := os.Stat("/usr/bin/sandbox-exec"); err != nil {
			fmt.Println("skip: sandbox-exec not available")
			return 0
		}
		buildDir, err := os.MkdirTemp("/tmp", "casbin")
		if err != nil {
			fmt.Println(err)
			return 1
		}
		defer os.RemoveAll(buildDir)
		moduleDir, _ := filepath.Abs("..")
		forkDir := os.Getenv("TOSUN_GATEWAY_DIR")
		if forkDir == "" {
			// the gateway source the plugin builds against: the go.mod replace, or a go.work override
			cmd := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/tanguc/tosun-gateway")
			cmd.Dir = moduleDir
			out, err := cmd.Output()
			if err != nil {
				fmt.Println("locate gateway source:", err)
				return 1
			}
			forkDir = strings.TrimSpace(string(out))
		}
		serverBin = os.Getenv("TOSUN_GATEWAY_BIN")
		if serverBin == "" {
			serverBin = filepath.Join(buildDir, "tosun-gateway")
			if err := goBuild(forkDir, []string{"GOWORK=off"}, "-o", serverBin, "./cmd/server"); err != nil {
				fmt.Println(err)
				return 1
			}
		}
		pluginLib = filepath.Join(buildDir, "account-scope.dylib")
		if err := goBuild(moduleDir, nil, "-buildmode=c-shared", "-o", pluginLib, "."); err != nil {
			fmt.Println(err)
			return 1
		}
		return m.Run()
	}())
}

type mode int

const (
	modeScoped        mode = iota // plugin loaded and required
	modeControl                   // no plugin, nothing required
	modeBrokenBuild               // required plugin file is not a loadable library
	modeRefusedConfig             // required plugin refuses its config
)

type gateway struct {
	base    string
	logPath string
	scratch string
	cfgPath string
	up      *upstream
	exited  chan struct{}
	exitErr error
}

func startGateway(t *testing.T, m mode) *gateway {
	t.Helper()
	// short path: the gateway opens unix sockets under its home
	scratch, err := os.MkdirTemp("/tmp", "cas")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if os.Getenv("TOSUN_E2E_KEEP") == "" {
			_ = os.RemoveAll(scratch)
		}
	})
	for _, d := range []string{"home", "auths", "plugins"} {
		if err := os.MkdirAll(filepath.Join(scratch, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	lib := filepath.Join(scratch, "plugins", "account-scope.dylib")
	switch m {
	case modeBrokenBuild:
		// what a truncated or wrong-architecture build looks like to dlopen
		if err := os.WriteFile(lib, []byte("not a mach-o library"), 0o600); err != nil {
			t.Fatal(err)
		}
	case modeScoped, modeRefusedConfig:
		raw, err := os.ReadFile(pluginLib)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(lib, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pluginsEnabled := m != modeControl
	require := `["account-scope"]`
	if m == modeControl {
		require = "[]"
	}
	defaultScope := "personal"
	if m == modeRefusedConfig {
		defaultScope = "Not A Scope"
	}

	up := &upstream{}
	ul, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: up}
	go func() { _ = srv.Serve(ul) }()
	t.Cleanup(func() { _ = srv.Close() })
	upBase := "http://" + ul.Addr().String()

	port := freePort(t)
	mixBase := upBase + "/mixpool/v1"
	cfg := fmt.Sprintf(`config-version: 8
server:
  host: "127.0.0.1"
  port: %d
management:
  secret-key: ""
  disable-control-panel: true
access:
  api-keys: [%q, %q, %q, %q]
routing:
  strategy: "round-robin"
  session-affinity: true
  retry:
    request-retry: 0
    max-retry-interval: 0
oauth:
  auth-dir: %q
observability:
  logs:
    debug: false
    logging-to-file: false
    request-log: false
  usage:
    usage-statistics-enabled: false
api-keys:
  openai-compatibility:
    - name: personal-a
      base-url: %q
      keys: [{api-key: up-personal-a}]
      models: [{name: shared-up, alias: shared}, {name: personal-only-up, alias: personal-only}, {name: bare-model}]
    - name: personal-b
      base-url: %q
      keys: [{api-key: up-personal-b}]
      models: [{name: shared-up, alias: shared}, {name: bare-model}]
    - name: work-a
      base-url: %q
      keys: [{api-key: up-work-a}]
      models: [{name: shared-up, alias: shared}, {name: work-only-up, alias: work-only}]
    - name: work-b
      base-url: %q
      keys: [{api-key: up-work-b}]
      models: [{name: shared-up, alias: shared}, {name: work-only-up, alias: work-only}]
    - name: mixpool
      base-url: %q
      keys: [{api-key: up-mix-personal}, {api-key: up-mix-work}]
      models: [{name: pooled-up, alias: pooled}]
plugins:
  enabled: %t
  dir: %q
  require: %s
  configs:
    account-scope:
      enabled: true
      priority: 1
      scopes:
        work:
          credentials: ["openai-compatibility:work-*", %q]
          client_keys_sha256: [%q]
      default_scope: %q
      pins:
        personal-a-only:
          # the work glob must not widen the pin into the work scope
          credentials: ["openai-compatibility:personal-a:*", "openai-compatibility:work-a:*"]
          client_keys_sha256: [%q]
        nowhere:
          credentials: ["no-such-credential-*"]
          client_keys_sha256: [%q]
`, port, personalKey, workKey, pinnedKey, nowhereKey, filepath.Join(scratch, "auths"),
		upBase+"/personal-a/v1", upBase+"/personal-b/v1", upBase+"/work-a/v1", upBase+"/work-b/v1", mixBase,
		pluginsEnabled, filepath.Join(scratch, "plugins"), require, compatID("mixpool", "up-mix-work", mixBase), sha(workKey), defaultScope,
		sha(pinnedKey), sha(nowhereKey))
	cfgPath := filepath.Join(scratch, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(scratch, "gateway.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/sandbox-exec", "-p", sandboxProfile, serverBin, "-config", cfgPath, "-local-model")
	cmd.Dir = scratch
	cmd.Env = []string{"HOME=" + filepath.Join(scratch, "home"), "PATH=/usr/bin:/bin", "TMPDIR=" + scratch}
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	g := &gateway{base: fmt.Sprintf("http://127.0.0.1:%d", port), logPath: logPath, scratch: scratch, cfgPath: cfgPath, up: up, exited: make(chan struct{})}
	go func() { g.exitErr = cmd.Wait(); close(g.exited) }()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-g.exited:
		case <-time.After(10 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-g.exited
		}
		_ = logFile.Close()
		if out, err := exec.Command("pgrep", "-f", scratch).Output(); err == nil && len(bytes.TrimSpace(out)) > 0 {
			t.Errorf("processes left running under %s: %s", scratch, out)
		}
	})

	if m == modeBrokenBuild || m == modeRefusedConfig {
		return g
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		status, body := g.do(t, "GET", "/v1/models", map[string]string{"Authorization": "Bearer " + personalKey}, "")
		logText := g.log(t)
		// a registration the host refuses only logs a warning and leaves the
		// gateway running without any scheduler, so treat it as fatal here
		if strings.Contains(logText, "plugin account-scope returned invalid") || strings.Contains(logText, "plugin account-scope plugin.register failed") {
			t.Fatalf("host refused the plugin registration\n%s", tail(logText))
		}
		if status == 200 && strings.Contains(body, `"work-only"`) && strings.Contains(body, `"pooled"`) && (m == modeControl || strings.Contains(logText, "pluginhost: plugin registered")) {
			break
		}
		select {
		case <-g.exited:
			t.Fatalf("gateway exited before it was ready: %v\n%s", g.exitErr, tail(g.log(t)))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("gateway not ready (status %d)\n%s", status, g.log(t))
		}
		time.Sleep(250 * time.Millisecond)
	}
	return g
}

func (g *gateway) log(t *testing.T) string {
	raw, _ := os.ReadFile(g.logPath)
	return string(raw)
}

func (g *gateway) do(t *testing.T, method, path string, headers map[string]string, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, g.base+path, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// a distinct prompt per request; identical prompts share a derived session
// under session affinity and would pin every request to one credential
var nonce atomic.Int64

func prompt() string { return fmt.Sprintf("hi %d", nonce.Add(1)) }

func chatBody(model string) string {
	return fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`, model, prompt())
}

// send runs one request through the given route and returns the status and
// the upstream hits it produced
type route func(model string, headers map[string]string) (string, map[string]string, string)

func openaiChat(model string, h map[string]string) (string, map[string]string, string) {
	return "/v1/chat/completions", h, chatBody(model)
}

func claudeMessages(model string, h map[string]string) (string, map[string]string, string) {
	h["anthropic-version"] = "2023-06-01"
	return "/v1/messages", h, fmt.Sprintf(`{"model":%q,"max_tokens":16,"messages":[{"role":"user","content":%q}]}`, model, prompt())
}

func geminiGenerate(model string, h map[string]string) (string, map[string]string, string) {
	return "/v1beta/models/" + model + ":generateContent", h, fmt.Sprintf(`{"contents":[{"role":"user","parts":[{"text":%q}]}]}`, prompt())
}

var testMu sync.Mutex // requests are attributed to hits by ordering

func (g *gateway) send(t *testing.T, r route, model string, headers map[string]string) (int, []hit) {
	t.Helper()
	testMu.Lock()
	defer testMu.Unlock()
	before := len(g.up.snapshot())
	h := map[string]string{}
	for k, v := range headers {
		h[k] = v
	}
	path, h, body := r(model, h)
	status, _ := g.do(t, "POST", path, h, body)
	return status, g.up.snapshot()[before:]
}

func isWork(h hit) bool {
	return strings.HasPrefix(h.group, "work-") || h.upstream == "up-mix-work"
}

func TestAccountScopeEndToEnd(t *testing.T) {
	g := startGateway(t, modeScoped)

	personal := map[string]string{"Authorization": "Bearer " + personalKey}
	work := map[string]string{"Authorization": "Bearer " + workKey}

	expectOnly := func(t *testing.T, name string, r route, model string, h map[string]string, n int, wantWork bool, wantGroups ...string) {
		t.Helper()
		seen := map[string]int{}
		for i := 0; i < n; i++ {
			status, hits := g.send(t, r, model, h)
			if status != 200 || len(hits) != 1 {
				t.Fatalf("%s #%d: status %d hits %+v\n%s", name, i, status, hits, tail(g.log(t)))
			}
			if isWork(hits[0]) != wantWork {
				t.Fatalf("%s #%d: crossed scope, hit %+v", name, i, hits[0])
			}
			seen[hits[0].group+"/"+hits[0].upstream]++
		}
		for _, w := range wantGroups {
			if seen[w] == 0 {
				t.Fatalf("%s: never reached %s, distribution %v", name, w, seen)
			}
		}
		t.Logf("%s: %d requests, distribution %v", name, n, seen)
	}

	t.Run("personal key, shared model, only personal upstreams", func(t *testing.T) {
		expectOnly(t, "personal/shared", openaiChat, "shared", personal, 40, false, "personal-a/up-personal-a", "personal-b/up-personal-b")
	})
	t.Run("work key, shared model, only work upstreams", func(t *testing.T) {
		expectOnly(t, "work/shared", openaiChat, "shared", work, 40, true, "work-a/up-work-a", "work-b/up-work-b")
	})
	t.Run("one provider holding both scopes", func(t *testing.T) {
		expectOnly(t, "personal/pooled", openaiChat, "pooled", personal, 20, false, "mixpool/up-mix-personal")
		expectOnly(t, "work/pooled", openaiChat, "pooled", work, 20, true, "mixpool/up-mix-work")
	})
	t.Run("model served only by the other scope fails without reaching it", func(t *testing.T) {
		for i := 0; i < 10; i++ {
			if status, hits := g.send(t, openaiChat, "work-only", personal); status == 200 || len(hits) != 0 {
				t.Fatalf("personal key on work-only: status %d hits %+v", status, hits)
			}
			if status, hits := g.send(t, openaiChat, "personal-only", work); status == 200 || len(hits) != 0 {
				t.Fatalf("work key on personal-only: status %d hits %+v", status, hits)
			}
		}
		status, _ := g.send(t, openaiChat, "work-only", personal)
		t.Logf("personal key on work-only returns HTTP %d", status)
	})
	t.Run("work key in every header form", func(t *testing.T) {
		expectOnly(t, "authorization/openai", openaiChat, "shared", map[string]string{"Authorization": "Bearer " + workKey}, 6, true)
		expectOnly(t, "x-api-key/openai", openaiChat, "shared", map[string]string{"x-api-key": workKey}, 6, true)
		expectOnly(t, "x-api-key/claude", claudeMessages, "shared", map[string]string{"x-api-key": workKey}, 6, true)
		expectOnly(t, "x-goog-api-key/gemini", geminiGenerate, "shared", map[string]string{"x-goog-api-key": workKey}, 6, true)
		expectOnly(t, "x-goog-api-key/openai", openaiChat, "shared", map[string]string{"x-goog-api-key": workKey}, 6, true)
	})
	expectRejected := func(t *testing.T, name, path string, h map[string]string, body string) {
		t.Helper()
		for i := 0; i < 5; i++ {
			testMu.Lock()
			before := len(g.up.snapshot())
			status, resp := g.do(t, "POST", path, h, body)
			hits := g.up.snapshot()[before:]
			testMu.Unlock()
			if status == 200 || len(hits) != 0 {
				t.Fatalf("%s: status %d hits %+v", name, status, hits)
			}
			if i == 0 {
				t.Logf("%s: HTTP %d %s", name, status, strings.TrimSpace(resp))
			}
		}
	}
	gemini := func() string { return fmt.Sprintf(`{"contents":[{"role":"user","parts":[{"text":%q}]}]}`, prompt()) }
	t.Run("key only in the query string is rejected", func(t *testing.T) {
		expectRejected(t, "work ?key=", "/v1beta/models/shared:generateContent?key="+workKey, map[string]string{}, gemini())
		expectRejected(t, "personal ?key=", "/v1beta/models/shared:generateContent?key="+personalKey, map[string]string{}, gemini())
		expectRejected(t, "work ?key= beside an invalid header key", "/v1beta/models/shared:generateContent?key="+workKey, map[string]string{"x-goog-api-key": "not-a-client-key"}, gemini())
	})
	t.Run("keys from two scopes are rejected", func(t *testing.T) {
		expectRejected(t, "personal bearer + work x-api-key", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + personalKey, "x-api-key": workKey}, chatBody("shared"))
		expectRejected(t, "personal bearer + work x-goog-api-key", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + personalKey, "x-goog-api-key": workKey}, chatBody("shared"))
	})
	t.Run("a scope-like header does not select a scope", func(t *testing.T) {
		expectOnly(t, "personal key with X-Tosun-Scope work", openaiChat, "shared", map[string]string{"Authorization": "Bearer " + personalKey, "X-Tosun-Scope": "work"}, 6, false)
		expectOnly(t, "work key in two headers", openaiChat, "shared", map[string]string{"Authorization": "Bearer " + workKey, "x-api-key": workKey}, 6, true)
	})
	t.Run("session affinity holds inside each scope", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			key  string
			work bool
		}{{"personal", personalKey, false}, {"work", workKey, true}} {
			bound := map[string]bool{}
			for s := 0; s < 8; s++ {
				session := fmt.Sprintf("%s-session-%d", tc.name, s)
				h := map[string]string{"Authorization": "Bearer " + tc.key, "X-Session-ID": session}
				first := ""
				for i := 0; i < 5; i++ {
					status, hits := g.send(t, openaiChat, "shared", h)
					if status != 200 || len(hits) != 1 || isWork(hits[0]) != tc.work {
						t.Fatalf("%s: status %d hits %+v", session, status, hits)
					}
					if first == "" {
						first = hits[0].upstream
					} else if hits[0].upstream != first {
						t.Fatalf("%s moved from %s to %s", session, first, hits[0].upstream)
					}
				}
				bound[first] = true
			}
			if len(bound) < 2 {
				t.Fatalf("%s: all sessions bound to %v; affinity check is not meaningful", tc.name, bound)
			}
			t.Logf("%s: 8 sessions x 5 requests stayed bound, sessions spread over %v", tc.name, bound)
		}
	})
	t.Run("count_tokens with personal key never reaches work", func(t *testing.T) {
		testMu.Lock()
		before := len(g.up.snapshot())
		status, _ := g.do(t, "POST", "/v1/messages/count_tokens", map[string]string{"x-api-key": personalKey, "anthropic-version": "2023-06-01"}, `{"model":"work-only","messages":[{"role":"user","content":"hi"}]}`)
		hits := g.up.snapshot()[before:]
		testMu.Unlock()
		for _, h := range hits {
			if isWork(h) {
				t.Fatalf("count_tokens reached %+v", h)
			}
		}
		t.Logf("count_tokens personal key on work-only: HTTP %d, upstream hits %d", status, len(hits))
	})
	pinned := map[string]string{"Authorization": "Bearer " + pinnedKey}
	// expectGroups sends n requests that must all succeed on one of the given
	// provider/upstream pairs, and must reach each of them at least once
	expectGroups := func(t *testing.T, name string, r route, model string, h map[string]string, n int, want ...string) {
		t.Helper()
		seen := map[string]int{}
		for i := 0; i < n; i++ {
			status, hits := g.send(t, r, model, h)
			if status != 200 || len(hits) != 1 {
				t.Fatalf("%s #%d: status %d hits %+v\n%s", name, i, status, hits, tail(g.log(t)))
			}
			got := hits[0].group + "/" + hits[0].upstream
			if !slices.Contains(want, got) {
				t.Fatalf("%s #%d: reached %s, want only %v", name, i, got, want)
			}
			seen[got]++
		}
		for _, w := range want {
			if seen[w] == 0 {
				t.Fatalf("%s: never reached %s, distribution %v", name, w, seen)
			}
		}
		t.Logf("%s: %d requests, distribution %v", name, n, seen)
	}
	t.Run("pinned key, bare model, only its pinned provider", func(t *testing.T) {
		expectGroups(t, "pinned/bare-model", openaiChat, "bare-model", pinned, 40, "personal-a/up-personal-a")
		expectGroups(t, "pinned/bare-model/claude", claudeMessages, "bare-model", map[string]string{"x-api-key": pinnedKey}, 10, "personal-a/up-personal-a")
		expectGroups(t, "pinned/bare-model/gemini", geminiGenerate, "bare-model", map[string]string{"x-goog-api-key": pinnedKey}, 10, "personal-a/up-personal-a")
		// shared is also served by work-a, which a pin glob matches
		expectGroups(t, "pinned/shared", openaiChat, "shared", pinned, 40, "personal-a/up-personal-a")
	})
	t.Run("real client shape: upstream token in Authorization, pin key in x-api-key", func(t *testing.T) {
		// the bearer value is in no list and not a client key; the gateway
		// authenticates x-api-key, and the plugin must place the request in the pin
		h := map[string]string{"Authorization": "Bearer upstream-oauth-" + sha(prompt())[:24], "x-api-key": pinnedKey}
		expectGroups(t, "real-client/bare-model/claude", claudeMessages, "bare-model", h, 40, "personal-a/up-personal-a")
		expectGroups(t, "real-client/bare-model/openai", openaiChat, "bare-model", h, 20, "personal-a/up-personal-a")
		expectGroups(t, "real-client/shared/claude", claudeMessages, "shared", h, 20, "personal-a/up-personal-a")
		// an unlisted value beside the authenticated pin key is ignored even when
		// it is a valid client key; the plugin cannot tell it from an upstream token
		expectGroups(t, "pinned bearer + unlisted default x-api-key", openaiChat, "bare-model", map[string]string{"Authorization": "Bearer " + pinnedKey, "x-api-key": personalKey}, 20, "personal-a/up-personal-a")
	})
	t.Run("unpinned default key, bare model, both providers", func(t *testing.T) {
		expectGroups(t, "personal/bare-model", openaiChat, "bare-model", personal, 40, "personal-a/up-personal-a", "personal-b/up-personal-b")
	})
	t.Run("pinned key never reaches the other scope", func(t *testing.T) {
		for _, model := range []string{"work-only", "pooled"} {
			for i := 0; i < 10; i++ {
				if status, hits := g.send(t, openaiChat, model, pinned); status == 200 || len(hits) != 0 {
					t.Fatalf("pinned key on %s: status %d hits %+v", model, status, hits)
				}
			}
		}
	})
	t.Run("pin matching no credential gets no credential", func(t *testing.T) {
		for _, model := range []string{"bare-model", "shared", "work-only"} {
			for i := 0; i < 5; i++ {
				testMu.Lock()
				before := len(g.up.snapshot())
				status, body := g.do(t, "POST", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + nowhereKey}, chatBody(model))
				hits := g.up.snapshot()[before:]
				testMu.Unlock()
				if status != http.StatusServiceUnavailable || !strings.Contains(body, "auth_not_found") || len(hits) != 0 {
					t.Fatalf("nowhere pin on %s: HTTP %d %s hits %+v", model, status, strings.TrimSpace(body), hits)
				}
				if i == 0 && model == "bare-model" {
					t.Logf("nowhere pin: HTTP %d %s", status, strings.TrimSpace(body))
				}
			}
		}
	})
	t.Run("pin key beside another placement is rejected", func(t *testing.T) {
		// the authenticated key is the unlisted default key, so the pin key beside it conflicts
		expectRejected(t, "unpinned default bearer + pinned x-api-key", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + personalKey, "x-api-key": pinnedKey}, chatBody("bare-model"))
		expectRejected(t, "pinned bearer + work x-api-key", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + pinnedKey, "x-api-key": workKey}, chatBody("shared"))
		expectRejected(t, "two pins", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + pinnedKey, "x-api-key": nowhereKey}, chatBody("bare-model"))
	})
	t.Run("totals and logs", func(t *testing.T) {
		all := g.up.snapshot()
		workHits := 0
		for _, h := range all {
			if isWork(h) {
				workHits++
			}
		}
		t.Logf("upstream hits: %d total, %d work, %d personal", len(all), workHits, len(all)-workHits)
		logText := g.log(t)
		for _, secret := range []string{personalKey, workKey, pinnedKey, nowhereKey, sha(workKey), sha(personalKey), sha(pinnedKey), sha(nowhereKey)} {
			if strings.Contains(logText, secret) {
				t.Fatalf("gateway log contains a client key or its full hash")
			}
		}
		for _, reason := range []string{"client_key_not_in_headers", "mixed_client_keys"} {
			if !strings.Contains(logText, reason) {
				t.Fatalf("expected %s in the gateway log\n%s", reason, tail(logText))
			}
		}
	})
}

func tail(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 40 {
		lines = lines[len(lines)-40:]
	}
	return strings.Join(lines, "\n")
}

// control: the same gateway and traffic without the plugin must cross scopes,
// otherwise the isolation assertions above could pass vacuously
func TestControlWithoutPluginCrossesScopes(t *testing.T) {
	g := startGateway(t, modeControl)
	crossed := 0
	for i := 0; i < 20; i++ {
		status, hits := g.send(t, openaiChat, "shared", map[string]string{"Authorization": "Bearer " + personalKey})
		if status != 200 || len(hits) != 1 {
			t.Fatalf("control #%d: status %d hits %+v", i, status, hits)
		}
		if isWork(hits[0]) {
			crossed++
		}
	}
	if status, hits := g.send(t, openaiChat, "work-only", map[string]string{"Authorization": "Bearer " + personalKey}); status != 200 || len(hits) != 1 {
		t.Fatalf("control work-only: status %d hits %+v", status, hits)
	}
	if crossed == 0 {
		t.Fatal("without the plugin no personal request reached a work upstream; the test setup does not exercise isolation")
	}
	// the pinned key must spread over both bare-model providers here, or the
	// pin checks could pass vacuously
	unpinned := 0
	for i := 0; i < 20; i++ {
		status, hits := g.send(t, openaiChat, "bare-model", map[string]string{"Authorization": "Bearer " + pinnedKey})
		if status != 200 || len(hits) != 1 {
			t.Fatalf("control bare-model #%d: status %d hits %+v", i, status, hits)
		}
		if hits[0].group != "personal-a" {
			unpinned++
		}
	}
	if unpinned == 0 {
		t.Fatal("without the plugin the pinned key only reached personal-a; the test setup does not exercise pins")
	}
	t.Logf("control without plugin: %d of 20 personal requests reached work upstreams, work-only served to a personal key, %d of 20 pinned-key requests reached personal-b", crossed, unpinned)
}

// a required plugin that cannot register must stop the gateway from serving
func TestRequiredPluginMissingRefusesToStart(t *testing.T) {
	for name, m := range map[string]mode{"broken build": modeBrokenBuild, "refused config": modeRefusedConfig} {
		t.Run(name, func(t *testing.T) {
			g := startGateway(t, m)
			deadline := time.After(60 * time.Second)
			served := 0
		wait:
			for {
				select {
				case <-g.exited:
					break wait
				case <-deadline:
					t.Fatalf("gateway still running with a required plugin missing\n%s", tail(g.log(t)))
				default:
				}
				if status, hits := g.send(t, openaiChat, "shared", map[string]string{"Authorization": "Bearer " + personalKey}); status == 200 || len(hits) != 0 {
					served++
				}
				time.Sleep(100 * time.Millisecond)
			}
			if g.exitErr == nil {
				t.Fatal("gateway exited with status 0")
			}
			if served != 0 || len(g.up.snapshot()) != 0 {
				t.Fatalf("%d requests served, %d upstream hits", served, len(g.up.snapshot()))
			}
			if !strings.Contains(g.log(t), "required plugins are not active: account-scope") {
				t.Fatalf("refusal not explained in the log\n%s", tail(g.log(t)))
			}
			t.Logf("%s: gateway exited (%v), no request served", name, g.exitErr)
		})
	}
}

// a required plugin that goes away at runtime must make every request fail
func TestRequiredPluginDeactivatedAtRuntime(t *testing.T) {
	g := startGateway(t, modeScoped)
	personal := map[string]string{"Authorization": "Bearer " + personalKey}
	if status, hits := g.send(t, openaiChat, "shared", personal); status != 200 || len(hits) != 1 {
		t.Fatalf("baseline: status %d hits %+v", status, hits)
	}
	raw, err := os.ReadFile(g.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	disabled := strings.Replace(string(raw), "    account-scope:\n      enabled: true", "    account-scope:\n      enabled: false", 1)
	if disabled == string(raw) {
		t.Fatal("could not disable the plugin in the config")
	}
	// the config watcher starts after the listener; an earlier edit is missed
	for deadline := time.Now().Add(30 * time.Second); !strings.Contains(g.log(t), "file watcher started"); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("config watcher never started\n%s", tail(g.log(t)))
		}
	}
	deadline := time.Now().Add(30 * time.Second)
	lastWrite := time.Time{}
	for {
		if time.Since(lastWrite) > 5*time.Second {
			if err := os.WriteFile(g.cfgPath, []byte(disabled), 0o600); err != nil {
				t.Fatal(err)
			}
			lastWrite = time.Now()
		}
		if status, _ := g.send(t, openaiChat, "shared", personal); status != 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("requests still served 30s after disabling the plugin\n%s", tail(g.log(t)))
		}
		time.Sleep(200 * time.Millisecond)
	}
	before := len(g.up.snapshot())
	for _, h := range []map[string]string{personal, {"Authorization": "Bearer " + workKey}} {
		for i := 0; i < 10; i++ {
			testMu.Lock()
			status, body := g.do(t, "POST", "/v1/chat/completions", h, chatBody("shared"))
			testMu.Unlock()
			if status != http.StatusServiceUnavailable || !strings.Contains(body, "required plugin account-scope is not active") {
				t.Fatalf("after disabling: HTTP %d %s", status, body)
			}
		}
	}
	if hits := g.up.snapshot()[before:]; len(hits) != 0 {
		t.Fatalf("upstream reached after disabling the plugin: %+v", hits)
	}
	t.Log("after disabling the plugin: 20 of 20 requests got 503, no upstream hit")
}
