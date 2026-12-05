package main

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

const (
	workKey     = "sk-client-work-0001"
	personalKey = "sk-client-personal-0001"
	otherKey    = "sk-client-unlisted-0001"
)

func keyHash(k string) string {
	s := sha256.Sum256([]byte(k))
	return hex.EncodeToString(s[:])
}

func baseConfig() string {
	return `enabled: true
priority: 1
scopes:
  work:
    credentials: ["claude-*@work.example.json", "copilot-*.json"]
    client_keys_sha256: ["` + keyHash(workKey) + `"]
default_scope: personal
`
}

func mustPolicy(t *testing.T, cfg string) *policy {
	t.Helper()
	p, err := parsePolicy([]byte(cfg))
	if err != nil {
		t.Fatalf("parsePolicy: %v", err)
	}
	return p
}

// candidate IDs shaped like the live auth dir
var (
	workClaude      = "claude-3f9a1c-someone@work.example.json"
	workCopilot     = "copilot-123456.json"
	personalClaude  = "claude-77aa00-owner@example.org.json"
	personalCodex   = "codex-owner@example.org-pro.json"
	personalXAI     = "xai-OWNER@EXAMPLE.ORG.json"
	personalAG      = "antigravity-owner@example.org.json"
	personalAPIKey  = "claude:apikey:0123456789ab"
	personalCompat  = "openai-compatibility:nanogpt:abcdef012345"
	allCandidateIDs = []string{workClaude, workCopilot, personalClaude, personalCodex, personalXAI, personalAG, personalAPIKey, personalCompat}
	workIDs         = []string{workClaude, workCopilot}
)

func personalIDs() []string {
	var out []string
	for _, id := range allCandidateIDs {
		if !slices.Contains(workIDs, id) {
			out = append(out, id)
		}
	}
	return out
}

func allowed(d decision, ids []string) []string {
	var out []string
	for _, id := range ids {
		if !slices.Contains(d.exclude, id) {
			out = append(out, id)
		}
	}
	return out
}

func bearer(k string) map[string][]string {
	return map[string][]string{"Authorization": {"Bearer " + k}}
}

func TestCallerScopeMatchesHostFormula(t *testing.T) {
	// value produced by the host's session.CallerScope("sk-client-work-0001")
	sum := sha256.Sum256([]byte("tosun-gateway:caller-scope:v1\x00" + workKey))
	if got := callerScope("  " + workKey + " "); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("callerScope = %s", got)
	}
}

func TestCandidateClassification(t *testing.T) {
	p := mustPolicy(t, baseConfig())
	for _, id := range workIDs {
		if s, _ := p.candidateScope(id); s != "work" {
			t.Errorf("%s classified %q, want work", id, s)
		}
	}
	for _, id := range personalIDs() {
		if s, _ := p.candidateScope(id); s != "personal" {
			t.Errorf("%s classified %q, want personal", id, s)
		}
	}
	// a credential in an auth subdirectory has a path ID; '*' does not cross '/'
	if s, _ := p.candidateScope("sub/claude-1-someone@work.example.json"); s != "personal" {
		t.Errorf("subdirectory ID classified %q; README documents this as personal", s)
	}
}

func TestPersonalRequestNeverGetsWorkCandidate(t *testing.T) {
	p := mustPolicy(t, baseConfig())
	cases := map[string]struct {
		headers   map[string][]string
		principal string
	}{
		"unlisted bearer":              {bearer(otherKey), callerScope(otherKey)},
		"unlisted x-api-key":           {map[string][]string{"X-Api-Key": {personalKey}}, callerScope(personalKey)},
		"no host identity, no key":     {nil, ""},
		"no host identity, unlisted":   {bearer(otherKey), ""},
		"scope-like header is ignored": {map[string][]string{"Authorization": {"Bearer " + otherKey}, "X-Tosun-Scope": {"work"}}, callerScope(otherKey)},
	}
	for name, c := range cases {
		d := p.decide(c.headers, c.principal, allCandidateIDs, false)
		if d.scope != "personal" || d.reject != "" {
			t.Fatalf("%s: scope %q reject %q", name, d.scope, d.reject)
		}
		if got := allowed(d, allCandidateIDs); !slices.Equal(got, personalIDs()) {
			t.Fatalf("%s: allowed %v", name, got)
		}
	}
}

func TestWorkRequestNeverGetsPersonalCandidate(t *testing.T) {
	p := mustPolicy(t, baseConfig())
	principal := callerScope(workKey)
	for name, h := range map[string]map[string][]string{
		"bearer":            bearer(workKey),
		"bearer lower case": {"authorization": {"bearer " + workKey}},
		"raw authorization": {"Authorization": {workKey}},
		"x-api-key":         {"X-Api-Key": {workKey}},
		"x-goog-api-key":    {"x-goog-api-key": {workKey}},
		"same key twice":    {"Authorization": {"Bearer " + workKey}, "X-Api-Key": {workKey}},
	} {
		for _, pr := range []string{principal, ""} {
			d := p.decide(h, pr, allCandidateIDs, false)
			if d.scope != "work" || d.reject != "" {
				t.Fatalf("%s (principal %t): scope %q reject %q", name, pr != "", d.scope, d.reject)
			}
			if got := allowed(d, allCandidateIDs); !slices.Equal(got, workIDs) {
				t.Fatalf("%s: allowed %v", name, got)
			}
		}
	}
}

func TestWorkOnlyModelWithPersonalKeyExcludesEverything(t *testing.T) {
	p := mustPolicy(t, baseConfig())
	d := p.decide(bearer(otherKey), callerScope(otherKey), workIDs, false)
	if len(allowed(d, workIDs)) != 0 || d.reject != "" {
		t.Fatalf("allowed %v reject %q", allowed(d, workIDs), d.reject)
	}
}

func TestDoubtfulRequestsAreRejected(t *testing.T) {
	cfg := strings.Replace(baseConfig(), "default_scope: personal", `  personal:
    client_keys_sha256: ["`+keyHash(personalKey)+`"]
default_scope: personal`, 1)
	p := mustPolicy(t, cfg)
	cases := map[string]struct {
		headers   map[string][]string
		principal string
		reason    string
	}{
		// the host authenticated a key that no header carries: ?key= in the query
		"work key only in query":                             {nil, callerScope(workKey), reasonKeyNotVisible},
		"unlisted key only in query":                         {nil, callerScope(otherKey), reasonKeyNotVisible},
		"query key beside an unrelated header":               {bearer(otherKey), callerScope(workKey), reasonKeyNotVisible},
		"personal principal with work key in another header": {map[string][]string{"Authorization": {"Bearer " + otherKey}, "X-Api-Key": {workKey}}, callerScope(otherKey), reasonMixedKeys},
		"keys of two scopes":                                 {map[string][]string{"Authorization": {"Bearer " + personalKey}, "X-Api-Key": {workKey}}, callerScope(personalKey), reasonMixedKeys},
		"keys of two scopes, no host identity":               {map[string][]string{"Authorization": {"Bearer " + personalKey}, "X-Api-Key": {workKey}}, "", reasonMixedKeys},
	}
	for name, c := range cases {
		d := p.decide(c.headers, c.principal, allCandidateIDs, false)
		if d.reject != rejectUnplaceable || len(d.exclude) != 0 {
			t.Fatalf("%s: reject %q exclude %v", name, d.reject, d.exclude)
		}
		if len(d.findings) != 1 || d.findings[0].reason != c.reason {
			t.Fatalf("%s: findings %+v, want %s", name, d.findings, c.reason)
		}
	}
	// a listed personal key alone stays personal
	if d := p.decide(bearer(personalKey), callerScope(personalKey), allCandidateIDs, false); d.reject != "" || d.scope != "personal" {
		t.Fatalf("personal key: %+v", d)
	}
}

func TestOverlappingGlobsExcludeOnlyTheAmbiguousCredential(t *testing.T) {
	cfg := `scopes:
  work:
    credentials: ["claude-*@work.example.json", "copilot-*.json"]
    client_keys_sha256: ["` + keyHash(workKey) + `"]
  acme:
    credentials: ["claude-*.json"]
default_scope: personal
`
	p := mustPolicy(t, cfg)
	if s, m := p.candidateScope(workClaude); s != "" || len(m) != 2 {
		t.Fatalf("overlap: scope %q matched %v", s, m)
	}
	ids := []string{workClaude, workCopilot, personalCodex, "claude-1-x@acme.json"}
	d := p.decide(bearer(workKey), callerScope(workKey), ids, false)
	if d.scope != "work" || d.reject != "" {
		t.Fatalf("scope %q reject %q", d.scope, d.reject)
	}
	if got := allowed(d, ids); !slices.Equal(got, []string{workCopilot}) {
		t.Fatalf("work allowed %v", got)
	}
	if len(d.findings) != 1 || d.findings[0].reason != reasonAmbiguousCand {
		t.Fatalf("findings %+v", d.findings)
	}
	d = p.decide(bearer(otherKey), callerScope(otherKey), ids, false)
	if got := allowed(d, ids); !slices.Equal(got, []string{personalCodex}) {
		t.Fatalf("personal allowed %v", got)
	}
	// globs that overlap inside one scope are fine
	same := mustPolicy(t, strings.Replace(baseConfig(), `"copilot-*.json"]`, `"copilot-*.json", "claude-*"]`, 1))
	if s, _ := same.candidateScope(workClaude); s != "work" {
		t.Fatalf("same-scope overlap: %q", s)
	}
}

func TestEmptyCandidateList(t *testing.T) {
	p := mustPolicy(t, baseConfig())
	for _, ids := range [][]string{nil, {}} {
		d := p.decide(bearer(workKey), callerScope(workKey), ids, false)
		if len(d.exclude) != 0 || d.reject != "" {
			t.Fatalf("exclude %v reject %q", d.exclude, d.reject)
		}
	}
}

func TestDegradedRejectsEverything(t *testing.T) {
	p := mustPolicy(t, baseConfig())
	for _, h := range []map[string][]string{bearer(workKey), bearer(otherKey), nil} {
		if d := p.decide(h, "", allCandidateIDs, true); d.reject != rejectUnplaceable || len(d.exclude) != 0 {
			t.Fatalf("degraded: %+v", d)
		}
	}
}

func TestUnexcludableIDRejects(t *testing.T) {
	p := mustPolicy(t, baseConfig())
	// the host compares IDs untrimmed against a trimmed exclusion set
	ids := []string{workClaude, personalCodex + " "}
	if d := p.decide(bearer(workKey), callerScope(workKey), ids, false); d.reject != rejectUnexcludable {
		t.Fatal("padded out-of-scope ID must reject")
	}
	// padded but in scope: nothing to exclude, no reject
	if d := p.decide(bearer(otherKey), callerScope(otherKey), []string{" " + personalCodex}, false); d.reject != "" {
		t.Fatal("in-scope padded ID must not reject")
	}
}

func TestInvalidConfigs(t *testing.T) {
	h := keyHash(workKey)
	bad := map[string]string{
		"empty":           ``,
		"not yaml":        `scopes: [`,
		"unknown field":   baseConfig() + "extra: 1\n",
		"tag_header gone": baseConfig() + "tag_header: X-Tosun-Scope\n",
		"two documents":   baseConfig() + "---\ndefault_scope: x\n",
		"no default":      "scopes:\n  work:\n    credentials: [\"a\"]\n",
		"bad default":     "scopes:\n  work:\n    credentials: [\"a\"]\ndefault_scope: Personal\n",
		"no other scope":  "default_scope: personal\n",
		"only default":    "scopes:\n  personal:\n    credentials: [\"a\"]\ndefault_scope: personal\n",
		"no credentials":  "scopes:\n  work:\n    client_keys_sha256: [\"" + h + "\"]\ndefault_scope: personal\n",
		"empty glob":      "scopes:\n  work:\n    credentials: [\" \"]\ndefault_scope: personal\n",
		"bad glob":        "scopes:\n  work:\n    credentials: [\"claude-[\"]\ndefault_scope: personal\n",
		"bad scope name":  "scopes:\n  Work:\n    credentials: [\"a\"]\ndefault_scope: personal\n",
		"raw key as hash": "scopes:\n  work:\n    credentials: [\"a\"]\n    client_keys_sha256: [\"" + workKey + "\"]\ndefault_scope: personal\n",
		"short hash":      "scopes:\n  work:\n    credentials: [\"a\"]\n    client_keys_sha256: [\"abcd\"]\ndefault_scope: personal\n",
		"hash two scopes": "scopes:\n  work:\n    credentials: [\"a\"]\n    client_keys_sha256: [\"" + h + "\"]\n  acme:\n    credentials: [\"b\"]\n    client_keys_sha256: [\"" + strings.ToUpper(h) + "\"]\ndefault_scope: personal\n",
		"too large":       baseConfig() + "# " + strings.Repeat("x", maxConfigBytes) + "\n",
	}
	for name, cfg := range bad {
		if _, err := parsePolicy([]byte(cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), workKey) {
			t.Errorf("%s: error echoes a key", name)
		}
	}
}

func TestUpperCaseHashAccepted(t *testing.T) {
	p := mustPolicy(t, strings.Replace(baseConfig(), keyHash(workKey), strings.ToUpper(keyHash(workKey)), 1))
	if s, _ := p.requestScope(bearer(workKey), callerScope(workKey)); s != "work" {
		t.Fatalf("scope %q", s)
	}
}
