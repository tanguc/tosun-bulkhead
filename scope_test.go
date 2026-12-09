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
	if s, _ := p.requestScope(bearer(workKey), callerScope(workKey)); s.scope != "work" {
		t.Fatalf("scope %q", s)
	}
}

const (
	laptopKey  = "sk-client-pin-laptop-0001"
	laptopKey2 = "sk-client-pin-laptop-0002"
	teamKey    = "sk-client-pin-team-a-0001"
	ghostKey   = "sk-client-pin-ghost-0001"
)

// pinConfig adds pins to baseConfig: laptop in the default scope with a glob
// that also matches a work credential, team-a in work with a glob that also
// matches a personal credential, and ghost whose glob matches nothing
func pinConfig() string {
	return `enabled: true
priority: 1
scopes:
  work:
    credentials: ["claude-*@work.example.json", "copilot-*.json"]
    client_keys_sha256: ["` + keyHash(workKey) + `"]
  personal:
    client_keys_sha256: ["` + keyHash(personalKey) + `"]
default_scope: personal
pins:
  laptop:
    credentials: ["claude-*", "codex-*", "copilot-*.json"]
    client_keys_sha256: ["` + keyHash(laptopKey) + `", "` + keyHash(laptopKey2) + `"]
  team-a:
    scope: work
    credentials: ["copilot-*.json", "codex-*"]
    client_keys_sha256: ["` + keyHash(teamKey) + `"]
  ghost:
    scope: personal
    credentials: ["no-such-credential-*"]
    client_keys_sha256: ["` + keyHash(ghostKey) + `"]
`
}

var (
	laptopIDs = []string{personalClaude, personalCodex}
	teamIDs   = []string{workCopilot}
)

func TestPinNarrowsInsideItsScope(t *testing.T) {
	p := mustPolicy(t, pinConfig())
	cases := []struct {
		name       string
		key        string
		scope, pin string
		want       []string
	}{
		{"laptop", laptopKey, "personal", "laptop", laptopIDs},
		{"laptop second key", laptopKey2, "personal", "laptop", laptopIDs},
		{"team-a", teamKey, "work", "team-a", teamIDs},
	}
	for _, c := range cases {
		for hname, h := range map[string]map[string][]string{
			"bearer":         bearer(c.key),
			"x-api-key":      {"X-Api-Key": {c.key}},
			"same key twice": {"Authorization": {"Bearer " + c.key}, "x-goog-api-key": {c.key}},
		} {
			for _, pr := range []string{callerScope(c.key), ""} {
				d := p.decide(h, pr, allCandidateIDs, false)
				if d.scope != c.scope || d.pin != c.pin || d.reject != "" {
					t.Fatalf("%s/%s (principal %t): scope %q pin %q reject %q", c.name, hname, pr != "", d.scope, d.pin, d.reject)
				}
				if got := allowed(d, allCandidateIDs); !slices.Equal(got, c.want) {
					t.Fatalf("%s/%s (principal %t): allowed %v", c.name, hname, pr != "", got)
				}
			}
		}
	}
}

func TestPinNeverWidens(t *testing.T) {
	p := mustPolicy(t, pinConfig())
	// the laptop globs match both work credentials, the team-a glob matches a
	// personal one; none of them may be allowed
	d := p.decide(bearer(laptopKey), callerScope(laptopKey), allCandidateIDs, false)
	for _, id := range workIDs {
		if !slices.Contains(d.exclude, id) {
			t.Fatalf("laptop pin allowed work credential %s", id)
		}
	}
	d = p.decide(bearer(teamKey), callerScope(teamKey), allCandidateIDs, false)
	if !slices.Contains(d.exclude, personalCodex) {
		t.Fatal("team-a pin allowed a personal credential")
	}
	// a credential claimed by two scopes stays excluded for a pin that matches it
	cfg := `scopes:
  work:
    credentials: ["claude-*@work.example.json", "copilot-*.json"]
  acme:
    credentials: ["claude-*.json"]
default_scope: personal
pins:
  team-a:
    scope: work
    credentials: ["*"]
    client_keys_sha256: ["` + keyHash(teamKey) + `"]
`
	p = mustPolicy(t, cfg)
	ids := []string{workClaude, workCopilot, personalCodex}
	d = p.decide(bearer(teamKey), callerScope(teamKey), ids, false)
	if got := allowed(d, ids); d.reject != "" || !slices.Equal(got, []string{workCopilot}) {
		t.Fatalf("ambiguous candidate: allowed %v reject %q", got, d.reject)
	}
	if len(d.findings) != 1 || d.findings[0].reason != reasonAmbiguousCand {
		t.Fatalf("findings %+v", d.findings)
	}
}

func TestPinMatchingNothingExcludesEverything(t *testing.T) {
	p := mustPolicy(t, pinConfig())
	for _, pr := range []string{callerScope(ghostKey), ""} {
		d := p.decide(bearer(ghostKey), pr, allCandidateIDs, false)
		if d.reject != "" || d.pin != "ghost" || len(allowed(d, allCandidateIDs)) != 0 {
			t.Fatalf("ghost pin: reject %q pin %q allowed %v", d.reject, d.pin, allowed(d, allCandidateIDs))
		}
	}
}

func TestUnpinnedKeysUnchangedByPins(t *testing.T) {
	p := mustPolicy(t, pinConfig())
	for name, c := range map[string]struct {
		key   string
		scope string
		want  []string
	}{
		"listed personal": {personalKey, "personal", personalIDs()},
		"unlisted":        {otherKey, "personal", personalIDs()},
		"work":            {workKey, "work", workIDs},
	} {
		for _, pr := range []string{callerScope(c.key), ""} {
			d := p.decide(bearer(c.key), pr, allCandidateIDs, false)
			if d.scope != c.scope || d.pin != "" || d.reject != "" {
				t.Fatalf("%s: scope %q pin %q reject %q", name, d.scope, d.pin, d.reject)
			}
			if got := allowed(d, allCandidateIDs); !slices.Equal(got, c.want) {
				t.Fatalf("%s: allowed %v", name, got)
			}
		}
	}
	// no headers and no host identity: default scope, unpinned
	if d := p.decide(nil, "", allCandidateIDs, false); d.scope != "personal" || d.pin != "" || !slices.Equal(allowed(d, allCandidateIDs), personalIDs()) {
		t.Fatalf("no key: %+v", d)
	}
}

func TestMixedPinKeysRejected(t *testing.T) {
	p := mustPolicy(t, pinConfig())
	two := func(a, b string) map[string][]string {
		return map[string][]string{"Authorization": {"Bearer " + a}, "X-Api-Key": {b}}
	}
	cases := map[string]struct {
		headers   map[string][]string
		principal string
	}{
		"pins of two scopes":                       {two(laptopKey, teamKey), callerScope(laptopKey)},
		"two pins of one scope":                    {two(laptopKey, ghostKey), callerScope(laptopKey)},
		"pin and listed key of its scope":          {two(laptopKey, personalKey), callerScope(laptopKey)},
		"listed key and pin of its scope":          {two(personalKey, laptopKey), callerScope(personalKey)},
		"work pin and work key":                    {two(teamKey, workKey), callerScope(teamKey)},
		"work key and work pin":                    {two(workKey, teamKey), callerScope(workKey)},
		"pin and work key":                         {two(laptopKey, workKey), callerScope(laptopKey)},
		"unlisted key and default pin":             {two(otherKey, laptopKey), callerScope(otherKey)},
		"unlisted key and work pin":                {two(otherKey, teamKey), callerScope(otherKey)},
		"pins of two scopes, no host identity":     {two(laptopKey, teamKey), ""},
		"two pins of one scope, no identity":       {two(laptopKey, ghostKey), ""},
		"pin and listed key, no host identity":     {two(laptopKey, personalKey), ""},
		"work pin and work key, no identity":       {two(teamKey, workKey), ""},
		"default pin and unlisted, no identity":    {two(laptopKey, otherKey), ""},
		"unlisted and default pin, no identity":    {two(otherKey, laptopKey), ""},
		"pin and work key in x-goog-api-key":       {map[string][]string{"Authorization": {"Bearer " + laptopKey}, "X-Goog-Api-Key": {workKey}}, callerScope(laptopKey)},
		"pin key twice beside a second pin":        {map[string][]string{"Authorization": {"Bearer " + laptopKey}, "X-Api-Key": {laptopKey}, "X-Goog-Api-Key": {ghostKey}}, callerScope(laptopKey)},
		"second laptop key beside the work pin":    {two(laptopKey2, teamKey), callerScope(laptopKey2)},
		"ghost pin beside the listed personal":     {two(ghostKey, personalKey), callerScope(ghostKey)},
		"unlisted beside default pin, same header": {map[string][]string{"Authorization": {"Bearer " + otherKey, "Bearer " + laptopKey}}, callerScope(otherKey)},
	}
	for name, c := range cases {
		d := p.decide(c.headers, c.principal, allCandidateIDs, false)
		if d.reject != rejectUnplaceable || len(d.exclude) != 0 {
			t.Fatalf("%s: reject %q exclude %v", name, d.reject, d.exclude)
		}
		if len(d.findings) != 1 || d.findings[0].reason != reasonMixedKeys {
			t.Fatalf("%s: findings %+v", name, d.findings)
		}
	}
	// two keys of the same pin place the request in that pin, like two keys of one scope
	for _, pr := range []string{callerScope(laptopKey), callerScope(laptopKey2), ""} {
		d := p.decide(two(laptopKey, laptopKey2), pr, allCandidateIDs, false)
		if d.reject != "" || d.pin != "laptop" || !slices.Equal(allowed(d, allCandidateIDs), laptopIDs) {
			t.Fatalf("same pin, two keys: %+v", d)
		}
	}
}

// with an authenticated key, unlisted header values that are not that key are
// ignored, as they are beside a listed work key today
func TestPinKeyBesideUnlistedValueAccepted(t *testing.T) {
	p := mustPolicy(t, pinConfig())
	cases := map[string]struct {
		headers map[string][]string
		key     string
		pin     string
		want    []string
	}{
		"default pin, then unlisted":           {map[string][]string{"Authorization": {"Bearer " + laptopKey}, "X-Api-Key": {otherKey}}, laptopKey, "laptop", laptopIDs},
		"unlisted, then default pin":           {map[string][]string{"Authorization": {"Bearer " + otherKey}, "X-Api-Key": {laptopKey}}, laptopKey, "laptop", laptopIDs},
		"default pin and unlisted, one header": {map[string][]string{"Authorization": {"Bearer " + laptopKey, "Bearer " + otherKey}}, laptopKey, "laptop", laptopIDs},
		"work pin and unlisted":                {map[string][]string{"Authorization": {"Bearer " + teamKey}, "X-Api-Key": {otherKey}}, teamKey, "team-a", teamIDs},
		"ghost pin and unlisted":               {map[string][]string{"X-Goog-Api-Key": {ghostKey}, "X-Api-Key": {otherKey}}, ghostKey, "ghost", nil},
	}
	for name, c := range cases {
		d := p.decide(c.headers, callerScope(c.key), allCandidateIDs, false)
		if d.reject != "" || d.pin != c.pin || !slices.Equal(allowed(d, allCandidateIDs), c.want) {
			t.Fatalf("%s: %+v", name, d)
		}
	}
}

// the shape real clients send: an upstream OAuth token in Authorization, in no
// list, and the gateway client key in X-Api-Key, which the host authenticates
func TestRealClientShapeWithPinKey(t *testing.T) {
	p := mustPolicy(t, pinConfig())
	const upstreamToken = "upstream-oauth-token-not-a-client-key"
	for _, c := range []struct {
		key, scope, pin string
		want            []string
	}{
		{laptopKey, "personal", "laptop", laptopIDs},
		{teamKey, "work", "team-a", teamIDs},
	} {
		h := map[string][]string{"Authorization": {"Bearer " + upstreamToken}, "X-Api-Key": {c.key}}
		d := p.decide(h, callerScope(c.key), allCandidateIDs, false)
		if d.reject != "" || d.scope != c.scope || d.pin != c.pin || !slices.Equal(allowed(d, allCandidateIDs), c.want) {
			t.Fatalf("%s: %+v", c.pin, d)
		}
	}
	// without a host identity nothing says which key is authoritative: an
	// unlisted value beside a default-scope pin key stays mixed
	h := map[string][]string{"Authorization": {"Bearer " + upstreamToken}, "X-Api-Key": {laptopKey}}
	if d := p.decide(h, "", allCandidateIDs, false); d.reject != rejectUnplaceable || len(d.findings) != 1 || d.findings[0].reason != reasonMixedKeys {
		t.Fatalf("no host identity: %+v", d)
	}
	// beside a pin of another scope it is ignored, as beside a work key today
	h = map[string][]string{"Authorization": {"Bearer " + upstreamToken}, "X-Api-Key": {teamKey}}
	if d := p.decide(h, "", allCandidateIDs, false); d.reject != "" || d.pin != "team-a" {
		t.Fatalf("no host identity, work pin: %+v", d)
	}
}

func TestPinKeyOnlyInQueryRejected(t *testing.T) {
	p := mustPolicy(t, pinConfig())
	for name, h := range map[string]map[string][]string{"no header": nil, "unlisted header": bearer(otherKey), "other pin key beside unlisted": {"Authorization": {"Bearer " + ghostKey}, "X-Api-Key": {otherKey}}} {
		d := p.decide(h, callerScope(laptopKey), allCandidateIDs, false)
		if d.reject != rejectUnplaceable || len(d.findings) != 1 || d.findings[0].reason != reasonKeyNotVisible {
			t.Fatalf("%s: %+v", name, d)
		}
	}
}

func TestPinUnexcludableIDRejects(t *testing.T) {
	p := mustPolicy(t, pinConfig())
	// in the pin's scope but outside its globs, so it must be excluded
	if d := p.decide(bearer(laptopKey), callerScope(laptopKey), []string{personalClaude, personalXAI + " "}, false); d.reject != rejectUnexcludable {
		t.Fatalf("padded unpinned ID: %+v", d)
	}
	if d := p.decide(bearer(laptopKey), callerScope(laptopKey), []string{personalClaude, ""}, false); d.reject != rejectUnexcludable {
		t.Fatalf("blank ID: %+v", d)
	}
	// padded but allowed by the pin: nothing to exclude, no reject
	if d := p.decide(bearer(laptopKey), callerScope(laptopKey), []string{personalClaude + " "}, false); d.reject != "" || len(d.exclude) != 0 {
		t.Fatalf("padded pinned ID: %+v", d)
	}
}

func TestPinConfigs(t *testing.T) {
	// a pin needs no explicit scope; it defaults to default_scope
	p := mustPolicy(t, pinConfig())
	if p.pins["laptop"].scope != "personal" || p.pins["team-a"].scope != "work" {
		t.Fatalf("pins %+v", p.pins)
	}
	// the same hash twice in one pin is fine, as in one scope
	dup := strings.Replace(pinConfig(), `["`+keyHash(teamKey)+`"]`, `["`+keyHash(teamKey)+`", "`+strings.ToUpper(keyHash(teamKey))+`"]`, 1)
	mustPolicy(t, dup)
	// a pin may narrow the default scope even when it is not under scopes
	mustPolicy(t, baseConfig()+"pins:\n  laptop:\n    credentials: [\"claude-*\"]\n    client_keys_sha256: [\""+keyHash(laptopKey)+"\"]\n")

	h, w := keyHash(laptopKey), keyHash(workKey)
	pin := func(body string) string { return baseConfig() + "pins:\n" + body }
	laptop := func(extra string) string {
		return pin("  laptop:\n" + extra)
	}
	creds := "    credentials: [\"claude-*\"]\n"
	keys := "    client_keys_sha256: [\"" + h + "\"]\n"
	bad := map[string]string{
		"unknown pin scope":      laptop("    scope: acme\n" + creds + keys),
		"upper-case pin scope":   laptop("    scope: Work\n" + creds + keys),
		"pin named like a scope": pin("  work:\n" + creds + keys),
		"pin named like default": pin("  personal:\n" + creds + keys),
		"bad pin name":           pin("  Laptop:\n" + creds + keys),
		"no credentials":         laptop(keys),
		"empty credentials":      laptop("    credentials: []\n" + keys),
		"empty glob":             laptop("    credentials: [\" \"]\n" + keys),
		"bad glob":               laptop("    credentials: [\"claude-[\"]\n" + keys),
		"no keys":                laptop(creds),
		"empty keys":             laptop(creds + "    client_keys_sha256: []\n"),
		"raw key as hash":        laptop(creds + "    client_keys_sha256: [\"" + laptopKey + "\"]\n"),
		"short hash":             laptop(creds + "    client_keys_sha256: [\"abcd\"]\n"),
		"unknown pin field":      laptop(creds + keys + "    models: [\"x\"]\n"),
		"pins not a map":         baseConfig() + "pins: [laptop]\n",
		"hash in scope and pin":  laptop(creds + "    client_keys_sha256: [\"" + strings.ToUpper(w) + "\"]\n"),
		"hash in two pins":       pin("  laptop:\n" + creds + keys + "  desktop:\n" + creds + keys),
	}
	for name, cfg := range bad {
		_, err := parsePolicy([]byte(cfg))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, secret := range []string{laptopKey, workKey, h, w, h[:9], w[:9]} {
			if strings.Contains(strings.ToLower(err.Error()), secret) {
				t.Errorf("%s: error %q echoes a key or more than 8 hex of a hash", name, err)
			}
		}
	}
	for name, cfg := range map[string]string{"scope and pin": bad["hash in scope and pin"], "two pins": bad["hash in two pins"]} {
		_, err := parsePolicy([]byte(cfg))
		want := w[:8]
		if name == "two pins" {
			want = h[:8]
		}
		if err == nil || !strings.Contains(err.Error(), "client key hash "+want+" is listed in") {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

func TestSummaryListsPins(t *testing.T) {
	s := mustPolicy(t, pinConfig()).summary()
	if !slices.Equal(s["pins"].([]string), []string{"ghost", "laptop", "team-a"}) || s["client_keys"] != 6 {
		t.Fatalf("summary %+v", s)
	}
	if s := mustPolicy(t, baseConfig()).summary(); len(s["pins"].([]string)) != 0 || s["client_keys"] != 1 {
		t.Fatalf("summary without pins %+v", s)
	}
}
