package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxConfigBytes bounds the plugin config node the host hands over
const maxConfigBytes = 64 << 10

var scopeNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// header names the host's config access provider reads client keys from
var keyHeaders = map[string]bool{
	"authorization":  true,
	"x-api-key":      true,
	"x-goog-api-key": true,
}

// the host injects enabled and priority into every plugin config node
type rawConfig struct {
	Enabled      *bool               `yaml:"enabled"`
	Priority     int                 `yaml:"priority"`
	Scopes       map[string]rawScope `yaml:"scopes"`
	DefaultScope string              `yaml:"default_scope"`
	Pins         map[string]rawPin   `yaml:"pins"`
}

type rawScope struct {
	Credentials      []string `yaml:"credentials"`
	ClientKeysSHA256 []string `yaml:"client_keys_sha256"`
}

// rawPin narrows the keys it lists to a subset of one scope's credentials
type rawPin struct {
	Scope            string   `yaml:"scope"`
	Credentials      []string `yaml:"credentials"`
	ClientKeysSHA256 []string `yaml:"client_keys_sha256"`
}

type scopeRule struct {
	name  string
	globs []string
}

type pinRule struct {
	scope string
	globs []string
}

// placement is where a client key puts a request: a scope, and a pin inside
// it or none
type placement struct {
	scope string
	pin   string
}

// policy is an immutable, validated scope configuration
type policy struct {
	defaultScope string
	rules        []scopeRule
	known        map[string]bool
	keyScope     map[[sha256.Size]byte]string
	pins         map[string]pinRule
	keyPin       map[[sha256.Size]byte]string
}

func parsePolicy(raw []byte) (*policy, error) {
	if len(raw) > maxConfigBytes {
		return nil, errors.New("config too large")
	}
	var cfg rawConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config is empty")
		}
		// yaml errors can quote values, and a value may be a pasted secret
		return nil, errors.New("config does not parse as the expected YAML object")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("config must be a single YAML document")
	}

	p := &policy{
		defaultScope: strings.TrimSpace(cfg.DefaultScope),
		known:        map[string]bool{},
		keyScope:     map[[sha256.Size]byte]string{},
		pins:         map[string]pinRule{},
		keyPin:       map[[sha256.Size]byte]string{},
	}
	if !scopeNamePattern.MatchString(p.defaultScope) {
		return nil, errors.New("default_scope must be a lower-case scope name")
	}
	p.known[p.defaultScope] = true

	names := make([]string, 0, len(cfg.Scopes))
	for name := range cfg.Scopes {
		names = append(names, name)
	}
	sort.Strings(names)
	others := 0
	for _, name := range names {
		if !scopeNamePattern.MatchString(name) {
			return nil, fmt.Errorf("scope name %q must be lower-case letters, digits, '-' or '_'", name)
		}
		scope := cfg.Scopes[name]
		isDefault := name == p.defaultScope
		if !isDefault {
			others++
			if len(scope.Credentials) == 0 {
				return nil, fmt.Errorf("scope %q has no credentials", name)
			}
		}
		rule := scopeRule{name: name}
		for _, glob := range scope.Credentials {
			glob = strings.TrimSpace(glob)
			if glob == "" {
				return nil, fmt.Errorf("scope %q has an empty credential glob", name)
			}
			if _, err := path.Match(glob, ""); err != nil {
				return nil, fmt.Errorf("scope %q has an invalid credential glob", name)
			}
			rule.globs = append(rule.globs, glob)
		}
		for _, h := range scope.ClientKeysSHA256 {
			sum, err := decodeKeyHash(h)
			if err != nil {
				return nil, fmt.Errorf("scope %q: %w", name, err)
			}
			if owner, dup := p.keyScope[sum]; dup && owner != name {
				return nil, fmt.Errorf("client key hash %s is listed in scopes %q and %q", hex.EncodeToString(sum[:4]), owner, name)
			}
			p.keyScope[sum] = name
		}
		p.known[name] = true
		if len(rule.globs) > 0 {
			p.rules = append(p.rules, rule)
		}
	}
	if others == 0 {
		return nil, errors.New("at least one scope besides default_scope is required")
	}
	if err := p.parsePins(cfg.Pins); err != nil {
		return nil, err
	}
	return p, nil
}

// parsePins runs after the scopes, so pin names and key hashes can be checked
// against them
func (p *policy) parsePins(raw map[string]rawPin) error {
	names := make([]string, 0, len(raw))
	for name := range raw {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !scopeNamePattern.MatchString(name) {
			return fmt.Errorf("pin name %q must be lower-case letters, digits, '-' or '_'", name)
		}
		if p.known[name] {
			return fmt.Errorf("pin %q has the name of a scope", name)
		}
		pin := raw[name]
		rule := pinRule{scope: strings.TrimSpace(pin.Scope)}
		if rule.scope == "" {
			rule.scope = p.defaultScope
		}
		if !p.known[rule.scope] {
			return fmt.Errorf("pin %q names an unknown scope", name)
		}
		if len(pin.Credentials) == 0 {
			return fmt.Errorf("pin %q has no credentials", name)
		}
		if len(pin.ClientKeysSHA256) == 0 {
			return fmt.Errorf("pin %q has no client keys", name)
		}
		for _, glob := range pin.Credentials {
			glob = strings.TrimSpace(glob)
			if glob == "" {
				return fmt.Errorf("pin %q has an empty credential glob", name)
			}
			if _, err := path.Match(glob, ""); err != nil {
				return fmt.Errorf("pin %q has an invalid credential glob", name)
			}
			rule.globs = append(rule.globs, glob)
		}
		for _, h := range pin.ClientKeysSHA256 {
			sum, err := decodeKeyHash(h)
			if err != nil {
				return fmt.Errorf("pin %q: %w", name, err)
			}
			hash8 := hex.EncodeToString(sum[:4])
			if owner, dup := p.keyScope[sum]; dup {
				return fmt.Errorf("client key hash %s is listed in scope %q and pin %q", hash8, owner, name)
			}
			if owner, dup := p.keyPin[sum]; dup && owner != name {
				return fmt.Errorf("client key hash %s is listed in pins %q and %q", hash8, owner, name)
			}
			p.keyPin[sum] = name
		}
		p.pins[name] = rule
	}
	return nil
}

func decodeKeyHash(value string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) != hex.EncodedLen(sha256.Size) {
		return sum, errors.New("client_keys_sha256 entries must be 64 hex characters")
	}
	if _, err := hex.Decode(sum[:], []byte(value)); err != nil {
		return sum, errors.New("client_keys_sha256 entries must be 64 hex characters")
	}
	return sum, nil
}

// candidateScope returns the scope a credential ID belongs to. More than one
// matching scope is ambiguous and the caller must fail closed.
func (p *policy) candidateScope(id string) (scope string, matched []string) {
	for _, rule := range p.rules {
		for _, glob := range rule.globs {
			if ok, _ := path.Match(glob, id); ok {
				matched = append(matched, rule.name)
				break
			}
		}
	}
	switch len(matched) {
	case 0:
		return p.defaultScope, nil
	case 1:
		return matched[0], matched
	default:
		return "", matched
	}
}

// pinAllows reports whether a candidate of the pin's scope matches one of the
// pin's globs; an unpinned placement allows every candidate of its scope
func (p *policy) pinAllows(pin, id string) bool {
	if pin == "" {
		return true
	}
	for _, glob := range p.pins[pin].globs {
		if ok, _ := path.Match(glob, id); ok {
			return true
		}
	}
	return false
}

// reasons, logged without request material
const (
	reasonMixedKeys        = "mixed_client_keys"
	reasonKeyNotVisible    = "client_key_not_in_headers"
	reasonAmbiguousCand    = "ambiguous_candidate"
	reasonConfigRejected   = "config_rejected"
	reasonUnexcludableCand = "candidate_id_not_excludable"
)

type finding struct {
	reason string
	fields map[string]any
}

// callerScope mirrors the host's session.CallerScope, the hash the host puts in
// scheduler metadata for the client key it authenticated
func callerScope(key string) string {
	sum := sha256.Sum256([]byte("tosun-gateway:caller-scope:v1\x00" + strings.TrimSpace(key)))
	return hex.EncodeToString(sum[:])
}

type clientKey struct {
	value  string
	place  placement
	listed bool // false when the key is in no scope or pin list
	hash8  string
}

// headerKeys returns the distinct client keys found in the headers the host
// reads them from
func (p *policy) headerKeys(headers map[string][]string) []clientKey {
	var keys []clientKey
	seen := map[string]bool{}
	for name, values := range headers {
		lower := strings.ToLower(textproto.TrimString(name))
		if !keyHeaders[lower] {
			continue
		}
		for _, value := range values {
			key := strings.TrimSpace(value)
			if lower == "authorization" {
				key = bearerToken(key)
			}
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			keys = append(keys, p.lookupKey(key))
		}
	}
	return keys
}

func (p *policy) lookupKey(key string) clientKey {
	sum := sha256.Sum256([]byte(key))
	k := clientKey{value: key, hash8: hex.EncodeToString(sum[:4])}
	if scope, ok := p.keyScope[sum]; ok {
		k.place, k.listed = placement{scope: scope}, true
	} else if pin, ok := p.keyPin[sum]; ok {
		k.place, k.listed = placement{scope: p.pins[pin].scope, pin: pin}, true
	}
	return k
}

// requestScope places a request in a scope and possibly a pin, or returns a
// finding when it cannot be placed with certainty and must be rejected.
// principal is the caller_scope hash of the authenticated key, empty when the
// host sent none.
func (p *policy) requestScope(headers map[string][]string, principal string) (placement, *finding) {
	keys := p.headerKeys(headers)
	known := map[placement]bool{}
	var hashes []string
	unlisted, defaultPin := false, false
	for _, k := range keys {
		if !k.listed {
			unlisted = true
			continue
		}
		known[k.place] = true
		hashes = append(hashes, k.hash8)
		if k.place.pin != "" && k.place.scope == p.defaultScope {
			defaultPin = true
		}
	}
	sort.Strings(hashes)
	mixed := &finding{reason: reasonMixedKeys, fields: map[string]any{"key_sha256_8": hashes}}
	if principal == "" {
		// no authenticated identity from the host: the headers are all there is.
		// a key in no list stands for the default scope unpinned, which a pin of
		// the default scope must not share a request with
		if unlisted && defaultPin {
			return placement{}, mixed
		}
		switch len(known) {
		case 0:
			return placement{scope: p.defaultScope}, nil
		case 1:
			for place := range known {
				return place, nil
			}
		}
		return placement{}, mixed
	}
	var place placement
	for _, k := range keys {
		if callerScope(k.value) == principal {
			place = k.place
			if !k.listed {
				place = placement{scope: p.defaultScope}
			}
			break
		}
	}
	if place.scope == "" {
		// the host authenticated a key that is not in any header, for example
		// ?key= in the query string; its scope cannot be known
		return placement{}, &finding{reason: reasonKeyNotVisible}
	}
	// only listed keys can conflict; an unlisted value beside the authenticated
	// key, such as an upstream token in Authorization, is not a client key
	for other := range known {
		if other != place {
			return placement{}, mixed
		}
	}
	return place, nil
}

// bearerToken mirrors the host's extractBearerToken so the hashed value is
// the one the host authenticated
func bearerToken(header string) string {
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 {
		return header
	}
	if !strings.EqualFold(parts[0], "bearer") {
		return header
	}
	return strings.TrimSpace(parts[1])
}

type decision struct {
	scope    string
	pin      string // empty when the request is not pinned
	exclude  []string
	reject   string // reject code, empty when the request proceeds
	findings []finding
}

const (
	rejectUnplaceable  = "account_scope_unplaceable"
	rejectUnexcludable = "account_scope_unavailable"
)

// decide returns the candidate IDs a request must not use, or a rejection.
// degraded means the host sent a config this plugin refused; every request is
// rejected until a valid config arrives.
func (p *policy) decide(headers map[string][]string, principal string, candidateIDs []string, degraded bool) decision {
	var d decision
	if degraded {
		d.reject = rejectUnplaceable
		d.findings = append(d.findings, finding{reason: reasonConfigRejected})
		return d
	}
	place, f := p.requestScope(headers, principal)
	if f != nil {
		d.reject = rejectUnplaceable
		d.findings = append(d.findings, *f)
		return d
	}
	d.scope, d.pin = place.scope, place.pin
	for _, id := range candidateIDs {
		s, matched := p.candidateScope(id)
		if s == "" {
			// a credential claimed by two scopes is usable by neither
			sum := sha256.Sum256([]byte(id))
			d.findings = append(d.findings, finding{reason: reasonAmbiguousCand, fields: map[string]any{"candidate_sha256_8": hex.EncodeToString(sum[:4]), "scopes": matched}})
		} else if s == place.scope && p.pinAllows(place.pin, id) {
			// a pin only narrows: a candidate of another scope stays excluded
			// even when a pin glob matches it
			continue
		}
		// the host drops blank IDs from the exclusion set and compares the
		// rest untrimmed, so such an ID cannot be excluded reliably
		if id == "" || strings.TrimSpace(id) != id {
			d.reject = rejectUnexcludable
			d.findings = append(d.findings, finding{reason: reasonUnexcludableCand})
			continue
		}
		d.exclude = append(d.exclude, id)
	}
	return d
}

func (p *policy) summary() map[string]any {
	scopes := make([]string, 0, len(p.known))
	for name := range p.known {
		scopes = append(scopes, name)
	}
	sort.Strings(scopes)
	pins := make([]string, 0, len(p.pins))
	for name := range p.pins {
		pins = append(pins, name)
	}
	sort.Strings(pins)
	return map[string]any{
		"scopes":        scopes,
		"default_scope": p.defaultScope,
		"pins":          pins,
		"client_keys":   len(p.keyScope) + len(p.keyPin),
	}
}
