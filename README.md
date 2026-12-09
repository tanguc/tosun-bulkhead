# tosun-bulkhead

Keeps two sets of AI accounts apart inside one gateway. If you run your personal subscriptions and a client's accounts behind the same [tosun-gateway](https://github.com/tanguc/tosun-gateway), tosun-bulkhead makes sure a request from one side is never served by the other side's credentials: personal work never burns the client's quota, and the client's prompts never reach your personal accounts.

It is a gateway scheduler plugin. In the gateway config it registers as `account-scope`.

## The tosun stack

- [tosun-gateway](https://github.com/tanguc/tosun-gateway): one local endpoint for all your AI providers
- [tosun-bar](https://github.com/tanguc/tosun-bar): menu bar usage and quotas across every account
- [tosun-logbook](https://github.com/tanguc/tosun-logbook): durable archive of every request and response
- [tosun-bulkhead](https://github.com/tanguc/tosun-bulkhead): keeps one set of accounts sealed off from another inside a gateway

## How it works

Every credential belongs to a scope, chosen by file-name globs. Every request belongs to the scope of the client key it authenticated with. The plugin never picks a credential itself: for each selection it hands the gateway the list of credentials outside the request's scope to exclude, and the gateway runs its normal selection (affinity, priority, round robin, cooldowns) on what is left. When nothing is left, the gateway answers `auth_not_found` (HTTP 503). A request that can't be placed with certainty is rejected instead of falling back to the default scope.

## Requirements

tosun-gateway 0.1.0 or later. The plugin relies on two gateway features: `plugins.require`, which stops the gateway from serving without the plugin, and exclusions that survive a cooldown ending while the plugin decides.

## Install

```sh
CGO_ENABLED=1 go build -buildmode=c-shared -o account-scope.dylib .   # .so on Linux
cp account-scope.dylib "<gateway plugin dir>/"
```

Then add the configuration below to the gateway config and restart the gateway. With `require` set, the gateway refuses to start if the plugin is missing or rejects its config.

## Configuration

```yaml
plugins:
  enabled: true
  dir: "<plugin dir>"            # contains account-scope.dylib
  require: ["account-scope"]
  configs:
    account-scope:
      enabled: true
      priority: 1
      scopes:
        work:
          credentials: ["claude-*@work.example.json", "copilot-*.json"]
          client_keys_sha256: ["<sha256 hex of the client API key>"]
      default_scope: personal
```

- `scopes.<name>.credentials`: globs matched against the credential ID with Go `path.Match`. File credentials use their path relative to the auth dir as ID, so `*` does not match a `/` and a file in a subdirectory needs its own glob. Config API-key credentials have IDs like `claude:apikey:<hash>` or `openai-compatibility:<provider>:<hash>`.
- `scopes.<name>.client_keys_sha256`: SHA-256 of each client key (the gateway's `access.api-keys` entry) that belongs to the scope. Compute it with `printf %s "$KEY" | shasum -a 256`. Hashes are case-insensitive and one hash can only belong to one scope.
- `default_scope`: every credential and request not matched by a listed scope. It may also appear under `scopes` with its own globs or key hashes.

Scope names are lower case. Unknown fields make the config invalid.

## Pins

A pin binds client keys to a subset of one scope's credentials. Whatever model ID the client sends, including one it picks on its own, only those credentials can serve it.

```yaml
      pins:
        team-a:
          scope: work                    # optional, default_scope when omitted
          credentials: ["claude-*@work.example.json"]
          client_keys_sha256: ["<sha256 hex of the client API key>"]
```

- A request with a pin key is placed in the pin's scope as if the key were listed there. On top of the scope exclusions, every credential of that scope that matches none of the pin's globs is excluded.
- The pin key can share a request with values in no list, such as an upstream token in `Authorization`, as long as the gateway authenticated the pin key. See Classification.
- Pins only narrow. A credential of another scope stays excluded even when a pin glob matches it, and so does a credential claimed by two scopes.
- A pin whose globs match no credential leaves nothing to select: the gateway answers `auth_not_found`. There is no fallback to the unpinned scope.
- `credentials` and `client_keys_sha256` are required and non-empty; globs follow the scope rules. A key hash belongs to one scope or one pin, never both and never two pins.
- Pin names follow the scope name rules and cannot reuse a scope name, `default_scope` included. A `scope` that names no known scope makes the config invalid.

## Classification

A credential belongs to the one scope whose globs match its ID, or to the default scope when none match. A credential matched by two scopes is excluded for every request and logged.

For a request, the gateway passes `caller_scope`, a hash of the client key it authenticated. The plugin looks for that key in `Authorization` (bearer or raw, parsed like the gateway does), `x-api-key` and `x-goog-api-key`, and places the request by that key: its scope, its pin's scope and pin, or the default scope unpinned when the key is in no list. No header can select a scope or a pin on its own.

The request is rejected (`account_scope_unplaceable`) when:

- the authenticated key is in none of those headers, which is the case for `?key=` or `?auth_token=` in the query string
- the headers carry keys with different placements: different scopes, two pins, or a pin key next to an unpinned listed key of the same scope, including a listed key next to the authenticated one
- the authenticated key is in no list and a pin key of the default scope sits in another header
- the plugin refused a reconfigure; every request is rejected until a valid config arrives

A header value in no list that is not the authenticated key is ignored. Clients that send an upstream token in `Authorization` and the gateway key in `x-api-key` are placed by the `x-api-key` value, pinned or not. The same key repeated in several headers is one key.

When the gateway sends no `caller_scope` (no client authentication configured), the header keys decide alone: one placement is used, two are rejected, none is the default scope unpinned. Since no key is known to be the authenticated one, a pin key of the default scope next to a value in no list is rejected.

A credential that must be excluded, by its scope or by a pin, but has a blank or padded ID also rejects the request (`account_scope_unavailable`): the gateway compares IDs untrimmed against a trimmed exclusion set.

Rejections reach the client as HTTP 500 with the code in the error message, because the gateway gives scheduler rejections no status of their own.

Warnings go through the gateway logger (`host.log`, with the request ID) and fall back to stderr. They carry a reason and at most 8 hex characters of a hash. Keys, header values, bodies and credential IDs are never logged. Each reason is logged at most once a minute with a suppressed count.

## Threat model

The boundary protects against a request authenticated with one scope's client key being served by another scope's upstream credentials, in both directions.

The trust anchor is the client key the gateway authenticated. Anyone who holds a scope's key is entitled to that scope; adding another scope's key to the same request gets it rejected.

`plugins.require: ["account-scope"]` closes the case where the plugin is absent. Without it, a refused registration (invalid config, missing metadata, an older plugin schema), a load failure or a disabled plugin only logs a warning and the gateway keeps serving with no isolation. With it, the gateway does not start, and if the plugin stops being active later every request gets HTTP 503 `required plugin account-scope is not active`.

What the plugin cannot see:

- Home mode (`home.enabled`) selects credentials without consulting scheduler plugins.
- A model-router plugin that routes to its own executor and credentials bypasses selection.
- Another scheduler plugin that runs before this one and returns `Handled: true` with an auth ID wins. Keep this plugin the first scheduler by priority, or the only one.
- Management API calls that name a credential directly are not filtered. They need the management key, which is outside this boundary.

Cooldown errors and `/v1/models` still describe the other scope's models and cooldown state to any client.

## Build and test

```sh
go vet ./... && go test -race ./...    # unit tests
go test -tags e2e ./e2e                # end to end, macOS only (sandbox-exec)
```

`go.mod` pins tosun-gateway at a released version, so the plugin compiles against the scheduler contract the gateway runs. To build against an unreleased gateway checkout, add a `go.work` with a `replace` pointing at it.

The end-to-end test (`e2e/`, build tag `e2e`) builds the gateway once from the source Go resolves for this module (override with `TOSUN_GATEWAY_DIR`, or pass a built `TOSUN_GATEWAY_BIN`) along with the plugin. It runs each gateway under `/tmp/cas*` with a scratch `HOME`, a random port, `-local-model`, and `sandbox-exec` denying all outbound traffic except localhost. Five `openai-compatibility` providers point at a mock upstream in the test process that records which provider path and upstream key each request hit. Two default-scope providers serve the same bare model ID, so a pinned key must reach only its pinned provider while the unpinned key reaches both, and a pin whose globs match nothing must get `auth_not_found` without reaching an upstream. Besides the isolation checks it runs a gateway without the plugin, which must cross scopes so the checks cannot pass by accident; gateways whose required plugin is a broken file or refuses its config, which must exit without serving; and a gateway whose plugin is disabled by a config reload, which must answer 503 without reaching an upstream. Every process is killed in cleanup and checked with `pgrep`. `TOSUN_E2E_KEEP=1` keeps the scratch directories.

## Versioning

Semantic versioning, starting at 0.1.0. Each release names the minimum tosun-gateway version it needs. The current version is 0.2.0, which adds pins and needs tosun-gateway 0.1.0 or later.
