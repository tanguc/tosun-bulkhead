# tosun-bulkhead

A [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) scheduler plugin that splits credentials into scopes, so one gateway can hold your personal accounts and a client's accounts without a request from one side ever being served by the other side's credentials. Part of tosun. The plugin registers as `account-scope`, the id used in the gateway config below.

The plugin never picks a credential. For each selection it either returns `Handled: false` with `ExcludeCandidates` listing every credential outside the request's scope, or rejects the request when it cannot place it. After an exclusion the host runs its normal selection (affinity, priority, round robin, cooldowns) on what is left. When nothing is left, the host answers `auth_not_found` (HTTP 503).

It needs the gateway fork with two host changes: exclusions survive a cooldown that ends while the plugin decides, and `plugins.require` stops the gateway from serving without the plugin.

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

Scope names are lower case. Unknown fields, including the old `tag_header`, make the config invalid.

## Classification

A credential belongs to the one scope whose globs match its ID, or to the default scope when none match. A credential matched by two scopes is excluded for every request and logged.

For a request, the host passes `caller_scope`, a hash of the client key it authenticated. The plugin looks for that key in `Authorization` (bearer or raw, parsed like the host does), `x-api-key` and `x-goog-api-key`, and uses its scope, or the default scope when the key is in no scope list. No header can select a scope on its own.

The request is rejected (`account_scope_unplaceable`) when:

- the authenticated key is in none of those headers, which is the case for `?key=` or `?auth_token=` in the query string
- the headers carry keys that belong to different scopes, including a listed key next to the authenticated one
- the plugin refused a reconfigure; every request is rejected until a valid config arrives

When the host sends no `caller_scope` (no client authentication configured), the header keys decide alone: one scope is used, two scopes are rejected, none is the default scope.

A credential that must be excluded but has a blank or padded ID also rejects the request (`account_scope_unavailable`): the host compares IDs untrimmed against a trimmed exclusion set.

Rejections reach the client as HTTP 500 with the code in the error message, because the host gives scheduler rejections no status of their own.

Warnings go through the gateway logger (`host.log`, with the request ID) and fall back to stderr. They carry a reason and at most 8 hex characters of a hash. Keys, header values, bodies and credential IDs are never logged. Each reason is logged at most once a minute with a suppressed count.

## Threat model

The boundary protects against a request authenticated with one scope's client key being served by another scope's upstream credentials. Both directions matter: personal work must not consume the client's accounts, and the client's prompts must not reach personal accounts. A request that cannot be placed with certainty fails instead of falling back to the default scope.

The trust anchor is the client key the host authenticated. Anyone who holds a scope's key is entitled to that scope; adding another scope's key to the same request gets it rejected.

`plugins.require: ["account-scope"]` closes the case where the plugin is absent. Without it, a refused registration (invalid config, missing metadata, host schema older than 11), a load failure or a disabled plugin only logs a warning and the gateway keeps serving with no isolation. With it, the gateway does not start, and if the plugin stops being active later every request gets HTTP 503 `required plugin account-scope is not active`.

What the plugin cannot see:

- Home mode (`home.enabled`) selects credentials without consulting scheduler plugins.
- A model-router plugin that routes to its own executor and credentials bypasses selection.
- Another scheduler plugin that runs before this one and returns `Handled: true` with an auth ID wins. Keep this plugin the first scheduler by priority, or the only one.
- A scheduler plugin that delegates to a built-in scheduler is not covered by the cooldown fix; this plugin never delegates.
- Management API calls that name a credential directly are not filtered. They need the management key, which is outside this boundary.

Cooldown errors and `/v1/models` still describe the other scope's models and cooldown state to any client.

## Build and test

```sh
go vet ./... && go test -race ./...                              # unit tests
go test -tags e2e ./e2e                                          # end to end, macOS only (sandbox-exec)
CGO_ENABLED=1 go build -buildmode=c-shared -o bin/account-scope.dylib .
```

`go.mod` replaces the upstream gateway module with the [tanguc/CLIProxyAPI](https://github.com/tanguc/CLIProxyAPI) fork at a pinned tag, so the plugin compiles against the scheduler contract the gateway runs. Point a `go.work` `replace` at a local checkout to build against unreleased fork changes.

The end-to-end test (`e2e/`, build tag `e2e`) builds `cmd/server` once from the fork source Go resolves for this module (override with `CPA_FORK_DIR`, or pass a built `CPA_SERVER_BIN`) along with the plugin, then runs each gateway under `/tmp/cas*` with a scratch `HOME`, a random port, `-local-model`, and `sandbox-exec` denying all outbound traffic except localhost. Five `openai-compatibility` providers point at a mock upstream in the test process that records which provider path and upstream key each request hit. Besides the isolation checks it runs a gateway without the plugin, which must cross scopes so the checks cannot pass by accident, gateways whose required plugin is a broken file or refuses its config, which must exit without serving, and a gateway whose plugin is disabled by a config reload, which must answer 503 without reaching an upstream. Every process is killed in cleanup and checked with `pgrep`. `CPA_E2E_KEEP=1` keeps the scratch directories.
