module github.com/tanguc/tosun-bulkhead

go 1.26.10

require (
	github.com/router-for-me/CLIProxyAPI/v8 v8.1.8
	gopkg.in/yaml.v3 v3.0.1
)

require github.com/MoeForge/moego v0.1.0-alpha.5 // indirect

// build against the gateway fork the plugin runs in, so the scheduler contract
// matches the host exactly (plugins.require and the cooldown fix are fork-only)
replace github.com/router-for-me/CLIProxyAPI/v8 => github.com/tanguc/CLIProxyAPI/v8 v8.1.8-tanguc.5
