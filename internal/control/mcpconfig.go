package control

import (
	"fmt"

	"github.com/Veyal/interseptor/internal/mcp"
	"github.com/Veyal/interseptor/internal/version"
)

// mcpHTTPClientConfig is the recommended Cursor / Streamable-HTTP MCP config.
// It talks to the running Interseptor process, so MCP always matches the version
// you have live on :9966 after restart (no separate stdio subprocess to refresh).
func mcpHTTPClientConfig(baseURL string) map[string]any {
	return mcpHTTPClientConfigWithAuth(baseURL, false)
}

func mcpHTTPClientConfigWithAuth(baseURL string, hasKeys bool) map[string]any {
	if baseURL == "" {
		baseURL = "http://127.0.0.1:9966"
	}
	cfg := map[string]any{
		"url": baseURL + "/mcp",
	}
	if hasKeys {
		cfg["headers"] = map[string]string{
			"Authorization": "Bearer <YOUR_API_KEY>",
		}
	}
	return map[string]any{
		"mcpServers": map[string]any{
			"interseptor": cfg,
		},
	}
}

func mcpStdioClientConfig(baseURL string) map[string]any {
	return mcpStdioClientConfigWithAuth(baseURL, false)
}

func mcpStdioClientConfigWithAuth(baseURL string, hasKeys bool) map[string]any {
	if baseURL == "" {
		baseURL = "http://127.0.0.1:9966"
	}
	env := map[string]string{
		"INTERSEPTOR_CONTROL_URL": baseURL,
	}
	if hasKeys {
		env["INTERSEPTOR_MCP_API_KEY"] = "<YOUR_API_KEY>"
	}
	return map[string]any{
		"mcpServers": map[string]any{
			"interseptor": map[string]any{
				"command": "interseptor",
				"args":    []string{"mcp"},
				"env":     env,
			},
		},
	}
}

func mcpDescriptorForRequest(host string) map[string]any {
	return mcpDescriptorForRequestWithAuth(host, false)
}

func mcpDescriptorForRequestWithAuth(host string, hasKeys bool) map[string]any {
	base := "http://" + host
	out := make(map[string]any, len(mcpDescriptor)+4)
	for k, v := range mcpDescriptor {
		out[k] = v
	}
	out["note"] = fmt.Sprintf(
		"Start Interseptor first (%s). Recommended for Cursor: paste clientConfig below — Streamable HTTP at /mcp uses the running process and updates when you restart after `interseptor update`. stdioClientConfig spawns `interseptor mcp` separately; on Windows use scripts/interseptor-mcp.cmd to resolve the latest binary on PATH.",
		base,
	)
	out["documentation"] = version.Docs()
	out["clientConfig"] = mcpHTTPClientConfigWithAuth(base, hasKeys)
	out["stdioClientConfig"] = mcpStdioClientConfigWithAuth(base, hasKeys)
	out["httpTransport"] = map[string]any{
		"type": "streamable-http",
		"url":  base + "/mcp",
		"note": "Same tools as stdio. Loopback-only. If you created API keys, add Authorization: Bearer <key> to your MCP client headers.",
	}
	// Profiles let an eager-loading client load a subset of the tool schemas
	// instead of all of them. Advertised here so Settings and an agent reading
	// GET /api/mcp both see the names and sizes without guessing.
	out["profiles"] = mcp.ProfileCatalog()
	out["profileNote"] = fmt.Sprintf(
		"Optional: scope the tool surface with %s=<name> for stdio, or %s/mcp?profile=<name> for Streamable HTTP. "+
			"Default is full (every tool). Send ?profile= on every request — the HTTP transport is stateless.",
		mcp.ProfileEnvVar, base)
	return out
}
