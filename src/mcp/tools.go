package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// RegisterTools adds all Skink MCP tools to the server.
func RegisterTools(s *server.MCPServer) {
	// --- System tools (self-contained) ---

	s.AddTool(mcp.NewTool("generate_code",
		mcp.WithDescription("Generate a random mnemonic code phrase for file transfer"),
	), handleGenerateCode)

	s.AddTool(mcp.NewTool("noise_keygen",
		mcp.WithDescription("Generate a Noise Protocol keypair for secure tunnels"),
	), handleNoiseKeygen)

	s.AddTool(mcp.NewTool("version",
		mcp.WithDescription("Get Skink version information"),
		mcp.WithString("format",
			mcp.Description("output format: text or json"),
			mcp.DefaultString("text"),
		),
	), handleVersion)

	// --- File transfer tools ---

	s.AddTool(mcp.NewTool("send_file",
		mcp.WithDescription("Send one or more files through an encrypted relay"),
		mcp.WithString("paths",
			mcp.Required(),
			mcp.Description("Comma-separated list of file paths to send"),
		),
		mcp.WithString("code",
			mcp.Description("Optional code phrase (auto-generated if empty)"),
		),
		mcp.WithString("relay",
			mcp.Description("Relay server address"),
		),
		mcp.WithString("socks5",
			mcp.Description("SOCKS5 proxy address (e.g. 127.0.0.1:9050)"),
		),
	), handleSendFile)

	s.AddTool(mcp.NewTool("receive_files",
		mcp.WithDescription("Prepare to receive files with a code phrase"),
		mcp.WithString("code",
			mcp.Required(),
			mcp.Description("The code phrase to receive files"),
		),
		mcp.WithString("output_dir",
			mcp.Description("Output directory for received files"),
			mcp.DefaultString("."),
		),
		mcp.WithString("relay",
			mcp.Description("Relay server address"),
		),
		mcp.WithBoolean("memexec",
			mcp.Description("Execute received binary from memory (no disk artifact on Linux)"),
			mcp.DefaultBool(false),
		),
		mcp.WithString("socks5",
			mcp.Description("SOCKS5 proxy address (e.g. 127.0.0.1:9050)"),
		),
	), handleReceiveFiles)

	// --- Tunnel tools ---

	s.AddTool(mcp.NewTool("tunnel_start",
		mcp.WithDescription("Start a tunnel to expose a local service (public or private)"),
		mcp.WithString("type",
			mcp.Required(),
			mcp.Description("Tunnel type: http, tcp, udp, socks5"),
			mcp.Enum("http", "tcp", "udp", "socks5"),
		),
		mcp.WithString("local",
			mcp.Required(),
			mcp.Description("Local service address (e.g. localhost:3000)"),
		),
		mcp.WithString("server",
			mcp.Required(),
			mcp.Description("Relay server address (e.g. relay.example.com:9090)"),
		),
		mcp.WithString("transport",
			mcp.Description("Transport protocol: tcp, wss (WebSocket), quic"),
			mcp.DefaultString("tcp"),
			mcp.Enum("tcp", "wss", "quic"),
		),
		mcp.WithString("config",
			mcp.Description("YAML config file path (overrides individual fields)"),
		),
		mcp.WithBoolean("private",
			mcp.Description("Private mode — no public port, access by token only"),
			mcp.DefaultBool(false),
		),
		mcp.WithString("subdomain",
			mcp.Description("Requested subdomain (random if empty)"),
		),
		mcp.WithString("password",
			mcp.Description("Optional password for HTTP basic auth on the tunnel"),
		),
		mcp.WithNumber("heartbeat_interval",
			mcp.Description("Heartbeat interval in seconds"),
			mcp.DefaultNumber(30),
		),
		mcp.WithNumber("heartbeat_jitter",
			mcp.Description("Jitter fraction (0.0-1.0)"),
			mcp.DefaultNumber(0.4),
		),
		mcp.WithString("dummy_traffic",
			mcp.Description("Dummy traffic interval (e.g. 30s, 1m)"),
		),
		mcp.WithString("socks5",
			mcp.Description("SOCKS5 proxy address (e.g. 127.0.0.1:9050)"),
		),
	), handleTunnelStart)

	s.AddTool(mcp.NewTool("tunnel_list",
		mcp.WithDescription("List all active tunnels on a relay server"),
		mcp.WithString("server",
			mcp.Required(),
			mcp.Description("Relay server address"),
		),
		mcp.WithString("api_token",
			mcp.Description("REST API token (if relay has --api-token set)"),
		),
	), handleTunnelList)

	s.AddTool(mcp.NewTool("tunnel_stop",
		mcp.WithDescription("Stop a tunnel by ID"),
		mcp.WithString("tunnel_id",
			mcp.Required(),
			mcp.Description("Tunnel ID to stop"),
		),
		mcp.WithString("server",
			mcp.Required(),
			mcp.Description("Relay server address"),
		),
		mcp.WithString("api_token",
			mcp.Description("REST API token (if relay has --api-token set)"),
		),
	), handleTunnelStop)

	s.AddTool(mcp.NewTool("relay_status",
		mcp.WithDescription("Check relay health: uptime, active tunnel count, and proxy metrics via the REST API"),
		mcp.WithString("server",
			mcp.Required(),
			mcp.Description("Relay server address (e.g. relay.example.com:9090)"),
		),
		mcp.WithString("api_token",
			mcp.Description("REST API token (if relay has --api-token set)"),
		),
	), handleRelayStatus)

	s.AddTool(mcp.NewTool("tunnel_access",
		mcp.WithDescription("Connect to a private tunnel using an access token"),
		mcp.WithString("access_token",
			mcp.Required(),
			mcp.Description("Access token from a private tunnel"),
		),
		mcp.WithString("server",
			mcp.Required(),
			mcp.Description("Relay server address"),
		),
		mcp.WithString("local",
			mcp.Required(),
			mcp.Description("Local address to listen on (e.g. localhost:2222)"),
		),
	), handleTunnelAccess)

	// --- Relay tools ---

	s.AddTool(mcp.NewTool("relay_start",
		mcp.WithDescription("Start a Skink relay server for file transfers and tunnels"),
		mcp.WithString("config",
			mcp.Description("YAML config file for relay settings (CLI flags override)"),
		),
		mcp.WithString("ports",
			mcp.Description("Comma-separated relay ports"),
			mcp.DefaultString("9009,9010,9011,9012,9013"),
		),
		mcp.WithNumber("tunnel_port",
			mcp.Description("Port for tunnel control connections"),
			mcp.DefaultNumber(9090),
		),
		mcp.WithNumber("http_port",
			mcp.Description("Port for HTTP tunnel proxy"),
			mcp.DefaultNumber(8080),
		),
		mcp.WithNumber("api_port",
			mcp.Description("Port for REST API (0=disabled)"),
			mcp.DefaultNumber(9093),
		),
		mcp.WithString("api_token",
			mcp.Description("Bearer token for REST API auth"),
		),
		mcp.WithString("socks5",
			mcp.Description("SOCKS5 proxy address (e.g. 127.0.0.1:9050)"),
		),
		mcp.WithNumber("memlimit",
			mcp.Description("Go soft memory limit in MB (for containers)"),
			mcp.DefaultNumber(0),
		),
	), handleRelayStart)

	// --- Payload tools ---

	s.AddTool(mcp.NewTool("generate_payload",
		mcp.WithDescription("Generate a deployable tunnel payload binary (shell, exec, socks, dll) with baked-in relay config. Automatically strips symbols (-s -w) and applies control-flow obfuscation with --garble. No config files or env vars at runtime."),
		mcp.WithString("type",
			mcp.Required(),
			mcp.Description("Payload type"),
			mcp.Enum("shell", "exec", "socks", "dll"),
		),
		mcp.WithString("relay",
			mcp.Required(),
			mcp.Description("Tunnel relay server address (e.g. relay.example.com:9090)"),
		),
		mcp.WithString("pass",
			mcp.Required(),
			mcp.Description("Relay password"),
		),
		mcp.WithString("subdomain",
			mcp.Description("Requested subdomain (random if empty)"),
		),
		mcp.WithString("password",
			mcp.Description("Tunnel password for Basic Auth"),
		),
		mcp.WithNumber("heartbeat_interval",
			mcp.Description("Heartbeat interval in seconds"),
			mcp.DefaultNumber(30),
		),
		mcp.WithNumber("heartbeat_jitter",
			mcp.Description("Jitter fraction (0.0-1.0)"),
			mcp.DefaultNumber(0.4),
		),
		mcp.WithString("dummy_traffic",
			mcp.Description("Dummy traffic interval (e.g. 30s, 1m)"),
		),
		mcp.WithString("transport",
			mcp.Description("Transport protocol (tcp, wss, quic)"),
			mcp.DefaultString("tcp"),
		),
		mcp.WithString("socks5_port",
			mcp.Description("Local SOCKS5 port (for socks payload)"),
			mcp.DefaultString("1080"),
		),
		mcp.WithString("os",
			mcp.Description("Target OS (linux, windows, darwin)"),
		),
		mcp.WithString("arch",
			mcp.Description("Target architecture (amd64, arm64, 386, arm)"),
		),
		mcp.WithBoolean("garble",
			mcp.Description("Obfuscate with garble (-literals -tiny -seed=random)"),
			mcp.DefaultBool(false),
		),
	), handleGeneratePayload)

	// --- Remote exec tool ---

	s.AddTool(mcp.NewTool("exec_command",
		mcp.WithDescription("Execute a command on a remote machine through a tunnel relay (requires --allow-exec on relay)"),
		mcp.WithString("server",
			mcp.Required(),
			mcp.Description("Relay server address (e.g. relay.example.com:9090)"),
		),
		mcp.WithString("command",
			mcp.Required(),
			mcp.Description("Command to execute (e.g. whoami, uname -a)"),
		),
		mcp.WithString("pass",
			mcp.Description("Relay password (if not set via SKINK_PASS env)"),
		),
		mcp.WithString("socks5",
			mcp.Description("SOCKS5 proxy address (e.g. 127.0.0.1:9050)"),
		),
	), handleExecCommand)
}

// handleGeneratePayload implements the generate_payload tool.
func handleGeneratePayload(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	ptype, _ := args["type"].(string)
	if ptype == "" {
		return mcp.NewToolResultError("type is required (shell, exec, socks, dll)"), nil
	}

	relay, _ := args["relay"].(string)
	if relay == "" {
		return mcp.NewToolResultError("relay is required"), nil
	}

	pass, _ := args["pass"].(string)
	if pass == "" {
		return mcp.NewToolResultError("pass is required"), nil
	}

	cmdArgs := []string{"payload", ptype,
		"--relay", relay,
		"--pass", pass,
	}

	if subdomain, ok := args["subdomain"].(string); ok && subdomain != "" {
		cmdArgs = append(cmdArgs, "--subdomain", subdomain)
	}
	if password, ok := args["password"].(string); ok && password != "" {
		cmdArgs = append(cmdArgs, "--password", password)
	}
	if transport, ok := args["transport"].(string); ok && transport != "" {
		cmdArgs = append(cmdArgs, "--transport", transport)
	}
	if hbInterval, ok := args["heartbeat_interval"].(float64); ok && hbInterval > 0 {
		cmdArgs = append(cmdArgs, "--heartbeat", fmt.Sprintf("%.0f", hbInterval))
	}
	if hbJitter, ok := args["heartbeat_jitter"].(float64); ok && hbJitter > 0 {
		cmdArgs = append(cmdArgs, "--jitter", fmt.Sprintf("%g", hbJitter))
	}
	if dummyTraffic, ok := args["dummy_traffic"].(string); ok && dummyTraffic != "" {
		cmdArgs = append(cmdArgs, "--dummy-traffic", dummyTraffic)
	}
	if socksPort, ok := args["socks5_port"].(string); ok && socksPort != "" {
		cmdArgs = append(cmdArgs, "--socks5-port", socksPort)
	}
	if targetOS, ok := args["os"].(string); ok && targetOS != "" {
		cmdArgs = append(cmdArgs, "--os", targetOS)
	}
	if targetArch, ok := args["arch"].(string); ok && targetArch != "" {
		cmdArgs = append(cmdArgs, "--arch", targetArch)
	}
	if garble, ok := args["garble"].(bool); ok && garble {
		cmdArgs = append(cmdArgs, "--garble")
	}

	return runSkinkTool(ctx, req, cmdArgs...)
}

// handleExecCommand implements the exec_command tool.
func handleExecCommand(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	server, ok := args["server"].(string)
	if !ok || server == "" {
		return mcp.NewToolResultError("server is required"), nil
	}

	command, ok := args["command"].(string)
	if !ok || command == "" {
		return mcp.NewToolResultError("command is required"), nil
	}

	cmdArgs := []string{"exec", "--server", server}
	if pass, ok := args["pass"].(string); ok && pass != "" {
		cmdArgs = append(cmdArgs, "--pass", pass)
	}
	if socks5, ok := args["socks5"].(string); ok && socks5 != "" {
		cmdArgs = append(cmdArgs, "--socks5", socks5)
	}
	cmdArgs = append(cmdArgs, "--", command)

	return runSkinkTool(ctx, req, cmdArgs...)
}

// --- Handlers ---

func handleGenerateCode(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	// Generate a random code directly — no skink binary needed.
	// Uses skink for mnemonic code generation via --agent send with --code to get auto-generated code.
	// But since that blocks on a file, we use the mnemonicode package directly.
	result, err := RunSkink(ctx, "generate-code")
	if err != nil {
		// Fallback: return a simple random hex code
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		code := hex.EncodeToString(b)
		return mcp.NewToolResultText(code), nil
	}
	return mcp.NewToolResultText(string(result.Data)), nil
}

func handleNoiseKeygen(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return runSkinkTool(ctx, req, "noise-keygen")
}

func handleVersion(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := []string{"--version"}
	if format, ok := req.GetArguments()["format"].(string); ok && format == "json" {
		args = append(args, "--output", "json")
	}
	return runSkinkTool(ctx, req, args...)
}

func handleSendFile(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	pathsRaw, ok := args["paths"].(string)
	if !ok || pathsRaw == "" {
		return mcp.NewToolResultError("paths is required"), nil
	}

	// Split comma-separated paths and validate each
	paths := strings.Split(pathsRaw, ",")
	guard := DefaultGuardConfig()
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := guard.ValidatePath(p); err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("path validation failed: %v", err)), nil
		}
	}

	cmdArgs := []string{"send"}
	if code, ok := args["code"].(string); ok && code != "" {
		cmdArgs = append(cmdArgs, "--code", code)
	}
	if relay, ok := args["relay"].(string); ok && relay != "" {
		if err := guard.ValidateHost(relay); err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("host validation failed: %v", err)), nil
		}
		cmdArgs = append(cmdArgs, "--relay", relay)
	}
	if socks5, ok := args["socks5"].(string); ok && socks5 != "" {
		cmdArgs = append(cmdArgs, "--socks5", socks5)
	}
	cmdArgs = append(cmdArgs, paths...)

	return runSkinkTool(ctx, req, cmdArgs...)
}

func handleReceiveFiles(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	code, ok := args["code"].(string)
	if !ok || code == "" {
		return mcp.NewToolResultError("code is required"), nil
	}

	// There is NO "receive" subcommand — receive is the default action.
	// The code is passed via SKINK_SECRET env, not --code (which is send-only).
	cmdArgs := []string{"--yes", "--overwrite"}
	if outputDir, ok := args["output_dir"].(string); ok && outputDir != "" {
		cmdArgs = append(cmdArgs, "--out", outputDir)
	}
	if relay, ok := args["relay"].(string); ok && relay != "" {
		cmdArgs = append(cmdArgs, "--relay", relay)
	}
	if memexec, ok := args["memexec"].(bool); ok && memexec {
		cmdArgs = append(cmdArgs, "--memexec")
	}
	if socks5, ok := args["socks5"].(string); ok && socks5 != "" {
		cmdArgs = append(cmdArgs, "--socks5", socks5)
	}

	// Pass the code via SKINK_SECRET environment variable
	env := []string{"SKINK_SECRET=" + code}

	toolCtx, cancel := ToolContext(ctx)
	defer cancel()
	result, err := RunSkinkWithEnv(toolCtx, env, cmdArgs...)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	dataStr := string(result.Data)
	if dataStr == "" || dataStr == "null" {
		return mcp.NewToolResultText("ok"), nil
	}
	return mcp.NewToolResultText(dataStr), nil
}

func handleTunnelStart(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	server, ok := args["server"].(string)
	if !ok || server == "" {
		return mcp.NewToolResultError("server is required"), nil
	}
	guard := DefaultGuardConfig()
	if err := guard.ValidateHost(server); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("host validation failed: %v", err)), nil
	}

	local, ok := args["local"].(string)
	if !ok || local == "" {
		return mcp.NewToolResultError("local is required"), nil
	}

	tunnelType, _ := args["type"].(string)
	if tunnelType == "" {
		tunnelType = "http"
	}

	cmdArgs := []string{"tunnel",
		"--server", server,
		"--local", local,
		"--type", tunnelType,
	}

	if subdomain, ok := args["subdomain"].(string); ok && subdomain != "" {
		cmdArgs = append(cmdArgs, "--subdomain", subdomain)
	}
	if password, ok := args["password"].(string); ok && password != "" {
		cmdArgs = append(cmdArgs, "--password", password)
	}
	if private, ok := args["private"].(bool); ok && private {
		cmdArgs = append(cmdArgs, "--private")
	}
	if hbInterval, ok := args["heartbeat_interval"].(float64); ok && hbInterval > 0 {
		cmdArgs = append(cmdArgs, "--heartbeat-interval", fmt.Sprintf("%.0f", hbInterval))
	}
	if hbJitter, ok := args["heartbeat_jitter"].(float64); ok && hbJitter > 0 {
		cmdArgs = append(cmdArgs, "--heartbeat-jitter", fmt.Sprintf("%g", hbJitter))
	}
	if dummyTraffic, ok := args["dummy_traffic"].(string); ok && dummyTraffic != "" {
		cmdArgs = append(cmdArgs, "--dummy-traffic", dummyTraffic)
	}
	if transport, ok := args["transport"].(string); ok && transport != "" {
		cmdArgs = append(cmdArgs, "--transport", transport)
	}
	if configPath, ok := args["config"].(string); ok && configPath != "" {
		cmdArgs = append(cmdArgs, "--config", configPath)
	}
	if socks5, ok := args["socks5"].(string); ok && socks5 != "" {
		cmdArgs = append(cmdArgs, "--socks5", socks5)
	}

	return runSkinkTool(ctx, req, cmdArgs...)
}

func handleTunnelList(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	server, ok := args["server"].(string)
	if !ok || server == "" {
		return mcp.NewToolResultError("server is required"), nil
	}

	// Tunnel list uses the REST API on the relay
	host := server
	if strings.Contains(server, ":") {
		host = strings.Split(server, ":")[0]
	}

	apiToken, _ := args["api_token"].(string)

	curlArgs := []string{"-s"}
	if apiToken != "" {
		curlArgs = append(curlArgs, "-H", "Authorization: Bearer "+apiToken)
	}
	curlArgs = append(curlArgs, fmt.Sprintf("http://%s:%s/api/v1/tunnels", host, DefaultAPIPort))

	return runRawTool(ctx, "curl", curlArgs...)
}

func handleTunnelStop(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	tunnelID, ok := args["tunnel_id"].(string)
	if !ok || tunnelID == "" {
		return mcp.NewToolResultError("tunnel_id is required"), nil
	}

	// Use the REST API to delete the tunnel
	server, _ := args["server"].(string)
	host := "127.0.0.1"
	if strings.Contains(server, ":") {
		host = strings.Split(server, ":")[0]
	} else if server != "" {
		host = server
	}

	apiToken, _ := args["api_token"].(string)

	curlArgs := []string{"-s", "-X", "DELETE"}
	if apiToken != "" {
		curlArgs = append(curlArgs, "-H", "Authorization: Bearer "+apiToken)
	}
	curlArgs = append(curlArgs, fmt.Sprintf("http://%s:%s/api/v1/tunnels/%s", host, DefaultAPIPort, tunnelID))

	return runRawTool(ctx, "curl", curlArgs...)
}

// handleRelayStatus implements the relay_status tool: GET /api/v1/status on the relay.
func handleRelayStatus(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	server, ok := args["server"].(string)
	if !ok || server == "" {
		return mcp.NewToolResultError("server is required"), nil
	}

	host := server
	if strings.Contains(server, ":") {
		host = strings.Split(server, ":")[0]
	}

	apiToken, _ := args["api_token"].(string)

	curlArgs := []string{"-s"}
	if apiToken != "" {
		curlArgs = append(curlArgs, "-H", "Authorization: Bearer "+apiToken)
	}
	curlArgs = append(curlArgs, fmt.Sprintf("http://%s:%s/api/v1/status", host, DefaultAPIPort))

	return runRawTool(ctx, "curl", curlArgs...)
}

func handleTunnelAccess(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	accessToken, ok := args["access_token"].(string)
	if !ok || accessToken == "" {
		return mcp.NewToolResultError("access_token is required"), nil
	}

	server, _ := args["server"].(string)
	if server == "" {
		server = "localhost:" + DefaultTunnelPort
	}
	local, _ := args["local"].(string)
	if local == "" {
		local = "localhost:2222"
	}

	cmdArgs := []string{"tunnel", "--server", server, "--access", accessToken, "--local", local}
	return runSkinkTool(ctx, req, cmdArgs...)
}

func handleRelayStart(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	cmdArgs := []string{"relay"}
	if configPath, ok := args["config"].(string); ok && configPath != "" {
		cmdArgs = append(cmdArgs, "--config", configPath)
	}
	if ports, ok := args["ports"].(string); ok && ports != "" {
		cmdArgs = append(cmdArgs, "--ports", ports)
	}
	if tunnelPort, ok := args["tunnel_port"].(float64); ok && tunnelPort > 0 {
		cmdArgs = append(cmdArgs, "--tunnel-port", fmt.Sprintf("%.0f", tunnelPort))
	}
	if httpPort, ok := args["http_port"].(float64); ok && httpPort > 0 {
		cmdArgs = append(cmdArgs, "--tunnel-http-port", fmt.Sprintf("%.0f", httpPort))
	}
	if apiPort, ok := args["api_port"].(float64); ok && apiPort > 0 {
		cmdArgs = append(cmdArgs, "--api-port", fmt.Sprintf("%.0f", apiPort))
	}
	if apiToken, ok := args["api_token"].(string); ok && apiToken != "" {
		cmdArgs = append(cmdArgs, "--api-token", apiToken)
	}
	if socks5, ok := args["socks5"].(string); ok && socks5 != "" {
		cmdArgs = append(cmdArgs, "--socks5", socks5)
	}
	if memlimit, ok := args["memlimit"].(float64); ok && memlimit > 0 {
		cmdArgs = append(cmdArgs, "--memlimit", fmt.Sprintf("%.0f", memlimit))
	}

	return runSkinkTool(ctx, req, cmdArgs...)
}

// runSkinkTool executes skink with --agent and formats the result.
func runSkinkTool(ctx context.Context, req mcp.CallToolRequest, args ...string) (*mcp.CallToolResult, error) {
	toolCtx, cancel := ToolContext(ctx)
	defer cancel()

	result, err := RunSkink(toolCtx, args...)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	// Format the output
	dataStr := string(result.Data)
	if dataStr == "" || dataStr == "null" {
		return mcp.NewToolResultText("ok"), nil
	}

	return mcp.NewToolResultText(dataStr), nil
}

// runRawTool executes an arbitrary command and returns stdout.
func runRawTool(ctx context.Context, command string, args ...string) (*mcp.CallToolResult, error) {
	toolCtx, cancel := ToolContext(ctx)
	defer cancel()

	cmd := exec.CommandContext(toolCtx, command, args...)
	stdout, err := cmd.Output()
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("exec %s: %v", command, err)), nil
	}
	return mcp.NewToolResultText(string(stdout)), nil
}
