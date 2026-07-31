# src/tunnel/ — Reverse tunnel system

## Purpose

An ngrok-like reverse tunnel system built on top of Skink relay infrastructure. Exposes local services (HTTP, TCP, UDP) through a public relay server, with optional private sharing mode (no public port, access by token). Includes Noise Protocol, health checking, Prometheus metrics, REST API, config hot-reload, QUIC transport, zero-copy splice, and fuzz-tested parsers.

## Ownership

This package owns all tunnel protocol logic:

- `protocol.go` — Message structs, tunnel types, `Config` / `ConfigFile` / `RouteRule`, heartbeat config, TLS config, access request/grant structs, send/receive helpers.
- `protocol_test.go` — Unit tests for heartbeat jitter, route rules, proxy ID generation, tunnel types.
- `config.go` — YAML config file loader, `Client.ApplyHotReload` for live config updates.
- `registry.go` — Thread-safe `Registry` with TTL cleanup, subdomain and access token indexes. `TunnelEntry` with stats, concurrency semaphore, `DataHandler`.
- `server.go` — `Server` with dual-listener (control + data), PAKE auth, stream multiplexing, `RequestProxy`, `TunnelEventHandler`, forward proxy (`FWD|`), exec (`EXEC|`), private access (`ACCESS|`), multi-hop relay hop, WSS transport, named pipe, upstream relay registration.
- `client.go` — `Client` with reconnect, PAKE, stream data session (yamux or QUIC), jittered heartbeat, SOCKS5 handler, forward stream opening, TLS wrapping, WSS/pipe/QUIC transport, private access mode (`StartAccess`).
- `stream_session.go` — `StreamSession` interface abstracting yamux and QUIC. `YamuxSessionWrapper` adapts `*yamux.Session`. Both yamux and QUIC sessions satisfy this interface for transparent transport selection.
- `transport_quic.go` — QUIC transport via quic-go. `QuicDial`, `QuicSessionWrapper` (StreamSession over native QUIC streams), `QuicStreamConn` (net.Conn adapter). Server-side accepts QUIC connections on the data port (port+1, UDP) via `quicDataAcceptLoop` in `server.go`; client data sessions use `getOrCreateDataSession` with `--transport quic`. Self-signed TLS cert is generated on startup for the QUIC listener.
- `zerocopy_linux.go` — Linux-only zero-copy via `splice(2)` through kernel pipe buffer and `sendfile(2)` for file-to-socket. `PipeConnZeroCopy` auto-detects splice eligibility.
- `zerocopy_other.go` — Non-Linux fallback to pooled `io.CopyBuffer`.
- `fuzz_test.go` — Fuzz tests: `FuzzParseStreamID`, `FuzzClassifyStreamID`, `FuzzParseAccessHeader`. Extracts `parseStreamID`/`classifyStreamID`/`parseAccessHeader` as pure functions.
- `config_fuzz_test.go` — Fuzz tests: `FuzzConfigFileYAML`, `FuzzConfigApply`.
- `api.go` — REST API server with JSON endpoints (`/api/v1/status`, `/api/v1/tunnels`, `/api/v1/tunnels/{id}`), optional bearer token auth.
- `transport_ws.go` — `wsConn` net.Conn adapter for gorilla/websocket, utls-based WSS dialer (Chrome JA3), Noise-wrapped WebSocket encryption.
- `transport_pipe.go` / `transport_pipe_windows.go` — Cross-platform named pipe transport (Windows SMB).
- `relayhop.go` — `RelayHop` for multi-hop relay chaining (`--upstream`).
- `keygen.go` — Noise keypair generation.
- `health.go` — `HealthChecker` with TCP/HTTP probes per tunnel entry.
- `metrics.go` — Prometheus `/metrics` handler, tunnel/proxy/byte counters.
- `reloader.go` — `YAMLConfigWatcher` for hot-reload of YAML tunnel client config (fsnotify).
- `secret.go` — `SecretSource` interface with `FileSource`/`ExecSource`/`StaticSource` implementations.
- `store.go` — `TunnelStore` for JSON-backed tunnel state persistence with atomic writes. Used by `--persist` flag on relay. `PersistedTunnel` struct preserves tunnel identity across restarts.

- `protocol.go` also contains: `TunnelResumeMessage` (session resumption), `TunnelSyncMessage` (HA peer sync), `SetPadding`/`randomPadding` (traffic obfuscation), extended `RouteRule` with domain pattern matching (`*.example.com`).

## Local Contracts

- **Dual-port design** — Control connections (PAKE + comm.Comm framing) on `port`, stream-multiplexed proxy data on `port+1`.
- **WSS transport served through HTTP/HTTPS proxy, NOT the control port** — `server.go` no longer starts a separate WSS HTTP server on `s.port` (it conflicts with the TCP control listener — Go cannot bind two listeners on the same port). WSS upgrade is registered on the HTTP proxy (`--tunnel-http-port`, default 8080) via `SetWSSHandler` in `cli.go`. The client's WSS dialer (`transport_ws.go` `utlsWSSDialer`) connects with TLS then WebSocket upgrade to `ws://host:8080/tunnel`. Without TLS configured, WSS is unavailable (client always uses utls).
- **Proxy-aware egress via `comm.Dial`** — All tunnel client dials (control `client.go`, data plane `ensureDataSession`/`getOrCreateDataSession`/`StartAccess`, WSS `transport_ws.go`, multi-hop upstream `relayhop.go`) go through `comm.Dial(addr, timeout)`, which honors the global `--socks5` / `--connect` flags (set into `comm.Socks5Proxy`/`comm.HttpProxy` by the app `Before` hook). Local targets bypass the proxy (`utils.IsLocalIP`). **QUIC (`transport_quic.go`) cannot traverse a TCP SOCKS5/HTTP proxy and dials directly** — use `--transport tcp|wss` to route through Tor/HTTP proxies. Data-port addresses are always built as `host:port+1` (never empty host) so remote relays and `.onion` addresses resolve via the proxy's remote DNS.
- **StreamSession abstraction** — `dataSession` field on `Client` is `StreamSession` (interface), not `*yamux.Session`. Supports yamux (TCP/WSS) and QUIC (native streams) transparently. `getOrCreateDataSession()` selects based on `config.Transport`.
- **Transport selection** — `--transport tcp|wss|quic`. QUIC uses native multiplexing (no yamux, no head-of-line blocking). TCP/WSS use yamux.
- **Proxy connection delivery** — `RequestProxy` stores `chan net.Conn` in `sync.Map pendingProxy[proxyID]` before sending `ReqProxy` over control connection. The stream data delivers the connection.
- **Data stream protocol** — 2-byte big-endian length prefix + payload. Prefix determines stream type: raw proxyID (reverse proxy), `FWD|target` (forward/SOCKS5), `EXEC|cmd` (remote exec), `ACCESS|token|target` (private access), `REG|`/`DATA|` (multi-hop relay).
- **RCE gate on `EXEC|` (security)** — `handleExecStream` refuses to run commands unless `Server.allowExec` is true (off by default). Set via `SetAllowExec(bool)` / CLI `--allow-exec` flag (`SKINK_ALLOW_EXEC` env) on the relay command. When disabled, the stream replies `{"error":"exec disabled on this relay","exit_code":-1}`. When enabled, commands run with a 60s `exec.CommandContext` timeout. Do not remove the gate or default it on.
- **SSRF protection on `FWD|` (security)** — `handleForwardStream` resolves the target hostname once via `resolveAndCheckTarget(addr)` and blocks loopback/private/link-local/unspecified IPs. The resolved IP is dialed directly (not re-resolved) to prevent DNS rebinding TOCTOU. Unresolvable hosts are allowed (fail at dial). Do not remove or weaken this check or reintroduce double-resolution.
- **Zero-copy path** — On Linux, `PipeConnZeroCopy` uses `splice(2)` through a kernel pipe buffer for TCP-to-TCP, bypassing user space. Falls back to pooled `io.CopyBuffer` for non-TCP (WSS, QUIC streams, named pipes).
- **Noise Protocol** — Keypair generation via `skink noise-keygen` (Curve25519, `NK` pattern). Optional noise encryption layer in `transport_ws.go` for WebSocket connections.
- **Metrics** — Prometheus `/metrics` on configurable port. Also JSON `/status` and `/tunnels`.
- **Buffer pool** — `copyBufferPool` (`sync.Pool` of 32KB `[]byte` slices) in `server.go`. All hot-path data copying uses `io.CopyBuffer` with pooled buffers via `getCopyBuf()`/`putCopyBuf()`. Returns buffers to pool after use.
- **HTTP local connection pool** — `client.go` `localConnPool` (max 16 idle, 30s idle timeout) reuses TCP connections to `config.LocalAddr` for `TunnelTypeHTTP`. Initialized in `NewClient` only for HTTP tunnels; closed in `cleanup()`. TCP/UDP/SOCKS5 tunnels dial fresh per request. `handleProxyRequest` returns the connection via `Put` after bidirectional copy completes.
- **SOCKS5 front-port (relay side)** — Non-private `TunnelTypeSOCKS5` registrations get a public port from `allocateTCPPort()` and `entry.PublicPort`/`RemoteAddr` are set to `relayDomain:port` (same as TCP/UDP). `cli.go` starts a `proxy.SOCKS5Proxy` listener on that port (map `socks5Proxies[tunnelID]`, stopped on unregister and shutdown). Private SOCKS5 tunnels get no port (`"domain (private SOCKS5)"`). The client-side local SOCKS5 proxy (`startSOCKS5`/`handleSOCKS5Conn`, 127.0.0.1:1080) is unchanged and remains for interactive `skink tunnel --type socks5` use.
- **SOCKS5 payload requests (client side)** — In `handleProxyRequest`, a `TunnelTypeSOCKS5` branch (before the pool/dial logic, after the UDP branch) dials `req.ClientAddr` — the CONNECT target set by the relay's SOCKS5 front-port — directly from the payload machine via `comm.Dial` (proxy-aware, honors `--socks5`/`--connect`). DNS resolves locally only when `DNSMode` is `local`/`both`. `ParseSOCKS5Addr` (exported from `client.go`) is shared by the client's local SOCKS5 handler and the relay's front-port listener.
- **`--yamux-window` flag** — `config.YamuxWindowSize` overrides the default 16MB `MaxStreamWindowSize` in both client data-session paths (`ensureDataSession`, `getOrCreateDataSession`) and server `handleDataSession`. Guard is `if c.config.YamuxWindowSize > 0`.
- **Session resumption** — `--resume PATH` on client saves tunnel ID + token to JSON after registration. On reconnect, sends `TypeTunnelResume` with saved ID. Relay looks up `PersistedTunnel` in store and resumes. Falls back to fresh registration if resume fails.
- **HA peer sync** — `--sync-port PORT` and `--sync-peers host:port` enable relay-to-relay state sync. On register/unregister, `pushSync()` sends length-prefixed JSON to each peer via TCP. Peers call `handleSyncConn()` which updates registry + store.
- **Resource controls** — `TunnelRegistration` includes `MaxConns`, `BandwidthLimit`, `IdleTimeout`. Relay stores on `TunnelEntry`. `AcquireConn`/`ReleaseConn` enforce `MaxConns` in `RequestProxy`.
- **Dynamic routing** — `RouteRule` supports domain patterns (`*.example.com`) in addition to CIDRs. Domains are matched before DNS resolution.
- **Traffic padding** — `SetPadding(min, max)` adds random bytes to every `SendTunnelMessage`. Padding is stripped in `ReceiveTunnelMessage` before decompression. `--dummy-traffic DURATION` (config `DummyTrafficInterval`) sends periodic heartbeat messages with random 32–96 byte padding between heartbeats to obfuscate traffic patterns (`HeartbeatMessage.Padding` field).
- **Socket tuning** — All tunnel TCP connections (control, data, SOCKS5, access) apply `utils.ApplyConnOptions` (TCP_NODELAY, keepalive, QUICKACK, NOTSENT_LOWAT, BBR on Linux). Listeners (server control/data/sync, client SOCKS5/access, embedded relay) use `net.ListenConfig{Control: utils.ListenControl}` for TCP_FASTOPEN. The server control loop reader goroutine re-arms `utils.RearmQuickAck` after each `ReceiveTunnelMessage` (QUICKACK resets to delayed ACK after each segment on Linux).
- **AEAD caching** — `TunnelStore` caches AES-GCM AEAD objects per key (`getAEAD`) instead of recreating the cipher on every encrypt/decrypt call. Cache key is hex of `encKey`. No mutex needed (sequential relay goroutine).
- **Fuzz testing** — Run `make fuzz` for 30s per target. Fuzz targets in `fuzz_test.go`, `config_fuzz_test.go`, `comm/fuzz_test.go`, `mnemonicode/fuzz_test.go`.

## Work Guidance

- When modifying the proxy connection flow, ensure the data port protocol (2-byte length + prefix on stream) stays in sync between `client.go` and `server.go`'s `handleDataStream`.
- **yamux config: `cfg.LogOutput` must be `io.Discard`, never `nil`.** yamux v0.1.2 `VerifyConfig` rejects sessions where both `Logger` and `LogOutput` are nil (`"one of Logger or LogOutput must be set, select one"`), which silently kills every data session. `DefaultConfig()` sets `LogOutput` to `os.Stderr`; setting it back to `nil` re-introduces the bug.
- **CLI `exec` command dials the data port** (`controlPort+1`, derived via `cli.dataPortAddr`), not the control port — the control port expects a PAKE handshake, not yamux.
- When adding a new transport, implement `StreamSession` and add selection logic in `getOrCreateDataSession`.
- **New tunnel egress dials must use `comm.Dial(addr, timeout)`**, not `net.DialTimeout`, so the global `--socks5`/`--connect` flags apply (Tor/HTTP-proxy routing). QUIC (`transport_quic.go`) is the documented exception — it cannot traverse a TCP proxy.
- The control loop uses a dedicated blocking receive goroutine + channel, NOT polling with read deadlines.
- Any new message type added to the tunnel protocol must also be added to `src/message/message.go`.
- When adding new features that require credential resolution, extend `SecretSource` rather than adding new flag-specific logic.
- Private sharing access flows through the existing `RequestProxy` mechanism — the access stream is bridged to the tunnel's data session, not to the control connection.
- `configMu` protects hot-reloadable config fields on `Client`.
- REST API handlers must never hold registry locks across network I/O.
- Zero-copy splice requires both connections to be `*net.TCPConn`. Non-TCP connections automatically fall back to pooled buffers.
- QUIC connections use native streams — do not wrap in yamux. `QuicSessionWrapper` provides the `StreamSession` interface directly.

## Verification

- `protocol_test.go`: heartbeat jitter, route rules, proxy ID, tunnel types, tunnel state.
- `fuzz_test.go`: `FuzzParseStreamID`, `FuzzClassifyStreamID`, `FuzzParseAccessHeader` — run via `make fuzz`.
- `config_fuzz_test.go`: `FuzzConfigFileYAML`, `FuzzConfigApply`.
- `src/comm/fuzz_test.go`: `FuzzParseFrame`, `FuzzParseFrameOversized`.
- `src/mnemonicode/fuzz_test.go`: `FuzzEncode`, `FuzzEncodeConsistency`.

## Child DOX Index

No child directories. This is a leaf package.
