# Warp Security Review

Commit: `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`

## New findings (2026-07-01)

### Medium: MCP HTTP/SSE transport lacks SSRF protections on configured URLs

- **Location:** `app/src/ai/mcp/templatable_manager/native.rs`
- **Attacker:** Supply-chain actor (malicious repo `.mcp.json`), local malware writing global MCP config, or operator of CI invoking `warp agent run --mcp`
- **Controlled input:** MCP server `url` field in HTTP/SSE transport configuration
- **Attack path:** `TemplatableMCPServerManager::spawn_server_impl` spawns an HTTP/SSE client to the configured URL with no private-IP, link-local, or cloud-metadata blocking. Global configs such as `~/.warp/.mcp.json` auto-spawn when enabled.
- **Impact:** SSRF from the victim workstation to internal admin APIs, cloud metadata endpoints, and localhost services.
- **Remediation:** Apply SSRF allowlist/denylist to MCP HTTP/SSE outbound connections; require explicit user confirmation for non-public URLs.

## Previously reported findings

| Severity | Title |
|----------|-------|
| Medium | Remote-server daemon exposes unauthenticated local RPC for shell and file I/O |
| Medium | Unauthenticated local warp:// URI injection via D-Bus and Windows single-instance IPC |
| Medium | Remote SSH extension install downloads unsigned oz tarball without integrity verification |
| High | Remote-server install tar path traversal enables arbitrary file write |
| Medium | Linux AppImage auto-update downloads and executes binary without signature verification |
| High | Skill resolver path traversal via relative --skill paths |
| Medium | macOS autoupdate relaunch shell injection via WARP_CHANNEL_VERSIONS_PATH |
| Medium | Windows MCP CLI server command injection via cmd.exe /c wrapping |
