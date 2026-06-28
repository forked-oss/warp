# Application Security Review

Commit: `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`

## New Findings (2026-06-27)

### macOS autoupdate relaunch shell injection via WARP_CHANNEL_VERSIONS_PATH (Medium)

- **Location:** `app/src/autoupdate/mac.rs`
- **Attacker:** Local attacker who can set environment variables inherited by Warp (shell profile, direnv, compromised parent process)
- **Controlled input:** `WARP_CHANNEL_VERSIONS_PATH` containing shell metacharacters
- **Attack path:** `relaunch()` interpolates the env var into a `sh -c` command string without quoting. After Warp exits, the shell executes injected commands appended via `;` or similar metacharacters.
- **Impact:** Arbitrary command execution as the current user during autoupdate relaunch
- **Remediation:** Pass `WARP_CHANNEL_VERSIONS_PATH` via `Command::env()` like the Linux path, not string concatenation into `sh -c`

### Windows MCP CLI server command injection via cmd.exe /c wrapping (Medium)

- **Location:** `app/src/ai/mcp/templatable_manager/native.rs`
- **Attacker:** Party supplying MCP server configuration (shared team template, malicious docs, or `oz agent run --mcp` JSON)
- **Controlled input:** MCP `command` field containing `&`, `|`, or other cmd.exe metacharacters without whitespace (for example `npx-mcp&calc`)
- **Attack path:** On Windows, the code wraps `cli_server.command` in `cmd.exe /c`. Commands without whitespace are not quoted by the Windows argument parser, so `cmd.exe` treats `&` as a command separator and executes trailing payloads.
- **Impact:** Arbitrary command execution as the Warp user when a crafted MCP server is started
- **Remediation:** Avoid `cmd.exe /c` with attacker-controlled strings; use `Command::new()` directly or apply proper Windows argument quoting
