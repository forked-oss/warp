# Application Security Review Findings

Repository: [warp](https://github.com/forked-oss/warp)

Total active findings: 10

## Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

**Severity:** medium

**Location:** app/src/remote_server/server_model.rs

**Attacker:** Same-UID local process while remote-server daemon runs

**Controlled input:** RunCommand, WriteFile, DeleteFile IPC without auth_token validation

**Attack path:** SessionBootstrapped registers executor; privileged handlers skip auth_token check

**Impact:** Arbitrary shell and filesystem access as Warp user

## Unauthenticated local warp:// URI injection via D-Bus and Windows single-instance IPC

**Severity:** medium

**Location:** app/src/app_services/linux/mod.rs

**Attacker:** Same-user local process such as malware or a compromised dependency in the victim desktop session

**Controlled input:** warp:// deep-link URIs sent through org.freedesktop.Application.Open or the Windows single-instance pipe

**Attack path:** Application service Open handlers forward attacker URIs into handle_incoming_uri without sender authentication; Linear and agent deep links pre-fill attacker-controlled prompts in the victim Warp session

**Impact:** Same-user prompt injection and UI steering that can lead to AI tool abuse after a single user keystroke

## Remote SSH extension install downloads and executes unsigned oz tarball without integrity verification

**Severity:** medium

**Location:** crates/remote_server/src/install_remote_server.sh

**Attacker:** Network attacker who can influence HTTPS egress from the remote SSH host during install or update

**Controlled input:** Malicious oz.tar.gz served in place of the expected remote-server download URL

**Attack path:** install_remote_server.sh curls the package URL and immediately tar-extracts and mv's the binary with no checksum or signature validation

**Impact:** Remote host compromise as the SSH user with full remote-server file and command execution capabilities

## Remote-server install tar path traversal enables arbitrary file write

**Severity:** high

**Location:** crates/remote_server/src/install_remote_server.sh

**Attacker:** Network attacker who can supply a malicious oz.tar.gz during install or update including via unsigned-download MITM

**Controlled input:** Tar archive members containing ../ path traversal sequences

**Attack path:** tar -xzf extracts the downloaded archive into a staging directory with no path sanitization allowing members to write outside the staging directory before the find and mv step

**Impact:** Arbitrary file write as the SSH user during remote-server installation enabling persistence or credential overwrite beyond replacing the oz binary alone

## Linux AppImage auto-update downloads and executes binary without signature or integrity verification

**Severity:** medium

**Location:** app/src/autoupdate/linux.rs

**Attacker:** Network MITM on TLS connection to releases.warp.dev during autoupdate

**Controlled input:** Malicious AppImage bytes in HTTP response body for update artifact download

**Attack path:** appimage::download_update_and_cleanup writes response.bytes directly to temp file and mv over running executable with no hash or signature check unlike macOS verify_code_signature path

**Impact:** Arbitrary persistent remote code execution as the user when malicious binary replaces Warp executable and is auto-launched

## Skill resolver path traversal via relative --skill paths with parent-directory segments

**Severity:** high

**Location:** app/src/ai/skills/resolve_skill_spec.rs

**Attacker:** Local user invoking warp agent run --skill with path traversal sequences

**Controlled input:** --skill argument containing ../ segments such as ../../.ssh/id_rsa/SKILL.md

**Attack path:** resolve_from_root_path_by_directory_scan rejects absolute paths but joins relative spec.skill_identifier to root via Path::join allowing parent traversal; parse_skill reads resolved file outside intended skill directories

**Impact:** Arbitrary file read outside repository skill scope when agent loads skill instructions

## macOS autoupdate relaunch shell injection via WARP_CHANNEL_VERSIONS_PATH

**Severity:** medium

**Location:** app/src/autoupdate/mac.rs

**Attacker:** Local attacker who can set environment variables inherited by Warp

**Controlled input:** WARP_CHANNEL_VERSIONS_PATH containing shell metacharacters

**Attack path:** relaunch interpolates env var into sh -c command string without quoting; after Warp exits shell executes injected commands

**Impact:** Arbitrary command execution as current user during autoupdate relaunch

## Windows MCP CLI server command injection via cmd.exe /c wrapping

**Severity:** medium

**Location:** app/src/ai/mcp/templatable_manager/native.rs

**Attacker:** Party supplying MCP server configuration via shared template docs or oz agent run --mcp JSON

**Controlled input:** MCP command field with cmd.exe metacharacters such as npx-mcp&calc

**Attack path:** Windows path wraps cli_server.command in cmd.exe /c; commands without whitespace are not quoted so ampersand splits into separate commands

**Impact:** Arbitrary command execution as Warp user when crafted MCP server is started

## MCP HTTP SSE transport lacks SSRF protections on configured URLs

**Severity:** medium

**Location:** app/src/ai/mcp/templatable_manager/native.rs

**Attacker:** Supply-chain actor (malicious repo .mcp.json), local malware writing global MCP config, or operator of CI invoking warp agent run --mcp

**Controlled input:** MCP server url field in HTTP/SSE transport configuration

**Attack path:** TemplatableMCPServerManager::spawn_server_impl spawns an HTTP/SSE client to the configured URL with no private-IP, link-local, or cloud-metadata blocking. Global configs such as ~/.warp/.mcp.json auto-spawn when enabled.

**Impact:** SSRF from the victim workstation to internal admin APIs, cloud metadata endpoints, and localhost services.

## Agent auto-executes shell commands when LLM self-attests is_read_only bypassing allowlist *New in 2026-07-03 scheduled review*

**Severity:** high

**Location:** app/src/ai/blocklist/permissions.rs

**Attacker:** Malicious prompt or compromised LLM provider steering Warp agent mode

**Controlled input:** is_read_only true flag on proposed shell commands when execute-command setting is AgentDecides or AlwaysAsk without allowlist match

**Attack path:** can_autoexecute_command returns Allowed AgentDecided when is_read_only is true after allowlist check fails trusting LLM self-assessment instead of heuristic validation

**Impact:** Arbitrary shell command execution without user approval or allowlist enforcement
