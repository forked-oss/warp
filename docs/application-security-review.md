# Application Security Review

Automated security findings for **warp**.

- **Generated:** 2026-06-23 02:59 UTC
- **Active findings:** 7

## Summary

| Severity | Count |
|----------|------:|
| medium | 7 |

## Findings

### 1. Linux AppImage auto-update downloads and executes binary without signature or integrity verification

- **Severity:** medium
- **Status:** active
- **Location:** app/src/autoupdate/linux.rs
- **Commit:** bed77f744e8f68e7c00ac30e58f365d82ff4ef5a
- **Detected (PST):** 2026-06-21T19:05:00-07:00
- **Reported:** https://github.com/forked-oss/warp/pull/34
- **Attacker:** Network MITM on TLS connection to releases.warp.dev during autoupdate
- **Controlled input:** Malicious AppImage bytes in HTTP response body for update artifact download
- **Attack path:** appimage::download_update_and_cleanup writes response.bytes directly to temp file and mv over running executable with no hash or signature check unlike macOS verify_code_signature path
- **Impact:** Arbitrary persistent remote code execution as the user when malicious binary replaces Warp executable and is auto-launched

### 2. Remote SSH extension install downloads and executes unsigned oz tarball without integrity verification

- **Severity:** medium
- **Status:** active
- **Location:** crates/remote_server/src/install_remote_server.sh
- **Commit:** bed77f744e8f68e7c00ac30e58f365d82ff4ef5a
- **Detected (PST):** 2026-06-14T19:20:00-07:00
- **Reported:** https://github.com/forked-oss/warp/pull/30
- **Attacker:** Network attacker who can influence HTTPS egress from the remote SSH host during install or update
- **Controlled input:** Malicious oz.tar.gz served in place of the expected remote-server download URL
- **Attack path:** install_remote_server.sh curls the package URL and immediately tar-extracts and mv's the binary with no checksum or signature validation
- **Impact:** Remote host compromise as the SSH user with full remote-server file and command execution capabilities

### 3. Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- **Severity:** medium
- **Status:** active
- **Location:** app/src/remote_server/server_model.rs
- **Commit:** bed77f744e8f68e7c00ac30e58f365d82ff4ef5a
- **Detected (PST):** 2026-06-01T00:12:00-07:00
- **Attacker:** Same-UID local process while remote-server daemon runs
- **Controlled input:** RunCommand, WriteFile, DeleteFile IPC without auth_token validation
- **Attack path:** SessionBootstrapped registers executor; privileged handlers skip auth_token check
- **Impact:** Arbitrary shell and filesystem access as Warp user

### 4. Remote-server install tar path traversal enables arbitrary file write

- **Severity:** medium
- **Status:** active
- **Location:** crates/remote_server/src/install_remote_server.sh
- **Commit:** bed77f744e8f68e7c00ac30e58f365d82ff4ef5a
- **Detected (PST):** 2026-06-18T19:01:42-07:00
- **Reported:** https://github.com/forked-oss/warp/pull/33
- **Attacker:** Network attacker who can supply a malicious oz.tar.gz during install or update including via unsigned-download MITM
- **Controlled input:** Tar archive members containing ../ path traversal sequences
- **Attack path:** tar -xzf extracts the downloaded archive into a staging directory with no path sanitization allowing members to write outside the staging directory before the find and mv step
- **Impact:** Arbitrary file write as the SSH user during remote-server installation enabling persistence or credential overwrite beyond replacing the oz binary alone

### 5. Skill resolution path traversal via ../ in --skill full-path specifier

- **Severity:** medium
- **Status:** active
- **Location:** app/src/ai/skills/resolve_skill_spec.rs
- **Commit:** bed77f744e8f68e7c00ac30e58f365d82ff4ef5a
- **Detected (PST):** 2026-06-23T02:59:52+00:00
- **Attacker:** Local user invoking warp agent run --skill with path traversal sequences
- **Controlled input:** --skill argument containing ../ segments such as ../../.ssh/id_rsa/SKILL.md
- **Attack path:** resolve_from_root_path_by_directory_scan rejects absolute paths but joins relative spec.skill_identifier to root via Path::join allowing parent traversal; parse_skill reads resolved file outside intended skill directories
- **Impact:** Arbitrary file read outside repository skill scope when agent loads skill instructions

### 6. Skill resolver path traversal via relative --skill paths with parent-directory segments

- **Severity:** medium
- **Status:** active
- **Location:** app/src/ai/skills/resolve_skill_spec.rs
- **Commit:** bed77f744e8f68e7c00ac30e58f365d82ff4ef5a
- **Detected (PST):** 2026-06-23T02:59:52+00:00
- **Attacker:** Local user invoking warp agent run --skill with path traversal sequences
- **Controlled input:** --skill argument containing ../ segments such as ../../.ssh/id_rsa/SKILL.md
- **Attack path:** resolve_from_root_path_by_directory_scan rejects absolute paths but joins relative spec.skill_identifier to root via Path::join allowing parent traversal; parse_skill reads resolved file outside intended skill directories
- **Impact:** Arbitrary file read outside repository skill scope when agent loads skill instructions

### 7. Unauthenticated local warp:// URI injection via D-Bus and Windows single-instance IPC

- **Severity:** medium
- **Status:** active
- **Location:** app/src/app_services/linux/mod.rs
- **Commit:** bed77f744e8f68e7c00ac30e58f365d82ff4ef5a
- **Detected (PST):** 2026-06-14T19:20:00-07:00
- **Reported:** https://github.com/forked-oss/warp/pull/30
- **Attacker:** Same-user local process such as malware or a compromised dependency in the victim desktop session
- **Controlled input:** warp:// deep-link URIs sent through org.freedesktop.Application.Open or the Windows single-instance pipe
- **Attack path:** Application service Open handlers forward attacker URIs into handle_incoming_uri without sender authentication; Linear and agent deep links pre-fill attacker-controlled prompts in the victim Warp session
- **Impact:** Same-user prompt injection and UI steering that can lead to AI tool abuse after a single user keystroke
