# Application Security Review — warp

**Scanned commit:** `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`
**Review date:** 2026-06-18 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- **Location:** `app/src/remote_server/server_model.rs`
- **Attacker:** Same-UID local process while remote-server daemon runs
- **Controlled input:** RunCommand, WriteFile, DeleteFile IPC without auth_token validation
- **Attack path:** SessionBootstrapped registers executor; privileged handlers skip auth_token check
- **Impact:** Arbitrary shell and filesystem access as Warp user

## 2. [MEDIUM] Unauthenticated local warp:// URI injection via D-Bus and Windows single-instance IPC

- **Location:** `app/src/app_services/linux/mod.rs`
- **Attacker:** Same-user local process such as malware or a compromised dependency in the victim desktop session
- **Controlled input:** warp:// deep-link URIs sent through org.freedesktop.Application.Open or the Windows single-instance pipe
- **Attack path:** Application service Open handlers forward attacker URIs into handle_incoming_uri without sender authentication; Linear and agent deep links pre-fill attacker-controlled prompts in the victim Warp session
- **Impact:** Same-user prompt injection and UI steering that can lead to AI tool abuse after a single user keystroke

## 3. [MEDIUM] Remote SSH extension install downloads and executes unsigned oz tarball without integrity verification

- **Location:** `crates/remote_server/src/install_remote_server.sh`
- **Attacker:** Network attacker who can influence HTTPS egress from the remote SSH host during install or update
- **Controlled input:** Malicious oz.tar.gz served in place of the expected remote-server download URL
- **Attack path:** install_remote_server.sh curls the package URL and immediately tar-extracts and mv's the binary with no checksum or signature validation
- **Impact:** Remote host compromise as the SSH user with full remote-server file and command execution capabilities

## 4. [MEDIUM] Remote-server install tar path traversal enables arbitrary file write *(new this scan)*

- **Location:** `crates/remote_server/src/install_remote_server.sh`
- **Attacker:** Network attacker who can supply a malicious oz.tar.gz during install or update, including via the unsigned-download MITM chain in finding 3
- **Controlled input:** Tar archive members containing ../ path traversal sequences
- **Attack path:** tar -xzf extracts the downloaded archive into a staging directory with no path sanitization, allowing members to write outside the staging directory before the find and mv step
- **Impact:** Arbitrary file write as the SSH user during remote-server installation, enabling persistence or credential overwrite beyond replacing the oz binary alone
