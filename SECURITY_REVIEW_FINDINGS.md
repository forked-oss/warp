# Application Security Review Findings

Scanned commit: `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`

## Medium: Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- **Location:** `app/src/remote_server/server_model.rs`
- **Attacker:** Same-UID local process while remote-server daemon runs
- **Controlled input:** RunCommand, WriteFile, DeleteFile IPC without auth_token validation
- **Attack path:** SessionBootstrapped registers executor; privileged handlers skip auth_token check
- **Impact:** Arbitrary shell and filesystem access as Warp user
- **Remediation:** Require auth_token validation on all privileged IPC handlers

## Medium: Unauthenticated local warp:// URI injection via D-Bus and Windows single-instance IPC

- **Location:** `app/src/app_services/linux/mod.rs`
- **Attacker:** Same-user local process such as malware or a compromised dependency in the victim desktop session
- **Controlled input:** warp:// deep-link URIs sent through org.freedesktop.Application.Open or the Windows single-instance pipe
- **Attack path:** Application service Open handlers forward attacker URIs into handle_incoming_uri without sender authentication; Linear and agent deep links pre-fill attacker-controlled prompts in the victim Warp session
- **Impact:** Same-user prompt injection and UI steering that can lead to AI tool abuse after a single user keystroke
- **Remediation:** Authenticate IPC senders before processing deep-link URIs

## Medium: Remote SSH extension install downloads and executes unsigned oz tarball without integrity verification

- **Location:** `crates/remote_server/src/install_remote_server.sh`
- **Attacker:** Network attacker who can influence HTTPS egress from the remote SSH host during install or update
- **Controlled input:** Malicious oz.tar.gz served in place of the expected remote-server download URL
- **Attack path:** install_remote_server.sh curls the package URL and immediately tar-extracts and mv's the binary with no checksum or signature validation
- **Impact:** Remote host compromise as the SSH user with full remote-server file and command execution capabilities
- **Remediation:** Verify checksums or signatures before extracting and installing remote-server binaries

## Medium: Remote-server install tar path traversal enables arbitrary file write

- **Location:** `crates/remote_server/src/install_remote_server.sh`
- **Attacker:** Network attacker who can supply a malicious oz.tar.gz during install or update including via unsigned-download MITM
- **Controlled input:** Tar archive members containing ../ path traversal sequences
- **Attack path:** tar -xzf extracts the downloaded archive into a staging directory with no path sanitization allowing members to write outside the staging directory before the find and mv step
- **Impact:** Arbitrary file write as the SSH user during remote-server installation enabling persistence or credential overwrite beyond replacing the oz binary alone
- **Remediation:** Use tar extraction with path sanitization or reject members containing .. components

## Medium: Linux AppImage auto-update downloads and executes binary without signature or integrity verification

- **Location:** `app/src/autoupdate/linux.rs`
- **Attacker:** Network MITM on TLS connection to releases.warp.dev during autoupdate
- **Controlled input:** Malicious AppImage bytes in HTTP response body for update artifact download
- **Attack path:** appimage::download_update_and_cleanup writes response.bytes directly to temp file and mv over running executable with no hash or signature check unlike macOS verify_code_signature path
- **Impact:** Arbitrary persistent remote code execution as the user when malicious binary replaces Warp executable and is auto-launched
- **Remediation:** Add code-signature or checksum verification before replacing AppImage, matching macOS autoupdate
