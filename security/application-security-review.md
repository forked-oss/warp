# Application Security Review

Repository: **warp**
Scanned commit: `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`
Branch: `cursor/application-security-review-6a2c`

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [MEDIUM] Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- **Location:** `app/src/remote_server/server_model.rs`
- **Attacker:** Same-UID local process while remote-server daemon runs
- **Controlled input:** RunCommand, WriteFile, DeleteFile IPC without auth_token validation
- **Attack path:** Privileged handlers skip auth_token check after SessionBootstrapped
- **Impact:** Arbitrary shell and filesystem access as Warp user
- **Remediation:** Require auth_token on all privileged IPC handlers.
