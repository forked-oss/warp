# Application Security Review Findings

**Repository:** warp
**Commit:** `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`
**Branch:** `cursor/application-security-review-df00`
**Scan date:** 2026-06-03 (scheduled review)

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [Medium] Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- **Location:** `app/src/remote_server/server_model.rs`
- **Attacker:** Same-UID local process while remote-server daemon runs
- **Controlled input:** RunCommand, WriteFile, DeleteFile IPC without auth_token validation
- **Attack path:** SessionBootstrapped registers executor; privileged handlers skip auth_token check.
- **Impact:** Arbitrary shell and filesystem access as Warp user.
- **Remediation:** Require auth_token validation on all privileged IPC handlers.
