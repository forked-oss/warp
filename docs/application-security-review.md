# Application Security Review

Commit: `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`  
Branch: `cursor/application-security-review-116d`

## Findings

### 1. [Medium] Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- **Location:** `app/src/remote_server/server_model.rs`
- **Attacker:** Same-UID local process while the remote-server daemon runs
- **Controlled input:** `RunCommand`, `WriteFile`, `DeleteFile` IPC without `auth_token` validation
- **Attack path:** `SessionBootstrapped` registers the executor; privileged handlers skip `auth_token` check.
- **Impact:** Arbitrary shell and filesystem access as the Warp user.
- **Remediation:** Require and validate `auth_token` on all privileged IPC handlers.
