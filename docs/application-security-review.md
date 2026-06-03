# Application Security Review

Commit: `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`  
Branch: `cursor/application-security-review-7b43`

## Findings

### 1. [Medium] Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- **Location:** `app/src/remote_server/server_model.rs`
- **Attacker:** Same-UID local process while remote-server runs
- **Controlled input:** RunCommand/WriteFile/DeleteFile without auth_token
- **Attack path:** SessionBootstrapped handlers skip auth_token check
- **Impact:** Arbitrary shell and FS as Warp user
- **Remediation:** Require auth_token on privileged IPC
