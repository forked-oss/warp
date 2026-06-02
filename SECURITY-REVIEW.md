# Application Security Review — warp

**Scanned commit:** `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`
**Review date:** 2026-06-02

## Summary

**1** validated finding(s) at medium severity or above.

### 1. [MEDIUM] Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

**Location:** `app/src/remote_server/server_model.rs`

**Attacker:** Same-UID local process while remote-server daemon runs

**Controlled input:** RunCommand, WriteFile, DeleteFile IPC without auth_token validation

**Attack path:** SessionBootstrapped registers executor; privileged handlers skip auth_token check

**Impact:** Arbitrary shell and filesystem access as Warp user

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.
