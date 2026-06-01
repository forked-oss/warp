# Application Security Review

**Branch:** `cursor/application-security-review-8f44`  
**Commit:** `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`  
**Reviewed:** 2026-06-01

## Findings

### [MEDIUM] Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

| Field | Detail |
|-------|--------|
| **Location** | `app/src/remote_server/server_model.rs` |
| **Attacker** | Same-UID local process while remote-server daemon runs |
| **Controlled input** | `RunCommand`, `WriteFile`, `DeleteFile` IPC without `auth_token` validation |
| **Attack path** | `SessionBootstrapped` registers executor; privileged handlers skip `auth_token` check after bootstrap. |
| **Impact** | Arbitrary shell and filesystem access as the Warp user from any same-UID local process. |
| **Remediation** | Require `auth_token` validation on all privileged IPC handlers regardless of session state. |
