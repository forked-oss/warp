# Application Security Review

**Branch:** `cursor/application-security-review-1c73`  
**Commit:** `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`  
**Scanned:** 2026-05-31T18:32:57-07:00 (America/Los_Angeles)

## Findings

### Medium: Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

| Field | Detail |
|-------|--------|
| **Location** | `app/src/remote_server/server_model.rs` |
| **Attacker** | Same-UID local process while remote-server daemon runs |
| **Controlled input** | `RunCommand`, `WriteFile`, `DeleteFile` IPC without `auth_token` validation |
| **Attack path** | `SessionBootstrapped` registers executor; privileged handlers skip `auth_token` check. |
| **Impact** | Arbitrary shell and filesystem access as the Warp user. |
| **Remediation** | Require and validate `auth_token` on all privileged IPC handlers before execution. |
