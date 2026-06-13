# Application Security Review — warp

**Scanned commit:** `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`
**Review date:** 2026-06-12 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- **Location:** `app/src/remote_server/server_model.rs`
- **Attacker:** Same-UID local process while remote-server daemon runs
- **Controlled input:** RunCommand, WriteFile, DeleteFile IPC without auth_token validation
- **Attack path:** SessionBootstrapped registers executor; privileged handlers skip auth_token check
- **Impact:** Arbitrary shell and filesystem access as Warp user
