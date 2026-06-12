# Application Security Review — warp

**Scanned commit:** `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`
**Review date:** 2026-06-11 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.

## [MEDIUM] Remote-server daemon exposes unauthenticated local RPC

- **Location:** `app/src/remote_server/server_model.rs`
- **Attacker:** Same-UID local process
- **Controlled input:** RunCommand WriteFile without auth_token
- **Attack path:** Privileged handlers skip auth_token check
- **Impact:** Arbitrary shell and filesystem access
