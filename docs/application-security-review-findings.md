# Application Security Review Findings

**Scanned commit:** `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`
**Review date:** 2026-06-01 (scheduled automation)

Validated medium, high, and critical issues with end-to-end attack paths.

## Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- **Severity:** medium
- **Location:** `app/src/remote_server/server_model.rs`
- **Attacker:** Same-UID local process
- **Controlled input:** RunCommand WriteFile IPC without auth_token
- **Attack path:** SessionBootstrapped handlers skip auth
- **Impact:** Shell and filesystem as Warp user

## install_detection endpoint allows cross-origin fingerprinting from any warp.dev subdomain **[NEW THIS SCAN]**

- **Severity:** medium
- **Location:** `crates/app-installation-detection/src/lib.rs`
- **Attacker:** Page on *.warp.dev
- **Controlled input:** fetch to 127.0.0.1:9277/install_detection
- **Attack path:** CORS allows .warp.dev origins
- **Impact:** Warp install fingerprinting

## Unauthenticated localhost heap profile export at /debug/pprof/heap **[NEW THIS SCAN]**

- **Severity:** medium
- **Location:** `app/src/profiling.rs`
- **Attacker:** Local process or cross-origin to localhost
- **Controlled input:** GET /debug/pprof/heap
- **Attack path:** No auth when profiling activated
- **Impact:** Heap memory disclosure

