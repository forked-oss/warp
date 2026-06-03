# Application Security Review — warp

**Scan date:** 2026-06-02 (Pacific)
**Commit:** `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`
**Branch:** `cursor/application-security-review-126f`

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer tracking; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- **Location:** `app/src/remote_server/server_model.rs`
- **Impact:** Arbitrary shell and filesystem access as Warp user

## Remediation priorities

Address high-severity items first. Each finding should be verified on the scanned commit before patch design.
