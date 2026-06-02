# Application Security Review Findings

Commit scanned: `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`

## 1. Medium: Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

- Severity: Medium
- Primary location: `app/src/remote_server/server_model.rs`
- Attacker: Same-UID local process while remote-server daemon runs.
- Controlled input: `RunCommand`, `WriteFile`, `DeleteFile` IPC without auth_token validation.
- Attack path: `SessionBootstrapped` registers executor; privileged handlers skip auth_token check.
- Impact: Arbitrary shell and filesystem access as Warp user.
- Remediation: Require auth_token validation on all privileged IPC handlers regardless of session state.
