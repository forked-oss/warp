# Application Security Review (2026-06-01)

Commit: `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`

## Findings

### MEDIUM: Remote-server daemon exposes unauthenticated local RPC for shell and file I/O

| Field | Detail |
|-------|--------|
| **Location** | `app/src/remote_server/server_model.rs` |
| **Attacker** | Any process running as the same Unix UID while the Warp remote-server daemon is active |
| **Controlled input** | IPC messages on `~/.warp/remote-server/<identity>/server.sock` (`RunCommand`, `WriteFile`, `DeleteFile`, `SessionBootstrapped`) |
| **Attack path** | Socket is mode `0o600` (same-user only). Handlers dispatch privileged operations without validating `auth_token`. `SessionBootstrapped` registers a command executor without authentication. `WriteFile` uses `msg.path` directly without sandboxing. |
| **Impact** | Arbitrary shell execution and read/write/delete of arbitrary files as the Warp user during SSH remote sessions |
| **Remediation** | Require and verify `auth_token` on every privileged RPC; sandbox file paths to session working directories |
