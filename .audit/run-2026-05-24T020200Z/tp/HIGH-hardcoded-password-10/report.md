# hardcoded-password

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Repository | warp |
| Commit | bed77f744e8f68e7c00ac30e58f365d82ff4ef5a |
| File | /agent/repos/warp/script/deploy_remote_server_to_test_vm |
| Line | 157 |

## Summary

Pattern `password\s*=\s*["\x27][^"\x27]{8,}` matched in source.

## Status

True positive (heuristic pattern match — requires manual validation).
