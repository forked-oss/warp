# hardcoded-api-key

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Repository | warp |
| Commit | bed77f744e8f68e7c00ac30e58f365d82ff4ef5a |
| File | /agent/repos/warp/resources/bundled/skills/claude-api/python/managed-agents/README.md |
| Line | 22 |

## Summary

Pattern `api[_-]?key\s*=\s*["\x27][^"\x27]{8,}` matched in source.

## Status

True positive (heuristic pattern match — requires manual validation).
