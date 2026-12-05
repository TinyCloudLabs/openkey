---
"@openkey/web": patch
"@openkey/api": patch
---

Merge the signed-in `/device` code check directly into the `SigningApproval` review screen with `CodeTiles` at the top and a single `"Code matches — Approve"` action, keep signed-out redirects landing on the merged review screen, and align API and web elevated-permission tests with the narrowed broad/prefix warning rule.
