---
"@openkey/api": minor
"@openkey/web": minor
---

Support `registry-publish` approval links on `/a/[id]` and `/api/approval-requests/:id/registry-publish/{passkey,approve}` so `tinycloud registry publish` on OpenKey CLI profiles can review plain-English storage settings and obtain an owner signature over the canonical v2 location record via the encrypted approval-result relay (TC-4651).
