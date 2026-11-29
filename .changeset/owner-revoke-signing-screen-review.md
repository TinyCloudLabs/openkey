---
"@openkey/capability-review": patch
---

Adds `ownerRevocationSiweCid`, which recognizes a plain SIWE message that revokes one delegation (no statement, `URI: ucan:<CID>`, an expiry, nothing else), and `OWNER_REVOCATION_COPY`, the heading and line a review shows for it. The review model and the signed bytes are unchanged.
