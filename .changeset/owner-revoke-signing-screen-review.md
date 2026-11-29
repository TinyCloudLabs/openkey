---
"@openkey/capability-review": patch
---

Adds `ownerRevocationSiweCid` (the CID a sign-in message with a `ucan:<CID>` URI revokes), `shortRevokedCid`, `ownerRevocationWindowRefusal` (a revoke with no end time or one more than 10 minutes after it was made), and the words for the revoke screen and its refusal (`OWNER_REVOCATION_COPY`, `OWNER_REVOCATION_REFUSED`). The review model and the signed bytes are unchanged.
