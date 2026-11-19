---
"@openkey/capability-review": patch
---

`buildOwnerRevocationSiwe` checks every field it writes into the message the owner's key signs: the owner DID, the CID and the nonce must have their expected shapes, and the domain must be a host with an optional port. A field that doesn't is refused.

Details: TC-3232
