---
"@openkey/capability-review": minor
---

Add `composeOwnerAccessMessage` and `parseOwnerAccessMessage`: the exact sign-in a site asks of its owner to open it (`Open <host> as its owner.`), with the site's issued and expiry times written verbatim and no Resources. The review classifier reads it, like a held-credential presentation, as a plain sign-in that grants nothing.
