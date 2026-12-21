---
"@openkey/web": minor
---

The approval page opens short preset links: `/delegate?preset=<id>&did=<did:key>`, with optional `host` and `expiry`. It shows the preset's permissions in plain words, the same as the full link, and sends the preset ID and `did` to the API. A preset link with any other parameter or a prepared-request fragment, a preset this version doesn't have, a `did` that isn't an Ed25519 `did:key`, or an expiry longer than the preset allows stops on the "This approval link can’t be used" page.
