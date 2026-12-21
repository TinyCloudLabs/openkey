---
"@openkey/api": minor
---

`/api/delegate/prepare`, `/api/delegate` and `/api/delegate/complete` accept a `preset` ID with a `did`. The API expands the preset's permissions and reason from the shared table and derives the session key from the Ed25519 `did:key`. A preset request names no `permissions` or `reason` of its own, and a `jwk` it sends must be the `did` key. Its expiry defaults to the preset's `defaultExpiry` and may not exceed its `maxExpiry`. Requests without `preset` work as before.
