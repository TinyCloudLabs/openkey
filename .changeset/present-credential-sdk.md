---
"@openkey/sdk": minor
---

Add `openkey.presentCredential(request, { mode, signal })`. In one OpenKey modal, the signed-in account shares an email credential it holds with the calling site, verifies and shares a new one, or opens the site as its owner. The request lists what the site needs: an `emailDomain` or `exactEmail` requirement from the accepted OpenCredentials issuer, or no requirements with an `ownerHint` for owner access. The site's challenge comes from `getChallenge`, which runs once after the user confirms, or from a fixed `nonce`. The audience is always the calling page's https origin. The promise resolves to a held presentation (`{ sdJwt, siwe }`) or an owner signature. It rejects with `INVALID_ORIGIN`, `ISSUER_NOT_ALLOWED` or `INVALID_REQUEST` before anything opens, with `NOT_PRESENTED` when the user cancels or nothing is shared, and with `EXTERNAL_WALLET_UNSUPPORTED` (carrying `accountDid` and `keyId`) when the user continues with a wallet account.
