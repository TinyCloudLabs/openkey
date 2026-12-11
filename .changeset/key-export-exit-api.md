---
"@openkey/api": minor
---

Key export, phase 2 (TC-1441). `GET /api/keys` and `GET /api/keys/:keyId` report `lastExportedAt` and `exportCount` for each key. `GET /api/account/bootstrap` includes the account's `activeExport` (the shape `GET /api/account/exports/active` returns, or null), before and after the Terms are accepted, for the browser session. `GET /api/keys/:keyId/export/status` adds `claimRequiresPasskey`. `/oauth2/userinfo` adds a `pending_key_export` claim (`unlock_at`, `key_address`, and a `cancel_url` that opens the signed-in export page) for the OAuth clients listed in `OPENKEY_TINYCLOUD_ONE_CLIENT_IDS` only. Adding a passkey sends the owner the same "new factor added" email that adding an authenticator app sends. Freezing the account from a key export also ends the TinyCloud sessions OpenKey holds for it.
