---
"@openkey/web": patch
---

The embedded connect frame reads its Terms status and, for an account that owes nothing, its active keys in one `GET /api/account/bootstrap` request with its own session, in place of `GET /api/account/terms` then `GET /api/keys`. A single key answers the app and several keys show the picker one request sooner.
