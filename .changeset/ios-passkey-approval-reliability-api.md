---
"@openkey/api": patch
---

Passkey prompts for approvals, Settings changes, account step-up and key export list credential IDs without stored transport hints, so the browser picks the transport. `GET /api/account/passkey-approval` also returns which passkeys can confirm approvals, and the reply for a passkey that signs in only says how to add one that can.
