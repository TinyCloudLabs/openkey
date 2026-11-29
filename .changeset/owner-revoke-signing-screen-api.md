---
"@openkey/api": patch
---

The message-signing routes (`/api/keys/:keyId/sign`, its passkey offer, and the delegate signing route) refuse a sign-in message whose URI is `ucan:<CID>`, which the node reads as a revocation, when it has no `Expiration Time`, one more than 10 minutes after `Issued At`, or a ReCap or other `Resources`. The refusal is a 403 with code `owner_revocation_window_refused`, before a passkey is offered or a key is unsealed.
