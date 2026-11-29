---
"@openkey/api": patch
---

The message-signing routes (`/api/keys/:keyId/sign`, its passkey offer, and the delegate signing route) refuse a sign-in message whose URI is `ucan:<CID>`, which the node reads as a revocation, when it has no `Expiration Time`, one more than 10 minutes after `Issued At`, or a ReCap or other `Resources`. The refusal is a 403 with code `owner_revocation_window_refused`, before a passkey is offered or a key is unsealed.

`signManagedKey`, which every managed-key signature passes (the OAuth manage-key route, `/authorize-sign` and the rest), now refuses the same messages, so a consented client can no longer get a `ucan:` message with a ReCap or a long expiry signed. OpenKey's own revokes end within 10 minutes and carry no resources, so they still sign.
