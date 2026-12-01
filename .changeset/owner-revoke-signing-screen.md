---
"@openkey/web": patch
---

The signing screen for a revoke now says what it does. A sign-in message whose URI is `ucan:<CID>`, which the TinyCloud node reads as the owner's revocation of that delegation whatever else the message carries, is headed "Remove access" with the line "You're signing to stop an app using a permission." and a line naming the permission: "Permission: bafyreib…qcsgzz7nazxe", with the host it was approved for where OpenKey holds a renewing permission for it. It used to read "Sign in with Ethereum" / "You will sign this exact sign-in message." A revoke with no end time, one more than 10 minutes after it was made, or a ReCap or other resources attached, is refused instead of offered for approval. The signed bytes and every other sign-in are unchanged. Draft wording, pending approval.
