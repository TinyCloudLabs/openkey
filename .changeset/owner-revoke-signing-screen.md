---
"@openkey/web": patch
"@openkey/capability-review": patch
---

The signing screen for a revoke now says what it does. A plain message that the TinyCloud node reads as the owner's revocation of one delegation (no statement, `URI: ucan:<CID>`, an expiry, nothing else) is headed "Remove access" with the line "You're signing to stop an app using a permission.", where it used to read "Sign in with Ethereum" / "You will sign this exact sign-in message." The signed bytes, the requester line and every other sign-in are unchanged. Draft wording, pending approval.
