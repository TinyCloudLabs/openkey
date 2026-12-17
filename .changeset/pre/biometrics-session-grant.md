---
"@openkey/sdk": minor
---

`authorizeTinyCloud({ biometrics })` asks for voiceprint access on a second screen of the sign-in popup. The result's `biometrics` is one of three things:
- the grant, a voiceprint-only delegation to the session key in the sign-in, with `invokeUrl` and `storageHost`;
- `declined`;
- an error code.

Declining does not fail the sign-in. A `biometrics` ask always opens a popup.
