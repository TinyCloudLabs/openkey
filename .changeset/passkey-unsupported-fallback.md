---
"@openkey/api": minor
"@openkey/web": minor
"@openkey/db": minor
---

Intentional behavior: when the client runtime does not support WebAuthn passkeys (such as Electron, embedded desktop webviews, or runtimes without WebAuthn APIs), authorization approvals proceed using the authenticated session without an extra passkey prompt and record `UNSUPPORTED_RUNTIME` in the approval audit log.
