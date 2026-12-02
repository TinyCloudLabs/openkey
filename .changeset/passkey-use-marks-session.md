---
"@openkey/api": patch
"@openkey/web": patch
---

Enrolling a passkey in a session and verifying a passkey assertion for an approval mark the session as passkey-used, so the passkey fallback for unsupported runtimes does not apply to it. The hosted pages treat the desktop app user-agent token like the Electron token when they detect the runtime.
