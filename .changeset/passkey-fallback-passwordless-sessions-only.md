---
"@openkey/api": patch
"@openkey/web": patch
---

The passkey fallback for runtimes without WebAuthn support applies to sessions that were not created with a passkey. The hosted approval pages detect the runtime from the browser and ignore the passkeys URL parameter.
