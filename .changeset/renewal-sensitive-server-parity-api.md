---
"@openkey/api": patch
---

Apply the 7-day renewed-window cap consistently across all sensitive grants in the API and native consent flow, including single-secret KV access and decryption on app prefixes, share keys, or keys outside the owner's own `default/share/` folder, using the shared `renewalNeedsSensitiveConfirm` classifier in `@openkey/capability-review`.

Refuse messages containing `tinycloud.delegation/renew` on `POST /api/keys/:keyId/sign` (plain text or `0x` hex) with `403 renewal_lease_not_signable` before unsealing the key, because OpenKey signs renewal leases directly through its approval flows.

Details: TC-3821
