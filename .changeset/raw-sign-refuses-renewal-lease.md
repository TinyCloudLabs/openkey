---
"@openkey/api": patch
---

`POST /api/keys/:keyId/sign` refuses any message that carries `tinycloud.delegation/renew` (the renewal lease ability), as text or `0x` hex, with 403 `renewal_lease_not_signable`, before the key is unsealed. OpenKey signs renewal leases only itself, after the owner chose renewal on an approval screen, so no app flow changes and no screen is added.

Details: TC-3821, TC-4499
