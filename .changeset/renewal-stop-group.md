---
"@openkey/api": patch
"@openkey/web": patch
---

Stop on an app's renewing permission in Settings now stops every live lease grouped under it, older ones included, after a confirm that says how many. OpenKey-signed leases stop in one call (`POST /api/account/renewal-leases/stop`); wallet-signed ones are signed one at a time. If any stay on, Settings says how many and keeps them in view. Stop on a single older lease still stops only that one.
