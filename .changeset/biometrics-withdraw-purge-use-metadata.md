---
"@openkey/api": patch
---

Biometrics: `POST /api/biometrics/withdraw` now erases the stored voiceprint template right after the withdrawal is committed and records `template_purged`; the response has `purged` (`false` when erasure was not confirmed, in which case the retention sweep erases it on its next pass). A successful `POST /api/biometrics/match` counts as a use: it updates the voiceprint's "last used" time and restarts the retention sweep's inactivity clock. Whenever a template is purged (Delete my voiceprint, withdrawal, the retention sweep, account deletion), the enrollment's metadata rows are deleted too: last-used, enrolled-template metadata and the sweep's activity and annual-review markers.
