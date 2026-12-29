---
"@openkey/api": minor
---

Biometrics: a voiceprint is sealed under a key of its own, `biometrics/voiceprint/v1` on the owner's encryption network, at `vault/biometrics/voiceprint/v1/template.json` in the owner's `biometrics` space. Withdrawal, "Delete my voiceprint", account deletion, the retention sweep and recording again destroy that key and delete the voiceprint. All except recording again record `template_purged` once the node confirms both. The owner's other keys and data are not touched. While a recording is still being written, a withdrawal or "Delete my voiceprint" is completed by a retry or the retention sweep, and account deletion answers its existing `409 biometric_purge_failed`, to be repeated. A voiceprint enrolled earlier is not matched against: a match answers `409 template_not_enrolled`, `enrolled` and `hasEnrolledVoiceprint` are `false`, and the person can record again, or delete it, as before. Permissions already given keep their own terms and end dates. Recording needs a storage node that serves named keys (`encryption-named-keys-v1`); another node answers `503 template_storage_unavailable`. This release ships with `BIOMETRICS_ENABLED=false` in the production compose: recording and matching answer `404 biometrics_disabled` until it is set back, and withdrawal, deletion, Settings and the retention sweep keep working.

Details: TC-4655
