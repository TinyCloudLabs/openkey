---
"@openkey/api": patch
"@openkey/web": patch
---

Biometrics: when the node write of a first voiceprint fails or times out, OpenKey erases the template from that node and, once the node confirms, records `template_store_failed` in the ledger. The ledger then shows no voiceprint stored, the release stays active, and the enrollment can be retried. A timed-out write is handled only after it has finished. If the node does not confirm the erase, the `template_stored` row stays, so a later deletion, withdrawal or purge still erases the template from that node. A failed replacement of a stored voiceprint leaves the stored one as it is. The activity log shows the new event as "Voiceprint not saved". Migration `20261210_0003_biometric_template_store_failed` adds the event type to the ledger's check constraint.

Tests now cover the requester's enroll grant ending when the voiceprint is deleted, withdrawn, purged by the retention sweep or purged on account deletion: the requester cannot enroll again, even after the owner agrees to a new release.
