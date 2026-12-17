---
"@openkey/api": minor
"@openkey/web": minor
---

Add explicit, match-only TinyCloud One family consent, authenticated grant discovery and owner revocation. Existing single-client grants, pending links and creator-private callbacks retain their scope. Requires additive migration `20261215_0001_biometric_family_consent` and separately reviewed operator memberships. See `docs/voiceprint-family-consent.md` for release and rollback order.
