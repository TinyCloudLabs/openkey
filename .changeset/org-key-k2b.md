---
"@openkey/api": minor
---

Add OpenKey K2b organization admin role management and organization signing routes (gated behind `ORG_KEY_CUSTODY_ENABLED`). Owners can invite admins by email, invited admins accept with a matching verified email account and fresh passkey assertion, owners can revoke admin grants with immediate effect, and org signing supports issuer authorization statements and organization-space SIWE + ReCap requests with structured consent, audit logging, and owner/admin email notifications.
