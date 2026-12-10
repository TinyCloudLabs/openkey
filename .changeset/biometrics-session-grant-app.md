---
"@openkey/api": minor
"@openkey/web": minor
---

The sign-in popup shows a voiceprint consent screen when the app asks for `biometrics`. If the owner agrees:
- `POST /api/biometrics/session-grants` records the consent;
- it signs a voiceprint-only delegation to the session key.

The app then calls `/api/biometrics/invoke/{enroll,match,status,revoke}`, each signed by its session key.
