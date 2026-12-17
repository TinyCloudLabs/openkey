---
"@openkey/api": minor
"@openkey/web": minor
---

The sign-in popup shows a voiceprint consent screen when the app asks for `biometrics`. If the owner agrees:
- `POST /api/biometrics/session-grants` records the consent;
- it signs a voiceprint-only delegation to the session key.

An owner with their own node chooses on that screen where the voiceprint is kept
(`GET /api/biometrics/session-grants/storage`). The app's enroll writes there and its match reads from there.

The app then calls `/api/biometrics/invoke/{enroll,match,status,revoke}`, each signed by its session key.
