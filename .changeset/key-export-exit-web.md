---
"@openkey/web": minor
---

Key export, phase 2 (TC-1441). A key OpenKey holds has an "Export Private Key" page with five steps: eligibility, what an export is with a typed `EXPORT <last 6>` confirmation, a passkey and code confirmation that starts the 24-hour wait, the wait with Cancel and Freeze account, and the claim. The claim decrypts the key in the browser with a one-time key pair, checks that it derives the key's address, and saves it as an encrypted Ethereum keystore file (scrypt sized to the device), or shows the raw key on request for 30 seconds. Every page shows a pending export with a countdown, Cancel export and "Wasn't me? Freeze account", including while the Terms are shown. The key page shows when a key was exported. Settings adds an authenticator app (TOTP) card with a QR code, the setup key, and when a new app can confirm exports.
