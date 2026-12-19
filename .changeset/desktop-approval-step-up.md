---
"@openkey/api": minor
"@openkey/web": minor
"@openkey/db": minor
---

Desktop apps can confirm approvals with an email code or your phone; you can skip repeat checks for an app on this device.

When an approval asks for your passkey in a window that can't show one, OpenKey offers two other ways to confirm the same request: a 6-digit code sent to your email, or a QR code (or link) that opens the request on your phone or in your browser, where you confirm with your passkey. For an app OpenKey can name, a "Don't ask again for {app} this session" checkbox lets you skip repeat checks for that app in that window until you sign out, for up to 8 hours, or after 30 minutes without use. The approval screen shows when a check was skipped, with a "Stop skipping" button, and Account → Devices lists every skip so you can stop it. Account settings, key export and passkey changes always ask for the passkey itself. Changing your passkeys, email, sign-in second factor, passkey setting or signed-in sessions ends every skip.

In TinyCloud One Desktop and other windows that can't show a passkey, account setup offers Skip, or a link to finish setup in TinyCloud One in your browser, instead of a passkey button.

Approval step-ups are kept in `approval_step_up` and skips in `approval_session_trust`; native-app approvals record `EMAIL_CODE`, `CROSS_DEVICE_PASSKEY` or `SESSION_TRUST` as how they were confirmed.
