---
"@openkey/sdk": patch
---

Skip doomed popup attempts in `registerSpace()` and `setupAccount()` when `navigator.userActivation.isActive` is `false`, going straight to the embedded hand-off card instead of triggering browser popup-blocked warnings, and suppress the blocked-popup error toast when those flows fall back to the embedded card.

Details: TC-4752
