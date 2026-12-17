---
"@openkey/api": patch
"@openkey/web": patch
---

Approval screens now open ready to approve when an app asks for longer renewal than access to secrets or encrypted data allows. The renewal box, the "Renews for up to" choices and the "Expires after" choices start at 30 days or less, the "Or type a time" example stays within the longest allowed length, and Approve is available as soon as the screen loads. Adding secrets or encrypted data while renewal is on brings the renewal and access lengths to 30 days or less before the next review.
