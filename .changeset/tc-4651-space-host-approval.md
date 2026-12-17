---
"@openkey/api": minor
"@openkey/web": minor
---

Approval links can now carry a request to host one space on one storage server (TC-4651), so `tinycloud space host <name> --server <url>` works for accounts held in OpenKey. The request names the space, the server's address and the server's key for that space. OpenKey builds the host message from those values, shows the space and the server on the usual host review, and signs exactly that message when the owner approves. Accounts OpenKey does not sign host messages for are still refused. Approval links for signing registry settings now open in the browser as well.
