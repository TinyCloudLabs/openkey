---
"@openkey/api": minor
"@openkey/web": minor
---

An approval request can hand its answer over with a code. When a signed `/a/` request asks for `resultDelivery: "code"`, the page shows the request's 8-character approval code after Approve, with a Copy button and a 5-minute countdown. If the code runs out, the approval is still saved: the page says to re-run the command in the terminal to pick it up. Every other approval link works as before, with nothing to copy. The renewal box shows on `/a/` requests for TinyCloud nodes; a request for another node is approved for the length it asks for.

Details: TC-4774
