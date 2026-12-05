---
"@openkey/web": patch
---

An approval request shows the key that signed it under the requester lines, as "Requester key" with 6 characters from the start of the key and its last 4, and the whole key on opening it. The line appears for a signer OpenKey names and for one it does not. The requester stays "Not verified" unless its key is on OpenKey's reviewed list and the request fits that entry's scope.

Details: TC-4535
