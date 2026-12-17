---
"@openkey/api": patch
"@openkey/web": patch
---

The space-host review now says which server hosts which space, for one year, and the day that year ends (TC-4651). It reads a space on any EIP-155 chain as the owner's own, signs with whichever browser wallet holds the owner's account, and shows the Terms in place when a new release is due while the review is open. A space-host request whose server address is not text, and an approval link that comes back without its signed record, are answered as bad requests.
