---
"@openkey/api": patch
"@openkey/web": patch
---

A renewal lease on a grant that reaches secrets (any permission on a `secrets/` key or prefix, or decrypt on a whole encryption network) is refused when the grant's window (expiry less Not Before or Issued At) is more than 7 days. The owner's tick is the renewal choice and no confirm screen follows it. A grant whose permissions OpenKey cannot read is refused a lease. The approval screen starts the renewal box unticked on exactly the grants the API caps at 7 days.

Details: TC-3821
