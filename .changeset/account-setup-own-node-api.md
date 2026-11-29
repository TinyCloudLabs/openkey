---
"@openkey/api": minor
---

Account setup can set an account up on the owner's own TinyCloud node (TC-4436). `POST /api/account-setup/prepare` takes `placement: 'custom'` with a `nodeUrl` (`https://` and a DNS name, port 443 only). The API reaches the node only through the own-node guard: each lookup is pinned to one public address, with no redirects, capped bodies and per-request timeouts. It reads the node's DID and builds the record on it; at the run it checks the DID again before signing anything, and publishes only after the bootstrap on that node completes. Every refusal answers the same 422 (`account_setup_node_refused`) after at least one second. Attempts are limited per user (5 a minute, 20 an hour) and to 4 at a time. Migration `20261129_0001_account_setup_custom_placement` widens the `placement` CHECK to `('tinycloud','custom')` (additive, `NOT VALID`).
