---
"@openkey/capability-review": minor
---

Add the `credentials` family for TinyCloud's canonical `credentials` space (`tinycloud:pkh:eip155:<chain>:<signer>:credentials`). Canonical KV grants on `v1/held/<signerLower>/`, `v1/held/`, `v1/records/`, `v1/index/`, `v1/`, or the whole `credentials` space now render plain-English credentials wording (such as "Read your credentials" at `attention` severity and "Read and change your credentials" at `sensitive` severity) instead of generic "your data" fallback copy, and combine multiple recognized own-space credential grants into one summary row carrying the union of selected verbs. Unrecognized paths, wrong owners or chains, and unknown verbs still fail closed as `unknown` while naming `credentials` in fallback wording.
