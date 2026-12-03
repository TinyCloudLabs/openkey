---
"@openkey/web": patch
---

A listed requester's policy can allow renewal and whole-prefix grants, and the hosted TinyCloud MCP has a requester entry. A policy may carry `renewal: { maxLeaseSeconds }`: a request that asks for a version 1 lease no longer than that is inside the policy, and any other renewal request (or any renewal request to a policy without it) is still shown as not verified. A new `exact-path` rule admits a grant on one listed prefix such as `spaces/` and nothing longer or shorter. The hosted MCP's connection request (read and list of `account` `spaces/` and `applications/`, at most 30 days, a lease of at most 90 days) is named "TinyCloud MCP", or "ChatGPT via TinyCloud", "Claude via TinyCloud", "Grok via TinyCloud" and "Muse via TinyCloud" for those addresses. An unlisted signer is still not verified, and the MCP's scoped task requests, which an assistant chooses, are still not verified. The five production DIDs are the ones the hosted MCP derives from its state secret (`TINYCLOUD_MCP_REQUESTER_DIDS`).

Details: TC-3617
