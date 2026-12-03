---
"@openkey/web": patch
---

An unsigned `/delegate` link is no longer named from its callback address. Every parameter of such a link, including the host the delegation is sent to, is free-form, so a registered MCP callback said where the delegation goes and nothing about who made the link, yet it was shown as "TinyCloud MCP", "Claude via TinyCloud" and so on. Only a link that stays on this device (no callback, or a loopback one) keeps the "TinyCloud CLI" wording; a registered remote callback is now shown as "Not verified" and the callback still delivers. A remote requester is named only when its signed approval request comes from a key in the verified-requester list.

Deploy this only after the hosted MCP signs its approval requests with the listed requester keys (TC-3617): until then the current hosted MCP's links read "Not verified".

Details: TC-3617
