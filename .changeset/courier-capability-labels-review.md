---
"@openkey/capability-review": minor
---

Add plain-English approval labels, scope copy, and severity classification for the seven `tinycloud.courier/*` room abilities (`room.create`, `room.admit`, `room.remove`, `invite.issue`, `agent.add`, `room.post`, `room.join`) across both `rooms/` (all rooms) and `rooms/<roomId>` (specific room) scopes, plus the `xyz.tinycloud.courier/` (`tinycloud.kv` `get`, `put`, `list`, `del`, `metadata`) Courier data catalog entry on the signer's own `agents` space. Any other path, space, chain, owner, service mismatch, or unrecognized ability stays unrecognized at Sensitive severity.
