---
"@openkey/capability-review": minor
---

Add fail-closed v2 Location Registry record parser and plain-word signing review copy (`TC-4593`, `TC-3625`). The parser refuses duplicate servers, server URLs, spaces and per-space holders; non-canonical server origins (user info, paths, queries, fragments, whitespace or control characters); oversized payloads; invalid UTF-8 hex; unsafe-integer sequences; and empty or control-character metadata. A space id that is not a signer-owned `tinycloud:pkh` id is labelled as unrecognized and raises the space-owner warning.
