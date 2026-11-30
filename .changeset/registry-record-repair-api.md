---
"@openkey/api": patch
---

Operator repair for an owner's existing, incomplete TinyCloud location record (`services/account-record-repair.ts`, `scripts/repair-registry-record.ts`). Account setup is create-only and answers `present` for any owner with a record, so a record published with only some account spaces (for example only `applications`, no encryption node) had no repair path for an OpenKey-managed key. The repair adds each account space the record doesn't list, read-write on the record's node, and sets that node as the encryption node when there is none. It never removes or changes a node, a space membership or an existing encryption node; it checks the publisher's merged record is exactly the current record plus those additions before the managed key signs, refuses an owner with no record, and writes nothing when the record is complete. The script is a dry run unless given `--apply`. No route calls it.
