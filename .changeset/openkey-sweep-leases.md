---
"@openkey/api": patch
"@openkey/db": patch
---

Add a Postgres-backed distributed lease (`sweep_lease`) with heartbeat renewal and owner fencing across all six background sweeps so multiple API instances never execute the same sweep pass concurrently.
