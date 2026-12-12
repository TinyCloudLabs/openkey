---
"@openkey/api": patch
"@openkey/db": patch
---

Add a Postgres-backed distributed lease (`sweep_lease`) with pre-query monotonic TTL tracking, heartbeat renewal, stalled-heartbeat fencing, and owner fencing across all seven boot-started background sweeps (including social continuation expired-token cleanup) so multiple API instances never execute the same sweep pass concurrently.
