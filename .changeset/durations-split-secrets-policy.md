---
"@openkey/api": patch
"@openkey/web": patch
---

Durations and split-secrets policy (TC-4599). Renewal on sensitive grants (secrets or decrypt) now allows each renewed window up to 30 days (was 7) and caps the renewal lease at 30 days; renewal on them still starts unticked, and the approval screen offers a 30-day lease when the owner opts in. A signed approval request for one secret, a scope or the vault now starts at one hour when the app asked for longer, and the owner can still pick what the app asked for, up to the 7-day secret cap. Native (iOS and Android) delegation ceilings now default to, and may last up to, 90 days (was 30).
