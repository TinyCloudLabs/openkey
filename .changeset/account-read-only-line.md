---
"@openkey/capability-review": patch
---

The review line for a request on the TinyCloud account space says "See your TinyCloud account, but not change it" (or "See a TinyCloud account, but not change it" when the owner isn't known) when every requested ability only looks (get, list, metadata, SQL read, the capabilities permission check). Any request that can change something, or carries an ability the review does not recognize, keeps "Manage your TinyCloud account" (TC-4485).
