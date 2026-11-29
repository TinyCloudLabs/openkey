---
"@openkey/capability-review": patch
"@openkey/web": patch
---

The review line for a request on the TinyCloud account space says "See your TinyCloud account, but not change it" (or "See a TinyCloud account, but not change it" when the owner isn't known) when every requested ability on the account space, across all the grants of the request, only looks (get, list, metadata, SQL read, the capabilities permission check). Any request that can change something, or carries an ability the review does not recognize, in any grant keeps "Manage your TinyCloud account", so "See…" never sits beside "Manage…". The summary and the delegate hand-off page use the same request-wide choice (TC-4485).
