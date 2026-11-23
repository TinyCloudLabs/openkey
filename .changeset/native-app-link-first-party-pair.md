---
"@openkey/api": patch
---

The first-party native client can return to `https://tinycloud.one/openkey/callback`, an https redirect that the operating system hands only to the app listed for tinycloud.one. That exact client id and redirect URI together count as the first-party native client, so consent on that pair sets up the owner's account on the node as it does for the private-use scheme pair. Any other host, path, scheme, port, query, fragment, letter case or client id does not count. The redirect works once an admin adds it to the client's `redirectUris`, which waits on the Play app signing certificate in assetlinks.json and on the association files for tinycloud.one.

Details: TC-4109
