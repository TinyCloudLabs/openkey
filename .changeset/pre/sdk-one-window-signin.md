---
'@openkey/sdk': minor
---

`TinyCloudWeb({ openkey: { client: new OpenKey() } }).signIn()` now works with one OpenKey window. `OpenKey` adds `supportsTinyCloudSignIn()`, `getContinuationProvider()` and `beginTinyCloudSignIn()`: the window opens in the click, shows the key choice, then the app's approval (and the voiceprint screen when the manifest asks for one) in the same window. The README's TinyCloud example now uses this flow and shows the voiceprint calls.
