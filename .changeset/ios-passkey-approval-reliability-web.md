---
"@openkey/web": patch
---

Improves passkey approval reliability on iOS/WebKit. Approval screens keep the user gesture for passkey prompts: offers are fetched ahead of the tap and refreshed when old, and when a wait would lose the tap the screen asks for one more tap instead of failing. Failed prompts get clearer mobile error guidance, including opening the page in Safari from an app's built-in browser with a Copy link button. Settings shows whether each passkey "Signs in and approves" or "Signs in only".
