---
"@openkey/api": minor
"@openkey/db": minor
"@openkey/web": minor
---

Collapse hosted MCP OAuth sign-in and initial TinyCloud bootstrap delegation into one OpenKey consent approval (`TC-2170`). Adds additive migration `20261223_0002_mcp_oauth_grant`, `/api/oauth/mcp-delegation/{prepare,approve}`, `/api/oauth/resource/mcp-grant`, and consent-screen UI support.
