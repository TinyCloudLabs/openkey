---
"@openkey/api": minor
"@openkey/db": minor
"@openkey/web": minor
---

Connecting ChatGPT, Claude or another assistant to TinyCloud takes one approval: the consent page lists the read access the assistant starts with, and Allow grants it together with the sign-in (`TC-2170`). An MCP server that does not support this, and an account not set up on TinyCloud hosting, keep the separate approval. Adds the migration `20261223_0002_mcp_oauth_grant` and the routes `/api/oauth/mcp-delegation/{prepare,approve}` and `/api/oauth/resource/mcp-grant`.
