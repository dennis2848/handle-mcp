# Handle MCP for ChatGPT

Single-owner deployment. ChatGPT uses OAuth authorization code + S256 PKCE. The server authenticates the owner with Microsoft Entra ID (single tenant, no Graph API permission). It exchanges only its own opaque tokens with ChatGPT. Every store account belongs to the same owner.

## Setup

1. Create a Dokploy application from this branch. Dockerfile path `hosted/Dockerfile`, build context repository root, internal port 8000, one replica. Use HTTPS at a dedicated hostname, e.g. https://handle.example.org. Limit request size and rate at the proxy, especially /authorize and /token. Disable query-string logging on OAuth callbacks. Keep the port private.
2. Create a dedicated single-tenant Microsoft Entra app registration with Web redirect URI `https://handle.example.org/oauth/entra/callback`. Create a client secret. Use your user Object ID from Entra Users, not the application object ID. Do not reuse another app's secrets.
3. Set the following runtime variables in Dokploy. Do not commit credentials. Generate CHATGPT_CLIENT_SECRET with openssl rand -hex 32. For initial discovery use the stable redirect below, then check the exact redirect shown in ChatGPT and redeploy if it differs.

```dotenv
PUBLIC_URL=https://handle.example.org
TENANT_ID=
OWNER_OID=
ENTRA_CLIENT_ID=
ENTRA_CLIENT_SECRET=
CHATGPT_CLIENT_SECRET=
CHATGPT_REDIRECT_URI=https://chatgpt.com/connector_platform_oauth_redirect
ALLOW_CART=false
```

4. Verify /health and /.well-known/oauth-protected-resource/mcp. POST /mcp without authorization must return 401. In ChatGPT add a custom MCP server at https://handle.example.org/mcp. Select OAuth with manual client credentials, client ID `handle`, secret CHATGPT_CLIENT_SECRET, scope `handle:access`, and sign in with Microsoft. Never enter the Entra secret in ChatGPT.
5. Test search_products for REMA 1000 before adding store accounts. For authenticated shopping see [headless setup](../docs/setup.md). Configure HANDLE_STORES, HANDLE_REMA1000_STORE_ID and optional HANDLE_<STORE>_EMAIL and HANDLE_<STORE>_PASSWORD through runtime secrets, or mount private session files in /home/handle/.config/handle-mcp owned by UID 10001 with mode 0600. Store credentials are independent of Microsoft. Order history is disabled. ALLOW_CART=true enables both cart modification tools. Require confirmation in ChatGPT before use.
6. Run `python hosted/test_server.py` with fastapi, httpx and pyjwt[crypto] installed. The fixture uses synthetic tokens and a fake stdio executable. For a live check, verify tool discovery and search after login, then confirm a different tenant user is rejected.

## Operational limits

In-memory grants expire after 1 hour (access) or 7 days (rotating refresh). Restart to revoke all grants. Reconnect after each restart. One worker only. The gateway starts a fresh stdio process per request and serializes calls. No SSE, background tasks or resumable sessions. Test against the current upstream version before production use. Avoid public deployment until proxy limits and callback URLs have been verified.
