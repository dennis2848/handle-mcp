# Handle MCP for ChatGPT

Single-tenant deployment. ChatGPT uses OAuth authorization code + S256 PKCE. The server authenticates each allowed user with Microsoft Entra ID (single tenant, no Graph API permission). It exchanges only its own opaque tokens with ChatGPT. Each Entra Object ID has a separate account per store.

## Setup

1. Create a Dokploy application from this branch. Dockerfile path `hosted/Dockerfile`, build context repository root, internal port 8000, one replica. Use HTTPS at a dedicated hostname, e.g. https://handle.example.org. Limit request size and rate at the proxy, especially /authorize and /token. Disable query-string logging on OAuth callbacks. Keep the port private.
2. Create a dedicated single-tenant Microsoft Entra app registration with Web redirect URI `https://handle.example.org/oauth/entra/callback`. Create a client secret. Use your user Object ID from Entra Users, not the application object ID. Do not reuse another app's secrets.
3. Set the following runtime variables in Dokploy. Do not commit credentials. Generate CHATGPT_CLIENT_SECRET with openssl rand -hex 32. For initial discovery use the stable redirect below, then check the exact redirect shown in ChatGPT and redeploy if it differs.

```dotenv
PUBLIC_URL=https://handle.example.org
TENANT_ID=
OWNER_OID=
ALLOWED_OIDS=
VAULT_KEY=
ENTRA_CLIENT_ID=
ENTRA_CLIENT_SECRET=
CHATGPT_CLIENT_SECRET=
CHATGPT_REDIRECT_URI=https://chatgpt.com/connector_platform_oauth_redirect
ALLOW_CART=false
```

4. Verify /health and /.well-known/oauth-protected-resource/mcp. POST /mcp without authorization must return 401. In ChatGPT add a custom MCP server at https://handle.example.org/mcp. Select OAuth with manual client credentials, client ID `handle`, secret CHATGPT_CLIENT_SECRET, scope `handle:access`, and sign in with Microsoft. Never enter the Entra secret in ChatGPT.
5. Mount a persistent local Docker volume named `handle-data` at `/data` before first start. The SQLite directory must be writable by UID 10001, mode 0700. Use a tmpfs for /tmp with mode 1777 for transient session files. Keep a single replica, one worker and stop the old version before replacement. During local testing DB_PATH can point to an existing writable directory plus filename.
6. Generate VAULT_KEY **once** with `python -c 'import secrets; print(secrets.token_urlsafe(32)+"=")'`. Store it in Dokploy secrets and back it up separately. Keep it unchanged during deployments. A new key cannot decrypt existing records. Back up /data/handle.sqlite3 using the SQLite backup API or with the server stopped. Keep PUBLIC_URL, tenant ID, Entra client ID and OAuth client credentials stable.
7. OWNER_OID is required. ALLOWED_OIDS optionally adds comma-separated Entra user Object IDs in this tenant. Each person must connect ChatGPT individually. Never share an authenticated ChatGPT connection. Removing a user from the allowlist denies token use after restart. Remove existing shared HANDLE_* credentials and mounts, which the gateway ignores.
8. Sign into /accounts with Microsoft. Connect one account each for REMA 1000, BilkaToGo and Nemlig as needed. A successful login replaces only that user's account for that store. The subprocess receives the password for one login only. Sessions are encrypted with Fernet in SQLite, temporarily materialized per call and saved back when changed. If a store expires or revokes the session, reconnect there. A saved status does not guarantee validity. Log out of the management page after setup. Account management expires after 30 minutes. Removing an account deletes its local record, without revoking it at the retailer.
9. Verify search_products and tools/list. Order history is disabled. ALLOW_CART=true enables both cart modification tools for all allowed users. Keep confirmation enabled. Run `python hosted/test_server.py` with fastapi, httpx and pyjwt[crypto] installed for offline tests. Verify actual login and restart with real stores before relying on unattended renewals.

## Operational limits

Access tokens last 1 hour. Rotating refresh tokens last 30 days from the last successful refresh. Both survive restarts. A deployment from the previous in-memory version requires one new sign-in. The server serializes store calls and launches one stdio process per request. No SSE, background tasks or resumable transport sessions. Avoid logging request bodies, authorization headers and OAuth query strings. The database encrypts payloads, while timestamps remain visible.
