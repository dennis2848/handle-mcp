import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import sqlite3
import subprocess
import threading
import time
from collections import defaultdict, deque
from contextlib import ExitStack, asynccontextmanager, contextmanager, suppress
from functools import cache
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import UUID

import httpx
import jwt
from backup import snapshot
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from vault import STORES, Vault


def setting(name):
    value = os.environ[name].strip()
    if not value:
        raise ValueError(name)
    return value


base = setting("PUBLIC_URL").rstrip("/")


tenant = str(UUID(setting("TENANT_ID")))
owner = str(UUID(setting("OWNER_OID")))
client = str(UUID(setting("ENTRA_CLIENT_ID")))
secret = setting("ENTRA_CLIENT_SECRET")
chat_secret = setting("CHATGPT_CLIENT_SECRET")
redirect = setting("CHATGPT_REDIRECT_URI")
if len(chat_secret) < 32 or not re.fullmatch(
    r"https://chatgpt[.]com/(connector_platform_oauth_redirect|connector/oauth/[a-zA-Z0-9_-]+)",
    redirect,
):
    raise ValueError("Invalid OAuth client settings")
if (
    not base.startswith("https://")
    or not urlsplit(base).hostname
    or urlsplit(base).username
    or any(c in base[8:] for c in "/?#")
):
    raise ValueError("Invalid PUBLIC_URL")
ms = "https://login.microsoftonline.com/" + tenant
callback = base + "/oauth/entra/callback"
resource = base + "/mcp"
keys = jwt.PyJWKClient(ms + "/discovery/v2.0/keys", timeout=6)


async def backup_loop():
    while True:
        try:
            await run_in_threadpool(
                snapshot,
                vault.path,
                os.environ.get("BACKUP_DIR", str(Path(vault.path).parent / "snapshots")),
            )
        except (OSError, sqlite3.Error, ValueError):
            logging.getLogger(__name__).error("SQLite snapshot failed")
        await asyncio.sleep(3600)


@asynccontextmanager
async def lifespan(app):
    task = asyncio.create_task(backup_loop())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(openapi_url=None, lifespan=lifespan)


@cache
def user_lock(user):
    return threading.Lock()


workers = threading.BoundedSemaphore(4)


@contextmanager
def exclusive(user):
    lock = user_lock(user)
    if not lock.acquire(timeout=15):
        raise HTTPException(503)
    try:
        if not workers.acquire(timeout=5):
            raise HTTPException(503)
        try:
            yield
        finally:
            workers.release()
    finally:
        lock.release()


# Small private installation, one worker. Never trust a client-supplied forwarding header.
windows = defaultdict(deque)


@app.middleware("http")
async def protect(request, call_next):
    path = request.url.path
    if path in {"/authorize", "/token", "/accounts", "/oauth/entra/callback"}:
        now = time.monotonic()
        q = windows[path, request.method if request.method in ("GET", "POST") else "other"]
        while q and q[0] <= now - 60:
            q.popleft()
        if len(q) >= (12 if path == "/accounts" and request.method == "POST" else 60):
            return Response(status_code=429, headers={"Retry-After": "60"})
        q.append(now)
    response = await call_next(request)
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        }
    )
    return response


@app.exception_handler(RequestValidationError)
async def bad_request(request, exc):
    return Response(status_code=400)


async def read_form(request):
    if request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
        raise HTTPException(415)
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 8192:
            raise HTTPException(413)
        body.extend(chunk)
    try:
        fields = parse_qs(body.decode(), keep_blank_values=True, max_num_fields=24, errors="strict")
        if any(len(v) != 1 for v in fields.values()):
            raise ValueError
        return {k: v[0] for k, v in fields.items()}
    except ValueError:
        raise HTTPException(400)


allowed = {
    "search_products",
    "search_recipes",
    "get_recipe",
    "list_recipes",
    "list_offers",
    "get_nutrition",
    "compare_basket",
    "get_cart",
    "get_delivery_info",
    "list_delivery_slots",
}
if os.getenv("ALLOW_CART") == "true":
    allowed.update(["set_cart_quantities", "add_recipe_to_cart"])


owners = {owner} | {
    str(UUID(x.strip())) for x in os.getenv("ALLOWED_OIDS", "").split(",") if x.strip()
}
vault = Vault(
    os.getenv("DB_PATH", "/data/handle.sqlite3"), setting("VAULT_KEY"), [tenant, client, base]
)
grant = vault.grant
lookup = vault.lookup


def challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


@app.get("/health")
def health():
    if not lookup("check", "key", False):
        raise HTTPException(503)
    return {"alive": True}


@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
def metadata():
    return {
        "resource": resource,
        "authorization_servers": [base],
        "scopes_supported": ["handle:access"],
    }


@app.get("/.well-known/oauth-authorization-server")
def discovery():
    return {
        "issuer": base,
        "authorization_endpoint": base + "/authorize",
        "token_endpoint": base + "/token",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "scopes_supported": ["handle:access", "offline_access"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "authorization_response_iss_parameter_supported": True,
    }


@app.get("/authorize")
async def start(request: Request):
    q = request.query_params
    if len(q) != len(q.multi_items()) or set(q.get("scope", "handle:access").split()) - {
        "handle:access",
        "offline_access",
    }:
        raise HTTPException(400)
    if (
        q.get("client_id") != "handle"
        or q.get("redirect_uri") != redirect
        or q.get("response_type") != "code"
        or q.get("resource", resource) != resource
        or not q.get("state")
        or len(q["state"]) > 2048
        or q.get("code_challenge_method") != "S256"
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", q.get("code_challenge", ""))
    ):
        raise HTTPException(400)
    return microsoft(q["state"], q["code_challenge"])


def microsoft(client_state, pkce):
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    cookie = secrets.token_urlsafe(32)
    state = grant("state", (cookie, nonce, verifier, client_state, pkce), 600)
    params = {
        "client_id": client,
        "redirect_uri": callback,
        "response_type": "code",
        "scope": "openid profile",
        "nonce": nonce,
        "state": state,
        "code_challenge_method": "S256",
        "code_challenge": challenge(verifier),
        "prompt": "select_account",
    }
    res = RedirectResponse(ms + "/oauth2/v2.0/authorize?" + urlencode(params))
    res.set_cookie("__Host-handle", cookie, secure=True, httponly=True, samesite="lax", max_age=600)
    return res


def verify(raw, nonce):
    try:
        key = keys.get_signing_key_from_jwt(raw).key
        data = jwt.decode(
            raw,
            key,
            algorithms=["RS256"],
            issuer=ms + "/v2.0",
            audience=client,
            options={"require": ["exp", "iat", "sub", "nonce", "tid", "oid"], "strict_aud": True},
        )
        if data.get("nonce") == nonce and data.get("tid") == tenant and data.get("oid") in owners:
            return data["oid"]
    except (jwt.PyJWTError, ValueError, TypeError):
        pass
    return False


@app.get("/oauth/entra/callback")
async def finish(request: Request, state: str, code: str = "", error: str = ""):
    if len(request.query_params) != len(request.query_params.multi_items()):
        raise HTTPException(400)
    tx = lookup("state", state, False)
    if not tx or request.cookies.get("__Host-handle") != tx[0] or not lookup("state", state):
        raise HTTPException(403)
    if error or not code:
        if tx[4] is None:
            raise HTTPException(403)
        return RedirectResponse(
            redirect + "?" + urlencode({"error": "access_denied", "state": tx[3], "iss": base}), 303
        )
    try:
        async with httpx.AsyncClient(timeout=10) as h:
            res = await h.post(
                ms + "/oauth2/v2.0/token",
                data={
                    "client_id": client,
                    "client_secret": secret,
                    "code": code,
                    "code_verifier": tx[2],
                    "grant_type": "authorization_code",
                    "redirect_uri": callback,
                },
            )
        user = (
            await run_in_threadpool(verify, res.json().get("id_token", ""), tx[1])
            if res.status_code == 200
            else None
        )
    except (httpx.HTTPError, ValueError, AttributeError):
        raise HTTPException(502) from None
    if not user:
        raise HTTPException(403)
    if tx[4] is None:
        out = RedirectResponse(base + "/accounts", status_code=303)
        out.set_cookie(
            "__Host-accounts",
            grant("web", [user, secrets.token_urlsafe(32)], 1800),
            secure=True,
            httponly=True,
            samesite="lax",
            max_age=1800,
        )
        out.delete_cookie("__Host-handle", secure=True)
        return out
    params = urlencode({"code": grant("code", [user, tx[4]], 90), "state": tx[3], "iss": base})
    out = RedirectResponse(
        redirect + ("&" if "?" in redirect else "?") + params, headers={"Cache-Control": "no-store"}
    )
    out.delete_cookie("__Host-handle", secure=True)
    return out


@app.post("/token")
async def exchange(request: Request):
    form = await read_form(request)
    auth = request.headers.get("authorization", "")
    pair = form.get("client_id", "") + ":" + form.get("client_secret", "")
    if auth and (
        not auth.startswith("Basic ")
        or "client_secret" in form
        or form.get("client_id", "handle") != "handle"
    ):
        raise HTTPException(401)
    if auth.startswith("Basic "):
        try:
            pair = base64.b64decode(auth[6:], validate=True).decode()
        except ValueError:
            raise HTTPException(401)
    if not secrets.compare_digest(pair.encode(), ("handle:" + chat_secret).encode()):
        return JSONResponse({"error": "invalid_client"}, 401)
    ok = False
    if form.get("resource", resource) == resource:
        if form.get("grant_type") == "authorization_code" and form.get("redirect_uri") == redirect:
            record = lookup("code", form.get("code"))
            if (
                record
                and re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", form.get("code_verifier", ""))
                and record[1] == challenge(form.get("code_verifier", ""))
            ):
                ok = record[0]
        elif form.get("grant_type") == "refresh_token":
            ok = lookup("refresh", form.get("refresh_token"))
    if ok not in owners:
        return JSONResponse({"error": "invalid_grant"}, 400)
    return JSONResponse(
        {
            "access_token": grant("access", ok, 3600),
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "handle:access",
            "refresh_token": grant("refresh", ok, 2592000),
        },
        headers={"Cache-Control": "no-store"},
    )


def authorize(header):
    user = lookup("access", header[7:], False) if header.startswith("Bearer ") else None
    if user not in owners:
        raise HTTPException(
            401,
            headers={
                "WWW-Authenticate": f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource/mcp"'
            },
        )

    return user


def forward(msg, version, user):
    try:
        with exclusive(user), ExitStack() as stack:
            # Keep stdin open until the reply arrives. No retries on cart updates.
            env = stack.enter_context(vault.home(user))
            proc = stack.enter_context(
                subprocess.Popen(
                    ["handle-mcp"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    env=env,
                )
            )
            timer = threading.Timer(85, proc.kill)
            timer.start()
            try:

                def send(frame):
                    proc.stdin.write(json.dumps(frame) + "\n")
                    proc.stdin.flush()
                    if "id" in frame:
                        for line in proc.stdout:
                            reply = json.loads(line)
                            if reply.get("id") == frame["id"]:
                                return reply
                        raise HTTPException(502)

                if msg["method"] != "initialize":
                    boot = send(
                        {
                            "jsonrpc": "2.0",
                            "id": 0,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": version,
                                "capabilities": {},
                                "clientInfo": {"name": "handle-hosted", "version": "1.0"},
                            },
                        }
                    )
                    if "error" in boot:
                        raise HTTPException(502)
                    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
                reply = send(msg)
                if "result" in reply:
                    data = reply["result"]
                    if msg["method"] == "tools/list":
                        data["tools"] = [t for t in data["tools"] if t["name"] in allowed]
                    elif msg["method"] == "initialize":
                        data["capabilities"] = {"tools": {"listChanged": False}}
                return reply
            finally:
                timer.cancel()
                proc.kill()
    except (OSError, ValueError):
        raise HTTPException(502)


@app.post("/mcp")
async def mcp(request: Request):
    if request.headers.get("origin") not in (None, base, "https://chatgpt.com"):
        raise HTTPException(403)
    user = authorize(request.headers.get("authorization", ""))
    version = request.headers.get("mcp-protocol-version", "2025-06-18")
    if version not in {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}:
        raise HTTPException(400)
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > 262144:
            raise HTTPException(413)
    try:
        msg = json.loads(raw)
    except (ValueError, RecursionError):
        raise HTTPException(400)
    if (
        not isinstance(msg, dict)
        or msg.get("jsonrpc") != "2.0"
        or not isinstance(msg.get("params", {}), dict)
    ):
        raise HTTPException(400)
    if "id" not in msg:
        return Response(status_code=202)
    if type(msg["id"]) not in (str, int):
        raise HTTPException(400)
    method = msg.get("method")
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {}}
    if method not in ("initialize", "tools/list", "tools/call") or (
        method == "tools/call" and str(msg.get("params", {}).get("name")) not in allowed
    ):
        return {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "error": {"code": -32601, "message": "Method or tool unavailable"},
        }
    return await run_in_threadpool(forward, msg, version, user)


def web_session(request):
    record = lookup("web", request.cookies.get("__Host-accounts", ""), False)
    return record if record and record[0] in owners else None


directory_lock = threading.Lock()
directory = {}
expires = 0.0


@app.get("/accounts/stores")
def stores(request: Request):
    global directory, expires
    if not web_session(request):
        raise HTTPException(401)
    with directory_lock:
        if time.monotonic() > expires:
            try:
                with vault.home(None, login=True) as env:
                    rows = json.loads(
                        subprocess.check_output(
                            ["/opt/store/bin/python", "locations.py"],
                            env=env,
                            timeout=18,
                            stderr=subprocess.DEVNULL,
                        )
                    )
                if not rows:
                    raise ValueError
                directory = rows
                expires = time.monotonic() + 3600
            except (subprocess.SubprocessError, OSError, ValueError):
                expires = time.monotonic() + 60
        if not directory:
            raise HTTPException(503)
        return directory


@app.get("/stores.js")
def script():
    return FileResponse(Path(__file__).with_name("stores.js"), media_type="application/javascript")


@app.get("/accounts")
async def accounts(request: Request):
    session = web_session(request)
    if not session:
        return microsoft(None, None)
    user, csrf = session
    linked = vault.accounts(user)
    forms = []
    for store, label in zip(STORES, ["Nemlig.com", "BilkaToGo", "REMA 1000"]):
        status = "Session gemt" if store in linked else "Ikke tilsluttet"
        button = "Genforbind" if store in linked else "Tilslut"
        remove = (
            '<button class="option" name="action" value="remove" formnovalidate>Fjern konto</button>'
            if store in linked
            else ""
        )
        ids = ""
        if store == "rema1000":
            from html import escape

            saved = escape(linked.get(store, {}).get("ids", ""), quote=True)
            edit = (
                '<button name="action" value="preferences" formnovalidate>Gem butikker</button>'
                if store in linked
                else ""
            )
            ids = f"""<fieldset><legend>Foretrukne butikker</legend>
            <small>Vælg i prioriteret rækkefølge. Den første med Køb &amp; Hent bruges til afhentning.</small>
            <input id="ids" type="hidden" name="ids" value="{saved}">
            <div id="selected"></div><label>Postnummer, by eller butiksnavn<input id="search" type="search" disabled placeholder="Fx 8000" autocomplete="off"></label>
            <div id="choices" aria-live="polite"></div>{edit}</fieldset>"""
        forms.append(f"""<form method="post" action="/accounts">
        <h2>{label}</h2><p class="status">{status}</p>
        <input type="hidden" name="csrf" value="{csrf}">
        <input type="hidden" name="store" value="{store}">
        <label>E-mail<input type="email" name="email" required autocomplete="off"></label>
        <label>Adgangskode<input type="password" name="password" required autocomplete="current-password"></label>
        <button name="action" value="connect">{button}</button> {remove}{ids}</form>""")
    notice = {
        "error": "Login mislykkedes. En tidligere konto er bevaret.",
        "preferences": "Butikker opdateret.",
        "saved": "Butikskonto gemt.",
        "removed": "Butikskonto fjernet.",
    }.get(request.query_params.get("result"), "")
    return HTMLResponse(
        f"""<!doctype html><html lang="da"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1"><title>Mine butikker</title>
    <style>body{{margin:3em auto;max-width:36em;padding:1em;font:16px system-ui;color:#2a2a2a;background:#f5f5f5}}
    form{{padding:1.5em;margin:1em 0;background:white;border-radius:1em}}h2{{margin-top:0;font-size:1.2em}}
    input,button{{padding:.7em;border:1px solid #ccc;border-radius:.4em;font:inherit}}
    input{{display:block;width:100%;box-sizing:border-box;margin:.35em 0 1em}}
    button{{background:#980000;color:white;cursor:pointer;margin-bottom:.3em}}.option{{background:#fff;color:#850000;text-align:left}} .option:hover{{background:#fff2f2}}
    fieldset{{border:0;border-top:1px solid #ddd;padding:1em 0 0;margin-top:1em;min-width:0}}
    legend,.brand{{font-weight:700;color:#980000}} .status{{color:#555}} small{{display:block;margin-bottom:1em}}
    #choices button,#selected button{{display:block;width:100%}}button{{min-height:44px}}
    @media(max-width:480px){{body{{margin:0 auto}}form{{padding:1em}}}}
    </style><script src="/stores.js" defer></script><div class="brand">DoWEB / Handle</div>
    <h1>Mine butikker</h1><p>Adgangskoden bruges kun ved login. Vi gemmer butikkens session krypteret.
    En gemt session kan udløbe. Genforbind i så fald med dit butikslogin.</p><strong>{notice}</strong>
    {"".join(forms)}<form method="post" action="/accounts"><input type="hidden" name="csrf" value="{csrf}">
    <button name="action" value="logout">Log ud af denne side</button></form></html>""",
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            "Referrer-Policy": "no-referrer",
        },
    )


def change(user, store, action, form):
    with exclusive(user):
        if action == "remove":
            vault.lookup("store", [user, store])
            return "removed"
        ids = form.get("ids", "").replace(" ", "") if store == "rema1000" else ""
        if ids and not re.fullmatch(r"[1-9][0-9]{0,8}(,[1-9][0-9]{0,8}){0,99}", ids):
            return "error"
        if action == "preferences" and store == "rema1000":
            previous = vault.accounts(user).get(store)
            if previous:
                vault.save(user, store, dict(previous, ids=ids))
                return "preferences"
        if action == "connect" and vault.connect(
            user, store, form.get("email", "").strip(), form.get("password", ""), ids
        ):
            return "saved"
        return "error"


@app.post("/accounts")
async def update(request: Request):
    session = web_session(request)
    if not session or request.headers.get("origin") != base:
        raise HTTPException(403)
    form = await read_form(request)
    if not secrets.compare_digest(form.get("csrf", "").encode(), session[1].encode()):
        raise HTTPException(403)
    action = form.get("action")
    if action == "logout":
        lookup("web", request.cookies["__Host-accounts"])
        response = HTMLResponse("Logget ud.")
        response.delete_cookie("__Host-accounts", secure=True)
        return response
    store = form.get("store")
    if store not in STORES:
        raise HTTPException(400)
    result = await run_in_threadpool(change, session[0], store, action, form)
    return RedirectResponse("/accounts?result=" + result, status_code=303)
