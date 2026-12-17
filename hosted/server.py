import os, json, subprocess, threading
from urllib.parse import urlsplit
import jwt
from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.concurrency import run_in_threadpool

def setting(name):
    value = os.environ[name].strip()
    if not value:
        raise ValueError(name)
    return value

base = setting("PUBLIC_URL").rstrip("/")
from urllib.parse import urlencode, parse_qs
from fastapi.responses import RedirectResponse, JSONResponse
import httpx, base64, hashlib, secrets, time, re
from uuid import UUID

tenant = str(UUID(setting("TENANT_ID")))
owner = str(UUID(setting("OWNER_OID")))
client = str(UUID(setting("ENTRA_CLIENT_ID")))
secret = setting("ENTRA_CLIENT_SECRET")
chat_secret = setting("CHATGPT_CLIENT_SECRET")
redirect = setting("CHATGPT_REDIRECT_URI")
assert len(chat_secret)>=32 and redirect.startswith("https://chatgpt.com/") and "#" not in redirect
assert base.startswith("https://") and urlsplit(base).path==""
ms = "https://login.microsoftonline.com/"+tenant
callback = base+"/oauth/entra/callback"
resource = base+"/mcp"
keys = jwt.PyJWKClient(ms+"/discovery/v2.0/keys",timeout=6)
app = FastAPI(openapi_url=None)
lock = threading.Lock()
allowed = set("search_products search_recipes get_recipe list_recipes list_offers get_nutrition compare_basket get_cart get_delivery_info list_delivery_slots".split())
if os.getenv("ALLOW_CART")=="true":
    allowed.update(["set_cart_quantities","add_recipe_to_cart"])

from vault import Vault, STORES
from fastapi.responses import HTMLResponse
from contextlib import ExitStack

owners={owner}|{str(UUID(x.strip())) for x in os.getenv("ALLOWED_OIDS","").split(",") if x.strip()}
vault=Vault(os.getenv("DB_PATH","/data/handle.sqlite3"),setting("VAULT_KEY"),[tenant,client,base])
grant=vault.grant
lookup=vault.lookup
def challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

@app.get("/health")
def health():
    return {"alive":True}

@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
def metadata():
    return dict(resource=resource,authorization_servers=[base],scopes_supported=["handle:access"])

@app.get("/.well-known/oauth-authorization-server")
def discovery():
    return dict(issuer=base,authorization_endpoint=base+"/authorize",token_endpoint=base+"/token",
                response_types_supported=["code"],grant_types_supported=["authorization_code","refresh_token"],
                scopes_supported=["handle:access","offline_access"],code_challenge_methods_supported=["S256"],
                token_endpoint_auth_methods_supported=["client_secret_post","client_secret_basic"],
                authorization_response_iss_parameter_supported=True)

@app.get("/authorize")
async def start(request:Request):
    q=request.query_params
    if (q.get("client_id")!="handle" or q.get("redirect_uri")!=redirect or q.get("response_type")!="code"
        or q.get("resource",resource)!=resource or not q.get("state") or len(q["state"])>2048
        or q.get("code_challenge_method")!="S256" or not re.fullmatch(r"[A-Za-z0-9_-]{43}",q.get("code_challenge",""))):
        raise HTTPException(400)
    return microsoft(q["state"],q["code_challenge"])

def microsoft(client_state,pkce):
    nonce=secrets.token_urlsafe(32)
    verifier=secrets.token_urlsafe(48)
    cookie=secrets.token_urlsafe(32)
    state=grant("state",(cookie,nonce,verifier,client_state,pkce),600)
    params=dict(client_id=client,redirect_uri=callback,response_type="code",scope="openid profile",
                nonce=nonce,state=state,code_challenge_method="S256",code_challenge=challenge(verifier),prompt="select_account")
    res=RedirectResponse(ms+"/oauth2/v2.0/authorize?"+urlencode(params))
    res.set_cookie("__Host-handle",cookie,secure=True,httponly=True,samesite="lax",max_age=600)
    return res

def verify(raw,nonce):
    try:
        key=keys.get_signing_key_from_jwt(raw).key
        data=jwt.decode(raw,key,algorithms=["RS256"],issuer=ms+"/v2.0",audience=client,
                        options={"require":["exp","iat","sub"]})
        if data.get("nonce")==nonce and data.get("tid")==tenant and data.get("oid") in owners:
            return data["oid"]
    except jwt.PyJWTError:
        pass
    return False

@app.get("/oauth/entra/callback")
async def finish(request:Request,state:str,code:str):
    tx=lookup("state",state)
    if not tx or request.cookies.get("__Host-handle")!=tx[0]:
        raise HTTPException(403)
    async with httpx.AsyncClient() as h:
        res=await h.post(ms+"/oauth2/v2.0/token",data=dict(client_id=client,client_secret=secret,
            code=code,code_verifier=tx[2],grant_type="authorization_code",redirect_uri=callback))
    user=await run_in_threadpool(verify,res.json().get("id_token",""),tx[1]) if res.status_code==200 else None
    if not user:
        raise HTTPException(403)
    if tx[4] is None:
        out=RedirectResponse(base+"/accounts",status_code=303)
        out.set_cookie("__Host-accounts",grant("web",[user,secrets.token_urlsafe(32)],1800),
                       secure=True,httponly=True,samesite="lax",max_age=1800)
        out.delete_cookie("__Host-handle",secure=True)
        return out
    params=urlencode(dict(code=grant("code",[user,tx[4]],90),state=tx[3],iss=base))
    out=RedirectResponse(redirect+("&" if "?" in redirect else "?")+params,headers={"Cache-Control":"no-store"})
    out.delete_cookie("__Host-handle",secure=True)
    return out

@app.post("/token")
async def exchange(request:Request):
    form={k:v[0] for k,v in parse_qs((await request.body()).decode()).items()}
    auth=request.headers.get("authorization","")
    pair=form.get("client_id","")+":"+form.get("client_secret","")
    if auth.startswith("Basic "):
        try:
            pair=base64.b64decode(auth[6:],validate=True).decode()
        except ValueError:
            raise HTTPException(401)
    if not secrets.compare_digest(pair.encode(),("handle:"+chat_secret).encode()):
        return JSONResponse({"error":"invalid_client"},401)
    ok=False
    if form.get("resource",resource)==resource:
        if form.get("grant_type")=="authorization_code" and form.get("redirect_uri")==redirect:
            record=lookup("code",form.get("code"))
            if record and record[1]==challenge(form.get("code_verifier","")):
                ok=record[0]
        elif form.get("grant_type")=="refresh_token":
            ok=lookup("refresh",form.get("refresh_token"))
    if ok not in owners:
        return JSONResponse({"error":"invalid_grant"},400)
    return JSONResponse(dict(access_token=grant("access",ok,3600),token_type="Bearer",expires_in=3600,
        scope="handle:access",refresh_token=grant("refresh",ok,2592000)),headers={"Cache-Control":"no-store"})

def authorize(header):
    user=lookup("access",header[7:],False) if header.startswith("Bearer ") else None
    if user not in owners:
        raise HTTPException(401,headers={"WWW-Authenticate":f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource/mcp"'})

    return user

def forward(msg,version,user):
    if not lock.acquire(timeout=3):
        raise HTTPException(503)
    try:
        # Keep stdin open until the reply arrives. No retries on cart updates.
        with ExitStack() as stack:
            env=stack.enter_context(vault.home(user))
            proc=stack.enter_context(subprocess.Popen(["handle-mcp"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,text=True,env=env))
            timer=threading.Timer(85,proc.kill)
            timer.start()
            try:
                def send(frame):
                    proc.stdin.write(json.dumps(frame)+"\n")
                    proc.stdin.flush()
                    if "id" in frame:
                        for line in proc.stdout:
                            reply=json.loads(line)
                            if reply.get("id")==frame["id"]:
                                return reply
                        raise HTTPException(502)
                if msg["method"]!="initialize":
                    boot=send(dict(jsonrpc="2.0",id=0,method="initialize",params=dict(protocolVersion=version,
                        capabilities={},clientInfo=dict(name="handle-hosted",version="1.0"))))
                    if "error" in boot:
                        raise HTTPException(502)
                    send(dict(jsonrpc="2.0",method="notifications/initialized"))
                reply=send(msg)
                if "result" in reply:
                    data=reply["result"]
                    if msg["method"]=="tools/list":
                        data["tools"]=[t for t in data["tools"] if t["name"] in allowed]
                    elif msg["method"]=="initialize":
                        data["capabilities"]={"tools":{"listChanged":False}}
                return reply
            finally:
                timer.cancel()
                proc.kill()
    except (OSError,ValueError):
        raise HTTPException(502)
    finally:
        lock.release()

@app.post("/mcp")
async def mcp(request:Request):
    if request.headers.get("origin") not in (None,base,"https://chatgpt.com"):
        raise HTTPException(403)
    user=authorize(request.headers.get("authorization",""))
    raw=bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw)>262144:
            raise HTTPException(413)
    try:
        msg=json.loads(raw)
    except (ValueError,RecursionError):
        raise HTTPException(400)
    if not isinstance(msg,dict) or msg.get("jsonrpc")!="2.0" or not isinstance(msg.get("params",{}),dict):
        raise HTTPException(400)
    if "id" not in msg:
        return Response(status_code=202)
    method=msg.get("method")
    if method=="ping":
        return dict(jsonrpc="2.0",id=msg["id"],result={})
    if method not in ("initialize","tools/list","tools/call") or (
        method=="tools/call" and str(msg.get("params",{}).get("name")) not in allowed):
        return dict(jsonrpc="2.0",id=msg["id"],error=dict(code=-32601,message="Method or tool unavailable"))
    return await run_in_threadpool(forward,msg,request.headers.get("mcp-protocol-version","2025-06-18"),user)

def web_session(request):
    record=lookup("web",request.cookies.get("__Host-accounts",""),False)
    return record if record and record[0] in owners else None

@app.get("/accounts")
async def accounts(request:Request):
    session=web_session(request)
    if not session:
        return microsoft(None,None)
    user,csrf=session
    linked=vault.accounts(user)
    forms=[]
    for store,label in zip(STORES,["Nemlig.com","BilkaToGo","REMA 1000"]):
        status="Gemt" if store in linked else "Ingen konto"
        remove='<button name="action" value="remove" formnovalidate>Fjern konto</button>' if store in linked else ""
        ids='<label>Butiks-ID’er, valgfrit<input name="ids" placeholder="Adskil med komma"></label>' if store=="rema1000" else ""
        forms.append(f"""<form method="post" action="/accounts">
        <h2>{label} · {status}</h2>
        <input type="hidden" name="csrf" value="{csrf}">
        <input type="hidden" name="store" value="{store}">
        <label>E-mail<input type="email" name="email" required autocomplete="off"></label>
        <label>Adgangskode<input type="password" name="password" required autocomplete="off"></label>
        {ids}<button name="action" value="connect">Forbind konto</button> {remove}</form>""")
    notice={"error":"Login mislykkedes. En tidligere konto er bevaret.",
            "saved":"Butikskonto gemt.","removed":"Butikskonto fjernet."}.get(request.query_params.get("result"),"")
    return HTMLResponse(f"""<!doctype html><html lang="da"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1"><title>Mine butikker</title>
    <style>body{{margin:3em auto;max-width:36em;padding:1em;font:16px system-ui;color:#153a34;background:#eff5f3}}
    form{{padding:1.5em;margin:1em 0;background:white;border-radius:1em}}h2{{margin-top:0;font-size:1.2em}}
    input,button{{padding:.7em;border:1px solid #aac1bc;border-radius:.4em;font:inherit}}
    input{{display:block;width:100%;box-sizing:border-box;margin:.35em 0 1em}}
    button{{background:#15584e;color:white;cursor:pointer;margin-bottom:.3em}}</style>
    <h1>Mine butikker</h1><p>Adgangskoden bruges kun ved login. Vi gemmer butikkens session krypteret.
    Et nyt login erstatter den tidligere konto i samme butik.</p><strong>{notice}</strong>
    {''.join(forms)}<form method="post" action="/accounts"><input type="hidden" name="csrf" value="{csrf}">
    <button name="action" value="logout">Log ud af denne side</button></form></html>""",
    headers={"Cache-Control":"no-store","Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'","Referrer-Policy":"no-referrer"})

def change(user,store,action,form):
    with lock:
        if action=="remove":
            vault.lookup("store",[user,store])
            return "removed"
        ids=form.get("ids","").replace(" ","") if store=="rema1000" else ""
        if ids and not re.fullmatch(r"[a-zA-Z0-9_-]+(,[a-zA-Z0-9_-]+)*",ids):
            return "error"
        if action=="connect" and vault.connect(user,store,form.get("email","").strip(),form.get("password",""),ids):
            return "saved"
        return "error"

@app.post("/accounts")
async def update(request:Request):
    session=web_session(request)
    if not session or request.headers.get("origin")!=base:
        raise HTTPException(403)
    body=bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body)>8192:
            raise HTTPException(413)
    form={k:v[0] for k,v in parse_qs(body.decode()).items()}
    if not secrets.compare_digest(form.get("csrf","").encode(),session[1].encode()):
        raise HTTPException(403)
    action=form.get("action")
    if action=="logout":
        lookup("web",request.cookies["__Host-accounts"])
        response=HTMLResponse("Logget ud.")
        response.delete_cookie("__Host-accounts",secure=True)
        return response
    store=form.get("store")
    if store not in STORES:
        raise HTTPException(400)
    result=await run_in_threadpool(change,session[0],store,action,form)
    return RedirectResponse("/accounts?result="+result,status_code=303)
