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

# One process, one owner. Restart revokes every outstanding grant.
grants = {}
def grant(kind,value,ttl):
    now=time.monotonic()
    for k in list(grants):
        if grants[k][0]<=now:
            del grants[k]
    if len(grants)>=4096:
        raise HTTPException(429)
    token=secrets.token_urlsafe(40)
    grants[kind,token]=(now+ttl,value)
    return token

def lookup(kind,token,consume=True):
    key=(kind,token)
    expiry,value=(grants.pop if consume else grants.get)(key,(0,None))
    return value if expiry>time.monotonic() else None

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
    nonce=secrets.token_urlsafe(32)
    verifier=secrets.token_urlsafe(48)
    cookie=secrets.token_urlsafe(32)
    state=grant("state",(cookie,nonce,verifier,q["state"],q["code_challenge"]),600)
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
        if data.get("nonce")==nonce and data.get("tid")==tenant and data.get("oid")==owner:
            return True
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
    if res.status_code!=200 or not await run_in_threadpool(verify,res.json().get("id_token",""),tx[1]):
        raise HTTPException(403)
    params=urlencode(dict(code=grant("code",tx[4],90),state=tx[3],iss=base))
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
            ok=lookup("code",form.get("code"))==challenge(form.get("code_verifier",""))
        elif form.get("grant_type")=="refresh_token":
            ok=lookup("refresh",form.get("refresh_token"))
    if not ok:
        return JSONResponse({"error":"invalid_grant"},400)
    return JSONResponse(dict(access_token=grant("access",True,3600),token_type="Bearer",expires_in=3600,
        scope="handle:access",refresh_token=grant("refresh",True,604800)),headers={"Cache-Control":"no-store"})

def authorize(header):
    if not header.startswith("Bearer ") or not lookup("access",header[7:],False):
        raise HTTPException(401,headers={"WWW-Authenticate":f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource/mcp"'})

def forward(msg,version):
    if not lock.acquire(timeout=3):
        raise HTTPException(503)
    try:
        # Keep stdin open until the reply arrives. No retries on cart updates.
        env={k:v for k,v in os.environ.items() if k.startswith("HANDLE_") or k in ("PATH","HOME","LANG")}
        with subprocess.Popen(["handle-mcp"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,text=True,env=env) as proc:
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
    authorize(request.headers.get("authorization",""))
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
    return await run_in_threadpool(forward,msg,request.headers.get("mcp-protocol-version","2025-06-18"))
