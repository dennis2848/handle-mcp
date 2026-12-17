import os,time,jwt,tempfile
from unittest.mock import patch,Mock
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from pathlib import Path
from uuid import uuid4
os.environ.update(PUBLIC_URL="https://example.org",TENANT_ID=str(uuid4()),OWNER_OID=str(uuid4()),
    ENTRA_CLIENT_ID=str(uuid4()),ENTRA_CLIENT_SECRET="fake",CHATGPT_CLIENT_SECRET="x"*40,
    CHATGPT_REDIRECT_URI="https://chatgpt.com/test",ALLOW_CART="false")
import server as s
c=TestClient(s.app,base_url=s.base)
key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
def signed(**changes):
    claims=dict(sub="user",iss=s.ms+"/v2.0",aud=s.client,tid=s.tenant,oid=s.owner,nonce="n",
                iat=int(time.time()),exp=int(time.time())+60)
    claims.update(changes)
    return jwt.encode(claims,key,algorithm="RS256")

def test_access():
    assert c.post("/mcp").status_code==401
    with patch.object(s.keys,"get_signing_key_from_jwt",return_value=Mock(key=key.public_key())):
        assert s.verify(signed(),"n")
        for bad in [dict(oid="other"),dict(tid="other"),dict(exp=1),dict(aud="bad"),dict(nonce="bad")]:
            assert not s.verify(signed(**bad),"n")
    verifier="z"*48
    data=dict(client_id="handle",client_secret=s.chat_secret,grant_type="authorization_code",
              redirect_uri=s.redirect,code_verifier=verifier,code=s.grant("code",s.challenge(verifier),90))
    result=c.post("/token",data=data).json()
    assert c.post("/token",data=data).status_code==400
    data["code"]=s.grant("code",s.challenge("different"),90)
    assert c.post("/token",data=data).status_code==400
    headers={"Authorization":"Bearer "+result["access_token"]}
    msg=dict(jsonrpc="2.0",id=2,method="tools/call",params={"name":"set_cart_quantities"})
    assert "error" in c.post("/mcp",headers=headers,json=msg).json()
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"handle-mcp"
        path.write_text("""#!/usr/bin/env python3
import sys,json
for line in sys.stdin:
    msg=json.loads(line)
    if "id" in msg:
        print(json.dumps(dict(id=msg["id"],result=dict(tools=[dict(name="search_products"),dict(name="get_orders")]))),flush=True)
""")
        path.chmod(0o700)
        with patch.dict(os.environ,PATH=d+":"+os.environ["PATH"]):
            msg.update(method="tools/list",params={})
            assert c.post("/mcp",headers=headers,json=msg).json()["result"]["tools"]==[{"name":"search_products"}]
if __name__=="__main__":
    test_access()
