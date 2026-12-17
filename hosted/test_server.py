import os
import tempfile
import time
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

os.environ.update(
    PUBLIC_URL="https://example.org",
    TENANT_ID=str(uuid4()),
    OWNER_OID=str(uuid4()),
    ENTRA_CLIENT_ID=str(uuid4()),
    ENTRA_CLIENT_SECRET="fake",
    CHATGPT_CLIENT_SECRET="x" * 40,
    CHATGPT_REDIRECT_URI="https://chatgpt.com/connector_platform_oauth_redirect",
    ALLOW_CART="false",
)
from cryptography.fernet import Fernet

tmp = tempfile.TemporaryDirectory()
os.environ.update(VAULT_KEY=Fernet.generate_key().decode(), DB_PATH=tmp.name + "/db")
import server as s

c = TestClient(s.app, base_url=s.base)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def signed(**changes):
    claims = {
        "sub": "user",
        "iss": s.ms + "/v2.0",
        "aud": s.client,
        "tid": s.tenant,
        "oid": s.owner,
        "nonce": "n",
        "iat": int(time.time()),
        "exp": int(time.time()) + 60,
    }
    claims.update(changes)
    return jwt.encode(claims, key, algorithm="RS256")


def test_access():
    assert c.post("/mcp").status_code == 401
    with patch.object(s.keys, "get_signing_key_from_jwt", return_value=Mock(key=key.public_key())):
        assert s.verify(signed(), "n")
        for bad in [
            {"oid": "other"},
            {"iss": "other"},
            {"tid": "other"},
            {"exp": 1},
            {"aud": "bad"},
            {"nonce": "bad"},
        ]:
            assert not s.verify(signed(**bad), "n")
    verifier = "z" * 48
    data = {
        "client_id": "handle",
        "client_secret": s.chat_secret,
        "grant_type": "authorization_code",
        "redirect_uri": s.redirect,
        "code_verifier": verifier,
        "code": s.grant("code", [s.owner, s.challenge(verifier)], 90),
    }
    result = c.post("/token", data=data).json()
    assert c.post("/token", data=data).status_code == 400
    data["code"] = s.grant("code", [s.owner, s.challenge("different")], 90)
    assert c.post("/token", data=data).status_code == 400
    headers = {"Authorization": "Bearer " + result["access_token"]}
    msg = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "set_cart_quantities"},
    }
    assert "error" in c.post("/mcp", headers=headers, json=msg).json()
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        path = Path(d) / "handle-mcp"
        path.write_text("""#!/usr/bin/env python3
import sys,json
for line in sys.stdin:
    msg=json.loads(line)
    if "id" in msg:
        print(json.dumps(dict(id=msg["id"],result=dict(tools=[dict(name="search_products"),dict(name="get_orders")]))),flush=True)
""")
        path.chmod(0o700)
        with patch.dict(os.environ, PATH=d + ":" + os.environ["PATH"]):
            msg.update(method="tools/list", params={})
            assert c.post("/mcp", headers=headers, json=msg).json()["result"]["tools"] == [
                {"name": "search_products"}
            ]


def test_restart():
    import importlib

    other = str(uuid4())
    token = s.grant("access", s.owner, 3600)
    refresh = s.grant("refresh", s.owner, 3600)
    s.vault.save(s.owner, "nemlig", {"session": '{"session":"privateA"}', "ids": ""})
    s.vault.save(other, "nemlig", {"session": '{"session":"privateB"}', "ids": ""})
    importlib.reload(s)
    assert s.authorize("Bearer " + token) == s.owner
    client = TestClient(s.app, base_url=s.base)
    form = {
        "client_id": "handle",
        "client_secret": s.chat_secret,
        "grant_type": "refresh_token",
        "refresh_token": refresh,
    }
    assert client.post("/token", data=form).status_code == 200
    assert client.post("/token", data=form).status_code == 400
    with s.vault.home(s.owner) as env:
        p = Path(env["HOME"]) / "nemlig.json"
        assert "privateA" in p.read_text() and "privateB" not in p.read_text()
        assert "VAULT_KEY" not in env
        p.write_text('{"session":"renewed"}')
    assert not p.exists()
    assert "renewed" in s.vault.accounts(s.owner)["nemlig"]["session"]
    assert "privateB" in s.vault.accounts(other)["nemlig"]["session"]
    raw = Path(s.vault.path).read_bytes()
    assert b"privateB" not in raw and token.encode() not in raw
    assert client.get("/accounts", follow_redirects=False).status_code == 307
    client.cookies.set("__Host-accounts", s.grant("web", [s.owner, "nonce"], 1800))
    assert "Nemlig.com" in client.get("/accounts").text
    form = {"action": "remove", "store": "nemlig"}
    assert client.post("/accounts", headers={"Origin": s.base}, data=form).status_code == 403
    form.update(csrf="nonce")
    assert (
        client.post(
            "/accounts", headers={"Origin": s.base}, data=form, follow_redirects=False
        ).status_code
        == 303
    )
    assert not s.vault.accounts(s.owner) and s.vault.accounts(other)


def test_flow():
    from concurrent.futures import ThreadPoolExecutor
    from unittest.mock import AsyncMock
    from urllib.parse import parse_qs, urlsplit

    client = TestClient(s.app, base_url=s.base, follow_redirects=False)
    assert client.get("/health").status_code == 200
    assert client.get("/accounts/stores").status_code == 401
    assert client.get("/.well-known/oauth-protected-resource/mcp").json()["resource"] == s.resource
    assert client.get("/.well-known/oauth-authorization-server").json()["issuer"] == s.base
    assert client.post("/mcp", headers={"Authorization": "Bearer invalid"}).status_code == 401
    verifier = "a" * 43
    q = {
        "client_id": "handle",
        "redirect_uri": s.redirect,
        "state": "chat",
        "response_type": "code",
        "code_challenge_method": "S256",
        "code_challenge": s.challenge(verifier),
        "resource": s.resource,
    }
    for bad in [
        {"redirect_uri": s.redirect + "/x"},
        {"code_challenge_method": "plain"},
        {"resource": s.base},
        {"scope": "unrelated"},
    ]:
        assert client.get("/authorize", params=q | bad).status_code == 400
    res = client.get("/authorize", params=q)
    params = parse_qs(urlsplit(res.headers["location"]).query)
    callback = "/oauth/entra/callback"
    args = {"code": "mock", "state": params["state"][0]}
    assert client.get(callback, params=args | {"state": "wrong"}).status_code == 403
    response = Mock(status_code=200)
    response.json.return_value = {"id_token": signed(nonce=params["nonce"][0])}
    with (
        patch.object(s.httpx.AsyncClient, "post", new=AsyncMock(return_value=response)),
        patch.object(s.keys, "get_signing_key_from_jwt", return_value=Mock(key=key.public_key())),
    ):
        res = client.get(callback, params=args)
    assert client.get(callback, params=args).status_code == 403
    result = parse_qs(urlsplit(res.headers["location"]).query)
    assert result["iss"] == [s.base] and result["state"] == ["chat"]
    form = {
        "client_id": "handle",
        "client_secret": s.chat_secret,
        "grant_type": "authorization_code",
        "code": result["code"][0],
        "code_verifier": verifier,
        "redirect_uri": s.redirect,
        "resource": s.resource,
    }

    def exchange(_):
        return client.post("/token", data=form).status_code

    with ThreadPoolExecutor(4) as pool:
        assert sorted(pool.map(exchange, range(4))) == [200, 400, 400, 400]
    assert (
        client.post(
            "/token",
            content=b"x" * 8200,
            headers={"content-type": "application/x-www-form-urlencoded"},
        ).status_code
        == 413
    )
    for _ in range(61):
        res = client.get("/authorize")
    assert res.status_code == 429


def test_backup():
    import shutil

    from backup import snapshot
    from vault import Vault

    with tempfile.TemporaryDirectory() as d:
        token = s.grant("access", s.owner, 600)
        copy = snapshot(s.vault.path, Path(d) / "snapshots")
        assert copy.stat().st_mode & 0o777 == 0o600
        assert token.encode() not in copy.read_bytes()
        restored = shutil.copy(copy, Path(d) / "restored")
        db = Vault(restored, os.environ["VAULT_KEY"], s.vault.namespace)
        assert db.lookup("access", token, False) == s.owner


if __name__ == "__main__":
    test_backup()
    test_access()
    test_restart()
    test_flow()
