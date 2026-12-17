"""One persistent SQLite file. Only decrypted store sessions enter temporary homes."""

import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path

from cryptography.fernet import Fernet

STORES = ("nemlig", "bilkatogo", "rema1000")


class Vault:
    def __init__(self, path, key, namespace):
        self.path = path
        self.box = Fernet(key)
        self.namespace = namespace
        with closing(sqlite3.connect(self.path)) as db, db:
            os.chmod(self.path, 0o600)
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, expires INTEGER, data BLOB)"
            )
            if self.read(db, "check", "key") is None:
                self.write(db, "check", "key", True, 0)

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM records WHERE expires>0 AND expires<=?", (int(time.time()),))
            yield db

    def index(self, kind, token):
        return hashlib.sha256(json.dumps([self.namespace, kind, token]).encode()).hexdigest()

    def write(self, db, kind, token, value, expires):
        idx = self.index(kind, token)
        data = self.box.encrypt(json.dumps([idx, value]).encode())
        db.execute("INSERT OR REPLACE INTO records VALUES (?,?,?)", (idx, expires, data))

    def read(self, db, kind, token, consume=False):
        idx = self.index(kind, token)
        row = db.execute("SELECT data FROM records WHERE id=?", (idx,)).fetchone()
        if row is None:
            return None
        actual, value = json.loads(self.box.decrypt(row[0]))
        if idx != actual:
            raise ValueError("Invalid record")
        if consume:
            db.execute("DELETE FROM records WHERE id=?", (idx,))
        return value

    def grant(self, kind, value, ttl):
        token = secrets.token_urlsafe(40)
        with self.transaction() as db:
            if (
                kind == "state"
                and db.execute("SELECT count(*) FROM records WHERE expires>0").fetchone()[0] >= 4096
            ):
                raise RuntimeError("Too many pending requests")
            self.write(db, kind, token, value, int(time.time()) + ttl)
        return token

    def lookup(self, kind, token, consume=True):
        with self.transaction() as db:
            return self.read(db, kind, token, consume)

    def save(self, user, store, value):
        with self.transaction() as db:
            self.write(db, "store", [user, store], value, 0)

    def accounts(self, user):
        with self.transaction() as db:
            return {s: v for s in STORES if (v := self.read(db, "store", [user, s]))}

    @contextmanager
    def home(self, user, login=None):
        with tempfile.TemporaryDirectory(prefix="handle-") as directory:
            env = {
                "PATH": os.environ["PATH"],
                "HOME": directory,
                "HANDLE_CONFIG_DIR": directory,
                "HANDLE_TELEMETRY": "0",
                "LANG": "C.UTF-8",
            }
            accounts = {} if login else self.accounts(user)
            if accounts:
                env["HANDLE_STORES"] = ",".join(accounts)
            for name, account in accounts.items():
                path = Path(directory, f"{name}.json")
                path.touch(mode=0o600)
                path.write_text(account["session"])
                if account["ids"]:
                    env[f"HANDLE_{name.upper()}_STORE_ID"] = account["ids"]
            try:
                yield env
            finally:
                for name, account in accounts.items():
                    path = Path(directory, f"{name}.json")
                    if path.exists() and (updated := path.read_text()) != account["session"]:
                        data = json.loads(updated)
                        if not isinstance(data, dict) or "password" in data:
                            continue
                        self.save(user, name, dict(account, session=updated))

    def connect(self, user, store, email, password, ids):
        if store not in STORES:
            return False
        with self.home(user, login=True) as env:
            prefix = f"HANDLE_{store.upper()}_"
            env[prefix + "EMAIL"] = email
            env[prefix + "PASSWORD"] = password
            try:
                result = subprocess.run(
                    ["handle-mcp", "login", store, "--from-env"],
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=45,
                    check=False,
                )
                if result.returncode:
                    return False
                session = Path(env["HOME"], store + ".json").read_text()
                data = json.loads(session)
                if not isinstance(data, dict) or not data.get("session") or "password" in data:
                    return False
            except (ValueError, OSError, subprocess.TimeoutExpired):
                return False
            self.save(user, store, {"session": session, "ids": ids})
            return True
