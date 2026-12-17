"""Consistent snapshots of the encrypted records, never including the vault key."""

import os
import sqlite3
import tempfile
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path


def snapshot(source, folder):
    folder = Path(folder)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = folder / (datetime.now(UTC).strftime("handle-%Y-%m-%d") + ".sqlite3")
    if target.exists():
        return target
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        path = Path(temp) / "backup"
        with (
            closing(sqlite3.connect(Path(source).resolve().as_uri() + "?mode=ro", uri=True)) as db,
            closing(sqlite3.connect(path)) as copy,
        ):
            db.backup(copy, pages=128)
            if copy.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise ValueError("Invalid SQLite snapshot")
        path.chmod(0o600)
        path.replace(target)
    for old in sorted(folder.glob("handle-????-??-??.sqlite3"))[:-7]:
        old.unlink()
    return target


if __name__ == "__main__":
    snapshot(
        os.getenv("DB_PATH", "/data/handle.sqlite3"), os.getenv("BACKUP_DIR", "/data/snapshots")
    )
