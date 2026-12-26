import json
import sqlite3
from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timezone

from .core.models import Finding


def _connect(path):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, created TEXT, data TEXT)")
    return db


def save(path, findings, errors, files):
    data = {"findings": [asdict(f) for f in findings], "errors": errors, "files": files}
    with closing(_connect(path)) as db, db:
        db.execute("INSERT INTO scans (created, data) VALUES (?, ?)",
                   (datetime.now(timezone.utc).isoformat(timespec="seconds"), json.dumps(data)))


def history(path):
    with closing(_connect(path)) as db:
        return db.execute("SELECT id, created FROM scans ORDER BY id DESC").fetchall()


def load(path, scan_id):
    with closing(_connect(path)) as db:
        row = db.execute("SELECT data FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    data = json.loads(row[0])
    return [Finding(**f) for f in data["findings"]], data["errors"], data["files"]
