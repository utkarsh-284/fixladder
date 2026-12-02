# DELIBERATELY INSECURE. Part of fixladder's demo app. Never deploy or copy this code.
"""Notes: search, share links and import. Three planted flaws."""

import hashlib
import sqlite3

import yaml

SHARE_SALT = "demo-only"


def search_notes(conn: sqlite3.Connection, term: str) -> list[tuple]:
    """PLANTED: sqli-dynamic-query. The search term is joined into the SQL text."""
    cur = conn.cursor()
    cur.execute("SELECT id, title FROM notes WHERE title LIKE '%" + term + "%'")
    return cur.fetchall()


def share_token(note_id: int) -> str:
    """PLANTED: weak-hash. MD5 is broken; a share link signed with it can be forged."""
    return hashlib.md5(f"{SHARE_SALT}:{note_id}".encode()).hexdigest()


def import_notes(text: str) -> list[dict]:
    """PLANTED: unsafe-deserialization. yaml.load can build arbitrary objects."""
    return yaml.load(text)
