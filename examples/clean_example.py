"""Clean reference file: should produce zero findings."""

import hashlib
import secrets
import sqlite3
from pathlib import Path


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


def find_user(connection: sqlite3.Connection, name: str):
    cursor = connection.execute("SELECT id, name FROM users WHERE name = ?", (name,))
    return cursor.fetchone()


def read_inside(base: Path, filename: str) -> str:
    target = (base / filename).resolve()
    if not target.is_relative_to(base.resolve()):
        raise ValueError("path outside base directory")
    return target.read_text(encoding="utf-8")
