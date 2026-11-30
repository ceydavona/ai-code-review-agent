"""INTENTIONALLY VULNERABLE: never run this file. It only exists to be scanned."""

from pathlib import Path

BASE = Path("uploads")


def read_upload(filename: str) -> str:
    return (BASE / filename).read_text()
