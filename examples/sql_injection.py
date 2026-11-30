"""INTENTIONALLY VULNERABLE: never run this file. It only exists to be scanned."""

import sqlite3


def find_user(connection: sqlite3.Connection, name):
    query = "SELECT id, name FROM users WHERE name = '%s'" % name
    return connection.execute(query).fetchone()
