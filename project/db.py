"""Database helper. get_db() is shared by everyone.

NOTE: init_db() below is a STAND-IN so you can test login before Person C's
seed script exists. When C's version is ready, keep C's and delete this one
(but make sure the `sessions` table is still created).
"""
import sqlite3
from flask import g, current_app
from werkzeug.security import generate_password_hash


def get_db():
    """Open one SQLite connection per request and reuse it."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row  # lets you use row["user_id"]
    return g.db


def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create tables and seed test accounts (only if the users table is empty)."""
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            pw_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at REAL NOT NULL,
            last_seen REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            body TEXT
        );
        """
    )
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        seed = [
            ("user1", "user1pass", "user"),
            ("user2", "user2pass", "user"),
            ("admin", "adminpass", "admin"),
        ]
        for name, pw, role in seed:
            db.execute(
                "INSERT INTO users (username, pw_hash, role) VALUES (?,?,?)",
                (name, generate_password_hash(pw), role),
            )
    db.commit()
