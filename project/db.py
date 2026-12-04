"""Database helper (Person C): connection handling, schema, and seed data.

get_db() is shared by everyone. init_db() runs at every startup; it is safe to
re-run because it only creates what is missing and only seeds an EMPTY users table.
To reset to a clean state: stop the server, delete taskvault.db, start again.

R7 is enforced here: seed passwords go through generate_password_hash()
(salted PBKDF2/scrypt via Werkzeug); no plaintext password is ever stored.
"""
import sqlite3
from flask import g, current_app
from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    pw_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin'))
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    body TEXT
);
"""

SEED_USERS = [
    ("user1", "user1pass", "user"),
    ("user2", "user2pass", "user"),
    ("admin", "adminpass", "admin"),
]

SEED_TASKS = {
    "user1": [
        ("Buy groceries", "Milk, eggs, bread, coffee."),
        ("Finish security report", "Draft the QAS tables and the requirements list."),
        ("Call the dentist", "Reschedule the cleaning for next month."),
    ],
    "user2": [
        ("Renew library card", "Bring a photo ID to the front desk."),
        ("Plan weekend hike", "Check the weather and pack water and snacks."),
        ("Pay electricity bill", "Due on the 15th."),
    ],
}


def get_db():
    """Open one SQLite connection per request and reuse it."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create tables, then seed users and sample tasks if the users table is empty."""
    db = get_db()
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        for name, pw, role in SEED_USERS:
            db.execute(
                "INSERT INTO users (username, pw_hash, role) VALUES (?,?,?)",
                (name, generate_password_hash(pw), role),
            )
        for name, tasks in SEED_TASKS.items():
            uid = db.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()["id"]
            for title, body in tasks:
                db.execute(
                    "INSERT INTO tasks (owner_id, title, body) VALUES (?,?,?)",
                    (uid, title, body),
                )
    db.commit()
