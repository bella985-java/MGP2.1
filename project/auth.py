"""Person A: authentication and server-side session management.

Requirements enforced here:
  R1  create_session()   - secrets.token_urlsafe(32) = 256-bit CSPRNG session ID
  R2  login()            - old session deleted, brand-new ID issued on every login
  R3  logout()           - session row deleted on the server
  R4  load_session()     - 15-minute idle timeout checked on every request
  R8  login()            - cookie set with HttpOnly and SameSite=Lax

Other people import:  from auth import login_required
After @login_required runs, g.user is the logged-in user's row
(g.user["id"], g.user["username"], g.user["role"]).
"""
import secrets
import time
from functools import wraps

from flask import Blueprint, request, g, redirect, make_response, render_template
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db

auth_bp = Blueprint("auth", __name__)

IDLE_TIMEOUT = 15 * 60  # seconds (R4)

# Used so a wrong username takes about as long as a wrong password.
_DUMMY_HASH = generate_password_hash("not-a-real-password")


def create_session(user_id):
    """R1: random, unguessable session ID stored on the server."""
    sid = secrets.token_urlsafe(32)  # 32 bytes = 256 bits
    now = time.time()
    db = get_db()
    db.execute(
        "INSERT INTO sessions (id, user_id, created_at, last_seen) VALUES (?,?,?,?)",
        (sid, user_id, now, now),
    )
    db.commit()
    return sid


def delete_session(sid):
    db = get_db()
    db.execute("DELETE FROM sessions WHERE id = ?", (sid,))
    db.commit()


def load_session(sid):
    """R4: return the session row if it exists and is not idle-expired, else None."""
    if not sid:
        return None
    db = get_db()
    row = db.execute("SELECT * FROM sessions WHERE id = ?", (sid,)).fetchone()
    if row is None:
        return None
    now = time.time()
    if now - row["last_seen"] > IDLE_TIMEOUT:
        delete_session(sid)
        return None
    db.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (now, sid))
    db.commit()
    return row


def login_required(f):
    """Reject the request with 401 unless it carries a valid session cookie."""

    @wraps(f)
    def wrapper(*args, **kwargs):
        sess = load_session(request.cookies.get("sid"))
        if sess is None:
            return "Unauthorized", 401
        user = get_db().execute(
            "SELECT * FROM users WHERE id = ?", (sess["user_id"],)
        ).fetchone()
        if user is None:  # account was deleted
            delete_session(sess["id"])
            return "Unauthorized", 401
        g.user = user
        return f(*args, **kwargs)

    return wrapper


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", error=None)

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    # Same message and similar timing whether the username or password is wrong.
    if user is None:
        check_password_hash(_DUMMY_HASH, password)
        ok = False
    else:
        ok = check_password_hash(user["pw_hash"], password)
    if not ok:
        print(f"[security] failed login for username={username!r} at {time.ctime()}")
        return render_template("login.html", error="Invalid username or password"), 401

    # R2: session fixation defense. Kill any ID the browser sent, issue a fresh one.
    old = request.cookies.get("sid")
    if old:
        delete_session(old)
    # Housekeeping: drop sessions that have been idle past the timeout.
    db.execute("DELETE FROM sessions WHERE last_seen < ?", (time.time() - IDLE_TIMEOUT,))
    db.commit()

    sid = create_session(user["id"])
    resp = make_response(redirect("/tasks"))
    # R8. Secure flag omitted on purpose: it requires HTTPS and we run on http://localhost.
    resp.set_cookie("sid", sid, httponly=True, samesite="Lax")
    return resp


@auth_bp.route("/logout", methods=["POST"])
def logout():
    sid = request.cookies.get("sid")
    if sid:
        delete_session(sid)  # R3: server-side invalidation
    resp = make_response(redirect("/login"))
    resp.delete_cookie("sid")
    return resp
