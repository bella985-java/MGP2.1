"""Person B: access-control helpers.

Requirements enforced here:
  R6  admin_required()  - non-admin sessions get 403 on admin-only routes
  (R5 and R6 denials are both recorded by log_denied())

Use order on a route:   @login_required  then  @admin_required
(login_required must run first because it loads g.user.)
"""
import logging
import time
from functools import wraps

from flask import g, request

# Denied requests go to the console AND to security.log (git-ignored).
security_log = logging.getLogger("taskvault.security")


def setup_security_log(path="security.log"):
    if security_log.handlers:  # already configured (e.g. create_app called twice in tests)
        return
    security_log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(message)s")
    for h in (logging.StreamHandler(), logging.FileHandler(path)):
        h.setFormatter(fmt)
        security_log.addHandler(h)


def log_denied(reason):
    """Record WHO (user + id), WHAT (method + path), WHEN (timestamp), and why."""
    user = getattr(g, "user", None)
    who = f"{user['username']} (id={user['id']}, role={user['role']})" if user else "anonymous"
    security_log.warning(
        "[DENIED] %s | who=%s | what=%s %s | why=%s | ip=%s",
        time.strftime("%Y-%m-%d %H:%M:%S"),
        who, request.method, request.path, reason, request.remote_addr,
    )


def forbidden(reason):
    """Log the denial and return a 403 with NO task data in the body."""
    log_denied(reason)
    return "Forbidden", 403


def admin_required(f):
    """R6: 403 unless g.user is an admin. Must be placed under @login_required."""

    @wraps(f)
    def wrapper(*args, **kwargs):
        if g.user["role"] != "admin":
            return forbidden("admin-only route")
        return f(*args, **kwargs)

    return wrapper
