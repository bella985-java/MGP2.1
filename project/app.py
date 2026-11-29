"""Minimal app so Person A can run and test login/sessions on their own.

The team's real app.py (C/B) should do the same three things marked below:
  1. set app.config["DATABASE"]
  2. register close_db and auth_bp
  3. call init_db() at startup
The /tasks route here is a PLACEHOLDER for Person B's real task routes.
"""
from flask import Flask, redirect, g

from db import close_db, init_db
from auth import auth_bp, login_required


def create_app(database="taskvault.db"):
    app = Flask(__name__)
    app.config["DATABASE"] = database
    app.teardown_appcontext(close_db)      # (2)
    app.register_blueprint(auth_bp)        # (2)

    with app.app_context():
        init_db()                          # (3)

    @app.route("/")
    def index():
        return redirect("/tasks")

    # PLACEHOLDER: delete when B's real /tasks route exists.
    @app.route("/tasks")
    @login_required
    def tasks():
        return (
            f"Hello {g.user['username']} (role: {g.user['role']}). "
            '<form method="post" action="/logout"><button>Log out</button></form>'
        )

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=True)
