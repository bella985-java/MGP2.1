"""TaskVault app factory.

The team's real app.py (C/B) should do the same three things marked below:
  1. set app.config["DATABASE"]
  2. register close_db and auth_bp
  3. call init_db() at startup
Person B's task/admin routes live in tasks.py (blueprint tasks_bp).
"""
from flask import Flask, redirect

from db import close_db, init_db
from access import setup_security_log
from auth import auth_bp
from tasks import tasks_bp


def create_app(database="taskvault.db"):
    app = Flask(__name__)
    app.config["DATABASE"] = database
    app.teardown_appcontext(close_db)     
    app.register_blueprint(auth_bp)      
    app.register_blueprint(tasks_bp)     
    setup_security_log()                   

    with app.app_context():
        init_db()                        

    @app.route("/")
    def index():
        return redirect("/tasks")

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=True)
