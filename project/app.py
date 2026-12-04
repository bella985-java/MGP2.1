"""TaskVault app factory.

The team's real app.py (C/B) should do the same three things marked below:
  1. set app.config["DATABASE"]
  2. register close_db and auth_bp
  3. call init_db() at startup
Person B's task/admin routes live in tasks.py (blueprint tasks_bp).
"""
from flask import Flask, redirect, render_template

from db import close_db, init_db
from access import setup_security_log
from auth import auth_bp
from tasks import tasks_bp

ERROR_TEXT = {
    400: ("Bad request", "The request could not be processed."),
    401: ("Please log in", "You need to log in to see this page."),
    403: ("Access denied", "You do not have permission to do that."),
    404: ("Not found", "That page or task does not exist."),
    405: ("Method not allowed", "That action is not supported here."),
}


def create_app(database="taskvault.db"):
    app = Flask(__name__)
    app.config["DATABASE"] = database
    app.teardown_appcontext(close_db)     
    app.register_blueprint(auth_bp)      
    app.register_blueprint(tasks_bp)     
    setup_security_log()                   

    with app.app_context():
        init_db()                        

    @app.after_request
    def friendly_errors(resp):
        if (resp.status_code in ERROR_TEXT and resp.mimetype == "text/html"
                and not resp.direct_passthrough and b"TaskVault" not in resp.get_data()):
            title, message = ERROR_TEXT[resp.status_code]
            resp.set_data(render_template("error.html", code=resp.status_code,
                                          title=title, message=message))
        return resp

    @app.route("/")
    def index():
        return redirect("/tasks")

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
