"""Person B: protected operations (tasks + admin page).

Requirements enforced here:
  R5  view_task() / delete_task() - ownership check, else 403 and no task data
  R6  admin_page()                - @admin_required, else 403
All SQL uses ? placeholders (parameterized); nothing is built by string concatenation.

Rules:
  * Viewing a task: ONLY its owner (even admins get 403 on someone else's task).
  * Deleting a task: its owner, or an admin (admins can delete any task).
  * /admin: admins only.
"""
from flask import Blueprint, g, redirect, render_template, request

from access import admin_required, forbidden
from auth import login_required
from db import get_db

tasks_bp = Blueprint("tasks", __name__)


def get_task(task_id):
    return get_db().execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()


@tasks_bp.route("/tasks", methods=["GET"])
@login_required
def list_tasks():
    rows = get_db().execute(
        "SELECT id, title FROM tasks WHERE owner_id = ? ORDER BY id", (g.user["id"],)
    ).fetchall()
    return render_template("tasks.html", tasks=rows, user=g.user)


@tasks_bp.route("/tasks", methods=["POST"])
@login_required
def create_task():
    title = request.form.get("title", "").strip()
    body = request.form.get("body", "").strip()
    if not title or len(title) > 200 or len(body) > 5000:
        return "Bad Request: title required (max 200 chars), body max 5000 chars", 400
    # owner_id always comes from the session, never from the form (no spoofing).
    get_db().execute(
        "INSERT INTO tasks (owner_id, title, body) VALUES (?,?,?)",
        (g.user["id"], title, body),
    )
    get_db().commit()
    return redirect("/tasks")


@tasks_bp.route("/tasks/<int:task_id>", methods=["GET"])
@login_required
def view_task(task_id):
    task = get_task(task_id)
    if task is None:
        return "Not Found", 404
    if task["owner_id"] != g.user["id"]:  # R5
        return forbidden(f"task {task_id} not owned by user")
    return render_template("task.html", task=task, user=g.user)


@tasks_bp.route("/tasks/<int:task_id>/delete", methods=["POST"])
@login_required
def delete_task(task_id):
    task = get_task(task_id)
    if task is None:
        return "Not Found", 404
    is_owner = task["owner_id"] == g.user["id"]
    if not is_owner and g.user["role"] != "admin":  # R5 (admin may delete any task)
        return forbidden(f"delete of task {task_id} not owned by user")
    get_db().execute("DELETE FROM tasks WHERE id = ?", (task_id,))
    get_db().commit()
    return redirect("/admin" if g.user["role"] == "admin" and not is_owner else "/tasks")


@tasks_bp.route("/admin", methods=["GET"])
@login_required
@admin_required  # R6
def admin_page():
    db = get_db()
    users = db.execute("SELECT id, username, role FROM users ORDER BY id").fetchall()
    tasks = db.execute(
        "SELECT t.id, t.title, t.owner_id, u.username AS owner "
        "FROM tasks t JOIN users u ON u.id = t.owner_id ORDER BY t.id"
    ).fetchall()
    return render_template("admin.html", users=users, tasks=tasks, user=g.user)
