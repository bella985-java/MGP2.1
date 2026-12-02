"""Automated checks for R5 and R6 (and SQL-injection safety). Run with:  python test_access.py"""
import os
import re
import sqlite3
import tempfile

from app import create_app


def main():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    app = create_app(path)
    results = []

    def check(name, cond):
        results.append(cond)
        print(("PASS  " if cond else "FAIL  ") + name)

    def client(user, pw):
        c = app.test_client()
        assert c.post("/login", data={"username": user, "password": pw}).status_code == 302
        return c

    def new_task(c, title, body="secret body"):
        c.post("/tasks", data={"title": title, "body": body})

    def task_id(title):
        con = sqlite3.connect(path)
        r = con.execute("SELECT id FROM tasks WHERE title=?", (title,)).fetchone()
        con.close()
        return r[0] if r else None

    def exists(tid):
        con = sqlite3.connect(path)
        n = con.execute("SELECT COUNT(*) FROM tasks WHERE id=?", (tid,)).fetchone()[0]
        con.close()
        return n == 1

    u1, u2, adm = client("user1", "user1pass"), client("user2", "user2pass"), client("admin", "adminpass")
    new_task(u1, "u1-task", "u1 private text")
    new_task(u2, "u2-task", "u2 private text")
    t1, t2 = task_id("u1-task"), task_id("u2-task")

    # Anonymous
    anon = app.test_client()
    for method, url in [("get", "/tasks"), ("get", f"/tasks/{t1}"),
                        ("post", f"/tasks/{t1}/delete"), ("get", "/admin")]:
        check(f"Anonymous {method.upper()} {url} -> 401", getattr(anon, method)(url).status_code == 401)

    # Own tasks
    r = u1.get(f"/tasks/{t1}")
    check("user1 views own task -> 200 with its data", r.status_code == 200 and b"u1 private text" in r.data)
    r = u1.get("/tasks")
    check("user1 list shows only own tasks", b"u1-task" in r.data and b"u2-task" not in r.data)

    # R5: task-ID tampering
    r = u1.get(f"/tasks/{t2}")
    check("R5 user1 GET user2's task -> 403", r.status_code == 403)
    check("R5 403 body contains no task data", b"u2 private text" not in r.data and b"u2-task" not in r.data)
    r = u1.post(f"/tasks/{t2}/delete")
    check("R5 user1 DELETE user2's task -> 403", r.status_code == 403)
    check("R5 user2's task still exists after denied delete", exists(t2))
    check("Nonexistent task -> 404", u1.get("/tasks/99999").status_code == 404)
    check("Non-numeric task id -> 404", u1.get("/tasks/abc").status_code == 404)
    check("Admin viewing someone else's task -> 403 (R5 applies to everyone)",
          adm.get(f"/tasks/{t1}").status_code == 403)

    # Owner can't be spoofed on create
    u1.post("/tasks", data={"title": "spoof", "body": "x", "owner_id": "2"})
    con = sqlite3.connect(path)
    owner = con.execute("SELECT owner_id FROM tasks WHERE title='spoof'").fetchone()[0]
    uid1 = con.execute("SELECT id FROM users WHERE username='user1'").fetchone()[0]
    con.close()
    check("Created task owner comes from session, not form", owner == uid1)
    check("Empty title -> 400", u1.post("/tasks", data={"title": " "}).status_code == 400)

    # R6: admin-only
    check("R6 user1 GET /admin -> 403", u1.get("/admin").status_code == 403)
    check("R6 user2 GET /admin -> 403", u2.get("/admin").status_code == 403)
    r = adm.get("/admin")
    check("R6 admin GET /admin -> 200", r.status_code == 200)
    check("Admin page lists all users and all tasks",
          all(x in r.data for x in (b"user1", b"user2", b"admin", b"u1-task", b"u2-task")))

    # Admin can delete any task; owner can delete own
    check("Admin deletes user2's task -> 302", adm.post(f"/tasks/{t2}/delete").status_code == 302)
    check("Task actually gone", not exists(t2))
    check("Owner deletes own task -> 302", u1.post(f"/tasks/{t1}/delete").status_code == 302)
    check("Task actually gone (owner)", not exists(t1))

    # SQL injection attempt is just a harmless string
    u1.post("/tasks", data={"title": "x'); DROP TABLE tasks;--", "body": "b"})
    check("SQL injection title stored as plain text; tasks table intact",
          task_id("x'); DROP TABLE tasks;--") is not None)

    # Denials are logged
    log = open("security.log").read()
    check("Denied requests logged with who/what/when",
          re.search(r"\[DENIED\] \d{4}-\d\d-\d\d .*who=user1 .*GET /tasks/\d+ .*", log) is not None
          and "GET /admin" in log)

    os.remove(path)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    raise SystemExit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
