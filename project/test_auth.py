"""Automated checks for R1-R4 and R8. Run with:  python test_auth.py"""
import os
import sqlite3
import tempfile

from app import create_app


def sid_of(resp):
    for h in resp.headers.getlist("Set-Cookie"):
        if h.startswith("sid="):
            return h.split(";")[0][4:]
    return None


def main():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    app = create_app(path)
    results = []

    def check(name, cond):
        results.append(cond)
        print(("PASS  " if cond else "FAIL  ") + name)

    def login(c, user="user1", pw="user1pass"):
        return c.post("/login", data={"username": user, "password": pw})

    c = app.test_client()

    # Anonymous
    check("Anonymous /tasks -> 401", c.get("/tasks").status_code == 401)

    # R1: length / uniqueness
    r = login(c)
    sid1 = sid_of(r)
    check("R1 session ID has >=43 chars (256 bits base64)", sid1 is not None and len(sid1) >= 43)
    check("Login redirects to /tasks", r.status_code == 302)
    check("Valid session reaches /tasks", c.get("/tasks").status_code == 200)

    # R8: cookie flags
    cookie = [h for h in r.headers.getlist("Set-Cookie") if h.startswith("sid=")][0]
    check("R8 HttpOnly set", "HttpOnly" in cookie)
    check("R8 SameSite=Lax set", "SameSite=Lax" in cookie)

    # R2: new ID each login, planted ID is not accepted
    sid2 = sid_of(login(c))
    check("R2 new session ID on re-login", sid2 != sid1)
    c2 = app.test_client()
    c2.set_cookie("sid", "attacker-chosen-id")
    r = login(c2)
    check("R2 attacker-planted ID is not reused", sid_of(r) != "attacker-chosen-id")
    c3 = app.test_client()
    c3.set_cookie("sid", sid1)
    check("R2 pre-login (old) ID rejected -> 401", c3.get("/tasks").status_code == 401)

    # R3: logout
    c = app.test_client()
    sid = sid_of(login(c))
    c.post("/logout")
    check("R3 /tasks after logout -> 401", c.get("/tasks").status_code == 401)
    replay = app.test_client()
    replay.set_cookie("sid", sid)
    check("R3 replaying old cookie after logout -> 401", replay.get("/tasks").status_code == 401)
    con = sqlite3.connect(path)
    check("R3 session row deleted server-side",
          con.execute("SELECT COUNT(*) FROM sessions WHERE id=?", (sid,)).fetchone()[0] == 0)

    # R4: idle timeout (age the session by 16 minutes)
    c = app.test_client()
    sid = sid_of(login(c))
    con.execute("UPDATE sessions SET last_seen = last_seen - 960 WHERE id=?", (sid,))
    con.commit()
    check("R4 idle >15 min -> 401", c.get("/tasks").status_code == 401)
    c = app.test_client()
    sid = sid_of(login(c))
    con.execute("UPDATE sessions SET last_seen = last_seen - 600 WHERE id=?", (sid,))
    con.commit()
    check("R4 idle 10 min still valid", c.get("/tasks").status_code == 200)

    # Login errors identical
    a = app.test_client().post("/login", data={"username": "nobody", "password": "x"})
    b = app.test_client().post("/login", data={"username": "user1", "password": "wrong"})
    check("Bad username and bad password both 401", a.status_code == b.status_code == 401)
    check("Bad username and bad password give identical body", a.data == b.data)

    con.close()
    os.remove(path)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    raise SystemExit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
