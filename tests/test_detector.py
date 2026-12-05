"""Checks for the detection rules and the alerts page (Tibah).

Runs on a temporary copy of seed.db, so app.db is never touched and the
server does not need to be running:

    python tests/test_detector.py

Login events are written with made-up timestamps, so the 60-second window
and the 5-minute "attack still active" period can be tested without waiting.
"""
# =========================================================
#  DETECTOR TESTS
# =========================================================
#  Use a temporary copy of the database, so app.db is not touched,
#  and the server is not needed:  python tests/test_detector.py
#  Fake timestamps let us test 60 seconds and 5 minutes without waiting.
import os
import shutil
import sys
import tempfile
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

TMP_DIR = tempfile.mkdtemp()
TMP_DB = os.path.join(TMP_DIR, "test.db")
shutil.copy(os.path.join(ROOT, "seed.db"), TMP_DB)
os.environ["DATABASE_URL"] = "sqlite:///" + TMP_DB
os.environ.setdefault("SECRET_KEY", "test")
# If the mitigation code is merged in, keep it out of the way: these checks
# are about detection only.
os.environ["HARDENING"] = "off"

from flask_migrate import upgrade

from bank import app, db
from bank import detector
from bank.detector import check_login_event
from bank.models import Alert, Login, LoginEvent

app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
app.logger.setLevel("ERROR")  # hide the "ALERT ..." lines the detector prints for every alert

X = detector.FAIL_THRESHOLD
N = detector.STUFFING_USERNAMES
WINDOW = detector.WINDOW_SECONDS
ACTIVE = detector.ATTACK_ACTIVE_SECONDS
T0 = datetime(2026, 1, 1, 12, 0, 0)

results = []


def check(name, passed):
    passed = bool(passed)
    results.append(passed)
    print(f"[{'PASS' if passed else 'FAIL'}] {name}")


def attempt(ip, username, success, seconds, role="teller"):
    """Save one login event `seconds` after T0 and run the detector on it."""
    event = LoginEvent(ts=T0 + timedelta(seconds=seconds), ip=ip, username=username,
                       role=role, success=success)
    db.session.add(event)
    db.session.commit()
    return check_login_event(event)


def rules(alerts):
    return sorted(a.rule for a in alerts)


def count(rule, ip):
    return db.session.query(Alert).filter(Alert.rule == rule, Alert.ip == ip).count()


# R1: below the threshold no alert, at the threshold one alert
def test_r1():
    ip = "10.0.0.1"
    fired = [rules(attempt(ip, "alice", False, i)) for i in range(X - 1)]
    check(f"R1: {X - 1} fails in the window -> no alert", all(f == [] for f in fired))
    alerts = attempt(ip, "alice", False, X)
    check(f"R1: fail number {X} raises R1", rules(alerts) == ["R1"])
    check("R1: alert is medium, with the IP and the username",
          alerts and alerts[0].severity == "medium" and alerts[0].ip == ip
          and alerts[0].username == "alice" and alerts[0].id is not None)
    more = [rules(attempt(ip, "alice", False, X + 1 + i)) for i in range(10)]
    check("R1: more fails in the same attack -> no duplicate alert",
          all(m == [] for m in more) and count("R1", ip) == 1)


# A slow attack stays under the threshold (known weakness)
def test_r1_window():
    ip = "10.0.0.2"
    # One fail every 20 s: never more than 3 inside any 60 s window.
    fired = [rules(attempt(ip, "alice", False, i * 20)) for i in range(12)]
    check("R1: slow attack (1 fail / 20 s) stays under the threshold -> missed (expected)",
          all(f == [] for f in fired))
    # Other IPs are counted separately.
    fired = [rules(attempt(f"10.0.9.{i}", "alice", False, 500 + i)) for i in range(X + 3)]
    check("R1: fails spread over different IPs are not added together",
          all(f == [] for f in fired))


# After 5 minutes a new attack gets a new alert
def test_r1_new_attack():
    ip = "10.0.0.3"
    for i in range(X):
        attempt(ip, "alice", False, i)
    again = []
    for i in range(X):
        again += attempt(ip, "alice", False, ACTIVE + 30 + i)
    check("R1: a new burst after the active period raises a new R1",
          rules(again) == ["R1"] and count("R1", ip) == 2)


# Two attempts at the same moment give one alert only
def test_r1_same_instant():
    """Two attempts 1 ms apart, checked in the 'wrong' order, still give one alert."""
    ip = "10.0.0.31"
    for i in range(X - 1):
        attempt(ip, "alice", False, i)
    first = LoginEvent(ts=T0 + timedelta(seconds=X), ip=ip, username="alice", role="teller", success=False)
    second = LoginEvent(ts=T0 + timedelta(seconds=X, milliseconds=1), ip=ip, username="alice",
                        role="teller", success=False)
    db.session.add_all([first, second])
    db.session.commit()
    check_login_event(second)
    check_login_event(first)
    check("R1: two attempts at the same instant -> still only one alert", count("R1", ip) == 1)


# Attacker pauses, comes back and gets in: R2 must still appear
def test_r2_resumed_attack():
    """The attacker pauses, comes back inside the active period, then gets in."""
    ip = "10.0.0.32"
    for i in range(X):
        attempt(ip, "victim", False, i)                    # first burst -> R1
    resumed = []
    for i in range(X + 1):
        resumed += attempt(ip, "victim", False, ACTIVE - 20 + i)   # same attack, no new alert
    check("R1: burst that resumes inside the active period -> no second alert", resumed == [])
    alerts = attempt(ip, "victim", True, ACTIVE + 8)       # the first alert has just expired
    check("R2: success right after that burst is still flagged as a breach", rules(alerts) == ["R2"])


# R2: success after R1 from the same IP
def test_r2():
    ip = "10.0.0.4"
    for i in range(X):
        attempt(ip, "victim", False, i)
    alerts = attempt(ip, "victim", True, X + 1)
    check("R2: success after R1 from the same IP raises R2", rules(alerts) == ["R2"])
    check("R2: alert is high and names the account that was logged into",
          alerts and alerts[0].severity == "high" and alerts[0].username == "victim")
    check("R2: same account again -> no duplicate", attempt(ip, "victim", True, X + 5) == [])
    check("R2: a second account from the same IP -> its own R2",
          rules(attempt(ip, "other", True, X + 8)) == ["R2"])

    ip = "10.0.0.5"
    for i in range(X):
        attempt(ip, "victim", False, i)
    check("R2: success long after the attack ended -> no R2",
          attempt(ip, "victim", True, ACTIVE + 60) == [])
    check("R2: R1 on one IP, success from a different IP -> no R2",
          attempt("10.0.0.99", "victim", True, 3) == [])


# Normal user: two typos then success, no alert
def test_normal_user():
    ip = "10.0.0.6"
    fired = attempt(ip, "bob", False, 0) + attempt(ip, "bob", False, 2) + attempt(ip, "bob", True, 5)
    check("Normal user: two typos then success -> no alert at all", fired == [])


# R3: different usernames from the same IP
def test_r3():
    ip = "10.0.0.7"
    fired = [rules(attempt(ip, f"user{i}", False, i)) for i in range(N - 1)]
    check(f"R3: {N - 1} different usernames -> no alert", all(f == [] for f in fired))
    alerts = attempt(ip, f"user{N}", False, N)
    check(f"R3: username number {N} raises R3", "R3" in rules(alerts))
    r3 = [a for a in alerts if a.rule == "R3"]
    check("R3: alert has no single username, the list is in the details",
          r3 and r3[0].username is None and "user0" in r3[0].details)
    for i in range(10):
        attempt(ip, f"more{i}", False, N + 1 + i)
    check("R3: more usernames in the same attack -> no duplicate", count("R3", ip) == 1)

    ip = "10.0.0.8"
    fired = [rules(attempt(ip, "alice", False, i)) for i in range(X - 1)]
    check("R3: many fails on the SAME username is not stuffing", all("R3" not in f for f in fired))

    if N < X:
        ip = "10.0.0.9"
        for i in range(N):
            attempt(ip, f"user{i}", False, i)
        check("R2: success right after R3 (before R1) also counts as a breach",
              rules(attempt(ip, "victim", True, N + 1)) == ["R2"])


# An error inside the detector must not stop the login
def test_fail_safe():
    class Broken:
        success = False

        @property
        def ip(self):
            raise RuntimeError("boom")

    app.logger.disabled = True   # the detector logs the error; keep the test output short
    alerts = check_login_event(Broken())
    app.logger.disabled = False
    check("Detector error does not crash login (returns no alerts)", alerts == [])


def add_test_users():
    for uname, role in (("det_teller", "teller"), ("det_exec", "customer")):
        user = Login(uname=uname, role=role, last_login=datetime.now())
        user.set_password("Right#Pass1")
        db.session.add(user)
    db.session.commit()


def saved(rule, ip):
    with app.app_context():
        return count(rule, ip)


# Real test through /login, and who may open the alerts page
def test_login_route_and_page():
    """Real requests through /login. Runs outside the app context, like a browser."""
    def post_login(client, uname, password, role, ip):
        return client.post("/login", headers={"X-Sim-IP": ip},
                           data={"uname": uname, "password": password, "role": role})

    attacker = app.test_client()
    ip = "198.51.100.200"
    for _ in range(X):
        post_login(attacker, "det_teller", "wrong", "teller", ip)
    check("Login route: failed POSTs to /login raise R1", saved("R1", ip) == 1)
    post_login(attacker, "det_teller", "Right#Pass1", "teller", ip)
    check("Login route: the following successful POST raises R2", saved("R2", ip) == 1)

    page = attacker.get("/teller/alerts")  # this client is now logged in as a teller
    html = page.get_data(as_text=True)
    check("Alerts page: teller can open it and sees the alerts",
          page.status_code == 200 and ip in html and "R2" in html)
    check("Alerts page: teller nav has a link to it", 'href="/teller/alerts"' in html)

    executive = app.test_client()
    post_login(executive, "det_exec", "Right#Pass1", "customer", "203.0.113.200")
    page = executive.get("/teller/alerts", follow_redirects=True)
    html = page.get_data(as_text=True)
    check("Alerts page: customer-executive role is refused (403 page, no alerts shown)",
          "Access Denied" in html and ip not in html)

    anonymous = app.test_client()
    page = anonymous.get("/teller/alerts")
    check("Alerts page: not logged in -> sent to the login page",
          page.status_code == 302 and "/login" in page.headers.get("Location", ""))

    # Usernames are typed by the attacker, so they must be escaped on the page.
    evil_ip = "198.51.100.201"
    for i in range(max(X, N)):
        post_login(app.test_client(), f"<script>x{i}</script>", "wrong", "teller", evil_ip)
    html = attacker.get("/teller/alerts").get_data(as_text=True)
    check("Alerts page: HTML in a username is escaped (no script injection)",
          evil_ip in html and "<script>x" not in html)


def main():
    with app.app_context():
        upgrade(directory=os.path.join(ROOT, "migrations"))
        test_r1()
        test_r1_window()
        test_r1_new_attack()
        test_r1_same_instant()
        test_r2_resumed_attack()
        test_r2()
        test_normal_user()
        test_r3()
        test_fail_safe()
        add_test_users()

    test_login_route_and_page()

    with app.app_context():
        db.session.remove()
        db.engine.dispose()

    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
