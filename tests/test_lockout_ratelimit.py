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
os.environ["FIELD_KEY_PATH"] = os.path.join(TMP_DIR, "field.key")
os.environ.setdefault("SECRET_KEY", "test")

from flask_migrate import upgrade

from bank import app, db
from bank.models import AccountLock, Login

app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
VICTIM = ("victim_teller", "Correct#Pass1", "teller")
NORMAL = ("normal_teller", "Normal#Pass1", "teller")

results = []


def check(name, passed):
    results.append(passed)
    print(f"[{'PASS' if passed else 'FAIL'}] {name}")


def attempt(client, user, password, ip):
    client.get("/logout")
    r = client.post("/login", data={"uname": user[0], "password": password, "role": user[2]},
                    headers={"X-Sim-IP": ip})
    logged_in = r.status_code == 302 and "/teller" in r.headers.get("Location", "")
    return r.status_code, logged_in


def main():
    with app.app_context():
        upgrade(directory=os.path.join(ROOT, "migrations"))
        for uname, pw, role in (VICTIM, NORMAL):
            u = Login(uname=uname, role=role)
            u.set_password(pw)
            db.session.add(u)
        db.session.commit()
        threshold = app.config["LOCKOUT_THRESHOLD"]
        rate = app.config["RATE_LIMIT_PER_MINUTE"]

    c = app.test_client()

    _, ok = attempt(c, NORMAL, "typo1", "10.0.0.20")
    _, ok = attempt(c, NORMAL, "typo2", "10.0.0.20")
    _, ok = attempt(c, NORMAL, NORMAL[1], "10.0.0.20")
    check("Normal user with 2 typos then the right password logs in", ok)

    for i in range(threshold):
        attempt(c, VICTIM, f"wrong{i}", f"10.0.1.{i + 1}")
    with app.app_context():
        locked = db.session.query(AccountLock).filter_by(username=VICTIM[0]).first() is not None
    check(f"Account is locked after {threshold} failed logins (even from different IPs)", locked)

    _, ok = attempt(c, VICTIM, VICTIM[1], "10.0.1.99")
    check("Locked account is refused even with the CORRECT password", not ok)

    with app.app_context():
        for lock in db.session.query(AccountLock).filter_by(username=VICTIM[0]):
            lock.locked_until = datetime.now() - timedelta(seconds=1)
        db.session.commit()
    _, ok = attempt(c, VICTIM, VICTIM[1], "10.0.1.100")
    check("After the lock expires the real user can log in again", ok)

    codes = [attempt(c, NORMAL, f"spray{i}", "10.0.2.66")[0] for i in range(rate + 1)]
    stopped = [i + 1 for i, code in enumerate(codes) if code in (403, 429)]
    check(f"Attacking IP is stopped (R1 block 403 or rate limit 429) within {rate} attempts",
          bool(stopped) and stopped[0] <= rate + 1)
    if stopped:
        print(f"        first stopped at attempt {stopped[0]} with HTTP {codes[stopped[0] - 1]}")

    _, ok = attempt(c, VICTIM, VICTIM[1], "10.0.2.67")
    check("Another IP is not affected by that rate limit", ok)

    app.config["HARDENING_ENABLED"] = False
    codes = [attempt(c, NORMAL, f"off{i}", "10.0.3.66")[0] for i in range(rate + 3)]
    check("With HARDENING=off the same attack is NOT blocked (before/after demo)", 429 not in codes)
    app.config["HARDENING_ENABLED"] = True

    print(f"\n{sum(results)}/{len(results)} checks passed")
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
