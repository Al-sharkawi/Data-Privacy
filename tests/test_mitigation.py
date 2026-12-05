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
os.environ["APP_DB_PATH"] = TMP_DB
os.environ["BACKUP_DIR"] = os.path.join(TMP_DIR, "backups")
os.environ["BACKUP_KEY_PATH"] = os.path.join(TMP_DIR, "backup.key")
os.environ["FIELD_KEY_PATH"] = os.path.join(TMP_DIR, "field.key")
os.environ.setdefault("SECRET_KEY", "test")

from flask_migrate import upgrade

from bank import app, db
from bank.mitigation import respond
from bank.models import AccountLock, BlockedIP, Login, MitigationAction

app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
VICTIM = ("victim_teller", "Correct#Pass1", "teller")

results = []


def check(name, passed):
    results.append(passed)
    print(f"[{'PASS' if passed else 'FAIL'}] {name}")


def get(client, path, ip):
    return client.get(path, headers={"X-Sim-IP": ip})


def main():
    with app.app_context():
        upgrade(directory=os.path.join(ROOT, "migrations"))
        u = Login(uname=VICTIM[0], role=VICTIM[2])
        u.set_password(VICTIM[1])
        db.session.add(u)
        db.session.commit()

    c = app.test_client()

    with app.test_request_context():
        respond({"rule": "R1", "ip": "198.51.100.66", "username": "simvictim"})
    check("R1: attacker IP gets 403 on every page", get(c, "/login", "198.51.100.66").status_code == 403)
    check("R1: other IPs still work", get(c, "/login", "203.0.113.50").status_code == 200)

    with app.app_context():
        for b in db.session.query(BlockedIP):
            b.blocked_until = datetime.now() - timedelta(seconds=1)
        db.session.commit()
    check("Block expires after its time", get(c, "/login", "198.51.100.66").status_code == 200)

    victim_session = app.test_client()
    victim_session.post("/login", data={"uname": VICTIM[0], "password": VICTIM[1], "role": VICTIM[2]},
                        headers={"X-Sim-IP": "203.0.113.60"})
    check("Victim is logged in before the alert", get(victim_session, "/teller", "203.0.113.60").status_code == 200)

    with app.test_request_context():
        actions = respond({"rule": "R2", "ip": "198.51.100.88", "username": VICTIM[0]})
    check("R2: attacker IP blocked", get(c, "/login", "198.51.100.88").status_code == 403)
    with app.app_context():
        locked = db.session.query(AccountLock).filter(
            AccountLock.username == VICTIM[0], AccountLock.locked_until > datetime.now()).first() is not None
    check("R2: account locked", locked)
    r = get(victim_session, "/teller", "203.0.113.60")
    check("R2: existing session of the account is ended (sent back to login)",
          r.status_code == 302 and "login" in r.headers.get("Location", ""))
    snaps = [f for f in os.listdir(os.environ["BACKUP_DIR"]) if f.endswith("_incident.db.enc")] \
        if os.path.isdir(os.environ["BACKUP_DIR"]) else []
    check("R2: encrypted incident snapshot saved (Osama's backup)", len(snaps) == 1)

    with app.test_request_context():
        respond({"rule": "R3", "ip": "198.51.100.77", "username": None})
    check("R3: stuffing IP blocked", get(c, "/login", "198.51.100.77").status_code == 403)

    with app.app_context():
        n = db.session.query(MitigationAction).count()
    check("Every action is written to mitigation_actions", n >= 5)
    for a in actions:
        print("       ", a)

    print(f"\n{sum(results)}/{len(results)} checks passed")
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
