"""Simulate ordinary login activity (Yousef).

About ten simulated users, each from their own (fake) source IP, log in with
realistic timing: random gaps, now and then one or two wrong passwords before
getting it right, then they visit their home page. This is the "normal" the
detector must NOT flag, and the data Tibah uses to choose the threshold.

Run with the server up and the sim users seeded:

    python normal_traffic.py --rounds 2

Only ever talks to the local app (see TARGET / _check_local).
"""
import argparse
import random
import re
import sys
import time
from urllib.parse import urlparse

import requests

from sim_users import NORMAL_USERS

TARGET = "http://127.0.0.1:5000"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

CSRF_RE = re.compile(r'name="csrf_token"[^>]*value="([^"]+)"')


def _check_local(url):
    host = urlparse(url).hostname
    if host not in LOCAL_HOSTS:
        sys.exit(f"Refusing to run against non-local host {host!r}. Lab use only.")


def _csrf(session):
    r = session.get(f"{TARGET}/login", timeout=10)
    m = CSRF_RE.search(r.text)
    if not m:
        raise RuntimeError("Could not find CSRF token on the login page")
    return m.group(1)


def _attempt(session, user, password, note=""):
    """One login POST from this user\'s fake IP. Returns True on success."""
    token = _csrf(session)
    r = session.post(
        f"{TARGET}/login",
        headers={"X-Sim-IP": user["ip"]},
        data={"csrf_token": token, "uname": user["uname"],
              "password": password, "role": user["role"]},
        allow_redirects=False, timeout=10,
    )
    ok = r.status_code == 302 and "/login" not in r.headers.get("Location", "")
    print(f"  {user['uname']:10} ({user['ip']:12}) pw={'correct' if password==user['password'] else 'wrong  '} "
          f"-> {'OK' if ok else 'fail'} {note}")
    return ok


def run(rounds):
    _check_local(TARGET)
    print(f"Normal traffic: {len(NORMAL_USERS)} users x {rounds} round(s) against {TARGET}")
    for rnd in range(1, rounds + 1):
        print(f"-- round {rnd} --")
        for user in random.sample(NORMAL_USERS, len(NORMAL_USERS)):
            session = requests.Session()
            # Now and then a real user fat-fingers the password once or twice first.
            for _ in range(random.choice([0, 0, 0, 1, 1, 2])):
                _attempt(session, user, "wrongpw", note="(typo)")
                time.sleep(random.uniform(0.5, 2.0))
            if _attempt(session, user, user["password"]):
                # Visit the page they would normally land on.
                home = "/teller" if user["role"] == "teller" else "/customer"
                session.get(f"{TARGET}{home}", headers={"X-Sim-IP": user["ip"]}, timeout=10)
            time.sleep(random.uniform(1.0, 4.0))
    print("Done. All of this should read as NORMAL to the detector.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Simulate normal login traffic (lab only).")
    ap.add_argument("--rounds", type=int, default=2, help="how many passes over the user list")
    run(ap.parse_args().rounds)
