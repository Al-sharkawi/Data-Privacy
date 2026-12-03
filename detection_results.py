"""Measure the detector: caught / missed / false alarms / time to detect (Tibah).

Runs Yousef's traffic scripts one after the other against the LOCAL app and
then reads what the detector did from app.db:

    1. normal traffic      -> every alert here is a false alarm
    2. bruteforce fast     -> expect R1, then R2 when the password is found
    3. bruteforce stuffing -> expect R3 and R1, then R2 when one login works
    4. bruteforce slow     -> expect NO alert: it stays under the threshold.
                              This is the known limit of a threshold rule.

Start the app first (flask run) and seed the test users (seed_test_users.py):

    python detection_results.py              # everything, about 10 minutes
    python detection_results.py --rounds 2   # less normal traffic: quicker, weaker
    python detection_results.py --skip slow  # leave out the slow attack (3+ min)

If you change a setting in bank/detector.py, restart `flask run` before
measuring: a server that is already running keeps the old values.

Output: results/detection_results.csv and results/detection_results.md

Only ever talks to 127.0.0.1 (same check as bruteforce.py). Reads app.db,
never writes to it - the rows come from the app itself.
"""
import argparse
import csv
import os
import sqlite3
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

import requests

import bruteforce
import normal_traffic
from bank.detector import ATTACK_ACTIVE_SECONDS, FAIL_THRESHOLD, STUFFING_USERNAMES, WINDOW_SECONDS
from sim_users import NORMAL_USERS, VICTIM

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "app.db")
DEFAULT_OUT = os.path.join(BASE_DIR, "results")
TS_FORMAT = "%Y-%m-%d %H:%M:%S.%f"  # how the app stores DateTime columns in SQLite

SCENARIOS = ["normal", "fast", "stuffing", "slow"]
NORMAL_IPS = sorted({u["ip"] for u in NORMAL_USERS})


def query(db, sql, params=()):
    con = sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True)  # read-only
    try:
        return con.execute(sql, params).fetchall()
    finally:
        con.close()


def preflight(db):
    bruteforce._check_local(bruteforce.TARGET)
    normal_traffic._check_local(normal_traffic.TARGET)
    try:
        requests.get(f"{bruteforce.TARGET}/login", timeout=5).raise_for_status()
    except requests.RequestException as e:
        sys.exit(f"The app is not answering on {bruteforce.TARGET} ({e}).\n"
                 "Start it in another terminal first:  flask run")
    if not os.path.exists(db):
        sys.exit(f"{db} not found.")
    tables = {r[0] for r in query(db, "SELECT name FROM sqlite_master WHERE type='table'")}
    if "alerts" not in tables or "login_events" not in tables:
        sys.exit("The alerts / login_events tables are missing. Run:  flask db upgrade")
    if not query(db, "SELECT 1 FROM login WHERE uname = ?", (VICTIM["uname"],)):
        sys.exit("The test users are missing. Run:  python seed_test_users.py")


def wait_until_quiet(db, ips, label):
    """Wait until earlier runs can no longer influence this scenario.

    The detector does not repeat an alert for an IP while its attack is still
    'active', and failed logins from the last minute still count towards R1.
    Starting too soon after a previous run would make the numbers wrong.
    """
    marks = ",".join("?" for _ in ips)
    while True:
        now = datetime.now()
        last_alert = query(db, f"SELECT MAX(ts) FROM alerts WHERE ip IN ({marks})", ips)[0][0]
        last_fail = query(db, f"SELECT MAX(ts) FROM login_events WHERE success = 0 AND ip IN ({marks})", ips)[0][0]
        ready_at = now
        if last_alert:
            ready_at = max(ready_at, datetime.fromisoformat(last_alert) + timedelta(seconds=ATTACK_ACTIVE_SECONDS))
        if last_fail:
            ready_at = max(ready_at, datetime.fromisoformat(last_fail) + timedelta(seconds=WINDOW_SECONDS))
        wait = (ready_at - now).total_seconds()
        if wait <= 0:
            return
        print(f"[{label}] waiting {wait:.0f} s so an earlier run does not affect the result ...")
        time.sleep(min(wait + 1, 30))


def measure(db, name, ips, run):
    """Run one scenario and collect what was logged and which alerts it raised."""
    wait_until_quiet(db, ips, name)
    print(f"\n===== {name} =====")
    start = datetime.now()
    run()
    time.sleep(0.5)
    end = datetime.now()
    span = (start.strftime(TS_FORMAT), end.strftime(TS_FORMAT))

    marks = ",".join("?" for _ in ips)
    events = query(db, f"SELECT ts, success FROM login_events WHERE ts BETWEEN ? AND ? "
                       f"AND ip IN ({marks}) ORDER BY ts, id", span + tuple(ips))
    alerts = query(db, "SELECT ts, rule, ip FROM alerts WHERE ts BETWEEN ? AND ? ORDER BY ts, id", span)
    own = [a for a in alerts if a[2] in ips]
    other = [a for a in alerts if a[2] not in ips]
    fired = sorted({a[1] for a in own})

    row = {
        "scenario": name,
        "attempts": len(events),
        "failed": sum(1 for e in events if not e[1]),
        "attacker_got_in": "-",
        "R1": "yes" if "R1" in fired else "no",
        "R2": "yes" if "R2" in fired else "no",
        "R3": "yes" if "R3" in fired else "no",
        "result": "",
        "false_alarms": 0,
        "seconds_to_detect": "-",
        "attempts_to_detect": "-",
    }

    if not events:
        row["result"] = "NO DATA (no login attempts were logged - IP blocked, or the app uses another database?)"
        return row

    if name == "normal":
        # Nothing here is an attack, so every alert is a false alarm.
        row["false_alarms"] = len(alerts)
        row["result"] = "OK (no alerts)" if not alerts else "FALSE ALARM"
        return row

    got_in = any(e[1] for e in events)
    row["attacker_got_in"] = "yes" if got_in else "no"
    row["false_alarms"] = len(other)
    if own and events:
        first_attempt = datetime.fromisoformat(events[0][0])
        first_alert = datetime.fromisoformat(own[0][0])
        row["seconds_to_detect"] = round((first_alert - first_attempt).total_seconds(), 1)
        row["attempts_to_detect"] = sum(1 for e in events if datetime.fromisoformat(e[0]) <= first_alert)
        row["result"] = "CAUGHT"
        if got_in and "R2" not in fired:
            row["result"] = "CAUGHT (attack only, breach not flagged)"
    else:
        row["result"] = "MISSED"
    return row


def markdown_table(rows):
    cols = list(rows[0])
    lines = ["| " + " | ".join(cols) + " |", "|" + "|".join(" --- " for _ in cols) + "|"]
    lines += ["| " + " | ".join(str(r[c]) for c in cols) + " |" for r in rows]
    return "\n".join(lines)


def text_table(rows):
    cols = list(rows[0])
    width = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in cols}
    lines = ["  ".join(c.ljust(width[c]) for c in cols)]
    lines += ["  ".join(str(r[c]).ljust(width[c]) for c in cols) for r in rows]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Run normal traffic and every attack mode, then report detection results.")
    ap.add_argument("--db", default=DEFAULT_DB, help="SQLite file the running app uses (default: app.db)")
    ap.add_argument("--out", default=DEFAULT_OUT, help="folder for the result tables (default: results)")
    ap.add_argument("--rounds", type=int, default=10,
                    help="rounds of normal traffic (default 10, the amount the threshold was chosen from)")
    ap.add_argument("--slow-delay", type=float, default=20.0, help="seconds between slow attempts (default 20)")
    ap.add_argument("--skip", nargs="*", default=[], choices=SCENARIOS, help="scenarios to leave out")
    args = ap.parse_args()

    preflight(args.db)
    plan = {
        "normal": (NORMAL_IPS, lambda: normal_traffic.run(args.rounds)),
        "fast": ([bruteforce.ATTACKER_IP["fast"]], lambda: bruteforce.fast(0.3)),
        "stuffing": ([bruteforce.ATTACKER_IP["stuffing"]], lambda: bruteforce.stuffing(0.3)),
        "slow": ([bruteforce.ATTACKER_IP["slow"]], lambda: bruteforce.slow(args.slow_delay)),
    }
    rows = [measure(args.db, name, *plan[name]) for name in SCENARIOS if name not in args.skip]
    if not rows:
        sys.exit("Nothing to run.")

    settings = (f"Detector settings: FAIL_THRESHOLD = {FAIL_THRESHOLD} failed logins per IP per "
                f"{WINDOW_SECONDS} s, STUFFING_USERNAMES = {STUFFING_USERNAMES}, "
                f"attack stays active for {ATTACK_ACTIVE_SECONDS} s")
    notes = [
        "seconds_to_detect / attempts_to_detect: from the attacker's first login attempt to the first alert.",
        "false_alarms: alerts raised on IPs that were not attacking during that scenario.",
    ]
    by_name = {r["scenario"]: r for r in rows}
    if "normal" in by_name:
        notes.append(f"normal: false alarms counted over {args.rounds} round(s) of normal_traffic.py "
                     f"({by_name['normal']['attempts']} login attempts).")
    if "slow" in by_name:
        if by_name["slow"]["result"] == "MISSED":
            notes.append("A MISSED slow attack is expected: it stays under the per-minute threshold on purpose.")
        elif by_name["slow"]["result"].startswith("CAUGHT"):
            notes.append("The slow attack was not missed in this run (see --slow-delay and FAIL_THRESHOLD).")
    if args.skip:
        notes.append("Not run in this table: " + ", ".join(sorted(set(args.skip))) + ".")
    notes.append("These numbers describe the detector settings above as loaded by the running app "
                 "(restart flask run after changing bank/detector.py).")
    print("\n\n" + settings + "\n")
    print(text_table(rows))
    print()
    for n in notes:
        print("  " + n)

    os.makedirs(args.out, exist_ok=True)
    cols = list(rows[0])
    with open(os.path.join(args.out, "detection_results.csv"), "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)
    with open(os.path.join(args.out, "detection_results.md"), "w", encoding="utf-8") as fh:
        fh.write(f"# Detection results\n\nRun finished {datetime.now():%Y-%m-%d %H:%M:%S}. {settings}.\n\n")
        fh.write(markdown_table(rows) + "\n\n")
        fh.write("\n".join(f"- {n}" for n in notes) + "\n")
    print(f"\nSaved: {os.path.join(args.out, 'detection_results.csv')} and detection_results.md")


if __name__ == "__main__":
    main()
