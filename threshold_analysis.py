
import argparse
import os
import sqlite3
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # draw to a file, no window needed
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
import numpy as np
import pandas as pd

from bank.detector import FAIL_THRESHOLD, STUFFING_USERNAMES, WINDOW_SECONDS
from bruteforce import ATTACKER_IP  # Yousef: attack mode -> attacker IP
from sim_users import NORMAL_USERS  # Yousef: the simulated normal users

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "app.db")
DEFAULT_OUT = os.path.join(BASE_DIR, "results")

# Thresholds to compare (the detector's 7 is added automatically in main)
CANDIDATE_THRESHOLDS = [3, 5, 10, 20]
# How far above the highest normal value the suggested threshold sits.
# The normal-traffic sample is small and random, so the next run can go a
# little higher than the highest value seen so far; 2 leaves room for that.
# Safety margin above the busiest normal user.
# It is a judgment call because the sample is small and random.
MARGIN = 2

MODE_BY_ATTACKER_IP = {ip: mode for mode, ip in ATTACKER_IP.items()}
NORMAL_IPS = {u["ip"] for u in NORMAL_USERS}
ATTACK_MODES = list(ATTACKER_IP)  # fast, stuffing, slow

# Chart colours (colour-blind-safe pair) and neutral inks
COLOR_NORMAL = "#2a78d6"
COLOR_ATTACK = "#eb6834"
INK = "#0b0b0b"
INK_MUTED = "#52514e"
GRID = "#e1e0d9"
SURFACE = "#fcfcfb"


# Step 1: read the login attempts from app.db (read only)
def load_events(db_path):
    if not os.path.exists(db_path):
        sys.exit(f"{db_path} not found. Create it first: copy seed.db app.db, then flask db upgrade")
    con = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)  # read-only
    try:
        df = pd.read_sql_query(
            "SELECT id, ts, ip, username, role, success FROM login_events ORDER BY ts, id", con)
    except Exception as e:
        sys.exit(f"Could not read login_events from {db_path}: {e}")
    finally:
        con.close()
    df["ts"] = pd.to_datetime(df["ts"], format="ISO8601")
    df["success"] = df["success"].astype(bool)
    df["username"] = df["username"].fillna("")
    return df.reset_index(drop=True)


# Is this IP an attacker or a normal user?
def label_ip(ip):
    """'attack: fast' for the attacker IPs, 'normal' for the simulated users' IPs."""
    mode = MODE_BY_ATTACKER_IP.get(ip)
    return f"attack: {mode}" if mode else "normal"


# Step 2: for each failure, how many failures in the last 60 seconds?
# Example: failures at seconds 0, 10, 50, 65
# At second 65 we count only 10, 50, 65 = 3
def window_counts(df, window_seconds):
    """For every FAILED login: what the detector sees at that moment.

    fails_in_window      failed logins from the same IP in the last `window` s
                         (this one included)
    usernames_in_window  how many different usernames those failures tried
    """
    fails = df[~df["success"]].sort_values(["ip", "ts", "id"]).copy()
    fails["fails_in_window"] = 0
    fails["usernames_in_window"] = 0
    window = np.timedelta64(window_seconds, "s")
    for _, group in fails.groupby("ip"):
        times = group["ts"].to_numpy()
        names = group["username"].to_numpy()
        # index of the first failure that is still inside the window
        # first = position of the oldest failure still inside the window
        first = np.searchsorted(times, times - window, side="right")
        position = np.arange(len(times))
        fails.loc[group.index, "fails_in_window"] = position - first + 1
        fails.loc[group.index, "usernames_in_window"] = [
            len(set(names[a:b + 1])) for a, b in zip(first, position)]
    return fails


# Step 3: the highest value each IP reached
def per_ip_summary(df, fails):
    rows = []
    for ip, group in df.groupby("ip"):
        ip_fails = fails[fails["ip"] == ip]
        rows.append({
            "ip": ip,
            "label": label_ip(ip),
            "attempts": len(group),
            "failed": int((~group["success"]).sum()),
            "succeeded": int(group["success"].sum()),
            "max_fails_in_window": int(ip_fails["fails_in_window"].max()) if len(ip_fails) else 0,
            "max_usernames_in_window": int(ip_fails["usernames_in_window"].max()) if len(ip_fails) else 0,
        })
    summary = pd.DataFrame(rows)
    summary["is_attack"] = summary["label"] != "normal"
    return summary.sort_values(["is_attack", "ip"]).reset_index(drop=True)


# Step 4: for each threshold count
# false_alarms   = normal users it would accuse
# missed_attacks = attacks it would not catch
def threshold_table(summary, thresholds):
    """For each candidate threshold: who would R1 flag?"""
    normal = summary[~summary["is_attack"]]
    rows = []
    for t in thresholds:
        row = {"threshold": t,
               "false_alarms": int((normal["max_fails_in_window"] >= t).sum())}
        missed = 0
        for mode in ATTACK_MODES:
            attack = summary[summary["label"] == f"attack: {mode}"]
            if attack.empty:
                row[mode] = "no data"
            elif (attack["max_fails_in_window"] >= t).any():
                row[mode] = "caught"
            else:
                row[mode] = "MISSED"
                missed += 1
        has_attack_data = any(row[mode] != "no data" for mode in ATTACK_MODES)
        row["missed_attacks"] = missed if has_attack_data else "-"
        rows.append(row)
    return pd.DataFrame(rows)


# Step 5: the chart (blue = normal, orange = attacker)
def draw_chart(summary, window_seconds, thresholds, path):
    labels = [f"{r.ip}  ({r.label})" for r in summary.itertuples()]
    values = summary["max_fails_in_window"].to_numpy()
    colors = [COLOR_ATTACK if a else COLOR_NORMAL for a in summary["is_attack"]]
    y = np.arange(len(summary))[::-1]  # first row at the top

    fig, ax = plt.subplots(figsize=(8, 0.36 * len(summary) + 1.9), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)

    ax.barh(y, values, height=0.55, color=colors, zorder=3)
    for yi, value in zip(y, values):
        ax.text(value + 0.15, yi, str(value), va="center", ha="left", fontsize=9, color=INK)

    # Dashed lines = the thresholds being compared. The one detector.py uses
    # is drawn darker and labelled one row higher so the labels never overlap.
    top = len(summary) - 0.35
    for t in thresholds:
        chosen = t == FAIL_THRESHOLD
        ax.vlines(t, -0.6, top + (0.65 if chosen else -0.1), color=INK if chosen else "#898781",
                  linewidth=1.4 if chosen else 0.8, linestyle="--", zorder=2 if chosen else 1)
        ax.text(t, top + (0.75 if chosen else 0), f"detector threshold = {t}" if chosen else str(t),
                ha="center", va="bottom", fontsize=9, color=INK if chosen else INK_MUTED,
                fontweight="bold" if chosen else "normal")

    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=9, color=INK)
    ax.set_ylim(-0.6, len(summary) + 1.2)
    ax.set_xlim(0, max(max(thresholds), values.max() if len(values) else 0) + 1.5)
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_xlabel(f"Most failed logins from this IP in any {window_seconds} s window",
                  fontsize=9, color=INK_MUTED)
    ax.tick_params(axis="x", colors=INK_MUTED, labelsize=9, length=0)
    ax.tick_params(axis="y", length=0)
    ax.xaxis.grid(True, color=GRID, linewidth=0.8, zorder=0)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color("#c3c2b7")

    handles = [plt.Rectangle((0, 0), 1, 1, color=COLOR_NORMAL),
               plt.Rectangle((0, 0), 1, 1, color=COLOR_ATTACK)]
    ax.legend(handles, ["normal user", "attacker"], loc="lower right", frameon=False,
              fontsize=9, labelcolor=INK)
    fig.suptitle("Failed logins per IP: normal users vs attackers",
                 fontsize=11, color=INK, fontweight="bold", x=0.02, ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.97))
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)


# Turn a table into text you can paste in the report
def markdown_table(df):
    header = "| " + " | ".join(str(c) for c in df.columns) + " |"
    rule = "|" + "|".join(" --- " for _ in df.columns) + "|"
    body = ["| " + " | ".join(str(v) for v in row) + " |" for row in df.itertuples(index=False)]
    return "\n".join([header, rule] + body)


# Runs all the steps
def main():
    ap = argparse.ArgumentParser(description="Choose the failed-login threshold from login_events.")
    ap.add_argument("--db", default=DEFAULT_DB, help="SQLite file to read (default: app.db)")
    ap.add_argument("--out", default=DEFAULT_OUT, help="folder for the chart and tables (default: results)")
    ap.add_argument("--window", type=int, default=WINDOW_SECONDS, help="window size in seconds")
    ap.add_argument("--since", help='only use events from this time on, e.g. "2026-12-03 18:00"')
    args = ap.parse_args()

    df = load_events(args.db)
    if df.empty:
        sys.exit("login_events is empty. Start the app, then run normal_traffic.py "
                 "and bruteforce.py to create some traffic first.")

    # Only the simulated users and attackers have a known label. Anything else
    # (for example your own browser on 127.0.0.1) is left out, so trying wrong
    # passwords by hand does not count as "normal" and push the threshold up.
    # Use only simulated users and attackers (not our own browser tests)
    known = NORMAL_IPS | set(MODE_BY_ATTACKER_IP)
    other = sorted(set(df["ip"]) - known)
    if other:
        print(f"NOTE: ignoring logins from {', '.join(other)} (not a simulated user or attacker IP)\n")
        df = df[df["ip"].isin(known)].reset_index(drop=True)
        if df.empty:
            sys.exit("No logins from the simulated users or attackers yet. "
                     "Run normal_traffic.py and bruteforce.py first.")

    # Count over the whole log first, then cut: an attack that started just
    # before --since still has its earlier failures inside the window.
    fails = window_counts(df, args.window)
    if args.since:
        try:
            cutoff = pd.Timestamp(args.since)
        except ValueError:
            sys.exit(f'--since: could not understand {args.since!r}, use e.g. "2026-12-03 18:00"')
        df = df[df["ts"] >= cutoff]
        fails = fails[fails["ts"] >= cutoff]
        if df.empty:
            sys.exit(f"No login events since {cutoff}.")

    summary = per_ip_summary(df, fails)
    normal = summary[~summary["is_attack"]]
    attacks = summary[summary["is_attack"]]

    # Join the compared thresholds with the detector's 7, no repeats
    thresholds = sorted(set(CANDIDATE_THRESHOLDS) | {FAIL_THRESHOLD})
    table = threshold_table(summary, thresholds)

    # This is where 7 comes from:
    # busiest normal user = 5, then 5 + MARGIN = 7
    # The script only suggests. The real value is set in detector.py.
    normal_max = int(normal["max_fails_in_window"].max()) if len(normal) else 0
    normal_max_names = int(normal["max_usernames_in_window"].max()) if len(normal) else 0
    suggested = normal_max + MARGIN

    lines = []
    lines.append(f"Login events: {len(df)} ({int((~df['success']).sum())} failed) "
                 f"from {df['ts'].min():%Y-%m-%d %H:%M:%S} to {df['ts'].max():%H:%M:%S}")
    lines.append(f"IPs: {len(normal)} normal, {len(attacks)} attacker   |   window: {args.window} s")
    lines.append("")
    if len(normal) == 0:
        lines.append("NOTE: no normal traffic in the log yet - run normal_traffic.py first. "
                     "No threshold can be suggested without it.")
    else:
        lines.append(f"Highest number of failed logins a NORMAL IP reaches in {args.window} s: {normal_max}")
        lines.append(f"Suggested threshold (highest normal value + margin {MARGIN}): "
                     f">= {suggested} failed logins per IP per {args.window} s")
        if FAIL_THRESHOLD >= suggested:
            lines.append(f"detector.py uses FAIL_THRESHOLD = {FAIL_THRESHOLD}: OK, "
                         f"{FAIL_THRESHOLD - normal_max} above the highest normal value.")
        elif FAIL_THRESHOLD > normal_max:
            lines.append(f"detector.py uses FAIL_THRESHOLD = {FAIL_THRESHOLD}: no false alarms in this data, "
                         f"but only {FAIL_THRESHOLD - normal_max} above the highest normal value "
                         f"(wanted margin: {MARGIN}).")
        else:
            lines.append(f"WARNING: detector.py uses FAIL_THRESHOLD = {FAIL_THRESHOLD}, but normal traffic "
                         f"reaches {normal_max} -> false alarms. Consider raising it to {suggested}.")
        lines.append("")
        lines.append(f"Different usernames failing from one NORMAL IP in {args.window} s: at most "
                     f"{normal_max_names} (R3 fires at STUFFING_USERNAMES = {STUFFING_USERNAMES})")
    if len(attacks) == 0:
        lines.append("NOTE: no attack traffic in the log yet - run bruteforce.py fast / stuffing / slow "
                     "to fill the 'missed attacks' columns.")
    summary_text = "\n".join(lines)

    per_ip = summary.drop(columns="is_attack")
    print(summary_text)
    print("\nWorst window per IP")
    print(per_ip.to_string(index=False))
    print("\nThreshold comparison (rule R1)")
    print("  false_alarms   = normal IPs that would be flagged")
    print("  missed_attacks = attack modes that would NOT be flagged")
    print(table.to_string(index=False))

    # Step 6: save the chart and tables in results
    os.makedirs(args.out, exist_ok=True)
    chart_path = os.path.join(args.out, "threshold_chart.png")
    draw_chart(summary, args.window, thresholds, chart_path)
    table.to_csv(os.path.join(args.out, "threshold_table.csv"), index=False)
    per_ip.to_csv(os.path.join(args.out, "fails_per_ip.csv"), index=False)
    with open(os.path.join(args.out, "threshold_report.md"), "w", encoding="utf-8") as fh:
        fh.write("# Threshold analysis\n\n```\n" + summary_text + "\n```\n\n")
        fh.write("## Threshold comparison (rule R1)\n\n" + markdown_table(table) + "\n\n")
        fh.write("false_alarms = normal IPs that would be flagged; "
                 "missed_attacks = attack modes that would not be flagged.\n\n")
        fh.write("## Worst window per IP\n\n" + markdown_table(per_ip) + "\n\n")
        fh.write("![chart](threshold_chart.png)\n")

    print(f"\nSaved in {args.out}:")
    print("  threshold_chart.png, threshold_table.csv, fails_per_ip.csv, threshold_report.md")


if __name__ == "__main__":
    main()
