# Attack scenario (Data Breach Detection & Recovery)

*Yousef — logging, traffic and attacker scenario. For the report.*

## The system

A retail-bank web app (Flask + SQLite). Staff sign in as **teller** or
**customer executive**; every sign-in now writes one row to the
`login_events(id, ts, ip, username, role, success)` table, whether it
succeeds or fails. All traffic in the lab comes from one machine, so each
simulated user and attacker sends a fake source address in the `X-Sim-IP`
header (trusted only when the real connection is from localhost).

## What normal activity looks like

About ten staff and customers sign in through the day, each from their own
IP, at irregular times (`normal_traffic.py`). People occasionally mistype a
password once or twice before getting in, so **a few failures from one IP is
normal**. In `login_events`, a normal IP shows mostly successes with the odd
isolated failure — never a burst. This baseline is what Tibah measures to
choose the detection threshold.

## What the attack looks like

The attacker runs `bruteforce.py` against one account from a single IP:

- **fast** — many passwords against `simvictim` in seconds, ending in a
  successful login. In the log this is a dense run of failures from one IP
  followed by one success from that same IP — the clearest breach signature.
- **stuffing** — one common password tried across many usernames from one IP
  (many different `username` values, one `ip`).
- **slow** — the same attack spaced out to stay under the threshold, showing
  the rule's blind spot.

The form is CSRF-protected, so the script must read a fresh token from the
login page before each attempt — a naive attacker would simply be rejected.

Once in, `attack_damage.py` represents the post-breach damage: balances are
tampered with, a customer and their accounts are deleted, and transactions
are wiped. This is the exact damage Osama's restore must reverse.

## Why this is a privacy problem

The `customer` table holds names, ages, full postal addresses and a 9-digit
**SSN** per customer, alongside account balances and transaction history. A
breached teller or executive account exposes all of it. The attack therefore
threatens:

- **Confidentiality** — SSNs, addresses and balances can be read and stolen
  (motivating Ziad's encryption of the SSN field).
- **Integrity** — balances and records can be altered or deleted
  (motivating Osama's backups and restore).

Detecting the login burst early is what limits how much of this data the
attacker can reach before the account is locked and the IP blocked.
