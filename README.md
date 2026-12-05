# Data Breach Detection & Recovery – Retail Bank

Data Privacy (26CSCN26H) course project, **Option 3: Data Breach Detection & Recovery Build**.

We took a small open-source Flask + SQLite banking app ([mochatek/Retail-Bank](https://github.com/mochatek/Retail-Bank)) and built a full breach lifecycle around it:

**normal traffic → brute-force attack → detection (R1/R2/R3) → automatic mitigation → data damage → verified restore from encrypted backups → hardened app stops the same attack.**

| Member | Part | Main files |
|---|---|---|
| Yousef | Login logging, traffic generators, attack + damage scripts, breach scenario | `bank/login_log.py`, `normal_traffic.py`, `bruteforce.py`, `attack_damage.py`, `docs/scenario.md` |
| Tibah | Threshold analysis, detection rules, alerts, detection results | `bank/detector.py`, `threshold_analysis.py`, `detection_results.py`, alerts page |
| Ziad | Mitigation + hardening, access-control fix, SSN encryption | `bank/mitigation.py`, `bank/hardening.py`, `bank/security.py`, `bank/field_crypto.py` |
| Osama | Encrypted backups, incident snapshot, verified restore, verification report | `backup.py`, `backup_crypto.py`, `restore.py`, `verify.py` |

---

## 1. Setup (Windows, Python 3.13)

```
git clone https://github.com/Al-sharkawi/Data-Privacy.git
cd Data-Privacy
py -3.13 -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Add this line to `.flaskenv` if it is not there: `SECRET_KEY=dev-change-me`

Create the database:

```
copy seed.db app.db
flask db upgrade
python encrypt_ssns.py
python seed_test_users.py
```

- `flask db upgrade` adds the project tables (`login_events`, `alerts`, `account_locks`, `blocked_ips`, `mitigation_actions`, encrypted SSN columns).
- `encrypt_ssns.py` encrypts the existing customer SSNs and creates `field.key`.
- `seed_test_users.py` creates the simulated users (`simuser01`–`simuser10`) and the attack victim (`simvictim`).

Run the app: `flask run` → http://127.0.0.1:5000

> If PowerShell says *running scripts is disabled*, run once:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

---

## 2. Full demo

Use two terminals, both with the venv active. **Terminal 1** runs the server, **Terminal 2** runs the scripts.

### Part A – Without protection ("before")

Terminal 1:
```
$env:HARDENING="off"; flask run
```
Terminal 2:
```
python backup.py --label manual
python normal_traffic.py --rounds 2
python bruteforce.py fast
```
The attack tries the word list and **gets in** on the 10th password. Detection still runs: log in as a teller and open `/teller/alerts` to see **R1** (too many failures) and **R2** (success right after an attack = likely breach).

The attacker now damages the data:
```
python attack_damage.py --commit
```

### Part B – Recovery

Stop the server (Ctrl+C in Terminal 1), then:
```
python restore.py
python verify.py
```
`restore.py` picks the last backup taken **before the first alert**, checks it (file checksum, AES-GCM tag, table hashes, SQLite integrity) and restores it. It saves the damaged database as a `prerestore` snapshot first.

`verify.py` prints what the attacker changed and proves the restored database is identical to the clean backup. It also prints RTO and RPO, and saves the result to `verify_report.txt`.

### Part C – With protection ("after")

Close Terminal 1 and open a new one (so `HARDENING` is back to on):
```
flask run
```
Terminal 2:
```
python bruteforce.py fast
python bruteforce.py stuffing
```
- `fast`: the account is **locked after 5 failed logins**, so the correct 10th password is refused. R1 fires at 7 failures and the attacker's IP is **blocked (403 on every page)**.
- `stuffing`: R3 fires after 3 different usernames and the IP is blocked.

Every automatic action is recorded in the `mitigation_actions` table.

To show the full **R2 response** (block IP + lock account + end sessions + encrypted incident snapshot) without waiting for an attack:
```
python simulate_alert.py R2 --ip 198.51.100.66 --user simvictim
```
With hardening on, a real R2 is normally prevented before it can happen, which is the point of the hardening.

### Backups during the demo
```
python backup.py --every 120
```
Takes an encrypted backup every 2 minutes and keeps the last 10.

---

## 3. Analysis scripts (Tibah)

Run with the server up (`HARDENING=off`, so the raw traffic is recorded):
```
python threshold_analysis.py
python detection_results.py
```
- `threshold_analysis.py`: failed logins per IP per 60 s in normal traffic, a chart and a threshold table. This is how R1 = 7 was chosen.
- `detection_results.py`: caught / missed / false alarms / time to detect for each attack scenario.

Results are written to the `results/` folder.

---

## 4. Tests

Each test runs on a temporary copy of `seed.db`, so `app.db` and the real backups are never touched. The server does not need to be running.
```
python tests\test_access_control.py
python tests\test_detector.py
python tests\test_lockout_ratelimit.py
python tests\test_mitigation.py
python tests\test_ssn_encryption.py
```

---

## 5. Settings

All limits are in `config.py` and can be overridden with environment variables:

| Setting | Default | Meaning |
|---|---|---|
| `HARDENING` | `on` | `off` disables lockout, rate limiting, IP blocking and automatic response (detection still runs) |
| `LOCKOUT_THRESHOLD` / `LOCKOUT_WINDOW_MINUTES` / `LOCKOUT_MINUTES` | 5 / 15 / 15 | Lock an account after 5 failures in 15 min, for 15 min |
| `RATE_LIMIT_PER_MINUTE` | 10 | Login attempts per IP per minute before HTTP 429 |
| `BLOCK_MINUTES_R1` / `_R2` / `_R3` | 15 / 60 / 60 | How long an IP is blocked after each alert |
| `LOCK_MINUTES_R2` | 60 | How long an account is locked after R2 |

Detection thresholds (`FAIL_THRESHOLD = 7`, `STUFFING_USERNAMES = 3`, 60 s window) are in `bank/detector.py`.

---

## 6. Keys and files that are never committed

| File | Purpose | If lost |
|---|---|---|
| `backup.key` | AES-256-GCM key for backups | Backups cannot be decrypted |
| `field.key` | AES-256-GCM + HMAC keys for customer SSNs | SSNs cannot be read (crypto-shredding) |
| `app.db` | Live database | Restore from `backups/` |
| `backups/` | Encrypted backups, manifests, restore log | Data since the last off-site copy is lost |

Keep an offline copy of both keys. All four are in `.gitignore`.

---

## 7. Lab-only notes

- All traffic comes from this machine, so the scripts send a fake source IP in the `X-Sim-IP` header. The app only trusts it from `127.0.0.1`. **Do not use this in production.**
- `bruteforce.py` and the other scripts refuse to run against anything except localhost.
