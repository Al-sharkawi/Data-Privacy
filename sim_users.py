"""Shared list of simulated users for the breach-detection lab (Yousef).

Single source of truth so seed_test_users.py, normal_traffic.py and
bruteforce.py all agree on usernames, passwords, roles and the fake
source IPs each simulated user logs in from.

Lab only. These accounts exist so the traffic and attack scripts have
something to log in as; none of them are real.
"""

# ~10 ordinary staff/customer accounts with KNOWN passwords.
# Passwords are set directly in the DB (seed_test_users.py), bypassing the
# registration form, so they do not have to satisfy the strong-password rule.
NORMAL_USERS = [
    {"uname": "simuser01", "password": "SimPass#01", "role": "teller",   "ip": "203.0.113.11"},
    {"uname": "simuser02", "password": "SimPass#02", "role": "teller",   "ip": "203.0.113.12"},
    {"uname": "simuser03", "password": "SimPass#03", "role": "customer", "ip": "203.0.113.13"},
    {"uname": "simuser04", "password": "SimPass#04", "role": "customer", "ip": "203.0.113.14"},
    {"uname": "simuser05", "password": "SimPass#05", "role": "teller",   "ip": "203.0.113.15"},
    {"uname": "simuser06", "password": "SimPass#06", "role": "customer", "ip": "203.0.113.16"},
    {"uname": "simuser07", "password": "SimPass#07", "role": "teller",   "ip": "203.0.113.17"},
    {"uname": "simuser08", "password": "SimPass#08", "role": "customer", "ip": "203.0.113.18"},
    {"uname": "simuser09", "password": "SimPass#09", "role": "teller",   "ip": "203.0.113.19"},
    {"uname": "simuser10", "password": "SimPass#10", "role": "customer", "ip": "203.0.113.20"},
]

# The account the brute-force attack targets. Its password is deliberately
# weak AND present in bruteforce.py's wordlist, so the attack can succeed.
VICTIM = {"uname": "simvictim", "password": "password123", "role": "teller", "ip": "203.0.113.11"}

ALL_USERS = NORMAL_USERS + [VICTIM]
