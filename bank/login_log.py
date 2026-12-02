"""Login attempt logging (Yousef).

Every POST to /login ends up as one row in login_events, whether it
succeeded or not. The detector, mitigation and restore code all read
that table.
"""
from datetime import datetime
from ipaddress import ip_address

from flask import request

from bank.models import LoginEvent, db

# Lab mode only: every request really comes from this machine, so the
# traffic scripts send a fake source address in this header to simulate
# different users and attackers.
SIM_IP_HEADER = 'X-Sim-IP'
LOOPBACK = ('127.0.0.1', '::1')


def client_ip():
    """Return the source IP to record for the current request.

    The X-Sim-IP header is only trusted when the real connection comes
    from this machine and the value is a valid IP address. Anything else
    falls back to the real address, so the header cannot be used to hide
    behind a fake IP from another computer.
    """
    real_ip = request.remote_addr or 'unknown'
    sim_ip = request.headers.get(SIM_IP_HEADER, '').strip()
    if sim_ip and real_ip in LOOPBACK:
        try:
            return str(ip_address(sim_ip))
        except ValueError:
            pass
    return real_ip


def log_login_attempt(username, role, success):
    """Save one login attempt and return the saved LoginEvent.

    username and role are stored exactly as typed in the form (cut to the
    column size), so attempts on usernames that do not exist are logged too.
    """
    event = LoginEvent(
        ts=datetime.now(),
        ip=client_ip(),
        username=(username or '')[:64],
        role=(role or '')[:20],
        success=bool(success),
    )
    db.session.add(event)
    db.session.commit()
    return event
