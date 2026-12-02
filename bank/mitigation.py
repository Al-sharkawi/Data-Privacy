from datetime import datetime, timedelta

from flask import current_app, render_template, request
from flask_login import current_user, logout_user

from bank import app
from bank.hardening import active_lock, lock_account
from bank.login_log import client_ip
from bank.models import BlockedIP, MitigationAction, db


def active_block(ip):
    return db.session.query(BlockedIP).filter(
        BlockedIP.ip == ip, BlockedIP.blocked_until > datetime.now()
    ).order_by(BlockedIP.blocked_until.desc()).first()


def block_ip(ip, minutes, reason):
    block = BlockedIP(
        ip=ip,
        blocked_at=datetime.now(),
        blocked_until=datetime.now() + timedelta(minutes=minutes),
        reason=reason[:200],
    )
    db.session.add(block)
    db.session.commit()
    return block


def _record(rule, ip, username, action):
    db.session.add(MitigationAction(ts=datetime.now(), rule=rule, ip=ip, username=username, action=action[:200]))
    db.session.commit()
    print(f"[mitigation] {rule} ip={ip} user={username}: {action}")
    return action


def _field(alert, name):
    if isinstance(alert, dict):
        return alert.get(name)
    return getattr(alert, name, None)


def respond(alert):
    rule = (_field(alert, "rule") or "").upper()
    ip = _field(alert, "ip")
    username = _field(alert, "username")
    cfg = current_app.config
    actions = []

    if rule == "R1" and ip:
        block_ip(ip, cfg["BLOCK_MINUTES_R1"], "R1: too many failed logins")
        actions.append(_record(rule, ip, username, f"blocked IP for {cfg['BLOCK_MINUTES_R1']} min"))

    elif rule == "R2":
        if ip:
            block_ip(ip, cfg["BLOCK_MINUTES_R2"], "R2: failures followed by a success (likely breach)")
            actions.append(_record(rule, ip, username, f"blocked IP for {cfg['BLOCK_MINUTES_R2']} min"))
        if username:
            lock_account(username, cfg["LOCK_MINUTES_R2"], "R2: likely compromised - reset password before unlocking")
            actions.append(_record(rule, ip, username,
                                   f"locked account for {cfg['LOCK_MINUTES_R2']} min and ended its sessions"))
        try:
            from backup import take_incident_snapshot
            m = take_incident_snapshot(f"R2: failures then success, ip={ip}, user={username}")
            actions.append(_record(rule, ip, username, f"incident snapshot saved: {m['backup']}"))
        except Exception as e:
            actions.append(_record(rule, ip, username, f"incident snapshot FAILED: {e}"))

    elif rule == "R3" and ip:
        block_ip(ip, cfg["BLOCK_MINUTES_R3"], "R3: credential stuffing")
        actions.append(_record(rule, ip, username, f"blocked IP for {cfg['BLOCK_MINUTES_R3']} min"))

    return actions


@app.before_request
def enforce_blocks():
    if request.endpoint == "static":
        return None
    if not current_app.config.get("HARDENING_ENABLED", True):
        return None
    block = active_block(client_ip())
    if block:
        return render_template("403.html", blocked=block), 403
    if current_user.is_authenticated and active_lock(current_user.uname):
        logout_user()
    return None
