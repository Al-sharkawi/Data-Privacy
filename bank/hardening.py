from datetime import datetime, timedelta

from flask import current_app
from sqlalchemy import func

from bank.models import AccountLock, LoginEvent, db


def _cfg(name):
    return current_app.config[name]


def too_many_requests(ip):
    since = datetime.now() - timedelta(minutes=1)
    recent = db.session.query(func.count(LoginEvent.id)).filter(
        LoginEvent.ip == ip, LoginEvent.ts >= since
    ).scalar()
    return recent >= _cfg('RATE_LIMIT_PER_MINUTE')


def active_lock(username):
    return db.session.query(AccountLock).filter(
        AccountLock.username == (username or ''),
        AccountLock.locked_until > datetime.now(),
    ).order_by(AccountLock.locked_until.desc()).first()


def lock_account(username, minutes, reason):
    lock = AccountLock(
        username=(username or '')[:64],
        locked_at=datetime.now(),
        locked_until=datetime.now() + timedelta(minutes=minutes),
        reason=reason[:200],
    )
    db.session.add(lock)
    db.session.commit()
    return lock


def recent_failures(username):
    now = datetime.now()
    since = now - timedelta(minutes=_cfg('LOCKOUT_WINDOW_MINUTES'))
    last_success = db.session.query(func.max(LoginEvent.ts)).filter(
        LoginEvent.username == username, LoginEvent.success.is_(True)
    ).scalar()
    last_lock = db.session.query(func.max(AccountLock.locked_at)).filter(
        AccountLock.username == username
    ).scalar()
    for t in (last_success, last_lock):
        if t and t > since:
            since = t
    return db.session.query(func.count(LoginEvent.id)).filter(
        LoginEvent.username == username,
        LoginEvent.success.is_(False),
        LoginEvent.ts > since,
    ).scalar()


def lock_if_needed(username):
    if not username or active_lock(username):
        return None
    if recent_failures(username) >= _cfg('LOCKOUT_THRESHOLD'):
        return lock_account(
            username,
            _cfg('LOCKOUT_MINUTES'),
            f"{_cfg('LOCKOUT_THRESHOLD')} failed logins within {_cfg('LOCKOUT_WINDOW_MINUTES')} min",
        )
    return None
