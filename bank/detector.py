
import threading
from datetime import timedelta

from bank import app
from bank.models import Alert, LoginEvent, db

# ---------------------------------------------------------------------------
# Settings. Chosen from the normal-traffic data - see threshold_analysis.py.
# ---------------------------------------------------------------------------

# Size of the sliding window: "the last 60 seconds before this attempt".
# Time window: we always look at the last 60 seconds
WINDOW_SECONDS = 60

# R1: this many failed logins from one IP inside the window raises an alert.
# From the data: in 10 rounds of normal_traffic.py the busiest normal IP
# reached 5 failed logins in 60 s (users mistype, and log in more than once a
# minute), so 5 already gives a false alarm. 7 = highest normal value + 2.
# Why 7? The busiest normal user reached 5, plus a safety margin of 2.
# 5 gave a false alarm. 10 misses the fast attack.
FAIL_THRESHOLD = 7

# R3: this many DIFFERENT usernames failing from one IP inside the window.
# A normal user uses one username, so 3 different ones is suspicious
STUFFING_USERNAMES = 3

# After an alert, the attack from that IP counts as "still going on" for this
# long. During that time (1) we do not create the same alert again for that
# IP, and (2) a successful login from that IP raises R2.
# 300 seconds = 5 minutes. One alert per attack, not one per attempt
ATTACK_ACTIVE_SECONDS = 300

# R2 fires when a success follows one of these alerts from the same IP.
# R2 fires when a success comes after R1 or R3
R2_AFTER_RULES = ('R1', 'R3')

DETAILS_MAX = 255  # size of the alerts.details column

# Lock: two requests at the same moment must not create the same alert twice
_lock = threading.Lock()


# ---- Main function, called by login() ----
# Input:  one login attempt (event)
# Output: list of new alerts (usually empty)
def check_login_event(event):
    """Run the rules on one saved LoginEvent. Returns the new Alert rows.

    Never raises: if detection itself breaks (for example the alerts table
    has not been created yet) the error is logged and login carries on.
    """
    try:
        # One attempt at a time: two requests arriving at the same instant
        # must not both decide "no alert yet" and create the same alert twice.
        # Only one request is checked at a time
        with _lock:
            # Step 1: apply the rules
            alerts = _evaluate(event)
            if alerts:
                # Step 2: save the new alerts in the database
                db.session.add_all(alerts)
                db.session.commit()
        # Step 3: write each alert to the server log (seen in the terminal)
        # Step 4: return the alerts so mitigation can act on them
        for alert in alerts:
            app.logger.warning('ALERT %s (%s) ip=%s user=%r: %s', alert.rule,
                               alert.severity, alert.ip, alert.username, alert.details)
        return alerts

    except Exception:
        db.session.rollback()
        app.logger.exception('Detector failed - this login attempt was not checked')
        return []


# Success -> check R2.  Failure -> check R1 and R3.
def _evaluate(event):
    """Decide which alerts this attempt triggers (does not save them)."""
    if event.success:
        return _check_success(event)
    return _check_failure(event)


# Get the failed logins of this IP in the last 60 seconds
def _failed_logins(ip, now):
    """The failed logins from this IP inside the window that ends at `now`."""
    return db.session.query(LoginEvent).filter(
        LoginEvent.ip == ip,
        LoginEvent.success.is_(False),
        LoginEvent.ts > now - timedelta(seconds=WINDOW_SECONDS),
        LoginEvent.ts <= now,
    ).all()


# Different usernames only (a set removes repeats)
def _usernames(fails):
    return sorted({f.username or '' for f in fails})


# ---- The attempt FAILED ----
def _check_failure(event):
    """R1 and R3 look at the failed logins from this IP inside the window."""
    ip, now = event.ip, event.ts
    fails = _failed_logins(ip, now)
    usernames = _usernames(fails)
    alerts = []

    # R1: too many failed logins from one IP
    # R1: reached 7 failures AND no recent R1 for this IP
    if len(fails) >= FAIL_THRESHOLD and not _active_alert(('R1',), ip, now):
        alerts.append(_new_alert(
            event, 'R1', 'medium', event.username,
            f'{len(fails)} failed logins from this IP in the last {WINDOW_SECONDS} s '
            f'(threshold {FAIL_THRESHOLD}). Last username tried: {event.username!r}'))

    # R3: one IP failing on many different usernames (credential stuffing)
    # R3: 3 or more usernames AND no recent R3 for this IP.
    # The username is empty (None) because there are many.
    if len(usernames) >= STUFFING_USERNAMES and not _active_alert(('R3',), ip, now):
        alerts.append(_new_alert(
            event, 'R3', 'medium', None,
            f'{len(usernames)} different usernames failed from this IP in the last '
            f'{WINDOW_SECONDS} s (limit {STUFFING_USERNAMES}): '
            + ', '.join(repr(u) for u in usernames)))

    return alerts


# ---- The attempt SUCCEEDED ----
# Did it come from an attacking IP? If yes, this is R2.
def _check_success(event):
    """R2: a success from an IP that is in the middle of an attack."""
    ip, now = event.ip, event.ts
    # Was there an R1 or R3 for this IP in the last 5 minutes?
    earlier = _active_alert(R2_AFTER_RULES, ip, now)
    if earlier is not None:
        seconds = max(0, (now - earlier.ts).total_seconds())
        after = f'{seconds:.0f} s after {earlier.rule} alert #{earlier.id}'
    else:
        # No alert in the active period - but a burst that was not alerted
        # again (same attack, see ATTACK_ACTIVE_SECONDS) still counts if the
        # IP is over the R1 / R3 limit right now.
        fails = _failed_logins(ip, now)
        # No attack -> normal login, no alert
        if len(fails) < FAIL_THRESHOLD and len(_usernames(fails)) < STUFFING_USERNAMES:
            return []
        after = f'right after {len(fails)} failed logins in {WINDOW_SECONDS} s'
    # One R2 per compromised account: a second account broken into from the
    # same IP is a new alert, the same account again is a duplicate.
    # Only one R2 for each broken account
    if _active_alert(('R2',), ip, now, username=event.username):
        return []
    return [_new_alert(
        event, 'R2', 'high', event.username,
        f'Successful login as {event.username!r} ({event.role}) {after} '
        f'from the same IP - likely breach')]


# Look for a recent alert (last 5 minutes) to avoid duplicates
def _active_alert(rules, ip, now, username=None):
    """Newest alert of these rules for this IP that is still 'active', or None."""
    query = db.session.query(Alert).filter(
        Alert.rule.in_(rules),
        Alert.ip == ip,
        Alert.ts > now - timedelta(seconds=ATTACK_ACTIVE_SECONDS),
    )
    if username is not None:
        query = query.filter(Alert.username == username)
    return query.order_by(Alert.ts.desc(), Alert.id.desc()).first()


# Build one row using the team's shared alerts columns
def _new_alert(event, rule, severity, username, details):
    # The alert carries the time of the attempt that triggered it. Detection
    # runs inside the same request, so the real delay is a few milliseconds.
    return Alert(ts=event.ts, rule=rule, severity=severity, ip=event.ip,
                 username=username, details=details[:DETAILS_MAX])
