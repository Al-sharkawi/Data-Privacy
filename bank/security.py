from functools import wraps

from flask import redirect, url_for
from flask_login import current_user


def role_required(role):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated or current_user.role != role:
                return redirect(url_for('error_403'))
            return view(*args, **kwargs)
        return wrapped
    return decorator
