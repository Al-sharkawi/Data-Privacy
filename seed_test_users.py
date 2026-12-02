"""Create the simulated login accounts for the lab (Yousef).

Writes the users from sim_users.py straight into the app database using the
app\'s own password hashing, so the passwords are known to the scripts.
This bypasses the registration form on purpose: the victim account needs a
weak password that the form would reject.

Run once, with the virtualenv active, from the project folder:

    python seed_test_users.py

Safe to run again - existing accounts are skipped, not duplicated.
"""
from datetime import datetime

from bank import app, db
from bank.models import Login
from sim_users import ALL_USERS


def seed():
    created, skipped = [], []
    for u in ALL_USERS:
        existing = db.session.query(Login).filter(Login.uname == u["uname"]).first()
        if existing:
            skipped.append(u["uname"])
            continue
        user = Login(uname=u["uname"], role=u["role"], last_login=datetime.now())
        user.set_password(u["password"])
        db.session.add(user)
        created.append(u["uname"])
    db.session.commit()
    print(f"Created {len(created)}: {', '.join(created) if created else '(none)'}")
    print(f"Skipped {len(skipped)} already present: {', '.join(skipped) if skipped else '(none)'}")


if __name__ == "__main__":
    with app.app_context():
        seed()
