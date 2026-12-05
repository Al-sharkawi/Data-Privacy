from bank import db
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import UserMixin
from bank import login
from bank.field_crypto import decrypt_ssn, encrypt_ssn, mask_ssn, ssn_index

@login.user_loader
def load_user(id):
    return db.session.query(Login).filter(Login.id==int(id)).first()

class Customer(db.Model):
    cust_id = db.Column(db.Integer, primary_key=True)
    cust_ssn = db.Column(db.Integer, index=True, unique=True)
    cust_ssn_enc = db.Column(db.String(80))
    cust_ssn_hash = db.Column(db.String(64), index=True, unique=True)
    cust_name = db.Column(db.String(20), index=False, unique=False)
    cust_age = db.Column(db.Integer, index=False, unique=False)
    cust_addr1 = db.Column(db.Text, index=False, unique=False)
    cust_addr2 = db.Column(db.Text, index=False, unique=False, nullable=True)
    cust_city = db.Column(db.String(20), index=False, unique=False)
    cust_state = db.Column(db.String(20), index=False, unique=False)
    cust_last_update = db.Column(db.Date, index=False, unique=False)
    cust_status = db.Column(db.String(20), index=False, unique=False)
    cust_message = db.Column(db.String(20), index=False, unique=False)
    account = db.relationship('Account', backref='customer')

    def set_ssn(self, ssn):
        self.cust_ssn_enc = encrypt_ssn(ssn)
        self.cust_ssn_hash = ssn_index(ssn)
        self.cust_ssn = None

    @property
    def ssn(self):
        return decrypt_ssn(self.cust_ssn_enc)

    @property
    def ssn_masked(self):
        return mask_ssn(self.ssn)

    @staticmethod
    def ssn_lookup(ssn):
        return Customer.cust_ssn_hash == ssn_index(ssn)


class Login(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    uname = db.Column(db.String(20), index=False, unique=True)
    password = db.Column(db.String(128), index=False, unique=False)
    role = db.Column(db.String(20), index=False, unique=False)
    last_login = db.Column(db.DateTime, index=False, unique=False)

    def set_password(self, password):
        self.password= generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password, password)


class Account(db.Model):
    acnt_id = db.Column(db.Integer, primary_key=True)
    cust_id = db.Column(db.Integer, db.ForeignKey('customer.cust_id'))
    acnt_type = db.Column(db.String(20), index=False, unique=False)
    acnt_balance = db.Column(db.Integer, index=False, unique=False)
    acnt_status = db.Column(db.String(20), index=False, unique=False)
    acnt_last_tr_date = db.Column(db.DateTime, index=False, unique=False)
    acnt_message = db.Column(db.String(20), index=False, unique=False)
    transaction = db.relationship('Transaction', backref='customer')


class Transaction(db.Model):
    tr_id = db.Column(db.Integer, primary_key=True)
    tr_amount = db.Column(db.Integer, index=False, unique=False)
    tr_type = db.Column(db.String(20), index=False, unique=False)
    tr_date = db.Column(db.DateTime, index=False, unique=False)
    tr_src= db.Column(db.Integer, db.ForeignKey('account.acnt_id'))
    tr_trgt= db.Column(db.Integer, index=False, unique=False)


# The alerts table. Column names are agreed with the team, do not rename.
# id = number, ts = time, rule = R1/R2/R3, severity = medium/high,
# ip = source, username = account, details = explanation
class Alert(db.Model):
    """One row per detection alert (Tibah). Created by bank/detector.py.

    Shared schema: alerts(id, ts, rule, severity, ip, username, details).
    Do not rename columns without telling the team.
    """
    __tablename__ = 'alerts'

    id = db.Column(db.Integer, primary_key=True)
    # Local time the alert was raised, same clock as login_events.ts
    ts = db.Column(db.DateTime, index=True, nullable=False, default=datetime.now)
    rule = db.Column(db.String(10), index=True, nullable=False)   # 'R1', 'R2' or 'R3'
    severity = db.Column(db.String(10), nullable=False)           # 'medium' or 'high'
    ip = db.Column(db.String(45), index=True, nullable=False)
    username = db.Column(db.String(64))                           # empty for R3 (many usernames)
    details = db.Column(db.String(255))


class LoginEvent(db.Model):
    """One row per login attempt, successful or not.

    Shared schema used by the detector, mitigation and restore code:
    login_events(id, ts, ip, username, role, success).
    Do not rename columns without telling the team.
    """
    __tablename__ = 'login_events'

    id = db.Column(db.Integer, primary_key=True)
    # Local time, same as last_login / tr_date in the rest of the app
    ts = db.Column(db.DateTime, index=True, nullable=False, default=datetime.now)
    # 45 chars is enough for an IPv6 address
    ip = db.Column(db.String(45), index=True, nullable=False)
    # What was typed in the form - may be a username that does not exist
    username = db.Column(db.String(64), index=True)
    role = db.Column(db.String(20))
    success = db.Column(db.Boolean, nullable=False, default=False)


class AccountLock(db.Model):
    __tablename__ = 'account_locks'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), index=True, nullable=False)
    locked_at = db.Column(db.DateTime, nullable=False, default=datetime.now)
    locked_until = db.Column(db.DateTime, index=True, nullable=False)
    reason = db.Column(db.String(200))


class BlockedIP(db.Model):
    __tablename__ = 'blocked_ips'

    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(45), index=True, nullable=False)
    blocked_at = db.Column(db.DateTime, nullable=False, default=datetime.now)
    blocked_until = db.Column(db.DateTime, index=True, nullable=False)
    reason = db.Column(db.String(200))


class MitigationAction(db.Model):
    __tablename__ = 'mitigation_actions'

    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.DateTime, index=True, nullable=False, default=datetime.now)
    rule = db.Column(db.String(10))
    ip = db.Column(db.String(45))
    username = db.Column(db.String(64))
    action = db.Column(db.String(200), nullable=False)
