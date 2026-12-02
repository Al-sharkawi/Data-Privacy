import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

TMP_DIR = tempfile.mkdtemp()
TMP_DB = os.path.join(TMP_DIR, "test.db")
shutil.copy(os.path.join(ROOT, "seed.db"), TMP_DB)
os.environ["DATABASE_URL"] = "sqlite:///" + TMP_DB
os.environ.setdefault("SECRET_KEY", "test")

from flask_migrate import upgrade

from bank import app, db
from bank.models import Account, Customer, Login

app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)

EXEC = ("test_exec", "ExecPass#1", "customer")
TELLER = ("test_teller", "TellerPass#1", "teller")


def make_users():
    with app.app_context():
        upgrade(directory=os.path.join(ROOT, "migrations"))
        for uname, pw, role in (EXEC, TELLER):
            if not db.session.query(Login).filter_by(uname=uname).first():
                u = Login(uname=uname, role=role)
                u.set_password(pw)
                db.session.add(u)
        db.session.commit()


def client_as(user):
    c = app.test_client()
    c.post("/login", data={"uname": user[0], "password": user[1], "role": user[2]})
    return c


def balance(acnt_id):
    with app.app_context():
        return db.session.get(Account, acnt_id).acnt_balance


def status(acnt_id):
    with app.app_context():
        return db.session.get(Account, acnt_id).acnt_status


def customer_count():
    with app.app_context():
        return db.session.query(Customer).count()


results = []


def check(name, passed):
    results.append(passed)
    print(f"[{'PASS' if passed else 'FAIL'}] {name}")


def main():
    make_users()
    ex = client_as(EXEC)
    te = client_as(TELLER)

    b1, b2 = balance(1), balance(2)
    ex.post("/teller/deposit", data={"acnt_id": "1", "tr_amount": "500"})
    check("Executive cannot deposit (POST)", balance(1) == b1)

    ex.post("/teller/withdraw", data={"acnt_id": "1", "tr_amount": "100"})
    check("Executive cannot withdraw (POST)", balance(1) == b1)

    ex.post("/teller/transfer", data={"cust_id": "100000002", "src_acnt": "1", "trgt_acnt": "2", "tr_amount": "100"})
    check("Executive cannot transfer (POST)", balance(1) == b1 and balance(2) == b2)

    s = status(3)
    te.post("/account/delete", data={"acnt_id": "3"})
    check("Teller cannot delete/reactivate an account (POST)", status(3) == s)

    n = customer_count()
    te.post("/customer/create", data={
        "cust_ssn": "555000111", "cust_name": "Hacker", "cust_age": "30",
        "cust_addr1": "x", "cust_addr2": "x", "cust_city": "x", "cust_state": "x"})
    check("Teller cannot create a customer (POST)", customer_count() == n)

    r = ex.get("/teller", follow_redirects=False)
    check("Executive is redirected away from teller pages (GET)", r.status_code == 302 and "error_403" in r.headers.get("Location", ""))

    te.post("/teller/deposit", data={"acnt_id": "1", "tr_amount": "50"})
    check("Teller CAN still deposit (normal use works)", balance(1) == b1 + 50)

    print(f"\n{sum(results)}/{len(results)} checks passed")
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
