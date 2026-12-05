import os
import shutil
import sqlite3
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

TMP_DIR = tempfile.mkdtemp()
TMP_DB = os.path.join(TMP_DIR, "test.db")
shutil.copy(os.path.join(ROOT, "seed.db"), TMP_DB)
os.environ["DATABASE_URL"] = "sqlite:///" + TMP_DB
os.environ["FIELD_KEY_PATH"] = os.path.join(TMP_DIR, "field.key")
os.environ.setdefault("SECRET_KEY", "test")

from flask_migrate import upgrade

from bank import app, db
from bank.field_crypto import decrypt_ssn, encrypt_ssn
from bank.models import Customer, Login

app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
EXEC = ("test_exec", "ExecPass#1", "customer")
NEW_SSN = "987650001"

results = []


def check(name, passed):
    results.append(passed)
    print(f"[{'PASS' if passed else 'FAIL'}] {name}")


def raw_rows():
    conn = sqlite3.connect(TMP_DB)
    rows = conn.execute("SELECT cust_id, cust_ssn, cust_ssn_enc, cust_ssn_hash FROM customer").fetchall()
    conn.close()
    return rows


def main():
    with app.app_context():
        upgrade(directory=os.path.join(ROOT, "migrations"))
        old_ssns = {c.cust_id: str(c.cust_ssn) for c in db.session.query(Customer).all()}
        u = Login(uname=EXEC[0], role=EXEC[2])
        u.set_password(EXEC[1])
        db.session.add(u)
        db.session.commit()

    import encrypt_ssns
    encrypt_ssns.main()

    rows = raw_rows()
    check("No plaintext SSN left in cust_ssn column", all(r[1] is None for r in rows))
    blob = open(TMP_DB, "rb").read()
    check("Old SSNs do not appear anywhere in the database file",
          not any(s.encode() in blob for s in old_ssns.values()))
    with app.app_context():
        check("Existing SSNs decrypt back to the original values",
              all(db.session.get(Customer, cid).ssn == s for cid, s in old_ssns.items()))

    c = app.test_client()
    c.post("/login", data={"uname": EXEC[0], "password": EXEC[1], "role": EXEC[2]})
    c.post("/customer/create", data={
        "cust_ssn": NEW_SSN, "cust_name": "Test", "cust_age": "30",
        "cust_addr1": "a", "cust_addr2": "b", "cust_city": "c", "cust_state": "d"})
    with app.app_context():
        new = db.session.query(Customer).filter(Customer.ssn_lookup(NEW_SSN)).first()
        check("New customer is created with an encrypted SSN", new is not None and new.cust_ssn is None and new.ssn == NEW_SSN)
        check("Two encryptions of the same SSN look different (random nonce)",
              new is not None and new.cust_ssn_enc != encrypt_ssn(NEW_SSN))
        before = db.session.query(Customer).count()

    c.post("/customer/create", data={
        "cust_ssn": NEW_SSN, "cust_name": "Dup", "cust_age": "31",
        "cust_addr1": "a", "cust_addr2": "b", "cust_city": "c", "cust_state": "d"})
    with app.app_context():
        check("Duplicate SSN is rejected", db.session.query(Customer).count() == before)

    r = c.get(f"/customer/update?cust_id=&cust_ssn={NEW_SSN}")
    page = r.get_data(as_text=True)
    check("Search by SSN still finds the customer", "Customer Found" in page)
    check("Page shows only the masked SSN", NEW_SSN not in page and "*****0001" in page)

    with app.app_context():
        enc = db.session.query(Customer).filter(Customer.ssn_lookup(NEW_SSN)).first().cust_ssn_enc
    tampered = enc[:-4] + ("AAAA" if enc[-4:] != "AAAA" else "BBBB")
    try:
        decrypt_ssn(tampered)
        check("Tampered ciphertext is rejected", False)
    except ValueError:
        check("Tampered ciphertext is rejected", True)

    print(f"\n{sum(results)}/{len(results)} checks passed")
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
