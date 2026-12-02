from bank import app, db
from bank.models import Customer


def main():
    with app.app_context():
        pending = db.session.query(Customer).filter(Customer.cust_ssn.isnot(None)).all()
        for c in pending:
            c.set_ssn(c.cust_ssn)
        db.session.commit()
        db.session.execute(db.text("VACUUM"))
        total = db.session.query(Customer).count()
        plain_left = db.session.query(Customer).filter(Customer.cust_ssn.isnot(None)).count()
        print(f"[encrypt_ssns] encrypted {len(pending)} SSN(s); {total} customers total; plaintext SSNs left: {plain_left}")


if __name__ == "__main__":
    main()
