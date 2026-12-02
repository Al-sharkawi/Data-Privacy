"""Post-breach data damage (Yousef).

Represents what the attacker does AFTER getting in: tamper with balances,
delete a customer (and their accounts/transactions), and wipe some extra
transactions. Osama\'s restore has to undo exactly this.

Design note for the report: in this app a *teller* can move money but cannot
delete customers, and NO page deletes transactions. So once the attacker has
compromised an account we model the tampering as direct writes to app.db -
i.e. an attacker who has reached the database behind the web app. That is the
realistic worst case and gives Osama a clean, well-defined thing to restore.

    python attack_damage.py            # show what WOULD change, do nothing
    python attack_damage.py --commit   # actually do the damage

Operates only on the local app.db in this folder.
"""
import argparse
import sqlite3
from datetime import datetime

DB = "app.db"
VICTIM_CUSTOMER = 100000001  # the customer the attacker deletes


def snapshot(con):
    cust = con.execute("SELECT COUNT(*) FROM customer").fetchone()[0]
    acct = con.execute("SELECT COUNT(*) FROM account").fetchone()[0]
    txn = con.execute("SELECT COUNT(*) FROM \'transaction\'").fetchone()[0]
    bals = con.execute("SELECT acnt_id, acnt_balance FROM account ORDER BY acnt_id").fetchall()
    return cust, acct, txn, bals


def show(label, con):
    cust, acct, txn, bals = snapshot(con)
    print(f"{label}: customers={cust} accounts={acct} transactions={txn}")
    print("        balances " + ", ".join(f"#{a}={b}" for a, b in bals))


def main(commit):
    con = sqlite3.connect(DB)
    print(f"=== attack_damage.py ({'COMMIT' if commit else 'DRY RUN'}) ===")
    show("BEFORE", con)
    first_malicious = datetime.now()
    print(f"First malicious action at: {first_malicious.isoformat()}  "
          f"(Osama restores from the last backup BEFORE this)")

    acct_ids = [r[0] for r in con.execute(
        "SELECT acnt_id FROM account WHERE cust_id=?", (VICTIM_CUSTOMER,)).fetchall()]

    plan = [
        ("drain account #1 balance to 0", "UPDATE account SET acnt_balance=0 WHERE acnt_id=1"),
        ("inflate account #2 balance to 999999", "UPDATE account SET acnt_balance=999999 WHERE acnt_id=2"),
        (f"delete transactions of customer {VICTIM_CUSTOMER}'s accounts {acct_ids}",
         ("DELETE FROM \'transaction\' WHERE tr_src IN (%s)" %
          ",".join("?" * len(acct_ids)), acct_ids)),
        (f"delete accounts {acct_ids} of customer {VICTIM_CUSTOMER}",
         "DELETE FROM account WHERE cust_id=%d" % VICTIM_CUSTOMER),
        (f"delete customer {VICTIM_CUSTOMER}",
         "DELETE FROM customer WHERE cust_id=%d" % VICTIM_CUSTOMER),
        ("delete 2 more transactions (ids 1,2) to cause extra loss",
         "DELETE FROM \'transaction\' WHERE tr_id IN (1,2)"),
    ]

    for desc, sql in plan:
        print(f"  - {desc}")
        if commit:
            if isinstance(sql, tuple):
                con.execute(sql[0], sql[1])
            else:
                con.execute(sql)

    if commit:
        con.commit()
        print("Damage committed.")
    else:
        print("Dry run - nothing changed. Re-run with --commit to apply.")
    show("AFTER" if commit else "AFTER (unchanged)", con)
    con.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Simulate post-breach data damage (local app.db only).")
    ap.add_argument("--commit", action="store_true", help="actually apply the damage")
    main(ap.parse_args().commit)
