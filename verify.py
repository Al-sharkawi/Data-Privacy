import argparse
import json
import os
import sqlite3
import tempfile
from datetime import datetime

from backup import BACKUP_DIR, BASE_DIR, DB_PATH, table_fingerprints
from backup_crypto import decrypt_file, load_key

REPORT_PATH = os.path.join(BASE_DIR, "verify_report.txt")


def decrypt_to_temp(backup_name, key, tmpdir):
    out = os.path.join(tmpdir, backup_name.replace(".enc", ""))
    decrypt_file(os.path.join(BACKUP_DIR, backup_name), out, key)
    return out


def read_tables(db_path):
    conn = sqlite3.connect(db_path)
    tables = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    )]
    data = {}
    for t in tables:
        cols = [c[1] for c in conn.execute(f'PRAGMA table_info("{t}")')]
        rows = conn.execute(f'SELECT rowid, * FROM "{t}"').fetchall()
        data[t] = {"cols": cols, "rows": {r[0]: r[1:] for r in rows}}
    conn.close()
    return data


def diff_tables(a, b):
    changes = {}
    for t in sorted(set(a) | set(b)):
        ra = a.get(t, {"rows": {}})["rows"]
        rb = b.get(t, {"rows": {}})["rows"]
        cols = (a.get(t) or b.get(t))["cols"]
        deleted = [k for k in ra if k not in rb]
        added = [k for k in rb if k not in ra]
        modified = []
        for k in ra:
            if k in rb and ra[k] != rb[k]:
                fields = [
                    f"{cols[i]}: {ra[k][i]!r} -> {rb[k][i]!r}"
                    for i in range(len(cols)) if ra[k][i] != rb[k][i]
                ]
                modified.append((k, fields))
        changes[t] = {"deleted": deleted, "added": added, "modified": modified}
    return changes


def main():
    parser = argparse.ArgumentParser(description="Prove the restore brought the data back")
    parser.add_argument("--clean", help="clean backup .db.enc (default: last restore's source)")
    parser.add_argument("--damaged", help="damaged snapshot .db.enc (default: last restore's prerestore snapshot)")
    args = parser.parse_args()

    clean_name, damaged_name, entry = args.clean, args.damaged, None
    log_path = os.path.join(BACKUP_DIR, "restore_log.json")
    if (not clean_name or not damaged_name) and os.path.exists(log_path):
        with open(log_path) as fh:
            entry = json.load(fh)[-1]
        clean_name = clean_name or entry["restored_from"]
        damaged_name = damaged_name or entry["prerestore_snapshot"]

    if not clean_name or not damaged_name:
        print("[verify] no restore found - run restore.py first, or pass --clean and --damaged")
        return

    key = load_key()
    lines = []
    out = lines.append

    with tempfile.TemporaryDirectory() as tmp:
        clean_db = decrypt_to_temp(clean_name, key, tmp)
        damaged_db = decrypt_to_temp(damaged_name, key, tmp)

        clean, damaged, current = read_tables(clean_db), read_tables(damaged_db), read_tables(DB_PATH)
        same_as_clean = table_fingerprints(DB_PATH) == table_fingerprints(clean_db)

        out("RESTORE VERIFICATION REPORT")
        out(f"generated:       {datetime.now().isoformat(timespec='seconds')}")
        out(f"clean backup:    {clean_name}")
        out(f"damaged state:   {damaged_name}")
        if entry:
            out(f"restored at:     {entry['restored_at']}")
            out(f"RTO:             {entry['rto_seconds']} s")
            out(f"RPO:             {entry['rpo'] or 'n/a (no cutoff time given)'}")
        out("")
        out(f"{'table':<16}{'clean':>8}{'damaged':>10}{'restored':>10}   result")
        for t in sorted(clean):
            c = len(clean[t]["rows"])
            d = len(damaged.get(t, {"rows": {}})["rows"])
            r = len(current.get(t, {"rows": {}})["rows"])
            ok = current.get(t, {}).get("rows") == clean[t]["rows"]
            out(f"{t:<16}{c:>8}{d:>10}{r:>10}   {'OK' if ok else 'MISMATCH'}")
        out("")

        out("WHAT THE ATTACKER CHANGED (clean -> damaged)")
        attack = diff_tables(clean, damaged)
        any_change = False
        for t, ch in attack.items():
            if not (ch["deleted"] or ch["added"] or ch["modified"]):
                continue
            any_change = True
            out(f"  {t}:")
            if ch["deleted"]:
                out(f"    deleted rows: {len(ch['deleted'])}")
            if ch["added"]:
                out(f"    added rows:   {len(ch['added'])}")
            for rowid, fields in ch["modified"]:
                out(f"    row {rowid} modified: " + "; ".join(fields))
        if not any_change:
            out("  no differences found")
        out("")

        remaining = diff_tables(clean, current)
        leftover = sum(len(c["deleted"]) + len(c["added"]) + len(c["modified"]) for c in remaining.values())
        out("RESULT")
        out(f"  restored database identical to clean backup: {'YES' if same_as_clean else 'NO'}")
        out(f"  rows still different after restore: {leftover}")

    text = "\n".join(lines)
    print(text)
    with open(REPORT_PATH, "w") as fh:
        fh.write(text + "\n")
    print(f"\n[verify] report saved to {os.path.basename(REPORT_PATH)}")


if __name__ == "__main__":
    main()
