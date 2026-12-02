import argparse
import json
import os
import sqlite3
import time
from datetime import datetime

from backup import BACKUP_DIR, DB_PATH, sha256_file, table_fingerprints, take_backup
from backup_crypto import decrypt_file, load_key

NEVER_RESTORE_LABELS = {"incident", "prerestore"}


def load_manifests():
    manifests = []
    if not os.path.isdir(BACKUP_DIR):
        return manifests
    for f in os.listdir(BACKUP_DIR):
        if f.startswith("app_") and f.endswith(".json"):
            with open(os.path.join(BACKUP_DIR, f)) as fh:
                m = json.load(fh)
            m["_created"] = datetime.fromisoformat(m["created_at"])
            manifests.append(m)
    return sorted(manifests, key=lambda m: m["_created"])


def first_alert_time():
    if not os.path.exists(DB_PATH):
        return None
    try:
        conn = sqlite3.connect(DB_PATH)
        row = conn.execute("SELECT MIN(ts) FROM alerts").fetchone()
        conn.close()
    except sqlite3.Error:
        return None
    if row and row[0]:
        return datetime.fromisoformat(str(row[0]))
    return None


def choose_backup(manifests, before):
    candidates = [m for m in manifests if m.get("label") not in NEVER_RESTORE_LABELS]
    if before:
        candidates = [m for m in candidates if m["_created"] < before]
    return candidates[-1] if candidates else None


def check_backup(manifest, key, tmp_path):
    enc_path = os.path.join(BACKUP_DIR, manifest["backup"])
    if not os.path.exists(enc_path):
        raise FileNotFoundError(f"{manifest['backup']} is missing")

    if sha256_file(enc_path) != manifest["encrypted_sha256"]:
        raise ValueError(f"{manifest['backup']}: encrypted file checksum mismatch - backup is corrupted")

    decrypt_file(enc_path, tmp_path, key)

    if sha256_file(tmp_path) != manifest["file_sha256"]:
        raise ValueError(f"{manifest['backup']}: decrypted file checksum mismatch")

    if table_fingerprints(tmp_path) != manifest["tables"]:
        raise ValueError(f"{manifest['backup']}: table contents do not match the manifest")

    conn = sqlite3.connect(tmp_path)
    ok = conn.execute("PRAGMA integrity_check").fetchone()[0]
    conn.close()
    if ok != "ok":
        raise ValueError(f"{manifest['backup']}: SQLite integrity check failed")


def main():
    parser = argparse.ArgumentParser(description="Restore app.db from the last clean backup")
    parser.add_argument("--list", action="store_true", help="list available backups")
    parser.add_argument("--before", help='restore last backup before this time, e.g. "2026-12-02 20:30:00"')
    parser.add_argument("--file", help="restore this exact backup (name of the .db.enc file)")
    args = parser.parse_args()

    manifests = load_manifests()

    if args.list:
        for m in manifests:
            print(f"{m['created_at']}  {m['label']:<11} {m['backup']}")
        return

    if args.file:
        chosen = next((m for m in manifests if m["backup"] == args.file), None)
        cutoff = None
    else:
        if args.before:
            cutoff = datetime.fromisoformat(args.before)
            reason = "given --before time"
        else:
            cutoff = first_alert_time()
            reason = "first alert in alerts table"
        if cutoff:
            print(f"[restore] cutoff = {cutoff} ({reason})")
        else:
            print("[restore] no cutoff given and no alerts found - using the newest backup")
        chosen = choose_backup(manifests, cutoff)

    if not chosen:
        print("[restore] no suitable backup found - nothing restored")
        return
    if chosen.get("label") in NEVER_RESTORE_LABELS:
        print(f"[restore] {chosen['backup']} is a {chosen['label']} snapshot (evidence) - refusing to restore it")
        return

    print(f"[restore] using {chosen['backup']} (taken {chosen['created_at']})")
    start = time.perf_counter()
    tmp_path = DB_PATH + ".restoring"

    try:
        check_backup(chosen, load_key(), tmp_path)
    except (ValueError, FileNotFoundError) as e:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        print(f"[restore] FAILED: {e}")
        print("[restore] app.db was NOT changed")
        return
    print("[restore] backup verified: checksums, table hashes and integrity check all OK")

    prerestore = None
    if os.path.exists(DB_PATH):
        try:
            prerestore = take_backup(label="prerestore")["backup"]
            print("[restore] current (damaged) database saved as a prerestore snapshot")
        except Exception as e:
            print(f"[restore] warning: could not snapshot current database ({e})")

    try:
        os.replace(tmp_path, DB_PATH)
    except PermissionError:
        os.remove(tmp_path)
        print("[restore] FAILED: app.db is in use - stop the Flask app (Ctrl+C) and run again")
        return

    rto = time.perf_counter() - start
    print(f"[restore] app.db restored from {chosen['backup']}")
    print(f"[restore] RTO (time to restore): {rto:.2f} s")
    rpo = None
    if cutoff:
        rpo = cutoff - chosen["_created"]
        print(f"[restore] RPO (data window lost before cutoff): {rpo}")

    log_path = os.path.join(BACKUP_DIR, "restore_log.json")
    log = []
    if os.path.exists(log_path):
        with open(log_path) as fh:
            log = json.load(fh)
    log.append({
        "restored_at": datetime.now().isoformat(timespec="seconds"),
        "restored_from": chosen["backup"],
        "prerestore_snapshot": prerestore,
        "cutoff": cutoff.isoformat() if cutoff else None,
        "rto_seconds": round(rto, 3),
        "rpo": str(rpo) if rpo is not None else None,
    })
    with open(log_path, "w") as fh:
        json.dump(log, fh, indent=2)


if __name__ == "__main__":
    main()
