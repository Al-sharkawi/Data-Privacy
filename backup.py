import argparse
import hashlib
import json
import os
import sqlite3
import time
from datetime import datetime

from backup_crypto import encrypt_file, load_or_create_key

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("APP_DB_PATH", os.path.join(BASE_DIR, "app.db"))
BACKUP_DIR = os.environ.get("BACKUP_DIR", os.path.join(BASE_DIR, "backups"))
KEEP_LAST = 10


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def table_fingerprints(db_path):
    conn = sqlite3.connect(db_path)
    tables = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    )]
    result = {}
    for t in tables:
        rows = conn.execute(f'SELECT * FROM "{t}" ORDER BY rowid').fetchall()
        h = hashlib.sha256()
        for row in rows:
            h.update(repr(row).encode())
        result[t] = {"rows": len(rows), "sha256": h.hexdigest()}
    conn.close()
    return result


def take_backup(label="scheduled", note=None):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    name = f"app_{stamp}_{label}"
    db_copy = os.path.join(BACKUP_DIR, name + ".db")

    src = sqlite3.connect(DB_PATH)
    dst = sqlite3.connect(db_copy)
    src.backup(dst)
    dst.close()
    src.close()

    manifest = {
        "backup": name + ".db",
        "label": label,
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "size_bytes": os.path.getsize(db_copy),
        "file_sha256": sha256_file(db_copy),
        "tables": table_fingerprints(db_copy),
    }
    if note:
        manifest["note"] = note
    enc_path = db_copy + ".enc"
    encrypt_file(db_copy, enc_path, load_or_create_key())
    os.remove(db_copy)
    manifest["backup"] = name + ".db.enc"
    manifest["encryption"] = "AES-256-GCM"
    manifest["encrypted_sha256"] = sha256_file(enc_path)

    with open(os.path.join(BACKUP_DIR, name + ".json"), "w") as f:
        json.dump(manifest, f, indent=2)

    print(f"[backup] {name}.db.enc  ({manifest['size_bytes']} bytes, encrypted)")
    for t, info in manifest["tables"].items():
        print(f"         {t}: {info['rows']} rows")
    return manifest


def take_incident_snapshot(reason):
    print(f"[incident] snapshot requested: {reason}")
    return take_backup(label="incident", note=reason)


def cleanup(keep=KEEP_LAST):
    scheduled = sorted(
        f for f in os.listdir(BACKUP_DIR) if f.endswith("_scheduled.db.enc")
    )
    for old in scheduled[:-keep]:
        base = old[:-len(".db.enc")]
        for ext in (".db.enc", ".json"):
            p = os.path.join(BACKUP_DIR, base + ext)
            if os.path.exists(p):
                os.remove(p)
        print(f"[cleanup] removed {old}")


def main():
    parser = argparse.ArgumentParser(description="Back up app.db")
    parser.add_argument("--every", type=int, default=0,
                        help="repeat every N seconds (0 = run once)")
    parser.add_argument("--label", default="scheduled")
    args = parser.parse_args()

    if not os.path.exists(DB_PATH):
        print("app.db not found - run: copy seed.db app.db")
        return

    if args.every <= 0:
        take_backup(args.label)
        cleanup()
        return

    print(f"[backup] running every {args.every}s - Ctrl+C to stop")
    try:
        while True:
            take_backup(args.label)
            cleanup()
            time.sleep(args.every)
    except KeyboardInterrupt:
        print("\n[backup] stopped")


if __name__ == "__main__":
    main()
