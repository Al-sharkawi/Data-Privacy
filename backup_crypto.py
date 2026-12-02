import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEY_PATH = os.environ.get("BACKUP_KEY_PATH", os.path.join(BASE_DIR, "backup.key"))
NONCE_SIZE = 12


def load_or_create_key():
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            key = f.read()
        if len(key) != 32:
            raise ValueError("backup.key is not a valid 256-bit key")
        return key
    key = AESGCM.generate_key(bit_length=256)
    with open(KEY_PATH, "wb") as f:
        f.write(key)
    print(f"[crypto] new key created at {KEY_PATH} - keep it safe, never commit it")
    return key


def load_key():
    if not os.path.exists(KEY_PATH):
        raise FileNotFoundError("backup.key not found - cannot decrypt backups without it")
    with open(KEY_PATH, "rb") as f:
        key = f.read()
    if len(key) != 32:
        raise ValueError("backup.key is not a valid 256-bit key")
    return key


def encrypt_file(plain_path, enc_path, key):
    with open(plain_path, "rb") as f:
        data = f.read()
    nonce = os.urandom(NONCE_SIZE)
    aad = os.path.basename(enc_path).encode()
    ciphertext = AESGCM(key).encrypt(nonce, data, aad)
    with open(enc_path, "wb") as f:
        f.write(nonce + ciphertext)


def decrypt_file(enc_path, out_path, key):
    with open(enc_path, "rb") as f:
        blob = f.read()
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    aad = os.path.basename(enc_path).encode()
    try:
        data = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        raise ValueError(
            f"{os.path.basename(enc_path)}: decryption failed - wrong key or the backup was tampered with/corrupted"
        )
    with open(out_path, "wb") as f:
        f.write(data)
