import base64
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY_PATH = os.environ.get("FIELD_KEY_PATH", os.path.join(BASE_DIR, "field.key"))
NONCE_SIZE = 12
SSN_AAD = b"customer.cust_ssn"

_keys = None


def _load_keys():
    global _keys
    if _keys is None:
        if not os.path.exists(KEY_PATH):
            with open(KEY_PATH, "wb") as f:
                f.write(os.urandom(64))
            print(f"[field-crypto] new key created at {KEY_PATH} - keep it safe, never commit it")
        with open(KEY_PATH, "rb") as f:
            raw = f.read()
        if len(raw) != 64:
            raise ValueError("field.key must be 64 bytes (32 for AES-GCM + 32 for HMAC)")
        _keys = (raw[:32], raw[32:])
    return _keys


def normalize_ssn(ssn):
    return str(ssn).strip()


def encrypt_ssn(ssn):
    enc_key, _ = _load_keys()
    nonce = os.urandom(NONCE_SIZE)
    ct = AESGCM(enc_key).encrypt(nonce, normalize_ssn(ssn).encode(), SSN_AAD)
    return base64.b64encode(nonce + ct).decode()


def decrypt_ssn(token):
    if not token:
        return None
    enc_key, _ = _load_keys()
    blob = base64.b64decode(token)
    try:
        return AESGCM(enc_key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], SSN_AAD).decode()
    except InvalidTag:
        raise ValueError("SSN could not be decrypted - wrong key or tampered value")


def ssn_index(ssn):
    _, mac_key = _load_keys()
    return hmac.new(mac_key, normalize_ssn(ssn).encode(), hashlib.sha256).hexdigest()


def mask_ssn(ssn):
    if not ssn:
        return ""
    return "*" * (len(ssn) - 4) + ssn[-4:]
