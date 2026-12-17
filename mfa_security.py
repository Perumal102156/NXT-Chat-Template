import base64
import io
import os
import secrets
import time

import pyotp
import qrcode
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash, check_password_hash

RECOVERY_CODE_COUNT = 10
ISSUER_NAME = "LAN Chat"


def _fernet():
    key = os.environ.get("LANCHAT_MFA_ENCRYPTION_KEY", "").strip()
    if not key:
        raise RuntimeError("Set LANCHAT_MFA_ENCRYPTION_KEY before starting LAN Chat.")
    try:
        return Fernet(key.encode("ascii"))
    except Exception as exc:
        raise RuntimeError("LANCHAT_MFA_ENCRYPTION_KEY is invalid.") from exc


def generate_totp_secret():
    return pyotp.random_base32()


def encrypt_totp_secret(secret):
    return _fernet().encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_totp_secret(encrypted_secret):
    return _fernet().decrypt(encrypted_secret.encode("ascii")).decode("utf-8")


def build_provisioning_uri(secret, account_name):
    return pyotp.TOTP(secret).provisioning_uri(
        name=account_name, issuer_name=ISSUER_NAME
    )


def generate_qr_data_uri(provisioning_uri):
    image = qrcode.make(provisioning_uri)
    output = io.BytesIO()
    image.save(output, format="PNG")
    encoded = base64.b64encode(output.getvalue()).decode("ascii")
    return "data:image/png;base64," + encoded


def verify_totp(secret, code, last_verified_step=None, now=None):
    code = str(code or "").strip().replace(" ", "")
    if len(code) != 6 or not code.isdigit():
        return None
    timestamp = time.time() if now is None else float(now)
    totp = pyotp.TOTP(secret)
    current_step = int(timestamp // totp.interval)
    for step in (current_step - 1, current_step, current_step + 1):
        if step < 0:
            continue
        if last_verified_step is not None and step <= int(last_verified_step):
            continue
        if totp.verify(code, for_time=step * totp.interval, valid_window=0):
            return step
    return None


def generate_recovery_codes(count=RECOVERY_CODE_COUNT):
    plain_codes = []
    hashed_codes = []
    for _ in range(count):
        raw = secrets.token_hex(5).upper()
        code = raw[:5] + "-" + raw[5:]
        plain_codes.append(code)
        hashed_codes.append(generate_password_hash(code))
    return plain_codes, hashed_codes


def verify_recovery_code(code, stored_hash):
    normalized = str(code or "").strip().upper()
    return bool(normalized and check_password_hash(stored_hash, normalized))
