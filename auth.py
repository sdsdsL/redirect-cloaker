import hashlib
import hmac
import json
import os
import secrets
import time
from base64 import urlsafe_b64encode, urlsafe_b64decode
from typing import Optional

SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_urlsafe(32)
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")
SESSION_MAX_AGE = 86400 * 7  # 7 дней


def verify_password(password: str) -> bool:
    return secrets.compare_digest(password, ADMIN_PASSWORD)


def create_session_token() -> str:
    payload = {"exp": int(time.time()) + SESSION_MAX_AGE}
    data = urlsafe_b64encode(json.dumps(payload).encode()).decode()
    sig = hmac.new(SECRET_KEY.encode(), data.encode(), hashlib.sha256).hexdigest()
    return f"{data}.{sig}"


def verify_session_token(token: str) -> Optional[dict]:
    if not token or "." not in token:
        return None
    try:
        data, sig = token.rsplit(".", 1)
        expected = hmac.new(
            SECRET_KEY.encode(), data.encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(urlsafe_b64decode(data.encode()))
        if payload.get("exp", 0) < time.time():
            return None
        return payload
    except Exception:
        return None