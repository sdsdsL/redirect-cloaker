import hashlib
import hmac
import json
import os
import secrets
import time
from base64 import urlsafe_b64encode, urlsafe_b64decode
from typing import Optional

SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_urlsafe(32)
SESSION_MAX_AGE = 86400 * 7          # 7 дней
PBKDF2_ITERATIONS = 200_000


def hash_password(password: str) -> str:
    """Хэш пароля в формате 'salt$digest' (hex)."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ITERATIONS
    ).hex()
    return f"{salt}${digest}"


def verify_password_hash(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
        expected = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ITERATIONS
        ).hex()
        return hmac.compare_digest(digest, expected)
    except Exception:
        return False


def create_session_token(user_id: int, role: str) -> str:
    payload = {"uid": user_id, "role": role, "exp": int(time.time()) + SESSION_MAX_AGE}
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

# -------- Anti-brute-force --------
import time
from collections import defaultdict

# ключ -> список временных меток неудачных попыток
_failed_attempts: dict[str, list[float]] = defaultdict(list)

MAX_ATTEMPTS = 5          # попыток
WINDOW_SECONDS = 300      # за 5 минут
LOCKOUT_SECONDS = 900     # блокировка на 15 минут


def _cleanup(key: str, now: float) -> None:
    """Убирает старые попытки за пределами окна."""
    cutoff = now - WINDOW_SECONDS
    _failed_attempts[key] = [t for t in _failed_attempts[key] if t > cutoff]


def is_login_blocked(ip: str, username: str) -> tuple[bool, int]:
    """Возвращает (заблокирован?, секунд до разблокировки)."""
    now = time.time()
    for key in (f"ip:{ip}", f"user:{username}"):
        _cleanup(key, now)
        if len(_failed_attempts[key]) >= MAX_ATTEMPTS:
            # блокировка действует LOCKOUT_SECONDS с момента последней попытки
            last = _failed_attempts[key][-1]
            remaining = int(LOCKOUT_SECONDS - (now - last))
            if remaining > 0:
                return True, remaining
    return False, 0


def record_failed_attempt(ip: str, username: str) -> None:
    """Фиксирует неудачную попытку входа."""
    now = time.time()
    _failed_attempts[f"ip:{ip}"].append(now)
    _failed_attempts[f"user:{username}"].append(now)


def clear_failed_attempts(ip: str, username: str) -> None:
    """Сбрасывает счётчики после успешного входа."""
    _failed_attempts.pop(f"ip:{ip}", None)
    _failed_attempts.pop(f"user:{username}", None)
