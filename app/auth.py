"""Authentification : hachage Argon2id, sessions signées, CSRF, anti-bruteforce."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

import crypto

SESSION_COOKIE = "g1v_session"
SESSION_MAX_AGE = 60 * 60 * 12  # 12 heures

_hasher = PasswordHasher()
_serializer = URLSafeTimedSerializer(
    crypto.derive_subkey(crypto.INFO_SESSION).hex(), salt="g1v-session"
)

# Anti-bruteforce en mémoire (suffisant : un seul processus uvicorn)
_attempts: dict[str, list[float]] = {}
MAX_ATTEMPTS = 5
WINDOW_SECONDS = 900.0


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored: str, password: str) -> bool:
    try:
        _hasher.verify(stored, password)
        return True
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def new_session(user_id: int, username: str, role: str) -> tuple[str, str]:
    """Retourne (cookie signé, jeton CSRF)."""
    csrf = secrets.token_urlsafe(24)
    token = _serializer.dumps({"uid": user_id, "u": username, "r": role, "csrf": csrf})
    return token, csrf


def read_session(token: str | None) -> dict | None:
    if not token:
        return None
    try:
        return _serializer.loads(token, max_age=SESSION_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None


def throttle_key(ip: str, username: str) -> str:
    return f"{ip}|{username.strip().lower()}"


def is_locked(key: str) -> bool:
    now = time.time()
    hits = [t for t in _attempts.get(key, []) if now - t < WINDOW_SECONDS]
    _attempts[key] = hits
    return len(hits) >= MAX_ATTEMPTS


def record_failure(key: str) -> None:
    _attempts.setdefault(key, []).append(time.time())


def clear_failures(key: str) -> None:
    _attempts.pop(key, None)


def generate_password(length: int = 20) -> str:
    return secrets.token_urlsafe(length)[:length]


# ── Jetons à usage unique (invitations, réinitialisation) ───────────────────
# Le jeton circule en clair dans le lien du courriel ; la base ne conserve que
# son SHA-256. Une fuite de la base ne permet donc pas de rejouer un lien.
def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def tokens_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)


# ── Validation d'adresse e-mail (volontairement simple et stricte) ──────────
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def valid_email(email: str) -> bool:
    email = (email or "").strip()
    return len(email) <= 254 and bool(EMAIL_RE.match(email))


# ── Limitation de débit générique sur les routes publiques ──────────────────
# En mémoire (un seul processus uvicorn), fenêtre glissante par (portée, IP).
# Distinct de l'anti-bruteforce par (IP, identifiant) ci-dessus.
_rate_hits: dict[str, list[float]] = {}
MAX_RATE_KEYS = 4096


def rate_limit(scope: str, ip: str, limit: int, window_seconds: float) -> bool:
    """Enregistre la requête ; retourne True si la limite est dépassée."""
    key = f"{scope}|{ip}"
    now = time.time()
    hits = [t for t in _rate_hits.get(key, []) if now - t < window_seconds]
    hits.append(now)
    if len(_rate_hits) >= MAX_RATE_KEYS and key not in _rate_hits:
        # Garde-fou mémoire : purge les portées dont la fenêtre est écoulée.
        for stale in [k for k, v in _rate_hits.items()
                      if not v or now - max(v) > window_seconds]:
            _rate_hits.pop(stale, None)
    _rate_hits[key] = hits
    return len(hits) > limit


def rate_limit_remaining(scope: str, ip: str, limit: int, window_seconds: float) -> int:
    """Nombre de requêtes encore autorisées dans la fenêtre (informatif)."""
    now = time.time()
    hits = [t for t in _rate_hits.get(f"{scope}|{ip}", []) if now - t < window_seconds]
    return max(0, limit - len(hits))


def clear_rate(scope: str, ip: str) -> None:
    _rate_hits.pop(f"{scope}|{ip}", None)

