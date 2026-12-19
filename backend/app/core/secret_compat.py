"""Compatibility wrapper for at-rest secret encryption (``enc:v1:`` prefix).

The canonical implementation is :mod:`app.core.secrets` (AES-GCM). This
module only re-exports it under the names platform code already imports,
plus the telegram-action helpers. There is deliberately no second cipher
format: values encrypted anywhere in the app decrypt through one path.
Legacy plaintext passes through decrypt unchanged; already-encrypted
values are never double-encrypted.
"""
from __future__ import annotations

from app.core.secrets import decrypt_secret as _decrypt_secret
from app.core.secrets import encrypt_secret as _encrypt_secret
from app.core.secrets import is_encrypted

ENC_PREFIX = "enc:v1:"
# Mask shown in APIs instead of a stored secret; submitting it back means
# "unchanged" (same convention as an empty bot_token on rule update).
MASKED_SECRET = "********"

__all__ = [
    "ENC_PREFIX",
    "MASKED_SECRET",
    "is_encrypted",
    "encrypt_secret",
    "decrypt_secret",
    "encrypt_bot_token_in_actions",
    "decrypt_bot_token",
]


def encrypt_secret(plaintext: str) -> str:
    """Encrypt ``plaintext`` to ``enc:v1:...``. Empty/already-encrypted pass through."""
    if not plaintext or is_encrypted(plaintext):
        return plaintext or ""
    return _encrypt_secret(plaintext)


def decrypt_secret(value: str) -> str:
    """Decrypt an ``enc:v1:`` value; legacy plaintext passes through unchanged."""
    if not value or not is_encrypted(value):
        return value or ""
    return _decrypt_secret(value)


def encrypt_bot_token_in_actions(actions):
    """Return a copy of rule actions with telegram bot_token encrypted."""
    out = []
    for action in actions or []:
        action = dict(action)
        if action.get("type") == "telegram":
            token = (action.get("bot_token") or "").strip()
            action.pop("bot_token_set", None)
            if token and token != MASKED_SECRET:
                action["bot_token"] = encrypt_secret(token)
            elif token == MASKED_SECRET:
                action["bot_token"] = ""
        out.append(action)
    return out


def decrypt_bot_token(action) -> str:
    """Plaintext bot_token for sending; tolerates legacy plaintext storage."""
    return decrypt_secret((action or {}).get("bot_token") or "")
