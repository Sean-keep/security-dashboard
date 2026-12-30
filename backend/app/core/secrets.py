"""
密钥分级存储工具（供全项目复用，含规则 actions 里的 telegram bot_token 等）。

两类密钥，两种存法：

1. **需要主动拿去调用外部服务的**（ES/Grafana 密码、API key、bot_token…）
   —— 必须能还原，所以用 AES-GCM 加密落库，密文带 ``enc:v1:`` 前缀::

       stored = encrypt_secret(plaintext)   # "enc:v1:<base64url(nonce||ct)>"
       plaintext = decrypt_secret(stored)   # 旧明文（无前缀）原样返回，兼容存量

   加密密钥来自环境变量 ``SECRET_ENCRYPTION_KEY``（任意字符串，内部做
   SHA-256 域分离派生出 32 字节 AES 密钥；推荐 ``openssl rand -hex 32``）。
   未设置时从 ``SECRET_KEY`` 派生并打警告 —— 这是兼容兜底，不是推荐姿势：
   ``SECRET_KEY`` 一轮换，存量密文就解不开了。生产应单独设置
   ``SECRET_ENCRYPTION_KEY`` 并纳入备份/轮换流程。

2. **只需校验来访者出示值的**（ingest / remote / metrics token）
   —— 服务端永远不需要明文，所以只存 SHA-256 哈希，带 ``sha256:`` 前缀::

       stored = hash_token(token)                  # "sha256:<64 hex>"
       ok = verify_token(provided, stored)         # 常量时间比较
       # verify_token 同时兼容旧明文存量（无前缀时与明文做 compare_digest），
       # 这样迁移前铸造的 token 不会因为升级当场失效；下次轮换/保存即变哈希。

约定：空串进、空串出（``encrypt_secret("") == ""``、``hash_token("") == ""``），
调用方不用为「未配置」特判。已带前缀的值重复调用是幂等的，不会二次加密/哈希。
解密失败（密钥不对/密文损坏）抛 ``ValueError``，绝不把密文当明文返回。
"""
from __future__ import annotations

import base64
import hashlib
import logging
import secrets as _secrets
from typing import Optional

logger = logging.getLogger(__name__)

ENC_PREFIX = "enc:v1:"
HASH_PREFIX = "sha256:"

_AAD = b"security-dashboard:enc:v1"
_KEY_DOMAIN = b"security-dashboard:secret-encryption:v1:"
_warned_fallback = False


def _key_material() -> str:
    """SECRET_ENCRYPTION_KEY 优先；缺失时回退 SECRET_KEY 并警告（只警告一次）。"""
    global _warned_fallback
    # 动态读 config 模块属性，测试 reload / monkeypatch 时能跟上。
    from app.core import config as config_module

    settings = config_module.settings
    dedicated = (getattr(settings, "SECRET_ENCRYPTION_KEY", "") or "").strip()
    if dedicated:
        return dedicated
    fallback = (getattr(settings, "SECRET_KEY", "") or "").strip()
    if not fallback:
        raise ValueError(
            "SECRET_ENCRYPTION_KEY 与 SECRET_KEY 均未设置，无法加密/解密密钥"
        )
    if not _warned_fallback:
        _warned_fallback = True
        logger.warning(
            "SECRET_ENCRYPTION_KEY 未设置，密钥加密临时从 SECRET_KEY 派生；"
            "轮换 SECRET_KEY 将使存量密文不可解，请尽快单独设置 SECRET_ENCRYPTION_KEY"
        )
    return fallback


def warn_if_encryption_key_fallback(settings=None) -> bool:
    """SECRET_ENCRYPTION_KEY 未单独配置时打启动告警。返回是否在用兜底派生。

    config 的校验器在启动时已喊一次；这里供其它入口（如部署自检）
    复用同一口径。不抛错、不阻断启动 —— 存量部署靠派生密钥继续
    解密，断启动只会把「待整改」变成「全站宕机」。
    """
    if settings is None:
        from app.core import config as config_module

        settings = config_module.settings
    dedicated = (getattr(settings, "SECRET_ENCRYPTION_KEY", "") or "").strip()
    if dedicated:
        return False
    if getattr(settings, "ALLOW_INSECURE_DEFAULTS", False):
        return True
    logger.warning(
        "SECRET_ENCRYPTION_KEY 未设置，密钥加密临时从 SECRET_KEY 派生；"
        "轮换 SECRET_KEY 将使存量密文不可解，请尽快单独设置 SECRET_ENCRYPTION_KEY"
    )
    return True


def _aes_key() -> bytes:
    return hashlib.sha256(_KEY_DOMAIN + _key_material().encode("utf-8")).digest()


def is_encrypted(value: Optional[str]) -> bool:
    return bool(value) and str(value).startswith(ENC_PREFIX)


def is_hashed_token(value: Optional[str]) -> bool:
    return bool(value) and str(value).startswith(HASH_PREFIX)


def encrypt_secret(plaintext: Optional[str]) -> str:
    """明文 → ``enc:v1:...``。空串与已加密值原样返回（幂等）。"""
    if plaintext is None or plaintext == "":
        return ""
    text = str(plaintext)
    if text.startswith(ENC_PREFIX):
        return text
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = _secrets.token_bytes(12)
    ciphertext = AESGCM(_aes_key()).encrypt(nonce, text.encode("utf-8"), _AAD)
    blob = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return ENC_PREFIX + blob


def decrypt_secret(value: Optional[str]) -> str:
    """``enc:v1:...`` → 明文。无前缀视为旧明文存量，原样返回。

    解密失败抛 ``ValueError`` —— 宁可让调用方明确报错，也不能把密文
    当密码发给外部服务（那只会变成一串看不懂的 401）。
    """
    if value is None or value == "":
        return ""
    text = str(value)
    if not text.startswith(ENC_PREFIX):
        return text
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        blob = base64.urlsafe_b64decode(text[len(ENC_PREFIX):].encode("ascii"))
        nonce, ciphertext = blob[:12], blob[12:]
        plaintext = AESGCM(_aes_key()).decrypt(nonce, ciphertext, _AAD)
    except (ValueError, InvalidTag) as exc:
        raise ValueError(
            "密钥解密失败：SECRET_ENCRYPTION_KEY 可能已变更或密文已损坏"
        ) from exc
    return plaintext.decode("utf-8")


def hash_token(token: Optional[str]) -> str:
    """明文 token → ``sha256:<hex>``。空串与已哈希值原样返回（幂等）。"""
    if token is None or token == "":
        return ""
    text = str(token)
    if text.startswith(HASH_PREFIX):
        return text
    return HASH_PREFIX + hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_token(provided: Optional[str], stored: Optional[str]) -> bool:
    """常量时间校验出示的 token against 落库值（哈希或旧明文存量）。

    任一为空即 False —— 「未配置 token」不等于「任何 token 都对」，
    是否允许无 token 访问由调用方的业务规则决定，不在这里放行。
    """
    if not provided or not stored:
        return False
    provided_text = str(provided)
    stored_text = str(stored)
    if stored_text.startswith(HASH_PREFIX):
        # 直接算哈希，不能走 hash_token 的幂等分支 —— 否则把落库哈希
        # 本身当 token 出示也会通过，哈希就成了凭证。
        digest = HASH_PREFIX + hashlib.sha256(provided_text.encode("utf-8")).hexdigest()
        return _secrets.compare_digest(digest, stored_text)
    # 旧明文存量：迁移/轮换前继续可用，但比较仍走常量时间。
    return _secrets.compare_digest(provided_text, stored_text)


__all__ = [
    "ENC_PREFIX",
    "HASH_PREFIX",
    "encrypt_secret",
    "decrypt_secret",
    "is_encrypted",
    "hash_token",
    "verify_token",
    "is_hashed_token",
    "warn_if_encryption_key_fallback",
]
