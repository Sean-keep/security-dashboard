"""
SystemConfig Model - Key-Value Configuration Storage

密钥分级落库（见 app/core/secrets.py）：

- key 含 password / api_key / apikey / secret / token 的值，写入时自动
  AES-GCM 加密（``enc:v1:`` 前缀），读取 ``row.value`` 时透明解密。
  旧明文存量可正常读出，下次保存（哪怕留空保持）时被加密。
- 例外 ``metrics_token`` 只需校验、不需还原，落库存 SHA-256 哈希
  （``sha256:`` 前缀）；``row.value`` 返回的即哈希，校验方用
  ``app.core.secrets.verify_token(provided, row.value)``，不要再做
  明文相等比较。
- 其余配置原样明文存储，DB 里可读可改。

透明化放在模型层而不是各调用点：读 SystemConfig 的地方遍布
api/services/main，逐个改必然漏，漏一处就是把密文当密码用。
"""
from datetime import datetime

from sqlalchemy import Column, Integer, String, Text, DateTime
from sqlalchemy.ext.hybrid import hybrid_property
from sqlalchemy.orm import validates

from app.core.secrets import (
    decrypt_secret,
    encrypt_secret,
    hash_token,
    is_encrypted,
    is_hashed_token,
)
from app.models.base import Base

_SECRET_KEY_MARKERS = ("password", "api_key", "apikey", "secret", "token", "service_account")
# 只校验不还原的 token：哈希存储。新增同类 key 时加到这里。
_HASHED_TOKEN_KEYS = frozenset({"metrics_token"})


def is_secret_config_key(key: str) -> bool:
    k = (key or "").lower()
    return any(m in k for m in _SECRET_KEY_MARKERS)


def encode_config_value(key: str, value):
    """按 key 类别把待落库值编码：加密 / 哈希 / 原样。幂等。"""
    if value is None or value == "":
        return value
    k = (key or "").strip().lower()
    if k in _HASHED_TOKEN_KEYS:
        return hash_token(str(value))
    if is_secret_config_key(k):
        return encrypt_secret(str(value))
    return value


def decode_config_value(key: str, stored):
    """落库值 → 调用方看到的值。哈希类原样返回哈希（不可还原）。"""
    if stored is None or stored == "":
        return stored
    k = (key or "").strip().lower()
    if k in _HASHED_TOKEN_KEYS:
        return stored
    if is_secret_config_key(k):
        return decrypt_secret(str(stored))
    return stored


class SystemConfig(Base):
    """System configuration KV model"""
    __tablename__ = "system_config"

    id = Column(Integer, primary_key=True, autoincrement=True)
    key = Column(String(128), unique=True, nullable=False, index=True)
    # DB 列名仍是 value；Python 侧经 hybrid_property 加解密。
    _value = Column("value", Text, default="")
    label = Column(String(128), default="")
    description = Column(String(256), default="")
    group_name = Column(String(64), default="general")
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    @hybrid_property
    def value(self):
        return decode_config_value(self.key, self._value)

    @value.setter
    def value(self, new_value):
        self._value = encode_config_value(self.key, new_value)

    @value.expression
    def value(cls):
        return cls._value

    @property
    def stored_value(self) -> str:
        """落库原样值（密文/哈希）。只判「是否已配置」时用它，避免解密。"""
        return self._value or ""

    @validates("key")
    def _recode_on_key_assignment(self, _attr, new_key):
        # 构造顺序 value 先于 key 时，value 写入时尚不知道 key 类别、
        # 以明文暂存；key 定下来后按新 key 重新编码。key 改名同理：
        # 先还原旧编码再按新 key 编码（哈希不可还原，原样保留）。
        raw = self.__dict__.get("_value")
        if raw:
            if is_encrypted(raw):
                plain = decrypt_secret(raw)
                self._value = encode_config_value(new_key, plain)
            elif not is_hashed_token(raw):
                self._value = encode_config_value(new_key, raw)
        return new_key

    def __repr__(self):
        # 绝不把 value 拼进 repr —— 密钥类解密后是明文，日志里见光死。
        return f"<SystemConfig(key='{self.key}')>"
