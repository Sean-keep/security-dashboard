"""脚本执行总开关：系统设置（数据库）优先，.env 为默认值。

语义（改完即时生效，不用重启后端/调度器）：

- SystemConfig 里有 ``script_execution_enabled`` 且值可识别
  （true/1/yes/on 或 false/0/no/off）→ 以页面设置为准，source="db"。
- 没有该键（从没在页面上动过开关），或值为空/无法识别 →
  回退环境变量 ``ENABLE_SCRIPT_EXECUTION``，source="env"。
  这样已在 .env 里开启的存量部署升级后不会被悄悄关掉；
  页面上第一次拨动开关才落库，之后页面设置说了算。

注意：不要在启动种子 / 配置补建里预置这个键（哪怕预置 false）——
一旦键存在，.env 的 true 就被盖掉，存量部署升级即被关停。
"""
from typing import Optional

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.config import SystemConfig

SCRIPT_EXECUTION_CONFIG_KEY = "script_execution_enabled"

_TRUE = ("true", "1", "yes", "on")
_FALSE = ("false", "0", "no", "off")


def _parse(raw) -> Optional[bool]:
    """可识别的布尔字符串 → bool；空/无法识别 → None（回退 .env）。"""
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    text = str(raw).strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    return None


def script_execution_state(db: Optional[Session] = None) -> dict:
    """当前开关状态：enabled / source（db=页面设置，env=.env 默认）/ env_enabled。"""
    env_enabled = bool(settings.ENABLE_SCRIPT_EXECUTION)
    if db is not None:
        row = (
            db.query(SystemConfig)
            .filter(SystemConfig.key == SCRIPT_EXECUTION_CONFIG_KEY)
            .first()
        )
        parsed = _parse(row.value) if row else None
        if parsed is not None:
            return {"enabled": parsed, "source": "db", "env_enabled": env_enabled}
    return {"enabled": env_enabled, "source": "env", "env_enabled": env_enabled}


def script_execution_enabled(db: Optional[Session] = None) -> bool:
    return script_execution_state(db)["enabled"]
