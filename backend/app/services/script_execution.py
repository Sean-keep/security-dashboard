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

隔离降级风险确认（2027-01-01 晚评审 P1-4）：隔离不可用（降权失败/
网络防火墙未生效）时**默认拒绝执行**，不再因为存量 .env 没写
``SCRIPT_ISOLATION_STRICT`` 就以平台用户跑（可读 .env、uid 防火墙
不作用）。放行降级只有两条明示路径，任一即可：

- 页面风险确认开关（系统设置 → 安全设置，manage_system + 二次确认
  + 审计，落 ``script_isolation_degraded_risk_accepted``，即时生效
  不用重启）——存量脚本不打死：隔离修不好时管理员在页面确认风险
  即可恢复，修好后关掉开关即恢复默认拒绝；
- .env 显式 ``SCRIPT_ISOLATION_STRICT=false``（旧回退开关，部署
  脚本不覆盖）。

页面开关一旦拨过（键存在且可识别）以页面为准：页面关掉时即使
.env 是 false 也恢复拒绝，不留「页面关了、env 还在放行」的暗门。
部署脚本实测降权成功自动补 ``STRICT=true`` 的路径不变——隔离
真生效时根本不进降级判定。
"""
from typing import Optional

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.config import SystemConfig

SCRIPT_EXECUTION_CONFIG_KEY = "script_execution_enabled"
DEGRADED_RISK_CONFIG_KEY = "script_isolation_degraded_risk_accepted"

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


def degraded_risk_state(db: Optional[Session] = None) -> dict:
    """隔离降级是否已被明示确认。返回 {accepted, source}。

    source: "page"（页面风险确认开关，已拨过以页面为准，关掉即
    拒绝，哪怕 .env=false）/ "env"（页面没拨过且 .env 显式
    STRICT=false 旧回退）/ "none"（无人确认 → 默认拒绝）。

    db=None（无会话的调用方）读不到页面开关，只能认 .env 显式
    false，其余一律未确认 —— fail-closed，不猜页面状态。
    """
    if db is not None:
        row = (
            db.query(SystemConfig)
            .filter(SystemConfig.key == DEGRADED_RISK_CONFIG_KEY)
            .first()
        )
        parsed = _parse(row.value) if row else None
        if parsed is not None:
            return {"accepted": parsed, "source": "page"}
    if settings.SCRIPT_ISOLATION_STRICT is False:
        return {"accepted": True, "source": "env"}
    return {"accepted": False, "source": "none"}


def degraded_execution_allowed(db: Optional[Session] = None) -> bool:
    return degraded_risk_state(db)["accepted"]
