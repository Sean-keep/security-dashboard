"""巡检报告定时执行。

复用手动报告同一生成函数与默认模板（report_template 配置：今日速览、
勾选脚本/接收接口、板块顺序），到点自动生成并存档；发送方式可选
Telegram / 邮箱 / 不发送（只存档），可多选。

- TG 走现有 notification_outbox（落库重试），发摘要文本（完整报告在平台
  报告列表下载，TG 单条 4096 上限装不下附件式全文）。
- 邮箱走 SMTP，附件为与手动导出同口径的 .doc（HTML）+ 正文摘要。
- 密钥（TG bot token、SMTP 密码）单独存 system_config，key 含
  token/password 经模型层 AES-GCM 加密，接口只回「已配置」标记。
- 失败不静默：执行结果写回配置 last_* 与报告行 delivery_*，日志报错，
  配了 TG 时再发一条失败提醒。
"""
import html
import json
import re
import smtplib
from datetime import datetime, time, timedelta
from email.message import EmailMessage

from app.core.logging import get_logger
from app.models.config import SystemConfig
from app.models.inspection_report import InspectionReport
from app.utils.timezone import local_now

logger = get_logger(__name__)

CONFIG_KEY = "scheduled_report_config"
TG_TOKEN_KEY = "scheduled_report_tg_bot_token"
SMTP_PASSWORD_KEY = "scheduled_report_smtp_password"

DEFAULTS = {
    "enabled": False,
    "frequency": "daily",          # daily | weekly
    "weekday": 1,                  # weekly 时生效：1=周一 … 7=周日
    "run_time": "09:00",           # 北京时间 HH:MM
    "range_days": 1,               # 报告覆盖天数（1=昨天，7=最近7天）
    "channels": [],                # 子集 ["telegram", "email"]，空=只存档
    "tg_chat_id": "",
    "email_recipients": [],
    "smtp_host": "",
    "smtp_port": 465,
    "smtp_user": "",
    "smtp_from": "",
    "smtp_use_ssl": True,
    "last_run_date": "",
    "last_run_at": "",
    "last_status": "",
    "last_error": "",
    "last_report_id": None,
}
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ScheduledReportError(ValueError):
    pass


def _cfg_row(db, key):
    return db.query(SystemConfig).filter(SystemConfig.key == key).first()


def _set_cfg(db, key, value, label):
    row = _cfg_row(db, key)
    if row is None:
        row = SystemConfig(key=key, label=label, group_name="report")
        db.add(row)
    row.value = value
    row.updated_at = local_now()


def get_config(db) -> dict:
    cfg = dict(DEFAULTS)
    row = _cfg_row(db, CONFIG_KEY)
    if row and row.value:
        try:
            stored = json.loads(row.value)
            if isinstance(stored, dict):
                cfg.update({k: v for k, v in stored.items() if k in DEFAULTS})
        except ValueError:
            logger.warning("scheduled_report_config 不是合法 JSON，按默认处理")
    return cfg


def config_state(db) -> dict:
    """给页面的配置：密钥只报是否已配置，永不回明文。"""
    cfg = get_config(db)
    tg = _cfg_row(db, TG_TOKEN_KEY)
    smtp_pw = _cfg_row(db, SMTP_PASSWORD_KEY)
    cfg["tg_bot_token_set"] = bool(tg and tg.stored_value.strip())
    cfg["smtp_password_set"] = bool(smtp_pw and smtp_pw.stored_value.strip())
    return cfg


def save_config(db, updates: dict) -> dict:
    cfg = get_config(db)
    updates = dict(updates or {})
    # 密钥单独存，留空=保持原值
    tg_token = str(updates.pop("tg_bot_token", "") or "").strip()
    smtp_password = str(updates.pop("smtp_password", "") or "").strip()
    for key, value in updates.items():
        if key in DEFAULTS and not key.startswith("last_"):
            cfg[key] = value
    _validate(cfg)
    _set_cfg(db, CONFIG_KEY, json.dumps(cfg, ensure_ascii=False), "巡检报告定时计划")
    if tg_token:
        _set_cfg(db, TG_TOKEN_KEY, tg_token, "定时报告 TG Bot Token")
    if smtp_password:
        _set_cfg(db, SMTP_PASSWORD_KEY, smtp_password, "定时报告 SMTP 密码")
    db.commit()
    return config_state(db)


def _validate(cfg):
    if cfg["frequency"] not in ("daily", "weekly"):
        raise ScheduledReportError("周期只能是每天或每周")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(cfg["run_time"] or "")):
        raise ScheduledReportError("执行时间格式应为 HH:MM")
    if int(cfg.get("weekday") or 0) not in range(1, 8):
        raise ScheduledReportError("每周执行日应为周一到周日")
    cfg["weekday"] = int(cfg["weekday"])
    cfg["range_days"] = max(1, min(int(cfg.get("range_days") or 1), 31))
    channels = [c for c in (cfg.get("channels") or []) if c in ("telegram", "email")]
    cfg["channels"] = channels
    recipients = [str(r).strip() for r in (cfg.get("email_recipients") or []) if str(r).strip()]
    bad = [r for r in recipients if not _EMAIL_RE.match(r)]
    if bad:
        raise ScheduledReportError(f"收件邮箱格式不对：{bad[0]}")
    cfg["email_recipients"] = recipients
    cfg["smtp_port"] = int(cfg.get("smtp_port") or 465)
    if cfg["enabled"] and "email" in channels:
        if not recipients:
            raise ScheduledReportError("邮箱发送需先配置：请填收件邮箱（SMTP 配置区可选展开）")
        if not str(cfg.get("smtp_host") or "").strip():
            raise ScheduledReportError("邮箱发送需先配置 SMTP 服务器、账号和授权码，未配置请取消勾选邮箱")
    if cfg["enabled"] and "telegram" in channels and not str(cfg.get("tg_chat_id") or "").strip():
        raise ScheduledReportError("选择 Telegram 发送时请填 Chat ID")


def is_due(cfg: dict, now: datetime) -> bool:
    if not cfg.get("enabled"):
        return False
    if cfg.get("last_run_date") == now.strftime("%Y-%m-%d"):
        return False
    if cfg["frequency"] == "weekly" and now.isoweekday() != int(cfg["weekday"]):
        return False
    hh, mm = (int(x) for x in cfg["run_time"].split(":"))
    return now.time() >= time(hh, mm)


def _template_options(db):
    """复用现有报告默认模板配置（勾选/顺序/速览）。"""
    from app.api.reports import DEFAULT_SUMMARY_TEMPLATE, _get_report_template_cfg
    tpl = _get_report_template_cfg(db)
    cfg = tpl.get("config") or {}
    return {
        "summary_text": tpl.get("summary_text") or DEFAULT_SUMMARY_TEMPLATE,
        "script_ids": cfg.get("script_ids") or [],
        "endpoint_ids": cfg.get("endpoint_ids") or [],
        "include_addresses": cfg.get("include_addresses", True),
        "include_monitoring": cfg.get("include_monitoring", True),
        "section_order": cfg.get("section_order") or [],
    }


def render_report_text(data: dict) -> str:
    """与前端导出 TXT 同口径的纯文本报告（附件/TG 摘要共用）。"""
    lines = [f"安全巡检报告 · {data.get('report_date', '')}",
             f"生成时间: {data.get('generated_at', '')}"]
    if data.get("summary_text"):
        lines += ["", "【今日速览】", str(data["summary_text"])]
    lines += ["", f"攻击地址: {data.get('address_count', 0)} ｜ "
                  f"监控服务器: {len(data.get('servers') or [])} ｜ "
                  f"脚本执行: {data.get('script_count', 0)}"]
    for a in data.get("addresses") or []:
        lines.append(f"- {a.get('ip_address')}（{a.get('country') or '-'}）"
                     f" 次数 {a.get('attack_count')} 域名 {a.get('domain') or '-'}"
                     f" 时间 {a.get('start_time')} ~ {a.get('end_time')}")
    for s in data.get("servers") or []:
        lines.append(f"服务器 {s.get('alias') or ''} {s.get('instance')}: "
                     f"CPU 均值 {(s.get('cpu') or {}).get('avg', '-')}%/"
                     f"峰值 {(s.get('cpu') or {}).get('peak', '-')}% 内存均值 "
                     f"{(s.get('memory') or {}).get('avg', '-')}%/"
                     f"峰值 {(s.get('memory') or {}).get('peak', '-')}%")
        for d in s.get("disks") or []:
            lines.append(f"  磁盘 {d.get('mountpoint')} 均值 {d.get('avg', '-')}%/"
                         f"峰值 {d.get('peak', '-')}%")
    for sc in data.get("scripts") or []:
        lines.append(f"脚本 {sc.get('name')} 退出码 {sc.get('exit_code')}")
        if sc.get("stdout"):
            lines.append(str(sc["stdout"]))
        if sc.get("stderr"):
            lines.append(f"错误: {sc['stderr']}")
    for it in data.get("ingested") or []:
        lines.append(f"接收 {it.get('endpoint_name')} {it.get('received_at')}")
        if it.get("payload"):
            lines.append(str(it["payload"]))
    return "\n".join(lines)


def render_report_html(data: dict) -> str:
    text = html.escape(render_report_text(data))
    return ('<html xmlns:o="urn:schemas-microsoft-com:office:office" '
            'xmlns:w="urn:schemas-microsoft-com:word"><head><meta charset="utf-8">'
            f"<title>巡检报告</title></head><body><pre>{text}</pre></body></html>")


def _send_email(db, cfg, data):
    password_row = _cfg_row(db, SMTP_PASSWORD_KEY)
    password = password_row.value if password_row else ""
    msg = EmailMessage()
    msg["Subject"] = f"安全巡检报告 · {data.get('report_date', '')}"
    msg["From"] = cfg.get("smtp_from") or cfg.get("smtp_user")
    msg["To"] = ", ".join(cfg["email_recipients"])
    msg.set_content(render_report_text(data))
    msg.add_attachment(render_report_html(data).encode("utf-8"),
                       maintype="application", subtype="msword",
                       filename=f"巡检报告_{data.get('report_date', '')}.doc")
    host, port = cfg["smtp_host"], int(cfg["smtp_port"])
    if cfg.get("smtp_use_ssl"):
        server = smtplib.SMTP_SSL(host, port, timeout=30)
    else:
        server = smtplib.SMTP(host, port, timeout=30)
        server.starttls()
    try:
        if cfg.get("smtp_user"):
            server.login(cfg["smtp_user"], password or "")
        server.send_message(msg)
    finally:
        server.quit()


def _send_telegram(db, cfg, text):
    from app.services.notification_outbox import enqueue_telegram
    token_row = _cfg_row(db, TG_TOKEN_KEY)
    token = token_row.value if token_row else ""
    if not token or not cfg.get("tg_chat_id"):
        raise ScheduledReportError("Telegram 未配置 Bot Token/Chat ID")
    row = enqueue_telegram(db, token, str(cfg["tg_chat_id"]), text[:4000])
    if getattr(row, "status", "") == "failed" and getattr(row, "id", None) is None:
        raise ScheduledReportError("Telegram 入队失败")
    return row


def _record_result(db, cfg, now, status, error="", report_id=None):
    cfg["last_run_date"] = now.strftime("%Y-%m-%d")
    cfg["last_run_at"] = now.strftime("%Y-%m-%d %H:%M:%S")
    cfg["last_status"] = status
    cfg["last_error"] = error[:500]
    cfg["last_report_id"] = report_id
    _set_cfg(db, CONFIG_KEY, json.dumps(cfg, ensure_ascii=False), "巡检报告定时计划")
    db.commit()


def run_scheduled_report(db, now=None, force=False) -> dict:
    """调度器每分钟调用；force=True 为页面「立即执行一次」。"""
    now = now or local_now()
    cfg = get_config(db)
    if not force and not is_due(cfg, now):
        return {"status": "skipped"}
    # 先占位防同一分钟重复触发（生成可能跑几分钟）
    _record_result(db, cfg, now, "running")
    try:
        from app.api.reports import generate_inspection_report
        from app.services.script_execution import script_execution_enabled
        opts = _template_options(db)
        if opts["script_ids"] and not script_execution_enabled(db):
            logger.warning("定时报告：脚本执行未开启，跳过模板勾选脚本")
            opts["script_ids"] = []
        report_day = now - timedelta(days=1)
        data = generate_inspection_report(
            db, created_by="scheduled", date=report_day.strftime("%Y-%m-%d"),
            range_days=int(cfg["range_days"]), **opts)
    except Exception as exc:
        logger.exception("定时巡检报告生成失败")
        _record_result(db, cfg, now, "failed", f"生成失败：{exc}")
        _notify_failure(db, cfg, f"定时巡检报告生成失败：{exc}")
        return {"status": "failed", "error": str(exc)}

    channels = cfg.get("channels") or []
    results, errors = [], []
    summary = render_report_text(data)
    if "telegram" in channels:
        try:
            _send_telegram(db, cfg, summary)
            results.append("telegram_queued")
        except Exception as exc:
            errors.append(f"Telegram 发送失败：{exc}")
    if "email" in channels:
        try:
            _send_email(db, cfg, data)
            results.append("email_sent")
        except Exception as exc:
            errors.append(f"邮箱发送失败：{exc}")
    if not channels:
        status, detail = "archived", "不发送，只存档"
    elif errors and results:
        status, detail = "partial", "；".join(results + errors)
    elif errors:
        status, detail = "failed", "；".join(errors)
    else:
        status, detail = "sent", "；".join(results)
    rec = db.query(InspectionReport).filter(InspectionReport.id == data["id"]).first()
    if rec:
        rec.source = "scheduled"
        rec.schedule_period = cfg["frequency"]
        rec.delivery_status = status
        rec.delivery_detail = detail[:500]
        db.commit()
    _record_result(db, cfg, now, status, "；".join(errors), data["id"])
    if errors:
        logger.error("定时巡检报告发送异常：%s", detail)
        _notify_failure(db, cfg, f"定时巡检报告已生成（{data['report_date']}）但发送异常：{detail}")
    return {"status": status, "report_id": data["id"], "detail": detail}


def _notify_failure(db, cfg, text):
    if "telegram" in (cfg.get("channels") or []):
        try:
            _send_telegram(db, cfg, text)
        except Exception:
            logger.exception("定时报告失败提醒发送失败")
