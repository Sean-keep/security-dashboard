"""巡检报告定时执行。

复用手动报告同一生成函数与默认模板（report_template 配置：今日速览、
勾选脚本/接收接口、板块顺序），到点自动生成并存档；发送方式可选
Telegram / 邮箱 / 不发送（只存档），可多选。

- TG 走 notification_outbox（落库重试）发 Word 文档附件
  （Bot API sendDocument + 简短 caption）：长报告塞不进 TG 消息
  正文（4096 上限），不再发全文文本。
- 邮箱走 SMTP，附件为真 .docx + 简短正文说明。
- .docx 用标准库 zipfile 写最小 OOXML，不引 python-docx 依赖
  （离线部署不用多装包；排版为标题/段落，够巡检报告用）。
- 密钥（TG bot token、SMTP 密码）单独存 system_config，key 含
  token/password 经模型层 AES-GCM 加密，接口只回「已配置」标记。
- 失败不静默：执行结果写回配置 last_* 与报告行 delivery_*，日志报错，
  配了 TG 时再发一条失败提醒。
"""
import io
import json
import re
import smtplib
import ssl
import threading
import uuid
import zipfile
from contextlib import contextmanager
from datetime import datetime, time, timedelta
from email.message import EmailMessage
from xml.sax.saxutils import escape as _xml_escape

from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.core.logging import get_logger
from app.models.config import SystemConfig
from app.models.inspection_report import InspectionReport
from app.models.scheduled_report_run import ScheduledReportRun
from app.models.script import Script
from app.utils.timezone import local_now

logger = get_logger(__name__)

CONFIG_KEY = "scheduled_report_config"
TG_TOKEN_KEY = "scheduled_report_tg_bot_token"
SMTP_PASSWORD_KEY = "scheduled_report_smtp_password"

# 当前只有一个定时计划；plan_key 进占位键，将来多计划不用改表结构。
PLAN_KEY = "default"
# 执行心跳：claim 后后台线程每 HEARTBEAT_INTERVAL_SECONDS 刷新
# heartbeat_at；回收判定只看心跳新鲜度，不看 started_at —— 旧口径
# 「running 超 2 小时回收」会把还活着的长任务（大报告+脚本+发送）
# 误杀并与原执行并发重跑。心跳失效超过 HEARTBEAT_STALE_SECONDS
# （10 个心跳周期，容忍 DB 短暂抖动）视为进程死在半路，可回收。
HEARTBEAT_INTERVAL_SECONDS = 30
HEARTBEAT_STALE_SECONDS = 300
# 最大运行时间（硬上限）：心跳线程还活着但主执行挂死时心跳会一直
# 新鲜，超过上限仍回收，避免占位永久卡死当天定时。正常报告远
# 低于此值；心跳新鲜且未超上限的执行绝不回收。
MAX_RUNNING_SECONDS = 6 * 3600
# 兼容旧名：语义已改为「心跳失效阈值」，不再是 started_at 年龄。
RUNNING_STALE_SECONDS = HEARTBEAT_STALE_SECONDS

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


def _is_due_time(cfg: dict, now: datetime) -> bool:
    """只看到点没有（启用/周期/时刻），不看 last_run_date。

    「今天跑没跑」以执行记录表 claim_key 唯一占位为准 ——
    last_run_date 是读-改-写，并发下挡不住重复执行，手动 run-now
    以前还会把它写成今天顶掉当天定时。
    """
    if not cfg.get("enabled"):
        return False
    if cfg["frequency"] == "weekly" and now.isoweekday() != int(cfg["weekday"]):
        return False
    hh, mm = (int(x) for x in cfg["run_time"].split(":"))
    return now.time() >= time(hh, mm)


def is_due(cfg: dict, now: datetime) -> bool:
    if cfg.get("last_run_date") == now.strftime("%Y-%m-%d"):
        return False
    return _is_due_time(cfg, now)


def authorized_script_ids(db, script_ids):
    """执行时复核模板已授权脚本清单：只保留存在且 is_active 的。

    模板保存时已校验过权限与存在性（见 api/reports.py），但保存后
    脚本可能被停用/删除 —— 执行时再核一遍，停用/删除的跳过并记
    日志，绝不因为模板里勾过就照跑。
    """
    ids = []
    for raw in script_ids or []:
        try:
            ids.append(int(raw))
        except (TypeError, ValueError):
            continue
    if not ids:
        return []
    rows = {s.id: s for s in db.query(Script).filter(Script.id.in_(ids)).all()}
    kept = []
    for sid in ids:
        script = rows.get(sid)
        if script is None:
            logger.warning("定时报告：模板脚本 id=%s 已删除，跳过执行", sid)
        elif not script.is_active:
            logger.warning("定时报告：模板脚本 id=%s「%s」已停用，跳过执行",
                           sid, script.name)
        else:
            kept.append(sid)
    return kept


def _template_options(db):
    """复用现有报告默认模板配置（勾选/顺序/速览）。"""
    # 默认速览只走 effective_summary_text：未配置/旧虚构默认
    # 都是明确占位，不把虚构服务器/余额当当日结论发出（P1-15）
    from app.api.reports import _get_report_template_cfg, effective_summary_text
    tpl = _get_report_template_cfg(db)
    cfg = tpl.get("config") or {}
    return {
        "summary_text": effective_summary_text(tpl),
        "script_ids": authorized_script_ids(db, cfg.get("script_ids") or []),
        "endpoint_ids": cfg.get("endpoint_ids") or [],
        "include_addresses": cfg.get("include_addresses", True),
        "include_monitoring": cfg.get("include_monitoring", True),
        # 旧模板没有该键：自动补为包含，与页面默认勾选一致
        "include_blocklist": cfg.get("include_blocklist", True),
        "section_order": cfg.get("section_order") or [],
    }


_CHANNEL_LABELS = {"cloudflare": "Cloudflare", "gcp": "GCP",
                   "script": "脚本"}
_CHANNEL_ORDER = ["cloudflare", "gcp", "script"]


def merge_blocklist_rows(blocklist):
    """封堵清单展示合并：同攻击地址+攻击域名+攻击时间只出一行。

    同一 IP 常同时走 Cloudflare/GCP/脚本多渠道封堵，台账逐渠道
    一条，报告里逐条平铺就是同 IP 同域名重复多行。合并只发生在
    展示层：渠道合并显示（Cloudflare、GCP），封堵时间取最早；
    不同域名仍逐行（CF 逐域名封堵，域名不能并掉）。原始清单与
    汇总 total（台账条数）不变。
    """
    rows = {}
    order = []
    for b in blocklist or []:
        key = (b.get("ip_address") or "", b.get("domain") or "",
               b.get("attack_time") or "")
        row = rows.get(key)
        if row is None:
            row = {"ip_address": key[0], "domain": key[1],
                   "attack_time": key[2],
                   "blocked_at": b.get("blocked_at") or "",
                   "_channels": []}
            rows[key] = row
            order.append(row)
        blocked_at = b.get("blocked_at") or ""
        if blocked_at and (not row["blocked_at"]
                           or blocked_at < row["blocked_at"]):
            row["blocked_at"] = blocked_at
        channel = (b.get("channel") or "").strip()
        if channel and channel not in row["_channels"]:
            row["_channels"].append(channel)
    for row in order:
        channels = sorted(
            row.pop("_channels"),
            key=lambda c: (_CHANNEL_ORDER.index(c)
                           if c in _CHANNEL_ORDER else len(_CHANNEL_ORDER)))
        row["channel"] = "、".join(
            _CHANNEL_LABELS.get(c, c) for c in channels)
    return order


_BLOCKLIST_COLUMNS = ["攻击地址", "攻击域名", "攻击时间", "封堵时间", "渠道"]


def _blocklist_table_lines(blocklist):
    """合并后的清单表格行（表头+数据，纯文本版用 | 分列）。"""
    if not blocklist:
        return []
    lines = [" | ".join(_BLOCKLIST_COLUMNS)]
    for r in merge_blocklist_rows(blocklist):
        lines.append(" | ".join([
            r["ip_address"] or "-", r["domain"] or "-",
            r["attack_time"] or "-", r["blocked_at"] or "-",
            r["channel"] or "-"]))
    return lines


def render_report_text(data: dict) -> str:
    """纯文本报告（.docx 段落来源；手动/定时共用同一口径）。"""
    lines = [f"安全巡检报告 · {data.get('report_date', '')}",
             f"生成时间: {data.get('generated_at', '')}"]
    if data.get("summary_text"):
        lines += ["", "【今日速览】", str(data["summary_text"])]
    for a in data.get("addresses") or []:
        lines.append(f"- {a.get('ip_address')}（{a.get('country') or '-'}）"
                     f" 次数 {a.get('attack_count')} 域名 {a.get('domain') or '-'}"
                     f" 时间 {a.get('start_time')} ~ {a.get('end_time')}")
    blocklist = data.get("blocklist")
    # None=未勾选该板块，不展示；[] = 已勾选但窗口内无记录，
    # 仍展示板块+时间范围+汇总（共 0 条），不让空清单像没生成。
    if isinstance(blocklist, list):
        summary = data.get("blocklist_summary") or {}
        lines += ["", "【封堵IP清单】"]
        if summary.get("window_start") and summary.get("window_end"):
            lines.append(
                f"时间范围: {summary['window_start']} ~ "
                f"{summary['window_end']}（生成报告前24小时）")
        merged_rows = merge_blocklist_rows(blocklist)
        lines += [f"汇总: 共 {summary.get('total', len(blocklist))} 条，"
                  f"独立IP {summary.get('distinct_ips', '-')} 个，"
                  f"攻击域名 {summary.get('distinct_domains', '-')} 个，"
                  f"生效中 {summary.get('active', 0)}，"
                  f"待确认 {summary.get('pending', 0)}，"
                  f"失败 {summary.get('failed', 0)}，"
                  f"已到期 {summary.get('expired', 0)}，"
                  f"已解封 {summary.get('removed', 0)}"
                  + (f"（同IP同域名多渠道合并显示，共 {len(merged_rows)} 行）"
                     if len(merged_rows) < len(blocklist) else "")]
        if summary.get("truncated"):
            lines.append(
                f"清单已截断：共 {summary.get('total', len(blocklist))} 条，"
                f"仅显示前 {summary.get('shown', len(blocklist))} 条"
                "（按封堵时间升序），汇总为全量口径")
        if summary.get("evidence_truncated"):
            lines.append(
                "证据查询已截断：清单内攻击域名补全/攻击时间"
                "可能不完整（汇总计数仍为全量口径）")
        lines += _blocklist_table_lines(blocklist)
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


DOCX_MIME = ("application/vnd.openxmlformats-officedocument"
             ".wordprocessingml.document")


def report_filename(data: dict) -> str:
    return f"巡检报告_{data.get('report_date', '')}.docx"


def report_caption(data: dict) -> str:
    """TG caption / 邮箱正文的简短说明（全文在 Word 附件里）。"""
    return (f"安全巡检报告 · {data.get('report_date', '')}\n"
            f"生成时间: {data.get('generated_at', '')}\n"
            f"完整报告见附件 Word 文档。")


def _docx_paragraph(text: str, *, bold=False, size_half_points=None) -> str:
    props = ""
    if bold or size_half_points:
        inner = ""
        if bold:
            inner += "<w:b/>"
        if size_half_points:
            inner += f'<w:sz w:val="{size_half_points}"/>'
            inner += f'<w:szCs w:val="{size_half_points}"/>'
        props = f"<w:rPr>{inner}</w:rPr>"
    runs = []
    for i, part in enumerate(str(text).split("\n")):
        if i:
            runs.append("<w:r><w:br/></w:r>")
        runs.append(
            f'<w:r>{props}<w:t xml:space="preserve">'
            f"{_xml_escape(part)}</w:t></w:r>")
    return f"<w:p>{''.join(runs)}</w:p>"


def _docx_table(rows):
    """封堵清单真表格：表头加粗底纹+跨页重复，细边框，列宽按内容。

    rows 首行是表头。列宽（twips）合计不超 A4 版心（9026）。
    """
    widths = [1700, 2200, 1800, 1800, 1300]
    borders = "".join(
        f'<w:{edge} w:val="single" w:sz="4" w:space="0" '
        f'w:color="B0B0B0"/>'
        for edge in ("top", "left", "bottom", "right",
                     "insideH", "insideV"))
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    trs = []
    for ri, cells in enumerate(rows):
        tcs = []
        for ci, text in enumerate(cells):
            shade = ('<w:shd w:val="clear" w:fill="D9E2F3"/>'
                     if ri == 0 else "")
            tcs.append(
                f'<w:tc><w:tcPr><w:tcW w:w="{widths[ci]}" '
                f'w:type="dxa"/>{shade}</w:tcPr>'
                + _docx_paragraph(text, bold=(ri == 0),
                                  size_half_points=18)
                + "</w:tc>")
        header = "<w:tblHeader/>" if ri == 0 else ""
        trs.append(f"<w:tr><w:trPr>{header}</w:trPr>{''.join(tcs)}</w:tr>")
    return ('<w:tbl><w:tblPr><w:tblW w:w="0" w:type="auto"/>'
            f"<w:tblBorders>{borders}</w:tblBorders></w:tblPr>"
            f"<w:tblGrid>{grid}</w:tblGrid>{''.join(trs)}</w:tbl>")


def render_report_docx(data: dict) -> bytes:
    """真 .docx（OOXML zip），标准库生成，不引 python-docx。

    取舍：python-docx 排版更丰富，但要多一个依赖、离线部署多一次
    pip 安装失败面；巡检报告是标题+段落+脚本输出，最小 OOXML
    （document.xml + 段落直接格式）Word/WPS 均可打开，够用。
    """
    # 封堵清单在 Word 里出真表格：文本版的表头+数据行整段替换为
    # w:tbl（按整段精确匹配，不误伤脚本输出里的 | 行）。
    table_lines = _blocklist_table_lines(data.get("blocklist") or [])
    lines = render_report_text(data).split("\n")
    paragraphs = []
    i = 0
    while i < len(lines):
        if table_lines and lines[i:i + len(table_lines)] == table_lines:
            paragraphs.append(_docx_table(
                [line.split(" | ") for line in table_lines]))
            i += len(table_lines)
            continue
        line = lines[i]
        if i == 0:
            paragraphs.append(_docx_paragraph(line, bold=True, size_half_points=32))
        elif line.startswith("【") and line.endswith("】"):
            paragraphs.append(_docx_paragraph(line, bold=True, size_half_points=28))
        else:
            paragraphs.append(_docx_paragraph(line))
        i += 1
    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/'
        'wordprocessingml/2006/main"><w:body>'
        + "".join(paragraphs)
        + '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
          '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" '
          'w:left="1440"/></w:sectPr></w:body></w:document>')
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/'
        'content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxml'
        'formats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application'
        '/vnd.openxmlformats-officedocument.wordprocessingml.document'
        '.main+xml"/></Types>')
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package'
        '/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org'
        '/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/></Relationships>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", document)
    return buf.getvalue()


def _send_email(db, cfg, data):
    password_row = _cfg_row(db, SMTP_PASSWORD_KEY)
    password = password_row.value if password_row else ""
    msg = EmailMessage()
    msg["Subject"] = f"安全巡检报告 · {data.get('report_date', '')}"
    msg["From"] = cfg.get("smtp_from") or cfg.get("smtp_user")
    msg["To"] = ", ".join(cfg["email_recipients"])
    # 正文只放简短说明，全文在 Word 附件（内容太长不塞正文）
    msg.set_content(report_caption(data))
    msg.add_attachment(render_report_docx(data),
                       maintype="application",
                       subtype="vnd.openxmlformats-officedocument.wordprocessingml.document",
                       filename=report_filename(data))
    host, port = cfg["smtp_host"], int(cfg["smtp_port"])
    # 默认 context 验证证书链 + 主机名（评审 P1-6）：不传 context 时
    # smtplib 用不验证的 _create_stdlib_context，中间人可冒充 SMTP
    # 服务器窃授权码与报告。自签证书的内网 SMTP 会因此连不上——
    # 那是故意的，换正规证书或把 CA 装进系统信任库，不要关验证。
    tls_context = ssl.create_default_context()
    if cfg.get("smtp_use_ssl"):
        server = smtplib.SMTP_SSL(host, port, timeout=30, context=tls_context)
    else:
        server = smtplib.SMTP(host, port, timeout=30)
        server.starttls(context=tls_context)
    try:
        if cfg.get("smtp_user"):
            server.login(cfg["smtp_user"], password or "")
        server.send_message(msg)
    finally:
        server.quit()


def _tg_token(db, cfg):
    token_row = _cfg_row(db, TG_TOKEN_KEY)
    token = token_row.value if token_row else ""
    if not token or not cfg.get("tg_chat_id"):
        raise ScheduledReportError("Telegram 未配置 Bot Token/Chat ID")
    return token


def _send_telegram(db, cfg, text):
    """短文本消息（失败提醒用）；报告本体走 _send_telegram_document。"""
    from app.services.notification_outbox import enqueue_telegram
    token = _tg_token(db, cfg)
    row = enqueue_telegram(db, token, str(cfg["tg_chat_id"]), text[:4000])
    if getattr(row, "status", "") == "failed" and getattr(row, "id", None) is None:
        raise ScheduledReportError("Telegram 入队失败")
    return row


def _send_telegram_document(db, cfg, data):
    """报告发 Word 文档附件（sendDocument + 简短 caption），走 outbox 重试。"""
    from app.services.notification_outbox import enqueue_telegram_document
    token = _tg_token(db, cfg)
    row = enqueue_telegram_document(
        db, token, str(cfg["tg_chat_id"]), report_filename(data),
        render_report_docx(data), caption=report_caption(data),
        mime_type=DOCX_MIME)
    if getattr(row, "status", "") == "failed" and getattr(row, "id", None) is None:
        raise ScheduledReportError("Telegram 文档入队失败")
    return row


def _record_result(db, cfg, now, status, error="", report_id=None):
    """定时执行的计划级状态（页面「上次执行」）。手动执行不走这里，
    不更新 last_run_date，也就不会跳过当天定时。"""
    cfg["last_run_date"] = now.strftime("%Y-%m-%d")
    cfg["last_run_at"] = now.strftime("%Y-%m-%d %H:%M:%S")
    cfg["last_status"] = status
    cfg["last_error"] = error[:500]
    cfg["last_report_id"] = report_id
    _set_cfg(db, CONFIG_KEY, json.dumps(cfg, ensure_ascii=False), "巡检报告定时计划")
    db.commit()


def _claim_run(db, now, trigger):
    """原子占位：往执行记录表插一行 running，唯一键裁决并发。

    - 定时：claim_key=scheduled:{plan}:{date}，同一天只有一个赢家；
      输家查到已有行 —— 还在跑或已结束都跳过；running 的心跳失效
      （heartbeat_at 超过 HEARTBEAT_STALE_SECONDS 未刷新，存量
      NULL 心跳按 started_at 兜底）或超过 MAX_RUNNING_SECONDS
      硬上限，视为进程死在半路/挂死，用条件 UPDATE 原子回收
      （只有一个回收者能成功）后重跑。心跳新鲜且未超上限不回收，
      哪怕 started_at 已经很久（长任务不误杀）。
    - 手动：claim_key 带 uuid，当天可多次，与定时互不影响。
    返回占位行；返回 None 表示今天的定时已被占/已跑完，应跳过。
    """
    run_date = now.strftime("%Y-%m-%d")
    if trigger == "manual":
        claim_key = f"manual:{PLAN_KEY}:{run_date}:{uuid.uuid4().hex}"
    else:
        claim_key = f"scheduled:{PLAN_KEY}:{run_date}"
    run = ScheduledReportRun(
        claim_key=claim_key, plan_key=PLAN_KEY, run_date=run_date,
        trigger=trigger, status="running", started_at=now,
        heartbeat_at=now, created_at=now, updated_at=now)
    db.add(run)
    try:
        db.commit()
        db.refresh(run)
        return run
    except IntegrityError:
        db.rollback()
    existing = (db.query(ScheduledReportRun)
                .filter(ScheduledReportRun.claim_key == claim_key).first())
    if existing is None:
        return None
    if existing.status != "running":
        return None
    heartbeat_stale_before = now - timedelta(seconds=HEARTBEAT_STALE_SECONDS)
    max_started_before = now - timedelta(seconds=MAX_RUNNING_SECONDS)
    last_heartbeat = existing.heartbeat_at or existing.started_at
    heartbeat_alive = bool(last_heartbeat
                           and last_heartbeat > heartbeat_stale_before)
    within_max = bool(existing.started_at
                      and existing.started_at > max_started_before)
    if heartbeat_alive and within_max:
        return None  # 还活着（心跳新鲜、未超上限），不重复执行
    # 回收：条件 UPDATE 把判定写进 WHERE 原子裁决 —— 读到旧行之后
    # 原执行若刚刷新心跳，WHERE 不再成立，回收自动落空，不会误杀。
    updated = (db.query(ScheduledReportRun)
               .filter(ScheduledReportRun.id == existing.id,
                       ScheduledReportRun.status == "running",
                       or_(func.coalesce(ScheduledReportRun.heartbeat_at,
                                         ScheduledReportRun.started_at)
                           <= heartbeat_stale_before,
                           ScheduledReportRun.started_at
                           <= max_started_before))
               .update({"started_at": now, "heartbeat_at": now,
                        "updated_at": now, "finished_at": None,
                        "report_id": None,
                        "detail": "回收心跳失效/超时 running 后重跑"},
                       synchronize_session=False))
    db.commit()
    if not updated:
        return None
    logger.warning(
        "定时报告：回收 running 占位 id=%s（started_at=%s heartbeat_at=%s）后重跑",
        existing.id, existing.started_at, existing.heartbeat_at)
    db.refresh(existing)
    return existing


def _touch_heartbeat(session_factory, run_id, started_at, now=None) -> bool:
    """刷新一行执行记录的心跳；返回是否仍是本执行的占位。

    条件带 started_at 做所有权校验：占位已被回收重跑（started_at
    变了）或已结束时更新 0 行，旧执行的心跳线程据此停下，不会
    给新执行续命、也不会把已结束的行改回活跃。
    """
    now = now or local_now()
    db = session_factory()
    try:
        updated = (db.query(ScheduledReportRun)
                   .filter(ScheduledReportRun.id == run_id,
                           ScheduledReportRun.status == "running",
                           ScheduledReportRun.started_at == started_at)
                   .update({"heartbeat_at": now, "updated_at": now},
                           synchronize_session=False))
        db.commit()
        return bool(updated)
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        logger.warning("定时报告心跳刷新失败 run_id=%s", run_id, exc_info=True)
        return True  # DB 抖动不自杀：下一周期再试，失效阈值有 10 周期余量
    finally:
        db.close()


@contextmanager
def _run_heartbeat(db, run, interval=None):
    """执行期间后台线程定期刷新 heartbeat_at，退出时停线程。

    心跳用独立 session（同 engine）：主 session 在生成报告/发邮件
    期间可能长时间占着事务或被 rollback，混用会互相踩。daemon
    线程 + stop 事件，进程退出不被它拖住。
    """
    interval = HEARTBEAT_INTERVAL_SECONDS if interval is None else interval
    run_id, started_at = run.id, run.started_at
    session_factory = sessionmaker(bind=db.get_bind(),
                                   autocommit=False, autoflush=False)
    stop = threading.Event()

    def _beat():
        while not stop.wait(interval):
            if not _touch_heartbeat(session_factory, run_id, started_at):
                return  # 占位已易主/结束，心跳停下

    thread = threading.Thread(target=_beat, daemon=True,
                              name=f"scheduled-report-heartbeat-{run_id}")
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=5)


def _finish_run(db, run, now, status, detail="", report_id=None):
    if run is None:
        return
    # 条件更新带 started_at 所有权校验：本执行若已被回收（超最大
    # 运行时间）且新执行已占位，旧执行收尾不能覆盖新执行状态。
    updated = (db.query(ScheduledReportRun)
               .filter(ScheduledReportRun.id == run.id,
                       ScheduledReportRun.status == "running",
                       ScheduledReportRun.started_at == run.started_at)
               .update({"status": status,
                        "detail": (detail or "")[:500],
                        "report_id": report_id,
                        "finished_at": now,
                        "heartbeat_at": now,
                        "updated_at": now},
                       synchronize_session=False))
    db.commit()
    if not updated:
        logger.warning("定时报告收尾落空（占位已易主/结束）run_id=%s status=%s",
                       run.id, status)
    else:
        db.refresh(run)


def run_scheduled_report(db, now=None, force=False, triggered_by="") -> dict:
    """调度器每分钟调用；force=True 为页面「立即执行一次」（手动）。

    手动与定时分开记账：手动不更新 last_run_date、不占当天定时
    占位，当天定时照常到点执行。
    """
    now = now or local_now()
    cfg = get_config(db)
    trigger = "manual" if force else "scheduled"
    if not force and not _is_due_time(cfg, now):
        return {"status": "skipped"}
    run = _claim_run(db, now, trigger)
    if run is None:
        return {"status": "skipped", "detail": "当天定时报告已执行或正在执行"}
    # 执行全程（生成+发送）心跳线程定期刷新 heartbeat_at，
    # 别的实例据此知道还活着，不回收、不并发重跑。
    with _run_heartbeat(db, run):
        return _execute_claimed_run(db, cfg, now, trigger, run, triggered_by)


def _execute_claimed_run(db, cfg, now, trigger, run, triggered_by):
    if trigger == "scheduled":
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
            db,
            created_by=(triggered_by or "manual") if trigger == "manual" else "scheduled",
            date=report_day.strftime("%Y-%m-%d"),
            range_days=int(cfg["range_days"]), **opts)
    except Exception as exc:
        logger.exception("定时巡检报告生成失败")
        _finish_run(db, run, now, "failed", f"生成失败：{exc}")
        if trigger == "scheduled":
            _record_result(db, cfg, now, "failed", f"生成失败：{exc}")
        _notify_failure(db, cfg, f"定时巡检报告生成失败：{exc}")
        return {"status": "failed", "error": str(exc), "trigger": trigger}

    channels = cfg.get("channels") or []
    results, errors = [], []
    queued = False
    if "telegram" in channels:
        try:
            row = _send_telegram_document(db, cfg, data)
            # 入队 ≠ 送达（P1-17）：只有 outbox 真 sent 才记已发送，
            # pending/sending 记 queued，failed 记错误，不假成功。
            row_status = getattr(row, "status", "")
            if row_status == "sent":
                results.append("telegram_document_sent")
            elif row_status == "failed":
                errors.append(
                    f"Telegram 发送失败：{getattr(row, 'last_error', '')}")
            else:
                queued = True
                results.append("telegram_document_queued")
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
    elif queued:
        status, detail = "queued", "；".join(results)
    else:
        status, detail = "sent", "；".join(results)
    rec = db.query(InspectionReport).filter(InspectionReport.id == data["id"]).first()
    if rec:
        rec.source = "scheduled" if trigger == "scheduled" else "manual"
        rec.schedule_period = cfg["frequency"]
        rec.delivery_status = status
        rec.delivery_detail = detail[:500]
        db.commit()
    _finish_run(db, run, now, status, detail, data["id"])
    if trigger == "scheduled":
        _record_result(db, cfg, now, status, "；".join(errors), data["id"])
    if errors:
        logger.error("定时巡检报告发送异常：%s", detail)
        _notify_failure(db, cfg, f"定时巡检报告已生成（{data['report_date']}）但发送异常：{detail}")
    return {"status": status, "report_id": data["id"], "detail": detail,
            "trigger": trigger}


def _notify_failure(db, cfg, text):
    if "telegram" in (cfg.get("channels") or []):
        try:
            _send_telegram(db, cfg, text)
        except Exception:
            logger.exception("定时报告失败提醒发送失败")
