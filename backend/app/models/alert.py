"""
Alert Model - Security Alert
"""
from sqlalchemy import (
    Column, Computed, Integer, String, Text, DateTime, ForeignKey, Index,
    text)
from app.models.base import Base, LongText
from app.utils.timezone import local_now


class Alert(Base):
    """Security alert model"""
    __tablename__ = "alerts"
    __table_args__ = (
        # active_fingerprint 生成列唯一键（评审 P1-12）：同一
        # fingerprint 只许一条未关闭（pending/confirmed）告警，
        # 并发/重试重复命中在 DB 层被拒，执行器回退复用赢家那行。
        # 已关闭行生成列为 NULL 不受约束，关闭后可再开新行。
        Index("uq_alerts_active_fingerprint", "active_fingerprint",
              unique=True),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(Integer, ForeignKey("rules.id"), nullable=True)
    rule_name = Column(String(128), default="")
    
    title = Column(String(256), nullable=False)
    content = Column(Text, default="")
    
    # Associated IPs
    src_ip = Column(String(64), default="", index=True)
    dst_ip = Column(String(64), default="")
    event_count = Column(Integer, default=1)
    # 上一轮窗口命中数快照，event_count 只累增量（同 addresses 口径）
    last_window_count = Column(Integer, default=0, nullable=False, server_default="0")
    # Telegram 待补推标记（夜评 P1-12）：跃迁已落去重态但入队失败/
    # 超单轮上限/配置缺失时置 1，下一轮命中即使在冷却内也补推，
    # 入队成功（outbox 持久化）后清零。存量行默认 0 不补推风暴。
    telegram_pending = Column(Integer, default=0, nullable=False, server_default="0")
    # 多 telegram 动作各自的待补推键 JSON 数组（深夜评 P1-14）：
    # 共用布尔时一个动作入队成功会清掉另一个动作的待补推。
    # telegram_pending 保留作「任一待补推」镜像（存量查询/诊断）。
    telegram_pending_actions = Column(Text, default="")
    
    severity = Column(String(32), default="medium")  # low/medium/high/critical
    # pending/confirmed/resolved/auto_resolved/false_positive
    # `auto_resolved` = 指标回落后系统自动关单（见 metric_rule_engine._emit_recovery），
    # 与 `resolved`（人工处理完）分开，否则看不出来是谁关的。
    status = Column(String(32), default="pending")
    category = Column(String(64), default="")

    # 手动填写的处理建议
    handle_suggestion = Column(Text, default="")

    raw_log = Column(Text, default="")  # Raw log summary
    raw_logs = Column(LongText, default="")  # ES原始日志JSON数组

    # 去重键 = sha1(rule_id|src_ip|title)。同一个来源在冷却窗口里重复命中时
    # 不再插新行，而是抬 event_count / last_seen_at。
    fingerprint = Column(String(64), default="", index=True)
    # 并发唯一键生成列（DB 计算，应用永不写入）。表达式必须与
    # 迁移 20270101_alert_active_fingerprint_unique.sql / init SQL
    # 逐字等价；CASE 在 MySQL 8 与 SQLite（测试）均可执行。
    # fingerprint 为空（手工/旧行）时为 NULL，不受约束。
    active_fingerprint = Column(
        String(64),
        Computed(
            text(
                "CASE WHEN status IN ('pending', 'confirmed') "
                "AND fingerprint IS NOT NULL AND fingerprint <> '' "
                "THEN fingerprint ELSE NULL END"
            ),
            persisted=True,
        ),
        nullable=True,
    )
    # All timestamps: naive Asia/Shanghai via local_now (see utils/timezone).
    last_seen_at = Column(DateTime, default=local_now, index=True)

    created_at = Column(DateTime, default=local_now, index=True)
    confirmed_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)

    # ── 处置闭环（2026-12-19）─────────────────────────────────────
    # assignee/resolved_by 存用户名（与 operation_logs.username 同口径）；
    # 系统自动关单 resolved_by='system'，与人工 resolved 区分，支撑 MTTR。
    assignee = Column(String(64), default="", nullable=False, server_default="")
    due_at = Column(DateTime, nullable=True)
    resolved_by = Column(String(64), default="", nullable=False, server_default="")
    resolution_reason = Column(String(255), default="", nullable=False, server_default="")

    def __repr__(self):
        return f"<Alert(id={self.id}, title='{self.title}', severity='{self.severity}')>"
