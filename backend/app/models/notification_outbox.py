"""Notification outbox — durable queue for outbound notifications.

A notification is persisted *before* the first send attempt, so a crash or
a Telegram outage cannot silently lose it (the old synchronous path only
logged the failure). Delivery is retried with exponential backoff up to
``MAX_ATTEMPTS`` (see services/notification_outbox.py), then parked as
``failed`` for manual inspection instead of retrying forever.

``payload`` is JSON. For telegram it carries the bot token **encrypted**
(``enc:v1:``) — the outbox must not become a new plaintext-secret store.
Timestamps are naive Asia/Shanghai via ``local_now`` (utils/timezone).
"""
from sqlalchemy import Column, DateTime, Index, Integer, String, Text

from app.models.base import Base, LongText
from app.utils.timezone import local_now


class NotificationOutbox(Base):
    __tablename__ = "notification_outbox"
    __table_args__ = (
        Index("ix_notification_outbox_status_next", "status", "next_attempt_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    channel = Column(String(32), nullable=False, default="telegram")
    recipient = Column(String(255), default="", nullable=False, server_default="")
    # LongText=MySQL MEDIUMTEXT：文档附件（报告 .docx base64）入队重试
    # 远超 TEXT 的 64KB 上限，TEXT 会截断/报错丢通知。
    payload = Column(LongText, default="", nullable=False)  # no server_default: MySQL TEXT cannot have literal default (ERROR 1101)
    # pending / sending（认领租约）/ sent / failed
    status = Column(String(16), default="pending", nullable=False, server_default="pending")
    attempts = Column(Integer, default=0, nullable=False, server_default="0")
    next_attempt_at = Column(DateTime, nullable=True)
    last_error = Column(Text, default="", nullable=False)  # 同上
    created_at = Column(DateTime, default=local_now, nullable=False)
    updated_at = Column(DateTime, default=local_now, onupdate=local_now, nullable=False)
    sent_at = Column(DateTime, nullable=True)

    def __repr__(self):
        return (
            f"<NotificationOutbox(id={self.id}, channel='{self.channel}', "
            f"status='{self.status}', attempts={self.attempts})>"
        )
