"""Notification outbox delivery: enqueue first, then attempt, retry with backoff.

Contract:
- ``enqueue_telegram(db, bot_token, chat_id, text)`` persists a pending row
  (bot token encrypted at rest) and immediately attempts delivery, so the
  common case keeps the old synchronous behaviour (sent before the rule run
  returns) while failures survive for retry instead of being dropped.
- Enqueue/attempt run on an **independent session** bound to the same
  engine: they never commit (or roll back) the caller's transaction, and
  an enqueue failure is logged and swallowed — it must not fail the whole
  rule run the way a DB error here once did. The returned row is detached;
  on enqueue failure it is a transient row with ``status="failed"`` and
  ``id=None``.
- Delivery is **claimed** before sending: one atomic UPDATE flips the row
  to ``sending`` with a lease in ``next_attempt_at`` and bumps ``attempts``.
  Only the claim winner sends, so the scheduler cannot re-send a row whose
  immediate attempt is still in flight, and a crash mid-send leaves a
  ``sending`` row that becomes due again when the lease expires (at-least-
  once: a crash after Telegram accepted but before the final commit can
  still duplicate once — that window cannot be closed without Telegram
  idempotency keys).
- ``process_notification_outbox(db, limit)`` is the scheduler entry point:
  it attempts every due ``pending`` row plus ``sending`` rows whose lease
  expired. Attempts are capped at ``MAX_ATTEMPTS``; after that the row is
  ``failed`` and never retried automatically (no notification storms).
- Backoff: 60s, 120s, 240s, 480s ... capped at 1h, stored in
  ``next_attempt_at`` (naive Asia/Shanghai, like every DB timestamp here).
"""
from __future__ import annotations

import base64
import json
from datetime import timedelta

from sqlalchemy import and_, or_, update
from sqlalchemy.orm import sessionmaker

from app.core.logging import get_logger, log_duration
from app.core.secret_compat import decrypt_secret, encrypt_secret
from app.models.notification_outbox import NotificationOutbox
from app.utils.timezone import local_now

logger = get_logger(__name__)

MAX_ATTEMPTS = 5
_BASE_BACKOFF_SECONDS = 60
_MAX_BACKOFF_SECONDS = 3600
# 认领租约：发送（含 Telegram 超时/代理慢）应在租约内完成；进程崩溃后
# sending 行在租约到期时被调度器回收重试。
_CLAIM_LEASE_SECONDS = 300


def _backoff_seconds(attempts: int) -> int:
    return min(_MAX_BACKOFF_SECONDS, _BASE_BACKOFF_SECONDS * (2 ** max(0, attempts - 1)))


def _own_session(db):
    """与调用方同引擎的独立 session —— outbox 的 commit 不碰调用方事务。"""
    return sessionmaker(bind=db.get_bind(), autocommit=False, autoflush=False)()


def enqueue(db, channel: str, recipient: str, payload: dict) -> NotificationOutbox:
    """Persist a pending row on an independent session; returns detached row.

    Raises on DB failure — ``enqueue_telegram`` is the swallowing wrapper
    rule execution should use.
    """
    own = _own_session(db)
    try:
        row = NotificationOutbox(
            channel=channel,
            recipient=str(recipient or ""),
            payload=json.dumps(payload, ensure_ascii=False),
            status="pending",
            attempts=0,
            next_attempt_at=None,
            last_error="",
            created_at=local_now(),
            updated_at=local_now(),
        )
        own.add(row)
        own.commit()
        own.refresh(row)
        own.expunge(row)
        return row
    finally:
        own.close()


def enqueue_telegram(db, bot_token: str, chat_id: str, text: str) -> NotificationOutbox:
    """Persist then immediately attempt one Telegram message.

    Never raises and never commits the caller's session: enqueue/attempt
    failures are logged and reported via the returned row's status, matching
    the old synchronous path's tolerance (a notification problem must not
    fail the rule run or its remaining actions).
    """
    try:
        row = enqueue(
            db,
            "telegram",
            str(chat_id or ""),
            {
                # Encrypted at rest; decrypt only at send time.
                "bot_token": encrypt_secret(bot_token or ""),
                "chat_id": str(chat_id or ""),
                "text": text or "",
            },
        )
    except Exception as exc:
        logger.warning(
            "notification outbox enqueue failed, notification dropped: %s", exc,
            extra={"event": "notification_outbox.enqueue_failed"},
        )
        return NotificationOutbox(
            channel="telegram", recipient=str(chat_id or ""), payload="",
            status="failed", attempts=0, last_error=f"入队失败: {exc}"[:2000],
        )
    try:
        attempt_delivery(db, row)
    except Exception as exc:  # attempt_delivery 自身已兜底发送异常，这里兜 DB 异常
        logger.warning(
            "notification outbox attempt failed for id=%s: %s", row.id, exc,
            extra={"event": "notification_outbox.attempt_failed", "outbox_id": row.id},
        )
    return row


def enqueue_telegram_document(db, bot_token: str, chat_id: str, filename: str,
                              content: bytes, caption: str = "",
                              mime_type: str = "application/octet-stream"
                              ) -> NotificationOutbox:
    """文档附件版 enqueue_telegram：sendDocument + 简短 caption。

    长报告走文档本体（base64 存 payload，列已扩 MEDIUMTEXT），
    caption 只放标题/日期；失败同样走 outbox 退避重试。
    语义与 enqueue_telegram 一致：不抛异常、不碰调用方事务。
    """
    try:
        row = enqueue(
            db,
            "telegram",
            str(chat_id or ""),
            {
                "bot_token": encrypt_secret(bot_token or ""),
                "chat_id": str(chat_id or ""),
                "kind": "document",
                "filename": filename or "document",
                "caption": caption or "",
                "mime_type": mime_type,
                "content_b64": base64.b64encode(content or b"").decode("ascii"),
            },
        )
    except Exception as exc:
        logger.warning(
            "notification outbox document enqueue failed, dropped: %s", exc,
            extra={"event": "notification_outbox.enqueue_failed"},
        )
        return NotificationOutbox(
            channel="telegram", recipient=str(chat_id or ""), payload="",
            status="failed", attempts=0, last_error=f"入队失败: {exc}"[:2000],
        )
    try:
        attempt_delivery(db, row)
    except Exception as exc:
        logger.warning(
            "notification outbox attempt failed for id=%s: %s", row.id, exc,
            extra={"event": "notification_outbox.attempt_failed", "outbox_id": row.id},
        )
    return row


def _send(row: NotificationOutbox):
    """Dispatch by channel. Returns (ok, error). Never raises."""
    try:
        payload = json.loads(row.payload or "{}")
    except Exception:
        return False, "outbox payload 不是合法 JSON"
    if row.channel == "telegram":
        # Look the sender up on the module at call time so tests (and any
        # future transport swap) monkeypatching telegram_notify.send_telegram
        # are honoured.
        from app.services import telegram_notify

        bot_token = decrypt_secret(payload.get("bot_token") or "")
        chat_id = payload.get("chat_id") or row.recipient
        with log_duration(logger, "telegram.send", channel="telegram") as ctx:
            if payload.get("kind") == "document":
                try:
                    content = base64.b64decode(payload.get("content_b64") or "")
                except Exception:
                    return False, "outbox 文档内容 base64 解码失败"
                ok, err = telegram_notify.send_telegram_document(
                    bot_token, chat_id, payload.get("filename") or "document",
                    content, payload.get("caption") or "",
                    payload.get("mime_type") or "application/octet-stream")
            else:
                ok, err = telegram_notify.send_telegram(
                    bot_token, chat_id, payload.get("text") or "")
            ctx.outcome = "ok" if ok else "failed"
        return ok, err
    return False, f"未知通知通道: {row.channel}"


def _claim(own, row_id: int, now) -> bool:
    """原子认领：pending，或 sending 且租约已过期，才可被本次发送占用。

    单条 UPDATE 的 WHERE 就是闸 —— 并发的立即发送与调度器只有一个
    rowcount=1，另一个直接放弃，不会重复发送。
    """
    result = own.execute(
        update(NotificationOutbox)
        .where(
            NotificationOutbox.id == row_id,
            or_(
                NotificationOutbox.status == "pending",
                and_(
                    NotificationOutbox.status == "sending",
                    NotificationOutbox.next_attempt_at.isnot(None),
                    NotificationOutbox.next_attempt_at <= now,
                ),
            ),
        )
        .values(
            status="sending",
            attempts=NotificationOutbox.attempts + 1,
            next_attempt_at=now + timedelta(seconds=_CLAIM_LEASE_SECONDS),
            updated_at=now,
        )
    )
    own.commit()
    return result.rowcount == 1


def attempt_delivery(db, row: NotificationOutbox) -> bool:
    """One claimed delivery attempt; updates attempts/status/next_attempt_at.

    Runs on an independent session (caller's transaction untouched) and
    mirrors the final state back onto ``row`` for the caller to inspect.
    Returns False without sending if another worker holds the claim.
    """
    if row.id is None or row.status == "sent":
        return row.status == "sent"
    own = _own_session(db)
    try:
        now = local_now()
        if not _claim(own, row.id, now):
            # 已被别人认领（或已 sent/failed）：同步最新状态后放弃。
            fresh = own.get(NotificationOutbox, row.id)
            if fresh is not None:
                row.status, row.attempts = fresh.status, fresh.attempts
                row.next_attempt_at, row.last_error = fresh.next_attempt_at, fresh.last_error
            return row.status == "sent"
        claimed = own.get(NotificationOutbox, row.id)
        own.expunge(claimed)
        try:
            ok, err = _send(claimed)
        except Exception as exc:  # transport raised instead of returning (ok, err)
            ok, err = False, f"{type(exc).__name__}: {exc}"
        now = local_now()
        values = {"updated_at": now}
        if ok:
            values.update(status="sent", sent_at=now, next_attempt_at=None, last_error="")
        else:
            last_error = str(err or "发送失败")[:2000]
            values["last_error"] = last_error
            if claimed.attempts >= MAX_ATTEMPTS:
                values.update(status="failed", next_attempt_at=None)
                logger.warning(
                    "notification outbox %s parked as failed after %s attempts: %s",
                    row.id, claimed.attempts, last_error,
                    extra={"event": "notification_outbox.failed", "outbox_id": row.id},
                )
            else:
                values.update(
                    status="pending",
                    next_attempt_at=now + timedelta(seconds=_backoff_seconds(claimed.attempts)),
                )
        own.execute(
            update(NotificationOutbox)
            .where(NotificationOutbox.id == row.id)
            .values(**values)
        )
        own.commit()
        row.status = values["status"]
        row.attempts = claimed.attempts
        row.next_attempt_at = values["next_attempt_at"]
        row.last_error = values["last_error"]
        row.sent_at = values.get("sent_at", row.sent_at)
        row.updated_at = now
        return ok
    finally:
        own.close()


def process_notification_outbox(db, limit: int = 50) -> dict:
    """Attempt all due rows (scheduler entry point).

    Due = ``pending`` past ``next_attempt_at`` (or never attempted), plus
    ``sending`` rows whose claim lease expired (crashed sender recovery).
    Returns ``{processed, sent, failed, deferred}`` counts; rows another
    worker claimed in the meantime are not counted.
    """
    now = local_now()
    own = _own_session(db)
    try:
        rows = (
            own.query(NotificationOutbox)
            .filter(
                or_(
                    and_(
                        NotificationOutbox.status == "pending",
                        or_(
                            NotificationOutbox.next_attempt_at.is_(None),
                            NotificationOutbox.next_attempt_at <= now,
                        ),
                    ),
                    and_(
                        NotificationOutbox.status == "sending",
                        NotificationOutbox.next_attempt_at.isnot(None),
                        NotificationOutbox.next_attempt_at <= now,
                    ),
                )
            )
            .order_by(NotificationOutbox.id.asc())
            .limit(max(1, int(limit)))
            .all()
        )
        for row in rows:
            own.expunge(row)
    finally:
        own.close()
    sent = failed = deferred = processed = 0
    for row in rows:
        before_attempts = row.attempts or 0
        ok = attempt_delivery(db, row)
        if (row.attempts or 0) == before_attempts and not ok:
            continue  # 没抢到认领，不算本次处理
        processed += 1
        if ok:
            sent += 1
        elif row.status == "failed":
            failed += 1
        else:
            deferred += 1
    if processed:
        logger.info(
            "notification outbox processed=%s sent=%s failed=%s deferred=%s",
            processed, sent, failed, deferred,
            extra={"event": "notification_outbox.process"},
        )
    return {"processed": processed, "sent": sent, "failed": failed, "deferred": deferred}
