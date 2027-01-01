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

# 深夜评 P1-14：5 次退避合计约 15 分钟就 parked，Telegram
# 故障稍长通知即丢。10 次退避（上限 1h）覆盖约 4 小时，
# 仍有上限防通知风暴，failed 后可人工重发。
MAX_ATTEMPTS = 10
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


def _preview(payload_text: str) -> str:
    """列表预览：只取文本/caption/文件名，绝不回吐 bot_token。"""
    try:
        payload = json.loads(payload_text or "{}")
    except Exception:
        return ""
    text = payload.get("text") or payload.get("caption") or ""
    if payload.get("kind") == "document":
        text = f"[文档] {payload.get('filename') or ''} {text}".strip()
    return str(text).replace("\n", " ")[:160]


def outbox_summary(row: NotificationOutbox) -> dict:
    return {
        "id": row.id,
        "channel": row.channel,
        "recipient": row.recipient,
        "status": row.status,
        "attempts": row.attempts or 0,
        "max_attempts": MAX_ATTEMPTS,
        "last_error": row.last_error or "",
        "preview": _preview(row.payload),
        "created_at": row.created_at.strftime("%Y-%m-%d %H:%M:%S")
        if row.created_at else "",
        "updated_at": row.updated_at.strftime("%Y-%m-%d %H:%M:%S")
        if row.updated_at else "",
        "next_attempt_at": row.next_attempt_at.strftime("%Y-%m-%d %H:%M:%S")
        if row.next_attempt_at else "",
        "sent_at": row.sent_at.strftime("%Y-%m-%d %H:%M:%S")
        if row.sent_at else "",
    }


def list_outbox(db, status: str = "", page: int = 1,
                page_size: int = 20) -> dict:
    """通知队列可见列表（P1-17）：failed 不再只能查库才知道。"""
    from sqlalchemy import func

    query = db.query(NotificationOutbox)
    if status:
        query = query.filter(NotificationOutbox.status == status)
    total = query.count()
    rows = (query.order_by(NotificationOutbox.id.desc())
            .offset(max(0, page - 1) * page_size)
            .limit(page_size).all())
    counts = dict(
        db.query(NotificationOutbox.status,
                 func.count(NotificationOutbox.id))
        .group_by(NotificationOutbox.status).all())
    return {"total": total, "page": page, "page_size": page_size,
            "counts": counts,
            "list": [outbox_summary(r) for r in rows]}


def retry_outbox(db, row_id: int) -> dict:
    """手动重发 failed（或提前重试 pending）：重置尝试次数后立即发。

    原子 UPDATE 做闸：只有 failed/pending 能被重置，sent/sending
    不会被重复发送。返回最新摘要；不存在/不可重发抛 ValueError。
    """
    now = local_now()
    own = _own_session(db)
    try:
        result = own.execute(
            update(NotificationOutbox)
            .where(NotificationOutbox.id == row_id,
                   NotificationOutbox.status.in_(("failed", "pending")))
            .values(status="pending", attempts=0, next_attempt_at=None,
                    updated_at=now))
        own.commit()
        if result.rowcount != 1:
            fresh = own.get(NotificationOutbox, row_id)
            if fresh is None:
                raise ValueError("通知记录不存在")
            raise ValueError(f"状态 {fresh.status} 不可重发")
        row = own.get(NotificationOutbox, row_id)
        own.expunge(row)
    finally:
        own.close()
    attempt_delivery(db, row)
    return outbox_summary(row)


def cleanup_old_outbox(db, sent_days: int = 30,
                       failed_days: int = 90) -> dict:
    """旧记录清理（P1-17）：sent 按 sent_at、failed 按 updated_at
    过期删除；pending/sending 永不删（还在路上）。"""
    now = local_now()
    deleted = {}
    if sent_days > 0:
        n = (db.query(NotificationOutbox)
             .filter(NotificationOutbox.status == "sent",
                     NotificationOutbox.sent_at.isnot(None),
                     NotificationOutbox.sent_at
                     < now - timedelta(days=sent_days))
             .delete(synchronize_session=False))
        if n:
            deleted["sent"] = n
    if failed_days > 0:
        n = (db.query(NotificationOutbox)
             .filter(NotificationOutbox.status == "failed",
                     NotificationOutbox.updated_at
                     < now - timedelta(days=failed_days))
             .delete(synchronize_session=False))
        if n:
            deleted["failed"] = n
    db.commit()
    if deleted:
        logger.info("notification outbox cleanup deleted=%s", deleted)
    return deleted
