"""Notification outbox delivery: enqueue first, then attempt, retry with backoff.

Contract:
- ``enqueue_telegram(db, bot_token, chat_id, text)`` persists a pending row
  (bot token encrypted at rest) and immediately attempts delivery, so the
  common case keeps the old synchronous behaviour (sent before the rule run
  returns) while failures survive for retry instead of being dropped.
- ``process_notification_outbox(db, limit)`` is the scheduler entry point:
  it attempts every due pending row. Attempts are capped at
  ``MAX_ATTEMPTS``; after that the row is ``failed`` and never retried
  automatically (no notification storms).
- Backoff: 60s, 120s, 240s, 480s ... capped at 1h, stored in
  ``next_attempt_at`` (naive Asia/Shanghai, like every DB timestamp here).
"""
from __future__ import annotations

import json
from datetime import timedelta

from app.core.logging import get_logger, log_duration
from app.core.secret_compat import decrypt_secret, encrypt_secret
from app.models.notification_outbox import NotificationOutbox
from app.utils.timezone import local_now

logger = get_logger(__name__)

MAX_ATTEMPTS = 5
_BASE_BACKOFF_SECONDS = 60
_MAX_BACKOFF_SECONDS = 3600


def _backoff_seconds(attempts: int) -> int:
    return min(_MAX_BACKOFF_SECONDS, _BASE_BACKOFF_SECONDS * (2 ** max(0, attempts - 1)))


def enqueue(db, channel: str, recipient: str, payload: dict) -> NotificationOutbox:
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
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def enqueue_telegram(db, bot_token: str, chat_id: str, text: str) -> NotificationOutbox:
    """Persist then immediately attempt one Telegram message."""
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
    attempt_delivery(db, row)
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
            ok, err = telegram_notify.send_telegram(bot_token, chat_id, payload.get("text") or "")
            ctx.outcome = "ok" if ok else "failed"
        return ok, err
    return False, f"未知通知通道: {row.channel}"


def attempt_delivery(db, row: NotificationOutbox) -> bool:
    """One delivery attempt; updates attempts/status/next_attempt_at. Commits."""
    if row.status == "sent":
        return True
    row.attempts = (row.attempts or 0) + 1
    try:
        ok, err = _send(row)
    except Exception as exc:  # transport raised instead of returning (ok, err)
        ok, err = False, f"{type(exc).__name__}: {exc}"
    now = local_now()
    row.updated_at = now
    if ok:
        row.status = "sent"
        row.sent_at = now
        row.next_attempt_at = None
        row.last_error = ""
    else:
        row.last_error = str(err or "发送失败")[:2000]
        if row.attempts >= MAX_ATTEMPTS:
            row.status = "failed"
            row.next_attempt_at = None
            logger.warning(
                "notification outbox %s parked as failed after %s attempts: %s",
                row.id, row.attempts, row.last_error,
                extra={"event": "notification_outbox.failed", "outbox_id": row.id},
            )
        else:
            row.status = "pending"
            row.next_attempt_at = now + timedelta(seconds=_backoff_seconds(row.attempts))
    db.commit()
    return ok


def process_notification_outbox(db, limit: int = 50) -> dict:
    """Attempt all due pending rows (scheduler entry point).

    Returns ``{processed, sent, failed, deferred}`` counts.
    """
    now = local_now()
    rows = (
        db.query(NotificationOutbox)
        .filter(
            NotificationOutbox.status == "pending",
            (NotificationOutbox.next_attempt_at.is_(None))
            | (NotificationOutbox.next_attempt_at <= now),
        )
        .order_by(NotificationOutbox.id.asc())
        .limit(max(1, int(limit)))
        .all()
    )
    sent = failed = deferred = 0
    for row in rows:
        if attempt_delivery(db, row):
            sent += 1
        elif row.status == "failed":
            failed += 1
        else:
            deferred += 1
    if rows:
        logger.info(
            "notification outbox processed=%s sent=%s failed=%s deferred=%s",
            len(rows), sent, failed, deferred,
            extra={"event": "notification_outbox.process"},
        )
    return {"processed": len(rows), "sent": sent, "failed": failed, "deferred": deferred}
