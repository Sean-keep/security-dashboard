"""
Timezone utilities.

Storage convention in this project (unchanged by the 2026-12-19 hardening;
no destructive whole-DB timezone migration was performed):

- DB timestamps are **naive Asia/Shanghai local time**. MySQL sessions are
  opened with ``time_zone='+08:00'`` so driver and column values agree.
  Every model default / write in the B-module files goes through
  :func:`local_now` (alias :func:`db_now`) — including the new
  ``alerts.resolved_at`` / ``due_at`` and ``notification_outbox`` timestamps,
  so new columns are directly comparable with historical rows.
- JWT ``exp`` is a UTC instant (RFC 7519). Use :func:`utc_now` there only.
- Elasticsearch stores UTC. Use :func:`utc_now` / :func:`utc_iso` for query
  windows.
- Converting historical naive-local rows to UTC storage remains a follow-up
  migration; it must be done as one explicit, labelled conversion, not
  piecemeal per column, or cross-column comparisons silently break.
"""
from datetime import datetime, timezone
from typing import Optional

try:
    from zoneinfo import ZoneInfo

    LOCAL_TZ = ZoneInfo("Asia/Shanghai")
except Exception:  # pragma: no cover - tzdata missing on exotic hosts
    from datetime import timedelta

    LOCAL_TZ = timezone(timedelta(hours=8), name="Asia/Shanghai")  # type: ignore[assignment]


def local_now() -> datetime:
    """Naive Asia/Shanghai timestamp — use for all DB writes.

    Deliberately not ``datetime.now()``: that follows the host TZ, so moving
    the container to a UTC host would silently shift every stored timestamp
    by 8 hours while MySQL still interprets them as +08:00.
    """
    return datetime.now(LOCAL_TZ).replace(tzinfo=None)


def db_now() -> datetime:
    """Alias of :func:`local_now` naming the DB-storage convention explicitly."""
    return local_now()


def utc_now() -> datetime:
    """Aware UTC timestamp — use for JWT and anything compared to UTC instants."""
    return datetime.now(timezone.utc)


def utc_naive() -> datetime:
    """Naive UTC timestamp — for ES range filters that get ``isoformat()+'Z'``."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_local(dt: Optional[datetime], *, assume_utc: bool = False) -> Optional[datetime]:
    """Convert ``dt`` to naive Asia/Shanghai for display / DB comparison.

    Aware datetimes are converted. Naive datetimes are returned unchanged
    (they are already DB-local by convention) unless ``assume_utc=True``,
    in which case they are treated as UTC instants first.
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        if not assume_utc:
            return dt
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(LOCAL_TZ).replace(tzinfo=None)


def to_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """Convert ``dt`` to an aware UTC datetime.

    Naive input is interpreted as DB-local (Asia/Shanghai), matching the
    storage convention above.
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=LOCAL_TZ)
    return dt.astimezone(timezone.utc)


def utc_iso(dt: Optional[datetime] = None) -> str:
    """ISO-8601 UTC string with a trailing Z (ES-friendly)."""
    if dt is None:
        dt = utc_naive()
    elif dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.isoformat() + "Z"


def epoch_ms_to_local(epoch_ms) -> Optional[datetime]:
    """Epoch milliseconds (ES @timestamp) -> naive Asia/Shanghai.

    Never use bare datetime.fromtimestamp(): it follows host TZ, so on a
    UTC container attack times land 8h behind Beijing display.
    """
    if not epoch_ms:
        return None
    return datetime.fromtimestamp(
        epoch_ms / 1000, tz=LOCAL_TZ).replace(tzinfo=None)


def format_dt(dt: Optional[datetime], fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    """Format a naive local datetime for display (Asia/Shanghai)."""
    if dt is None:
        return None
    try:
        return to_local(dt).strftime(fmt)
    except Exception:
        return str(dt)


# Backwards-compatible aliases
def now_cst() -> datetime:
    return local_now()
