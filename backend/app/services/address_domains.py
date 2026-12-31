"""攻击 IP ↔ 攻击域名一对多关联（address_domains）。

写入统一走 upsert_address_domain：域名归一化为主域名
（www.a.example.com -> example.com），空/非法域名不建关联。
事务由调用方控制，本模块不 commit（与 discover_asset 同口径）。
"""
from __future__ import annotations

from typing import Iterable, Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.address import Address
from app.models.address_domain import AddressDomain
from app.services.count_watermark import window_delta
from app.services.whitelist_assets import registrable_domain
from app.utils.timezone import local_now


def main_domain(raw) -> str:
    """任意攻击域名形态 -> 主域名；非法返回空串。"""
    return registrable_domain(str(raw or "").strip())


def upsert_address_domain(db: Session, ip, domain, attack_count: int = 0,
                          last_attack_at=None,
                          count_is_window_snapshot: bool = False,
                          window_start=None) -> Optional[AddressDomain]:
    """关联 upsert：已存在累加次数、刷新最近攻击时间。

    ``count_is_window_snapshot=True`` 时 attack_count 是规则窗口
    总数，只累快照增量（P1-12），否则按增量直接累加（手动添加等）。
    """
    ip_text = str(ip or "").strip()
    main = main_domain(domain)
    if not ip_text or not main:
        return None
    at = last_attack_at or local_now()
    row = (db.query(AddressDomain)
           .filter(AddressDomain.ip_address == ip_text,
                   AddressDomain.domain == main).first())
    if row is None:
        row = AddressDomain(
            ip_address=ip_text, domain=main,
            attack_count=max(int(attack_count or 0), 0),
            last_window_count=(max(int(attack_count or 0), 0)
                               if count_is_window_snapshot else 0),
            last_attack_at=at)
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
            return row
        except IntegrityError:
            row = (db.query(AddressDomain)
                   .filter(AddressDomain.ip_address == ip_text,
                           AddressDomain.domain == main).first())
            if row is None:
                return None
    if count_is_window_snapshot:
        delta, _mode = window_delta(row.last_window_count, attack_count,
                                    prev_end=row.last_attack_at,
                                    window_start=window_start)
        row.attack_count = (row.attack_count or 0) + delta
        row.last_window_count = max(int(attack_count or 0), 0)
    else:
        row.attack_count = (row.attack_count or 0) + max(int(attack_count or 0), 0)
    if at and (row.last_attack_at is None or at > row.last_attack_at):
        row.last_attack_at = at
    return row


def _row_dict(row: AddressDomain) -> dict:
    return {
        "domain": row.domain,
        "attack_count": row.attack_count or 0,
        "last_attack_at": (row.last_attack_at.strftime("%Y-%m-%d %H:%M:%S")
                           if row.last_attack_at else ""),
    }


def domains_for_ips(db: Session, ips: Iterable[str]) -> dict:
    """批量取关联域名：{ip: [{domain, attack_count, last_attack_at}]}，
    按最近攻击时间降序。存量 addresses.domain 未回填时兜底合并，
    保证迁移未跑的库列表也不丢域名。"""
    ip_list = sorted({str(i).strip() for i in ips if str(i or "").strip()})
    if not ip_list:
        return {}
    out = {ip: {} for ip in ip_list}
    rows = (db.query(AddressDomain)
            .filter(AddressDomain.ip_address.in_(ip_list))
            .order_by(AddressDomain.last_attack_at.desc(),
                      AddressDomain.id.desc()).all())
    for row in rows:
        out[row.ip_address].setdefault(row.domain, _row_dict(row))
    # 存量兜底：addresses.domain 主域名不在关联表时补一条
    legacy = (db.query(Address.ip_address, Address.domain,
                       Address.attack_count, Address.end_time)
              .filter(Address.ip_address.in_(ip_list),
                      Address.domain.isnot(None), Address.domain != "")
              .all())
    for ip, domain, count, end_time in legacy:
        main = main_domain(domain)
        if main and main not in out.get(ip, {}):
            out[ip][main] = {
                "domain": main,
                "attack_count": count or 0,
                "last_attack_at": (end_time.strftime("%Y-%m-%d %H:%M:%S")
                                   if end_time else ""),
            }
    return {ip: list(domains.values()) for ip, domains in out.items()}


def domains_for_ip(db: Session, ip) -> list:
    return domains_for_ips(db, [ip]).get(str(ip or "").strip(), [])


def backfill_from_addresses(db: Session) -> int:
    """存量 addresses.domain 回填关联（幂等，次数取台账累计的最大值
    口径：已有关联不重复累加，只补缺失行）。返回新建行数。"""
    created = 0
    rows = (db.query(Address)
            .filter(Address.domain.isnot(None), Address.domain != "")
            .all())
    seen = {(r.ip_address, r.domain)
            for r in db.query(AddressDomain.ip_address,
                              AddressDomain.domain).all()}
    for addr in rows:
        main = main_domain(addr.domain)
        if not main or (addr.ip_address, main) in seen:
            continue
        seen.add((addr.ip_address, main))
        db.add(AddressDomain(
            ip_address=addr.ip_address, domain=main,
            attack_count=addr.attack_count or 0,
            last_attack_at=addr.end_time or addr.created_at))
        created += 1
    db.flush()
    return created
