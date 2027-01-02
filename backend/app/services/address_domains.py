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
from app.models.address_domain import AddressDomain, AddressDomainDaily
from app.services.count_watermark import (
    get_watermark_or_legacy, set_watermark, window_delta)
from app.services.whitelist_assets import registrable_domain
from app.utils.timezone import local_now


def main_domain(raw) -> str:
    """任意攻击域名形态 -> 主域名；非法返回空串。"""
    return registrable_domain(str(raw or "").strip())


def split_count(total, parts: int, index: int) -> int:
    """一条多域名记录的总数均分到第 index 个域名（整数守恒）。

    记录只给 IP 总次数、无逐域名次数时，均分是唯一不偏向首
    域名的拆法（旧口径首域名全额、其余 0，权重源头即偏，
    P1-16）；余数依次给前面的域名，各份之和恒等于 total。
    """
    total = max(int(total or 0), 0)
    parts = max(int(parts or 1), 1)
    base, rem = divmod(total, parts)
    return base + (1 if index < rem else 0)


def _add_daily(db: Session, ip_text: str, main: str, delta: int, at):
    """逐日计数累加当日增量；增量为 0 不建行（封堵建关联不算攻击）。"""
    if delta <= 0 or at is None:
        return
    stat_date = at.date() if hasattr(at, "date") else at
    row = (db.query(AddressDomainDaily)
           .filter(AddressDomainDaily.ip_address == ip_text,
                   AddressDomainDaily.domain == main,
                   AddressDomainDaily.stat_date == stat_date).first())
    if row is None:
        row = AddressDomainDaily(
            ip_address=ip_text, domain=main, stat_date=stat_date,
            attack_count=delta, last_attack_at=at)
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
            return
        except IntegrityError:
            row = (db.query(AddressDomainDaily)
                   .filter(AddressDomainDaily.ip_address == ip_text,
                           AddressDomainDaily.domain == main,
                           AddressDomainDaily.stat_date == stat_date
                           ).first())
            if row is None:
                return
    row.attack_count = (row.attack_count or 0) + delta
    if at and (row.last_attack_at is None or at > row.last_attack_at):
        row.last_attack_at = at


def upsert_address_domain(db: Session, ip, domain, attack_count: int = 0,
                          last_attack_at=None,
                          count_is_window_snapshot: bool = False,
                          window_start=None, rule_key: str = "",
                          degraded: bool = False) -> Optional[AddressDomain]:
    """关联 upsert：已存在累加次数、刷新最近攻击时间。

    ``count_is_window_snapshot=True`` 时 attack_count 是规则窗口
    总数，只累快照增量（P1-12），否则按增量直接累加（手动添加等）。
    同步写 address_domain_daily 逐日增量（增量归属日 = 攻击
    结束/落账日，与台账按创建日建行对齐，跨零点不重复计昨日），
    评分归属只认逐日行、不再用全时累计当权重（P1-16/17）。
    rule_key 在场时水位按规则/窗口隔离（夜评 P1-8），行上
    last_window_count 只作最近镜像；degraded（ES 降级/截断）
    轮次不推进水位也不累增量，下一轮健康计数一次补齐，
    避免部分计数推进后漏计/重复计。

    无攻击证据（次数 0、无攻击时间、非规则窗口快照）时只建
    关联、不写/不刷新 last_attack_at：封堵建关联（block_ip）
    不是一次攻击，刷成封堵时刻会让评分把封堵当刚发生攻击
    （最近攻击满分、IP 拉回近7天窗口），封堵后总分反而变高。
    此类关联行 attack_count=0 且 last_attack_at 为空，评分
    归属据此识别为非攻击证据（见 whitelist_assets）。
    """
    ip_text = str(ip or "").strip()
    main = main_domain(domain)
    if not ip_text or not main:
        return None
    has_attack_evidence = bool(
        last_attack_at or int(attack_count or 0) > 0
        or count_is_window_snapshot)
    at = last_attack_at or (local_now() if has_attack_evidence else None)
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
            _add_daily(db, ip_text, main,
                       max(int(attack_count or 0), 0), at)
            if count_is_window_snapshot and rule_key and not degraded:
                set_watermark(db, "address_domain",
                              f"{ip_text}|{main}", rule_key,
                              attack_count, prev_end=at)
            return row
        except IntegrityError:
            row = (db.query(AddressDomain)
                   .filter(AddressDomain.ip_address == ip_text,
                           AddressDomain.domain == main).first())
            if row is None:
                return None
    if count_is_window_snapshot:
        if degraded:
            # 降级轮次：不累增量、不推进水位（夜评 P1-8）
            delta = 0
        elif rule_key:
            _snap, _prev_end = get_watermark_or_legacy(
                db, "address_domain", f"{ip_text}|{main}", rule_key,
                row.last_window_count, row.last_attack_at)
            if _snap is None:
                # 该规则首见此关联：行已有历史，只建基线不虚加
                # 整窗（另一规则已计过重叠部分）
                delta, _mode = window_delta(
                    0, attack_count,
                    prev_end=row.last_attack_at or at,
                    window_start=window_start)
            else:
                delta, _mode = window_delta(
                    _snap, attack_count,
                    prev_end=_prev_end or row.last_attack_at,
                    window_start=window_start)
            set_watermark(db, "address_domain", f"{ip_text}|{main}",
                          rule_key, attack_count, prev_end=at)
            row.attack_count = (row.attack_count or 0) + delta
            row.last_window_count = max(int(attack_count or 0), 0)
        else:
            delta, _mode = window_delta(
                row.last_window_count, attack_count,
                prev_end=row.last_attack_at,
                window_start=window_start)
            row.attack_count = (row.attack_count or 0) + delta
            row.last_window_count = max(int(attack_count or 0), 0)
    else:
        delta = max(int(attack_count or 0), 0)
        row.attack_count = (row.attack_count or 0) + delta
    if at and (row.last_attack_at is None or at > row.last_attack_at):
        row.last_attack_at = at
    _add_daily(db, ip_text, main, delta, at)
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


def all_domain_names_for_ips(db: Session, ips: Iterable[str],
                             daily_since=None, daily_until=None) -> dict:
    """按 IP 反查全部关联域名（主域名去重排序）：{ip: [domain]}。

    合并三处证据，缺一处都会漏封：address_domains 关联表、
    addresses 台账存量域名、address_domain_daily 逐日计数域名
    （逐日有行而关联表缺行时攻击图能查到、列表/封堵不能漏）。
    daily_since/until 给出时逐日只认窗口内行（态势列表与所选
    窗口同口径）；不给时认全部逐日行（封堵下发宁全勿漏）。
    不按白名单/最近攻击时间过滤：调用方已决定这些 IP 要展示
    或封堵，域名必须全。
    """
    ip_list = sorted({str(i).strip() for i in ips if str(i or "").strip()})
    if not ip_list:
        return {}
    out = {ip: set() for ip in ip_list}
    for ip, rows in domains_for_ips(db, ip_list).items():
        for row in rows:
            main = main_domain(row.get("domain"))
            if main:
                out[ip].add(main)
    query = (db.query(AddressDomainDaily.ip_address,
                      AddressDomainDaily.domain)
             .filter(AddressDomainDaily.ip_address.in_(ip_list),
                     AddressDomainDaily.attack_count > 0))
    if daily_since is not None:
        query = query.filter(
            AddressDomainDaily.stat_date >= daily_since)
    if daily_until is not None:
        query = query.filter(
            AddressDomainDaily.stat_date < daily_until)
    for ip, domain in query.distinct().all():
        main = main_domain(domain)
        if main and ip in out:
            out[ip].add(main)
    return {ip: sorted(domains) for ip, domains in out.items()}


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
