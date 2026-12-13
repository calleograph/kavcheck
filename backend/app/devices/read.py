"""Чтение списка «Устройства и пользователи» из подготовленных данных зон, наблюдений за пользователями и результатов EOL. KSC не затрагивается."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, exists, func, literal, or_, select, tuple_, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from ..eol.os_labels import attach_os_labels, label_join, os_display
from ..ksc.hosts import connected_bounds
from ..models import DevicesState, DeviceSession, DeviceUser, EolHostStat, EolOsLabel, ZcHost, ZcHostZone, ZcSource, Zone
from ..netsearch import addresses, parse
from ..search import any_of, column_like, local_like

WEEK = timedelta(days=7)


async def zone_names(db: AsyncSession) -> dict[str, str]:
    """Идентификатор зоны → название: в подготовленных данных компьютера хранятся идентификаторы зон."""
    return {str(i): n for i, n in (await db.execute(select(Zone.id, Zone.name))).all()}


def seen_week(cut: datetime):
    """Пользователь «за 7 суток»: замечен в списке вошедших за этот срок либо впервые появился в списках после начала наблюдений (не при первом опросе)."""
    return or_(DeviceUser.last_session_at >= cut, and_(DeviceUser.initial.is_(False), DeviceUser.first_seen_at >= cut))


def search_condition(text: str, sids: list[uuid.UUID]):
    """Единый поиск: имя, FQDN, адрес (число — по диапазону) или логин; несколько значений — любое подходит."""
    toks = parse(text)
    if not toks:
        return None
    conds = []
    for t in toks:
        if t.is_net:
            conds.append(and_(ZcHost.ip_num >= t.lo, ZcHost.ip_num <= t.hi))
        else:
            p = local_like(t.text)                          # `search` хранится строчными (имя, FQDN, адрес): без lower() работает триграммный индекс
            by_login = tuple_(ZcHost.source_id, ZcHost.host_id).in_(select(DeviceUser.source_id, DeviceUser.host_id).where(DeviceUser.source_id.in_(sids), func.lower(DeviceUser.login).like(p, escape="\\")))
            conds.append(or_(func.lower(ZcHost.name).like(p, escape="\\"), ZcHost.search.like(p, escape="\\"), by_login))
    return or_(*conds)


async def list_devices(db: AsyncSession, sids: list[uuid.UUID], src_names: dict, *, q: str = "", zone: str = "", os_q: str = "", user_q: str = "", group_q: str = "", eol: str = "",
                       all_hosts: bool = False, show_service: bool = False, sort: str = "name", desc: bool = False, offset: int = 0, limit: int = 50, now: datetime | None = None,
                       history_limit: int | None = 50, ip: str = "", connected_from: str | None = None, connected_to: str | None = None,
                       week_min: int | None = None, week_max: int | None = None, critical_min: int | None = None, critical_max: int | None = None, host_id: int | None = None, host_matches=None) -> dict:
    """Страница устройств. Отбор и сортировка — по подготовленным данным зон (индексы PostgreSQL); итоги EOL и пользователи читаются только для устройств страницы, а не агрегируются по всему источнику."""
    now = now or datetime.now(timezone.utc)
    cut = now - WEEK
    H, S = ZcHost, EolHostStat
    users_vis = [DeviceUser.kind == "user"] if not show_service else []
    ready = {s.source_id: s for s in (await db.scalars(select(ZcSource).where(ZcSource.source_id.in_(sids), ZcSource.gen > 0))).all()}
    scope = {"not_ready": [src_names.get(sid, str(sid)) for sid in sids if sid not in ready],
             "stale_sources": [src_names.get(sid, str(sid)) for sid, source in ready.items() if source.status == "failed"],
             "snapshot": "|".join(f"{sid}:{ready[sid].gen}" for sid in sorted(ready))}
    if not ready:
        return {"total": 0, "items": [], **scope}
    sc = search_condition(q, list(ready))
    os_text = os_display(H)
    use_eol = bool(eol) or sort == "eol" or critical_min is not None or critical_max is not None
    conditions = [e for e in (sc, any_of(os_q, H.os, os_text), any_of(group_q, H.data["group"].as_string())) if e is not None]
    if host_matches is not None:
        conditions.append(tuple_(H.source_id, H.host_id).in_(host_matches))
    if host_id is not None:
        conditions.append(H.host_id == host_id)
    if ranges := addresses(ip):
        conditions.append(or_(*(H.ip_num.between(t.lo, t.hi) for t in ranges)))
    first, stop = connected_bounds(connected_from, connected_to)
    if first is not None:
        conditions.append(H.last_connected >= first)
    if stop is not None:
        conditions.append(H.last_connected < stop)
    critical = func.coalesce(S.n_crit, 0)
    week_count = (select(func.count()).where(DeviceUser.source_id == H.source_id, DeviceUser.host_id == H.host_id,
                                             DeviceUser.kind == "user", seen_week(cut)).scalar_subquery())
    first_user = (select(func.lower(DeviceUser.login)).where(DeviceUser.source_id == H.source_id, DeviceUser.host_id == H.host_id, *users_vis)
                  .order_by(DeviceUser.session_now.desc(), DeviceUser.last_session_at.desc().nulls_last(), DeviceUser.login).limit(1).scalar_subquery())
    order_of = {"ip": H.ip_num, "os": func.lower(os_text), "group": func.lower(H.data["group"].as_string()), "last_connected": H.last_connected,
                "users": first_user, "week": week_count, "eol": func.coalesce(S.n, 0)}
    for col, low, high in ((week_count, week_min, week_max), (critical, critical_min, critical_max)):
        if low is not None:
            conditions.append(col >= low)
        if high is not None:
            conditions.append(col <= high)

    def conds(sid: uuid.UUID, gen: int) -> tuple:
        j = H.__table__
        if os_q or sort == "os":
            j = j.outerjoin(EolOsLabel, label_join(H))
        if use_eol:
            j = j.outerjoin(S.__table__, and_(S.source_id == H.source_id, S.host_id == H.host_id))
        if zone:
            j = j.join(ZcHostZone.__table__, and_(ZcHostZone.source_id == H.source_id, ZcHostZone.host_id == H.host_id, ZcHostZone.gen == H.gen, ZcHostZone.zone_id == zone))
        w = [H.source_id == sid, H.gen == gen, *conditions]
        if not all_hosts:
            w.append(H.active.is_(True))
        if user_q:
            w.append(exists(select(1).where(DeviceUser.source_id == H.source_id, DeviceUser.host_id == H.host_id, column_like(DeviceUser.login, user_q), *users_vis)))
        if eol == "any":
            w.append(S.n > 0)
        elif eol == "eol":
            w.append(S.w == 3)
        elif eol == "none":
            w.append(S.n.is_(None))
        return j, w

    # итог — по всем источникам; страница — объединение «первые offset+limit строк каждого источника» (по индексам имени и адреса, без сортировки всего источника) с общей сортировкой
    members, counts = [], []
    cols = (H.source_id, H.host_id, H.gen)
    for sid, source in ready.items():
        j, w = conds(sid, source.gen)
        counts.append(select(func.count().label("n")).select_from(j).where(*w))
        order = literal(src_names.get(sid, "").casefold()) if sort == "source" else order_of.get(sort, func.lower(H.name))
        sq = (select(*cols, order.label("k")).select_from(j).where(*w).order_by((order.desc() if desc else order.asc()).nulls_last(), H.host_id).limit(offset + limit).subquery())
        members.append(select(sq))
    c = (counts[0] if len(counts) == 1 else union_all(*counts)).subquery()
    total = int((await db.execute(select(func.sum(c.c.n)))).scalar_one())
    u = (members[0] if len(members) == 1 else union_all(*members)).subquery()
    sort_cols = lambda k, hid, sid: ((k.desc() if desc else k.asc()).nulls_last(), hid, sid)
    page = select(u).order_by(*sort_cols(u.c.k, u.c.host_id, u.c.source_id)).offset(offset).limit(limit).subquery()
    rows = (await db.scalars(select(H).join(page, and_(H.source_id == page.c.source_id, H.host_id == page.c.host_id, H.gen == page.c.gen))
                            .order_by(*sort_cols(page.c.k, page.c.host_id, page.c.source_id)))).all()
    users: dict[tuple, list[DeviceUser]] = {}
    stat: dict[tuple, tuple[int, int, int]] = {}
    if rows:
        keys = [(r.source_id, r.host_id) for r in rows]
        for u in (await db.execute(select(DeviceUser).where(tuple_(DeviceUser.source_id, DeviceUser.host_id).in_(keys), *users_vis)
                                   .order_by(DeviceUser.last_session_at.desc().nulls_last(), DeviceUser.login))).scalars():
            users.setdefault((u.source_id, u.host_id), []).append(u)
        for r in (await db.execute(select(S.source_id, S.host_id, S.n, S.n_crit, S.w).where(tuple_(S.source_id, S.host_id).in_(keys)))).all():
            stat[(r.source_id, r.host_id)] = (int(r.n), int(r.n_crit), int(r.w))
    items = []
    zn = await zone_names(db) if rows else {}
    for r in rows:
        us = users.get((r.source_id, r.host_id), [])
        d = r.data or {}
        cur = [u for u in us if u.session_now]                       # список уже без служебных записей, если они скрыты
        last = next((u for u in us if u.last_session_at and u.kind == "user"), None)
        week = [u for u in us if u.kind == "user" and seen_week_py(u, cut)]
        n, nc, w = stat.get((r.source_id, r.host_id), (0, 0, 0))
        items.append({"source_id": str(r.source_id), "source": src_names.get(r.source_id, ""), "host_id": int(r.host_id), "name": r.name, "ip": d.get("ip", ""), "os": r.os or "", "group": d.get("group", ""),
                      "zones": [zn.get(str(z), str(z)) for z in d.get("zones") or []], "last_connected": r.last_connected, "active": r.active, "online": r.online, "eol": n, "eol_crit": nc, "eol_level": {3: "eol", 2: "extended", 1: "upcoming"}.get(w, ""),
                      "current": [user_out(u) for u in cur], "last_user": user_out(last) if last else None, "week": [user_out(u) for u in week], "week_n": len(week),
                      "history": [user_out(u) for u in us if u not in cur][:history_limit]})
    for sid in ready:
        await attach_os_labels(db, sid, (item for item in items if item["source_id"] == str(sid)))
    return {"total": total, "items": items, **scope}


def seen_week_py(u: DeviceUser, cut: datetime) -> bool:
    ls = u.last_session_at
    fs = u.first_seen_at
    ls = ls.replace(tzinfo=timezone.utc) if ls and ls.tzinfo is None else ls
    fs = fs.replace(tzinfo=timezone.utc) if fs and fs.tzinfo is None else fs
    return bool((ls and ls >= cut) or (not u.initial and fs and fs >= cut))


def user_out(u: DeviceUser) -> dict:
    return {"login": u.login if u.resolved else "", "domain": u.domain, "resolved": u.resolved, "kind": u.kind, "now": u.session_now, "last_session_at": u.last_session_at, "first_seen_at": u.first_seen_at,
            "initial": u.initial, "identity_verified": u.identity_verified}


async def sessions(db: AsyncSession, sid: uuid.UUID, host_id: int, *, limit: int = 200) -> dict:
    """Сеансы пользователей компьютера по наблюдениям (новые сверху): вход и выход — интервалы между опросами, а не точное время из системы."""
    S, U = DeviceSession, DeviceUser
    rows = (await db.execute(select(S, U.login, U.domain, U.last_session_at).join(U, and_(U.source_id == S.source_id, U.host_id == S.host_id, U.user_key == S.user_key))
                             .where(S.source_id == sid, S.host_id == host_id).order_by(S.started_at.desc(), S.id.desc()).limit(limit))).all()
    st = await db.get(DevicesState, sid)
    return {"sessions": [{"login": login, "domain": domain, "start_after": s.start_after, "started_at": s.started_at, "ended_at": s.ended_at, "open": s.ended_at is None,
                          "last_active_at": (last or s.last_active_at) if s.ended_at is None else s.last_active_at} for s, login, domain, last in rows],
            "observed_since": st.first_poll_at if st else None, "polled_at": st.polled_at if st else None}
