"""Общие для страницы и отчёта расчёты главной: состав источников (без повторных подключений одного KSC) и лицензии с общими пулами."""
from __future__ import annotations

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..eol.os_labels import label_join, os_display
from ..licensing import pools as LP
from ..ksc.hosts import ip_str
from ..models import EolFinding, EolHost, EolOsLabel, EolState, KscSource, LicenseOverride, LicenseRecord, LicenseState, ZcHost, ZcSource, utcnow
from ..search import local_like
from ..services.sources import deduplicate_sources
from . import kes_patch

DB_METRICS = {"crit_vuln": "Устройства с критическими уязвимостями", "eol_os": "Устройства с ОС, поддержка которой закончилась", "eol_apps": "Устройства с программами без поддержки",
              "kes_patch": "Ошибки установки обновлений Kaspersky"}


async def licenses_block(db: AsyncSession, srcs: list[KscSource]) -> dict:
    ids = [s.id for s in srcs]
    names = {s.id: s.name for s in srcs}
    rows = (await db.execute(select(LicenseRecord).where(LicenseRecord.source_id.in_(ids)))).scalars().all()
    ov = {(str(o.source_id), o.lic_key): o.pool for o in (await db.execute(select(LicenseOverride).where(LicenseOverride.source_id.in_(ids)))).scalars()}
    states = {st.source_id: st for st in (await db.execute(select(LicenseState).where(LicenseState.source_id.in_(ids)))).scalars()}
    recs = [{"source_id": r.source_id, "source_name": names.get(r.source_id, ""), "lic_key": r.lic_key, "origin": r.origin, "product": r.product, "kind": r.kind, "expires_at": r.expires_at,
             "limit_n": r.limit_n, "used_n": r.used_n, "state": _state(r), "fp": r.fp, "note": r.note, "updated_at": r.updated_at} for r in rows]
    groups = LP.merge(recs, ov)
    tot = LP.totals(groups)
    by_src = {}
    for s in srcs:
        mine = [g for g in LP.merge([r for r in recs if r["source_id"] == s.id], ov)]
        t = LP.totals(mine)
        st = states.get(s.id)
        by_src[str(s.id)] = {"limit": t["limit"], "used": t["used"], "free": t["free"], "groups": t["groups"], "expired": t["expired"], "unknown": t["unknown"], "unknown_limit": t["unknown_limit"], "polled_at": st.polled_at if st else None, "error": st.error if st else None,
                             "note": ((st.diag or {}).get("note") if st and st.diag else None) or None}
    return {"totals": tot, "groups": groups, "by_source": by_src}


def _state(r: LicenseRecord) -> str:
    """Состояние на сегодня: срок считается заново при каждом запросе, сохранённое значение нужно только для «бессрочной» (в базе она без даты)."""
    if r.expires_at is None:
        return "perpetual" if r.state == "perpetual" else "unknown"
    now = utcnow()
    return "expired" if r.expires_at <= now else "expiring" if (r.expires_at - now).days <= 60 else "active"




def generation_filter(model, gens):
    return or_(*(and_(model.source_id == sid, model.gen == gen) for sid, gen in gens.items()))


def eol_matches(gens, days):
    H, E, F = ZcHost, EolHost, EolFinding
    return (select(H.source_id, H.host_id, E.kind, E.subject, E.version)
            .join(E, and_(H.source_id == E.source_id, H.host_id == E.host_id))
            .join(F, and_(F.source_id == E.source_id, F.kind == E.kind, F.subject == E.subject, F.version == E.version))
            .where(generation_filter(H, gens), H.days_since <= days, F.status == "eol"))


async def eol_security(db, gens, days):
    if not gens:
        return {}
    matches = eol_matches(gens, days).subquery()
    hosts = select(matches.c.kind, matches.c.source_id, matches.c.host_id).distinct().subquery()
    products = select(matches.c.kind, matches.c.source_id, matches.c.subject, matches.c.version).distinct().subquery()
    host_counts = dict((await db.execute(select(hosts.c.kind, func.count()).group_by(hosts.c.kind))).all())
    item_counts = dict((await db.execute(select(products.c.kind, func.count()).group_by(products.c.kind))).all())
    return {f"{kind}_{key}": values.get(kind, 0)
            for kind in ("os", "app") for key, values in (("devices", host_counts), ("items", item_counts))}


async def _db_hosts(db: AsyncSession, srcs: list[KscSource], metric: str, days: int, q: str, sort: str, desc: bool, offset: int, limit: int, *, known_total: int | None = None) -> dict:
    scope, _ = deduplicate_sources(srcs)
    if metric == "kes_patch":
        return {**await kes_patch.page(db, scope, days, q, sort, desc, offset, limit), "title": DB_METRICS[metric]}
    names = {s.id: s.name for s in scope}
    gens = {sid: int(g) for sid, g in (await db.execute(select(ZcSource.source_id, ZcSource.gen).where(ZcSource.source_id.in_(list(names)), ZcSource.gen > 0))).all()}
    if metric != "crit_vuln":
        ready = set(await db.scalars(select(EolState.source_id).where(EolState.source_id.in_(gens), EolState.computed_at.is_not(None))))
        gens = {sid: gen for sid, gen in gens.items() if sid in ready}
    errors = [{"id": str(sid), "name": name, "error": "Подготовленные данные ещё не готовы"} for sid, name in names.items() if sid not in gens]
    meta = {"offset": offset, "limit": limit, "title": DB_METRICS[metric], "errors": errors}
    if not gens:
        return {"items": [], "total": 0, **meta}
    H = ZcHost
    cond = [generation_filter(H, gens), H.days_since <= days]
    display = os_display(H)
    cols = (H.source_id, H.host_id, H.name, H.ip_num, display.label("os"), H.last_connected, H.days_since, H.online, H.data)
    joined = H.__table__.outerjoin(EolOsLabel, label_join(H))
    if sort == "source":
        joined = joined.join(KscSource, KscSource.id == H.source_id)
    if metric == "crit_vuln":
        base = select(*cols).select_from(joined).where(H.k_crit > 0)
    else:
        kind = "os" if metric == "eol_os" else "app"
        matches = eol_matches(gens, days).where(EolHost.kind == kind).subquery()
        sub = select(matches.c.source_id, matches.c.host_id).distinct().subquery()
        base = select(*cols).select_from(joined.join(sub, and_(H.source_id == sub.c.source_id, H.host_id == sub.c.host_id)))
    cond_all = cond
    if q:
        needle = local_like(q)                       # «web_01» ищется как есть (а не «web01»), «*» — маска; общие правила search.py
        if needle is not None:
            cond_all = cond + [or_(func.lower(H.name).like(needle, escape="\\"), H.search.like(needle, escape="\\"))]
    if known_total is None:
        known_total = int(await db.scalar(select(func.count()).select_from(base.where(*cond_all).subquery())))
    order = {"name": func.lower(H.name), "ip": H.ip_num, "os": func.lower(display), "last_connected": H.last_connected,
             "group": func.lower(H.data["group"].as_string()), "source": func.lower(KscSource.name), "online": H.online}[sort]
    rows = (await db.execute(base.where(*cond_all).order_by((order.desc() if desc else order.asc()).nulls_last(), H.host_id, H.source_id).offset(offset).limit(limit))).all()
    items = [{"host_id": r.host_id, "name": r.name, "ip": ip_str(r.ip_num), "os": r.os, "group": (r.data or {}).get("group", ""), "last_connected": r.last_connected, "days_since_connection": r.days_since,
              "online": r.online, "source_id": str(r.source_id), "source": names.get(r.source_id, "")} for r in rows]
    return {"items": items, "total": known_total, **meta}


