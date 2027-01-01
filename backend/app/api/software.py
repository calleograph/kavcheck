"""Реестр ПО: исходные записи KSC, группировка по правилам, компьютеры с выбранными программами."""
from __future__ import annotations

from typing import Annotated

import asyncio
from collections import defaultdict, deque
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.deps import SessionUser, current_source, get_db, is_all, require_user, source_scope
from ..bi.read import attach_owners
from ..ksc import hosts as H
from ..ksc import queries as q
from ..ksc import software as S
from ..ksc.driver import KscError
from ..ksc.grouping import Rule
from ..models import GroupingRule, KscSource
from ..services.sources import deduplicate_sources
from .schemas import CalendarDate, ReportParams
from .vulns import _ksc

router = APIRouter(prefix="/software", tags=["software"])


async def load_rule(db: AsyncSession, key: str) -> Rule:
    row = (await db.execute(select(GroupingRule).where(GroupingRule.key == key, GroupingRule.enabled.is_(True)))).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Правило группировки не найдено")
    return Rule(row.key, row.name, row.name_like, row.name_regex, row.branch_regex, row.branch_parts, row.exclude_regex)


async def _registry_scope(request, sources, *, offset, limit, sort, desc, active_days, filters):
    cache = request.app.state.cache
    settings = request.app.state.settings
    clients = {}
    errors = {}

    async def count(i):
        try:
            clients[i] = request.app.state.sources.client(sources[i])
            n, _ = await cache.get((str(sources[i].id), "registry_count", active_days, *filters.values()), settings.cache_ttl_seconds,
                                   lambda: S.registry_count(clients[i], active_days=active_days, **filters))
        except KscError as exc:
            errors[i] = exc.message
            return 0
        return n

    totals = await asyncio.gather(*(count(i) for i in range(len(sources))))
    buffers = [deque() for _ in sources]
    cursor = [0] * len(sources)
    column = "sort_value" if sort in ("installs", "hosts") else sort if sort in {"name", "publisher", "version", "first_seen"} else "name"

    async def refill(i):
        size = min(max(100, limit), totals[i] - cursor[i])
        if size <= 0:
            return
        def read(at=cursor[i]):
            return S.registry_rows(clients[i], offset=at, limit=size, sort=sort, desc=desc, binary=True, active_days=active_days, **filters)

        try:
            rows, _ = await cache.get((str(sources[i].id), "registry_rows", cursor[i], size, sort, desc, active_days, *filters.values()), settings.cache_ttl_seconds, read)
        except KscError as exc:
            errors[i] = exc.message
            cursor[i] = totals[i]
            return
        buffers[i].extend(rows)
        cursor[i] += len(rows) if len(rows) == size else totals[i]

    def order(i):
        value = buffers[i][0].get(column)
        key = (value is not None, (value or "").encode("utf-16-le")) if column in ("name", "publisher", "version") else (value is not None, value)
        return key, -i if desc else i

    await asyncio.gather(*(refill(i) for i in range(len(sources))))
    selected = []
    skipped = 0
    choose = max if desc else min
    while len(selected) < limit and (indices := [i for i, buf in enumerate(buffers) if buf]):
        i = choose(indices, key=order)
        row = buffers[i].popleft()
        if skipped < offset:
            skipped += 1
        else:
            selected.append((i, row))
        if not buffers[i] and len(selected) < limit:
            await refill(i)
    by_source = defaultdict(list)
    for i, row in selected:
        by_source[i].append(int(row["product_id"]))

    async def counts(i):
        try:
            got, _ = await cache.get((str(sources[i].id), "registry_installs", tuple(by_source[i]), active_days), settings.cache_ttl_seconds,
                                     lambda: S.install_counts(clients[i], by_source[i], active_days))
            return got
        except KscError as exc:
            errors[i] = exc.message
            return {}

    installs = dict(zip(by_source, await asyncio.gather(*(counts(i) for i in by_source))))
    items = [{**S.product_row(row, installs[i]), "source_id": str(sources[i].id), "source": sources[i].name} for i, row in selected if i not in errors]
    return {"items": items, "total": sum(n for i, n in enumerate(totals) if i not in errors), "offset": offset, "limit": limit,
            "source_errors": [{"source_id": str(sources[i].id), "source": sources[i].name, "error": error} for i, error in errors.items()]}


@router.get("")
async def registry(request: Request, q_: str = Query("", alias="q", max_length=200), publisher: str = Query("", max_length=200), version: str = Query("", max_length=100),
                   platform: str = Query("", pattern=r"^(windows|linux)?$"), installed_only: bool = True, sort: str = Query("name"), desc: bool = False, all_hosts: bool = False,
                   first_from: Annotated[CalendarDate | None, Query()] = None, first_to: Annotated[CalendarDate | None, Query()] = None,
                   installs_min: int | None = Query(None, ge=0, le=2**31 - 1), installs_max: int | None = Query(None, ge=0, le=2**31 - 1),
                   computers_min: int | None = Query(None, ge=0, le=2**31 - 1), computers_max: int | None = Query(None, ge=0, le=2**31 - 1),
                   offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500), su: SessionUser = Depends(require_user), sources: list[KscSource] = Depends(source_scope),
                   db: AsyncSession = Depends(get_db)):
    """Исходный реестр программ KSC: название, версия, производитель, установок и уникальных компьютеров (активных — по глобальному фильтру). Постранично."""
    general = await request.app.state.settings_svc.get(db, "general")
    active_days = None if all_hosts else general.activity_days
    size = min(limit, request.app.state.settings.ksc_page_max)
    filters = dict(qtext=q_, publisher=publisher, version=version, platform=platform, installed_only=installed_only,
                   first_from=first_from, first_to=first_to, installs_min=installs_min, installs_max=installs_max, computers_min=computers_min, computers_max=computers_max)
    try:
        if is_all(request):
            sources, _ = deduplicate_sources(sources)
            out = await _registry_scope(request, sources, offset=offset, limit=size, sort=sort, desc=desc, active_days=active_days, filters=filters)
        else:
            client = request.app.state.sources.client(sources[0])
            out, _ = await request.app.state.cache.get((str(sources[0].id), "registry_page", offset, size, sort, desc, active_days, *filters.values()), request.app.state.settings.cache_ttl_seconds,
                                                       lambda: S.registry_page(client, offset=offset, limit=size, sort=sort, desc=desc, active_days=active_days, **filters))
        out = {**out, "activity_days": general.activity_days}     # ответ из кэша не изменяется
        return out
    except KscError as exc:
        raise _ksc(exc) from None


@router.get("/rules")
async def rules(db: AsyncSession = Depends(get_db), su: SessionUser = Depends(require_user)):
    rows = (await db.execute(select(GroupingRule).where(GroupingRule.enabled.is_(True)).order_by(GroupingRule.builtin.desc(), GroupingRule.name))).scalars().all()
    return {"items": [{"key": r.key, "name": r.name, "description": r.description, "builtin": r.builtin} for r in rows]}


@router.get("/grouped/{rule_key}")
async def grouped(rule_key: str, request: Request, platform: str = Query("", pattern=r"^(windows|linux)?$"), su: SessionUser = Depends(require_user),
                  src: KscSource = Depends(current_source), db: AsyncSession = Depends(get_db)):
    """Логическая группировка: продукт → ветки версий → пакеты. Исходные записи остаются доступны (packages)."""
    rule = await load_rule(db, rule_key)
    try:
        out = await S.grouped_view(request.app.state.sources.client(src), rule, platform=platform)
    except KscError as exc:
        raise _ksc(exc) from None
    out["fetched_at"] = datetime.now(timezone.utc)
    return out


@router.post("/hosts")
async def hosts_for_selection(request: Request, body: ReportParams, offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500),
                              su: SessionUser = Depends(require_user), sources: list[KscSource] = Depends(source_scope), db: AsyncSession = Depends(get_db)):
    """Компьютеры с выбранными программами и версиями (быстрый просмотр, до предела страницы). Полный список — фоновый отчёт."""
    from ..reports import builder  # noqa: PLC0415

    rule = await load_rule(db, body.rule) if body.rule else None
    general = await request.app.state.settings_svc.get(db, "general")
    rcfg = await request.app.state.settings_svc.get(db, "reports")
    params = body.model_dump(exclude={"install_host_sort", "install_host_desc"})
    if params.get("active_days") is None:
        params["active_days"] = general.activity_days
    settings = request.app.state.settings

    sources, _ = deduplicate_sources(sources)
    cap = min(settings.ksc_max_rows, 20_000)
    try:
        scopes = builder.software_params(params, sources)
    except KscError as exc:
        raise _ksc(exc) from None

    async def read(src, picked):
        client = request.app.state.sources.client(src)

        def work():
            from ..ksc.driver import Session

            with Session(request.app.state.sources.params(src)) as conn:
                return builder.build_software(conn, picked, rule, max_rows=cap, exclude_slaves=rcfg.exclude_slave_servers, progress=lambda _t: None, cancelled=lambda: False)

        async def make():
            async with client._sem:                  # один слот источника на всё построение
                return await asyncio.to_thread(work)

        key = (str(src.id), "software_hosts", json.dumps(picked, sort_keys=True, default=str), rcfg.exclude_slave_servers)
        (rows, summary), _at = await request.app.state.cache.get(key, settings.cache_ttl_seconds, make)
        return src, rows, summary

    await db.commit()
    try:
        results = await asyncio.gather(*(read(src, picked) for src, picked in scopes))
        rows, summary = builder.merge_software(results, cap)
    except KscError as exc:
        raise _ksc(exc) from None
    hosts = builder.installation_hosts(rows, body.install_host_sort, body.install_host_desc)
    page = [{**group[0], "versions": [{k: row[k] for k in ("app_name", "app_version", "compared_version", "branch")} for row in group]}
            for group in hosts[offset:offset + limit]]
    for src, _picked in scopes:
        await attach_owners(db, [r for r in page if r["source_id"] == str(src.id)], source_id=src.id, pd=su.is_analyst)
    return {"items": page, "total": len(hosts), "offset": offset, "limit": limit, "summary": {k: v for k, v in summary.items() if k != "branches"},
            "branches": summary["branches"], "fetched_at": summary["fetched_at"]}


@router.get("/{product_id}/hosts")
async def product_hosts(product_id: int, request: Request, zone: str = Query("", max_length=40), su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source), db: AsyncSession = Depends(get_db)):
    """Компьютеры, на которых установлена одна запись реестра (до 5000)."""
    client = request.app.state.sources.client(src)
    general = await request.app.state.settings_svc.get(db, "general")
    try:
        installs = await client.run(q.INSTALLS_BY_PRODUCTS.format(ids=str(int(product_id))), {"offset": 0, "limit": 5000}, max_rows=5000)
        ids = sorted({int(i["host_id"]) for i in installs})
        hosts: dict[int, dict] = {}
        for k in range(0, len(ids), 500):
            for h in await client.run(q.HOSTS_BY_IDS.format(ids=q.ids_list(ids[k:k + 500])), max_rows=1000):
                hosts[int(h["host_id"])] = h
        groups = await H.groups_map(client)
    except KscError as exc:
        raise _ksc(exc) from None
    now = datetime.now(timezone.utc)
    items = []
    for i in installs:
        h = hosts.get(int(i["host_id"]))
        if h is None:
            continue
        items.append({**H.host_row(h, groups, now), "install_date": i.get("install_date"), "install_id": int(i["install_id"])})
    if zone:
        from .zones import zone_host_ids  # noqa: PLC0415

        zids = await zone_host_ids(request, db, src, zone)
        items = [r for r in items if r["host_id"] in zids]
    items.sort(key=lambda r: r["name"].lower())
    active = sum(1 for r in items if r["days_since_connection"] is not None and r["days_since_connection"] <= general.activity_days)
    await attach_owners(db, items, source_id=src.id, pd=su.is_analyst)
    return {"items": items, "total": len(items), "active": active, "inactive": len(items) - active, "activity_days": general.activity_days, "fetched_at": now}


_ = Body
