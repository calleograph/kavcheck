"""Уязвимости, подтверждённые KSC: компьютеры, отсортированные по опасности, уязвимые программы и карточка компьютера.

Тяжёлая часть (агрегирование vapm_vulnerability_occurence) выполняется одним запросом на SQL Server и кэшируется в памяти процесса
(cache_ttl_seconds); фильтры по имени, группе, уровню и сортировка — по кэшированному набору; в браузер уходит только страница."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.deps import SessionUser, current_source, get_db, is_all, require_user, source_scope
from ..bi.read import attach_owners
from ..ksc import hosts as H
from ..ksc import queries as q
from ..ksc import vulns as V
from ..ksc.driver import KscError
from ..models import KscSource
from ..services.sources import deduplicate_sources
from ..search import any_field, matcher

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])
SEV_PARAM = {"critical": 4, "high": 2, "warning": 1}


def _ksc(exc: KscError) -> HTTPException:
    return HTTPException(status_code=502 if exc.code in ("connect", "auth", "query") else 422, detail={"code": exc.code, "message": exc.message})


def unsupported(src: KscSource, feature: str = "vulnerabilities") -> list[str] | None:
    feats = (src.last_check or {}).get("features") or {}
    f = feats.get(feature)
    return f.get("missing") if f and not f.get("ok", True) else None


async def groups_cached(request: Request, src: KscSource) -> dict[int, dict]:
    cache = request.app.state.cache
    val, _ = await cache.get((str(src.id), "groups"), request.app.state.settings.cache_ttl_seconds, lambda: H.groups_map(request.app.state.sources.client(src)))
    return val


async def read_scope(sources, read, *, multi: bool):
    """Получаем срез источников параллельно, сохраняя различие между пустым и недоступным."""
    async def one(src):
        if miss := unsupported(src):
            return src, [], None, ", ".join(miss)
        try:
            rows, at = await read(src)
        except KscError as exc:
            if not multi:
                raise
            return src, [], None, exc.message
        return src, rows, at, None

    try:
        parts = await asyncio.gather(*(one(src) for src in sources))
    except KscError as exc:
        raise _ksc(exc) from None
    good = [(src, rows, at) for src, rows, at, error in parts if error is None]
    failures = [{"source_id": str(src.id), "source": src.name, "error": error} for src, _rows, _at, error in parts if error is not None]
    return good, failures


def scoped_row(row: dict, src: KscSource, multi: bool) -> dict:
    return {**row, "source_id": str(src.id), "source": src.name} if multi else row


def oldest(parts):
    return datetime.fromtimestamp(min((at for _src, _rows, at in parts), default=datetime.now(timezone.utc).timestamp()), timezone.utc)


@router.get("/hosts")
async def hosts(request: Request, q_: str = Query("", alias="q", max_length=200), group: str = Query("", max_length=200), product: str = Query("", max_length=200),
                product_id: int | None = Query(None, ge=1), product_name: str | None = Query(None, max_length=300), cve: str = Query("", max_length=100),
                descr_id: int | None = Query(None, ge=1, le=2**31 - 1),
                severity: str = Query("", pattern=r"^(|critical|high|warning)$"), patchable: bool = False,
                sort: str = Query("risk", pattern=r"^(risk|total|critical|high|name|last_connected|patchable)$"), desc: bool = True, all_hosts: bool = False, zone: str = Query("", max_length=40),
                offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500), refresh: bool = False,
                su: SessionUser = Depends(require_user), sources: list[KscSource] = Depends(source_scope), db: AsyncSession = Depends(get_db)):
    """Компьютеры с действующими уязвимостями: по умолчанию сначала самые проблемные (критические, затем высокие, затем всего)."""
    multi = is_all(request)
    sources, _ = deduplicate_sources(sources)
    miss = unsupported(sources[0]) if not multi else None
    if miss:
        return {"items": [], "total": 0, "offset": offset, "limit": limit, "unsupported": miss, "summary": None}
    if len(sources) > 1 and (product_id is not None or descr_id is not None):
        raise HTTPException(status_code=422, detail="Для записи KSC укажите её источник.")
    general = await request.app.state.settings_svc.get(db, "general")
    rcfg = await request.app.state.settings_svc.get(db, "reports")
    filters = {"cve": cve, "product": product, "product_id": product_id, "product_name": product_name, "descr_id": descr_id}

    async def read(src):
        client = request.app.state.sources.client(src)

        async def make() -> list[dict]:
            rows, groups = await asyncio.gather(V.hosts_aggregate(client, **filters), groups_cached(request, src))
            now = datetime.now(timezone.utc)
            out = []
            for r in rows:
                if rcfg.exclude_slave_servers and r.get("is_slave"):
                    continue
                h = H.host_row(r, groups, now)
                out.append({**{k: h[k] for k in ("host_id", "name", "fqdn", "ip", "os", "os_version", "group", "last_connected", "days_since_connection", "activity")},
                            **{k: int(r.get(k) or 0) for k in ("critical", "high", "warning", "total", "patchable", "products")}, "last_detected": r.get("last_detected"),
                            "_search": (h["name"], h["fqdn"], h["ip"])})
            return out

        key = (str(src.id), "vuln_hosts", *filters.values(), rcfg.exclude_slave_servers)
        return await request.app.state.cache.get(key, request.app.state.settings.cache_ttl_seconds, make, refresh=refresh, swr=request.app.state.settings.cache_swr_seconds)

    parts, failures = await read_scope(sources, read, multi=multi)
    items, hidden = [], 0
    needle, gneedle = any_field(q_), matcher(group)
    if zone:
        from .zones import zone_host_ids

    for src, rows, _at in parts:
        zids = await zone_host_ids(request, db, src, zone) if zone else None
        for i in rows:
            if zids is not None and i["host_id"] not in zids:
                continue
            if not all_hosts and (i["days_since_connection"] is None or i["days_since_connection"] > general.activity_days):
                hidden += 1
                continue
            items.append(scoped_row(i, src, multi))

    scoped_items = items
    if needle:
        items = [i for i in items if needle(*i["_search"])]
    if gneedle:
        items = [i for i in items if gneedle(i["group"])]
    if severity:
        items = [i for i in items if i[severity] > 0]
    if patchable:
        items = [i for i in items if i["patchable"] > 0]
    summary_items = items if multi else scoped_items
    summary = {"hosts": len(summary_items), "hidden_hosts": hidden, "total": sum(i["total"] for i in summary_items), "critical_hosts": sum(1 for i in summary_items if i["critical"]),
               "high_hosts": sum(1 for i in summary_items if i["high"]), "warning_hosts": sum(1 for i in summary_items if i["warning"]),
               "critical": sum(i["critical"] for i in summary_items), "high": sum(i["high"] for i in summary_items), "warning": sum(i["warning"] for i in summary_items),
               "patchable": sum(i["patchable"] for i in summary_items), "activity_days": general.activity_days,
               "fetched_at": oldest(parts)}
    keyf = {"risk": lambda i: (i["critical"], i["high"], i["total"]), "total": lambda i: i["total"], "critical": lambda i: i["critical"], "high": lambda i: i["high"],
            "patchable": lambda i: i["patchable"], "name": lambda i: i["name"].lower(),
            "last_connected": lambda i: i["last_connected"] or datetime.min.replace(tzinfo=timezone.utc)}[sort]
    items.sort(key=keyf, reverse=desc if sort != "name" else not desc)
    page = [{k: v for k, v in i.items() if k != "_search"} for i in items[offset:offset + limit]]
    from .zones import zone_labels  # noqa: PLC0415

    for src, _rows, _at in parts:
        source_rows = [r for r in page if r.get("source_id", str(src.id)) == str(src.id)]
        if source_rows:
            await zone_labels(db, src, source_rows)
            await attach_owners(db, source_rows, source_id=src.id, pd=su.is_analyst)
    return {"items": page, "total": len(items), "offset": offset, "limit": limit,
            "summary": summary if parts else None, "source_errors": failures}


@router.get("/list")
async def vulnerabilities(request: Request, q_: str = Query("", alias="q", max_length=200), severity: str = Query("", pattern=r"^(|critical|high|warning)$"), patchable: bool = False,
                          sort: str = Query("risk", pattern=r"^(risk|hosts|total|name|detected)$"), desc: bool = True, all_hosts: bool = False,
                          offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500), refresh: bool = False,
                          su: SessionUser = Depends(require_user), sources: list[KscSource] = Depends(source_scope), db: AsyncSession = Depends(get_db)):
    """Уязвимости, найденные KSC: по одной строке на уязвимость (KLA) с CVE, затронутыми программами и числом компьютеров — для выбора и отчётов."""
    multi = is_all(request)
    sources, _ = deduplicate_sources(sources)
    miss = unsupported(sources[0]) if not multi else None
    if miss:
        return {"items": [], "total": 0, "offset": offset, "limit": limit, "unsupported": miss}
    general = await request.app.state.settings_svc.get(db, "general")
    rcfg = await request.app.state.settings_svc.get(db, "reports")
    days = None if all_hosts else general.activity_days

    async def read(src):
        client = request.app.state.sources.client(src)
        key = (str(src.id), "vuln_list", days, rcfg.exclude_slave_servers)
        return await request.app.state.cache.get(key, request.app.state.settings.cache_ttl_seconds,
                                                 lambda: V.descr_list(client, active_days=days, exclude_slaves=rcfg.exclude_slave_servers),
                                                 refresh=refresh, swr=request.app.state.settings.cache_swr_seconds)

    parts, failures = await read_scope(sources, read, multi=multi)
    items = [scoped_row(r, src, multi) for src, rows, _at in parts for r in rows]
    needle = any_field(q_)
    if needle:
        items = [i for i in items if needle(i["kla_id"], *i["cve"], *i["products"])]
    if severity:
        items = [i for i in items if i["severity"] == severity]
    if patchable:
        items = [i for i in items if i["patchable"] > 0]
    rank = {"critical": 3, "high": 2, "warning": 1}
    keyf = {"risk": lambda i: (rank[i["severity"]], i["hosts"], i["total"]), "hosts": lambda i: i["hosts"], "total": lambda i: i["total"], "name": lambda i: i["kla_id"],
            "detected": lambda i: i["last_detected"] or datetime.min.replace(tzinfo=timezone.utc)}[sort]
    items = sorted(items, key=keyf, reverse=desc if sort != "name" else not desc)
    summary = {"vulns": len(items), "critical": sum(1 for i in items if i["severity"] == "critical"), "high": sum(1 for i in items if i["severity"] == "high"),
               "warning": sum(1 for i in items if i["severity"] == "warning"), "patchable": sum(1 for i in items if i["patchable"]), "activity_days": general.activity_days,
               "fetched_at": oldest(parts)}
    return {"items": items[offset:offset + limit], "total": len(items), "offset": offset, "limit": limit, "summary": summary if parts else None, "source_errors": failures}


@router.get("/products")
async def products(request: Request, q_: str = Query("", alias="q", max_length=200), cve: str = Query("", max_length=100),
                   severity: str = Query("", pattern=r"^(|critical|high|warning)$"), sort: str = Query("risk", pattern=r"^(risk|hosts|total|name)$"), desc: bool = True,
                   all_hosts: bool = False, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500), refresh: bool = False,
                   su: SessionUser = Depends(require_user), sources: list[KscSource] = Depends(source_scope), db: AsyncSession = Depends(get_db)):
    """Уязвимые программы: сколько компьютеров затронуто, сколько уязвимостей по уровням опасности."""
    multi = is_all(request)
    sources, _ = deduplicate_sources(sources)
    miss = unsupported(sources[0]) if not multi else None
    if miss:
        return {"items": [], "total": 0, "offset": offset, "limit": limit, "unsupported": miss}
    general = await request.app.state.settings_svc.get(db, "general")
    rcfg = await request.app.state.settings_svc.get(db, "reports")
    days = None if all_hosts else general.activity_days

    async def read(src):
        client = request.app.state.sources.client(src)
        key = (str(src.id), "vuln_products", cve, days, rcfg.exclude_slave_servers)
        return await request.app.state.cache.get(key, request.app.state.settings.cache_ttl_seconds,
                                                 lambda: V.products_aggregate(client, active_days=days, exclude_slaves=rcfg.exclude_slave_servers, cve=cve),
                                                 refresh=refresh, swr=request.app.state.settings.cache_swr_seconds)

    parts, failures = await read_scope(sources, read, multi=multi)
    items = [scoped_row({"product_id": int(r["vp_id"] or 0) or None, "name": r.get("name") or "(не определена)",
                         **{k: int(r.get(k) or 0) for k in ("hosts", "vulns", "critical", "high", "warning", "total", "patchable")},
                         "last_detected": r.get("last_detected")}, src, multi) for src, rows, _at in parts for r in rows]
    if (f := matcher(q_)):
        items = [i for i in items if f(i["name"])]
    if severity:
        items = [i for i in items if i[severity] > 0]
    keyf = {"risk": lambda i: (i["critical"] > 0, i["high"] > 0, i["hosts"], i["total"]), "hosts": lambda i: i["hosts"], "total": lambda i: i["total"],
            "name": lambda i: i["name"].lower()}[sort]
    items.sort(key=keyf, reverse=desc if sort != "name" else not desc)
    return {"items": items[offset:offset + limit], "total": len(items), "offset": offset, "limit": limit, "fetched_at": oldest(parts),
            "activity_days": general.activity_days, "source_errors": failures}


@router.get("/hosts/{host_id}")
async def host_vulns(host_id: int, request: Request, su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source)):
    """Карточка компьютера: все действующие уязвимости с программой, версией, CVE, бюллетенями, KB и наличием исправления."""
    miss = unsupported(src)
    if miss:
        return {"items": [], "unsupported": miss}
    client = request.app.state.sources.client(src)
    try:
        rows = await client.run(q.HOST_ONE, {"id": host_id}, max_rows=1)
        if not rows:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        groups = await groups_cached(request, src)
        items = await V.on_host(client, host_id)
    except KscError as exc:
        raise _ksc(exc) from None
    now = datetime.now(timezone.utc)
    h = H.host_row(rows[0], groups, now)
    counts = {k: sum(1 for i in items if i["severity"] == k) for k in ("critical", "high", "warning")}
    return {"host": {k: h[k] for k in ("host_id", "name", "fqdn", "ip", "os", "os_version", "group", "last_connected", "days_since_connection", "activity")},
            "items": items, "counts": counts, "total": len(items), "truncated": len(items) >= V.HOST_VULNS_CAP, "fetched_at": now}
