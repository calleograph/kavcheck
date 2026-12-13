"""Подготовленные продукты плана устранения, общий отбор для таблицы и отчёта."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import Integer, case, column, func, select, true

from ..models import CatalogProduct as C, EolFinding as E, ProductClass, VdbFinding as F, VdbFindingProduct as FP, VdbVersionHit as V
from ..search import any_of, column_like
from ..sql_filters import range_where
from .classify import CATEGORY_RU
from .search import PROBLEM_EOL, SEV_RANK


class PlanFilters(BaseModel):
    product_key: str = Field(default="", max_length=160)
    new_only: bool = False
    min_severity: Literal["", "critical", "high", "medium", "low"] = ""
    exploited: bool = False
    status: Literal["", "confirmed", "potential", "clarify", "insufficient"] = ""
    category: Literal["", "os", "system", "application", "unclassified"] = ""
    eol: bool = False
    eol_status: Literal["", "eol", "extended", "upcoming", "none"] = ""
    q: str = Field(default="", max_length=200)
    version: str = Field(default="", max_length=200)
    vulns_min: int | None = Field(default=None, ge=0)
    vulns_max: int | None = Field(default=None, ge=0)
    kev_min: int | None = Field(default=None, ge=0)
    kev_max: int | None = Field(default=None, ge=0)
    hosts_min: int | None = Field(default=None, ge=0)
    hosts_max: int | None = Field(default=None, ge=0)
    sort: Literal["risk", "vulns", "kev", "name", "category", "versions", "hosts", "eol"] = "risk"
    desc: bool = True


SEV_PLAN = {4: "Критическая", 3: "Высокая", 2: "Средняя", 1: "Низкая", 0: "Нет данных"}
EOL_RANK = {"eol": 3, "extended": 2, "upcoming": 1}
EOL_NAMES = {"eol": "EOL", "extended": "Расширенная поддержка", "upcoming": "Скоро EOL"}


def _findings(sid, f: PlanFilters):
    cond = [FP.source_id == sid]
    if f.product_key:
        cond.append(FP.product_key == f.product_key)
    if f.category:
        cond.append(FP.category == f.category)
    if f.min_severity:
        cond.append(FP.sev_rank >= SEV_RANK[f.min_severity])
    if f.exploited:
        cond.append(FP.exploited.is_(True))
    if f.status:
        cond.append(FP.status == f.status)
    if f.new_only:
        cond.append(FP.vuln_key.in_(select(F.vuln_key).where(F.source_id == sid, F.seen_at.is_(None))))
    if (needle := any_of(f.q, FP.name, FP.product_key)) is not None:
        cond.append(needle)
    if f.eol or f.eol_status:
        rank = case(EOL_RANK, value=E.status, else_=0)
        support = (select(E.subject, func.max(rank).label("rank"))
                   .where(E.source_id == sid, E.kind == "app", E.status.in_(PROBLEM_EOL)).group_by(E.subject).subquery())
        if f.eol_status == "none":
            cond.append(~FP.product_key.in_(select(support.c.subject)))
        elif f.eol_status:
            cond.append(FP.product_key.in_(select(support.c.subject).where(support.c.rank == EOL_RANK[f.eol_status])))
        else:
            cond.append(FP.product_key.in_(select(support.c.subject)))
    return cond


def _version_rows(db, sid, conditions, keys=None):
    """Версии и активные устройства из подготовленных совпадений и каталога, с устранением повторов по уязвимостям."""
    catalog_type = C.__table__.c.versions.type
    expand = func.jsonb_array_elements if db.bind.dialect.name == "postgresql" else func.json_each
    versions = expand(C.versions).table_valued(column("value", catalog_type), joins_implicitly=True)
    version = versions.c.value["version"].as_string()
    hosts = versions.c.value["hosts_active"].as_integer()
    selected = select(FP.product_key, FP.vuln_key).where(*conditions)
    if keys is not None:
        selected = selected.where(FP.product_key.in_(keys))
    selected = selected.subquery()
    return (select(V.product_key, V.version, func.max(hosts).cast(Integer).label("hosts")).select_from(V)
            .join(selected, (selected.c.product_key == V.product_key) & (selected.c.vuln_key == V.vuln_key))
            .join(C, (C.source_id == sid) & (C.key == V.product_key)).join(versions, true())
            .where(V.source_id == sid, V.version == version, hosts > 0, V.version != "")
            .group_by(V.product_key, V.version))


async def plan_page(db, sid, f: PlanFilters, *, offset=0, limit=50, detailed=False):
    cond = _findings(sid, f)
    kev = func.coalesce(func.sum(case((FP.exploited.is_(True), 1), else_=0)), 0)
    crit = func.coalesce(func.sum(case((FP.sev_rank >= 4, 1), else_=0)), 0)
    agg = (select(FP.product_key, func.max(FP.name).label("name"), func.max(FP.category).label("category"), func.count().label("vulns"),
                  kev.label("kev"), crit.label("critical"), func.max(FP.sev_rank).label("max_sev")).where(*cond).group_by(FP.product_key).subquery())
    filters = range_where(agg.c.vulns, f.vulns_min, f.vulns_max) + range_where(agg.c.kev, f.kev_min, f.kev_max)
    if f.version or f.hosts_min is not None or f.hosts_max is not None:
        versions = _version_rows(db, sid, cond).cte("plan_versions")
        if (match := column_like(versions.c.version, f.version)) is not None:
            filters.append(agg.c.product_key.in_(select(versions.c.product_key).where(match)))
        if f.hosts_min is not None or f.hosts_max is not None:
            by_host_count = select(func.sum(versions.c.hosts)).where(versions.c.product_key == agg.c.product_key).scalar_subquery()
            filters.extend(range_where(func.coalesce(by_host_count, 0), f.hosts_min, f.hosts_max))
    selected = select(agg).where(*filters).cte("selected_plan")
    total = int((await db.scalar(select(func.count()).select_from(selected))) or 0)
    scope = [FP.product_key.in_(select(selected.c.product_key))] if filters else []
    vulns = int((await db.scalar(select(func.count(func.distinct(FP.vuln_key))).where(*cond, *scope))) or 0)
    if not limit:
        return {"items": [], "total": total, "vulns": vulns}
    d = (lambda c: c.desc()) if f.desc else (lambda c: c.asc())
    order = {"risk": [d(selected.c.max_sev), d(selected.c.kev), d(selected.c.vulns)], "vulns": [d(selected.c.vulns)],
             "kev": [d(selected.c.kev), d(selected.c.vulns)], "name": [d(func.lower(selected.c.name))],
             "category": [d(case(CATEGORY_RU, value=selected.c.category))]}.get(f.sort, [])
    if f.sort in ("versions", "hosts"):
        counts = _version_rows(db, sid, cond).cte("plan_sort_versions")
        stat = func.count() if f.sort == "versions" else func.sum(counts.c.hosts)
        value = select(stat).where(counts.c.product_key == selected.c.product_key).scalar_subquery()
        order = [d(func.coalesce(value, 0))]
    elif f.sort == "eol":
        rank = case(EOL_RANK, value=E.status, else_=0)
        value = (select(func.max(rank)).where(E.source_id == sid, E.kind == "app", E.subject == selected.c.product_key,
                                             E.status.in_(PROBLEM_EOL)).scalar_subquery())
        order = [d(func.coalesce(value, 0))]
    rows = (await db.execute(select(selected).order_by(*order, selected.c.product_key).offset(offset).limit(limit))).all()
    keys = [r.product_key for r in rows]
    versions = {k: [] for k in keys}
    if keys:
        sub = _version_rows(db, sid, cond, keys).subquery()
        for k, version, hosts in await db.execute(select(sub).order_by(sub.c.product_key, sub.c.hosts.desc(), sub.c.version)):
            versions[k].append({"version": version, "hosts": int(hosts)})
    cat = {r.key: r for r in await db.execute(select(C.key, C.latest_version, C.publisher).where(C.source_id == sid, C.key.in_(keys)))} if keys else {}
    manual = set(await db.scalars(select(ProductClass.catalog_key).where(ProductClass.catalog_key.in_(keys)))) if keys else set()
    eols = {}
    if keys:
        rank = case(EOL_RANK, value=E.status, else_=0)
        statement = (select(E).where(E.source_id == sid, E.kind == "app", E.subject.in_(keys), E.status.in_(PROBLEM_EOL))
                     .order_by(rank.desc(), E.eol_from.asc(), E.version.asc()))
        for item in await db.scalars(statement):
            eols.setdefault(item.subject, {"status": item.status, "status_ru": EOL_NAMES[item.status],
                                           "eol_from": item.eol_from.isoformat() if item.eol_from else None, "release": item.eol_release})
    items = []
    for r in rows:
        c = cat.get(r.product_key)
        v = versions[r.product_key]
        items.append({"product_key": r.product_key, "name": r.name, "publisher": c.publisher if c else "", "category": r.category,
                      "category_ru": CATEGORY_RU.get(r.category, r.category), "manual": r.product_key in manual,
                      "vulns": int(r.vulns), "kev": int(r.kev), "critical": int(r.critical), "severity_ru": SEV_PLAN[int(r.max_sev or 0)], "max_sev": int(r.max_sev or 0),
                      "versions": v if detailed else v[:12], "versions_total": len(v), "hosts": sum(x["hosts"] for x in v),
                      "latest": c.latest_version if c else "", "eol": eols.get(r.product_key)})
    return {"items": items, "total": total, "vulns": vulns}
