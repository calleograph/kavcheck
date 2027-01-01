"""Выборки справочника EOL и ручных сопоставлений, общие для страниц и отчётов."""
from datetime import date
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, Field, PlainSerializer
from sqlalchemy import and_, case, func, select

from ..models import CatalogProduct, EolFinding, EolMapping, EolProduct, EolRelease, KscSource
from ..search import any_field, any_of, matcher
from ..vdb.match import Matcher
from . import compute as C
from . import read as R
from .classify import classify

Text = Annotated[str, Field(max_length=200)]
Count = Annotated[int, Field(ge=0, le=2_147_483_647)]
Instant = Annotated[AwareDatetime, PlainSerializer(lambda dt: dt.isoformat(), return_type=str)]
MappingSort = Literal["name", "action", "created_at"]
CandidateSort = Literal["name", "publisher", "hosts", "source", "reason"]


class ProductFilters(BaseModel):
    releases_min: Count | None = None
    releases_max: Count | None = None
    supported_min: Count | None = None
    supported_max: Count | None = None
    installed_min: Count | None = None
    installed_max: Count | None = None


class MappingFilters(BaseModel):
    map_program: Text = ""
    map_decision: Literal["", "map", "exclude"] = ""
    map_target: Text = ""
    map_actor: Text = ""
    map_from: Instant | None = None
    map_to: Instant | None = None


class MatchFilters(BaseModel):
    candidate_name: Text = ""
    candidate_publisher: Text = ""
    candidate_source: Text = ""
    candidate_reason: Text = ""
    candidate_min: Count | None = None
    candidate_max: Count | None = None


def _bounds(column, low, high, *, exclusive=False):
    if low is not None:
        yield column >= low
    if high is not None:
        yield column < high if exclusive else column <= high


async def products(db, sids, *, q="", category="", vendor="", state="", sort="name", desc=False, offset=0, limit=50, cols=None):
    P, F, L = EolProduct, EolFinding, EolRelease
    cols = cols or ProductFilters()
    cond = []
    if (text := any_of(q, P.search, P.label, P.name)) is not None:
        cond.append(text)
    if category:
        cond.append(P.category == category)
    if vendor:
        v = vendor.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        cond.append(P.search.like(f"%:{v}:%", escape="\\"))
    counts = R.product_device_keys(sids).subquery()
    hosts = select(counts.c.p, func.count().label("hosts")).group_by(counts.c.p).subquery()
    inst = (select(F.eol_product.label("p"), func.count().label("cnt"))
            .where(F.source_id.in_(sids), F.eol_product != "", F.status.in_(R.PROBLEM_STATUSES)).group_by(F.eol_product).subquery())
    sup = (select(L.product.label("p"), func.sum(case((and_(L.eol_from.is_(None), L.eol_flag.is_(True)), 0), (func.coalesce(L.eol_from, date(9999, 1, 1)) > date.today(), 1), else_=0)).label("supported"))
           .group_by(L.product).subquery())
    j = P.__table__.outerjoin(inst, inst.c.p == P.name).outerjoin(sup, sup.c.p == P.name).outerjoin(hosts, hosts.c.p == P.name)
    supported = func.coalesce(sup.c.supported, 0)
    installed = func.coalesce(hosts.c.hosts, 0)
    if state:
        cond.append({"installed": inst.c.cnt > 0, "supported": supported > 0, "eol": supported == 0}[state])
    for column, low, high in ((P.releases_n, cols.releases_min, cols.releases_max), (supported, cols.supported_min, cols.supported_max),
                              (installed, cols.installed_min, cols.installed_max)):
        cond.extend(_bounds(column, low, high))
    order = {"name": func.lower(P.label), "category": P.category, "releases": P.releases_n, "installed": installed, "supported": supported}[sort]
    total = int((await db.execute(select(func.count()).select_from(j).where(*cond))).scalar_one())
    rows = (await db.execute(select(P, inst.c.cnt, installed, supported).select_from(j).where(*cond)
                             .order_by(order.desc() if desc else order.asc(), P.name).offset(offset).limit(limit))).all()
    cats = [c for (c,) in (await db.execute(select(P.category).distinct().order_by(P.category))).all() if c]
    return {"total": total, "categories": cats, "items": [
        {"name": p.name, "label": p.label or p.name, "category": p.category, "tags": p.tags, "releases": p.releases_n, "supported": int(sp or 0),
         "link": (p.links or {}).get("html", ""), "installed_items": int(it or 0), "installed_hosts": int(h or 0), "updated_at": p.updated_at} for p, it, h, sp in rows]}


async def mappings(db, *, cols=None, offset=0, limit=None, sort="created_at", desc=True):
    M, P = EolMapping, EolProduct
    cols = cols or MappingFilters()
    names = select(CatalogProduct.key, func.max(CatalogProduct.name).label("name")).group_by(CatalogProduct.key).subquery()
    joined = M.__table__.outerjoin(names, names.c.key == M.catalog_key).outerjoin(P, P.name == M.eol_product)
    name = func.coalesce(names.c.name, M.catalog_key)
    cond = [*_bounds(M.created_at, cols.map_from, cols.map_to, exclusive=True)]
    for term, fields in ((cols.map_program, (name, M.catalog_key)), (cols.map_target, (P.label, M.eol_product, M.note)), (cols.map_actor, (M.created_by,))):
        if (match := any_of(term, *fields)) is not None:
            cond.append(match)
    if cols.map_decision:
        cond.append(M.action == cols.map_decision)
    total = int((await db.execute(select(func.count()).select_from(joined).where(*cond))).scalar_one())
    order = {"name": func.lower(name), "action": M.action, "created_at": M.created_at}[sort]
    rows = (await db.execute(select(M, name, P.label).select_from(joined).where(*cond)
                             .order_by(order.desc() if desc else order.asc(), M.id).offset(offset).limit(limit))).all()
    return {"total": total, "items": [{"id": str(m.id), "catalog_key": m.catalog_key, "catalog_name": name, "eol_product": m.eol_product, "eol_label": label or "",
                                       "action": m.action, "note": m.note, "created_by": m.created_by, "created_at": m.created_at} for m, name, label in rows]}


async def candidates(db, sources, *, q="", cols=None, ambiguous=False, offset=0, limit=100, sort="hosts", desc=True):
    cols = cols or MatchFilters()
    if ambiguous:
        F = EolFinding
        source_match = matcher(cols.candidate_source)
        sids = [s.id for s in sources if not source_match or source_match(s.name)]
        resolved = select(1).where(EolMapping.catalog_key == F.subject).exists()
        cond = [F.source_id.in_(sids), F.kind == "app", F.status == "unknown", ~resolved,
                *_bounds(F.hosts_active, cols.candidate_min, cols.candidate_max)]
        for term, fields in ((q, (F.title, F.publisher, F.subject)), (cols.candidate_name, (F.title, F.subject)),
                             (cols.candidate_publisher, (F.publisher,)), (cols.candidate_reason, (F.condition,))):
            if (match := any_of(term, *fields)) is not None:
                cond.append(match)
        total = int((await db.execute(select(func.count()).select_from(F).where(*cond))).scalar_one())
        names = {s.id: s.name for s in sources}
        order = {"name": func.lower(F.title), "publisher": func.lower(F.publisher), "hosts": F.hosts_active, "reason": func.lower(F.condition),
                 "source": select(func.lower(KscSource.name)).where(KscSource.id == F.source_id).scalar_subquery()}[sort]
        stmt = select(F).where(*cond).order_by(order.desc() if desc else order.asc(), F.source_id, F.subject, F.version).offset(offset).limit(limit)
        return {"total": total, "items": [{"catalog_key": f.subject, "name": f.title, "publisher": f.publisher, "hosts": f.hosts_active,
                                           "reason": f.condition, "version": f.version, "source_id": str(f.source_id), "source": names.get(f.source_id, "")} for f in (await db.scalars(stmt)).all()]}

    if matcher(cols.candidate_reason):
        return {"total": 0, "items": []}
    idx = await C.load_index(db)
    maps = {m.catalog_key: m for m in (await db.scalars(select(EolMapping))).all()}
    search = any_field(q)
    name = any_field(cols.candidate_name)
    publisher = matcher(cols.candidate_publisher)
    source = matcher(cols.candidate_source)
    rows = {}
    for src in sorted(sources, key=lambda s: (s.name.casefold(), str(s.id))):
        if source and not source(src.name):
            continue
        prods = await C.light_catalog(db, src.id)
        mapped = C.candidates(idx, Matcher(prods, []), maps)
        for p in prods:
            if p.key in mapped or p.key in maps or p.hosts_active <= 0 or p.component:
                continue
            if (search and not search(p.name, p.publisher, p.key)) or (name and not name(p.name, p.key)) or (publisher and not publisher(p.publisher)):
                continue
            if (cols.candidate_min is not None and p.hosts_active < cols.candidate_min) or (cols.candidate_max is not None and p.hosts_active > cols.candidate_max):
                continue
            prev = rows.get(p.key)
            if prev is None or p.hosts_active > prev["hosts"]:
                rows[p.key] = {"catalog_key": p.key, "name": p.name, "publisher": p.publisher, "hosts": p.hosts_active, "source_id": str(src.id), "source": src.name}
    ordered = sorted(rows.values(), key=lambda r: (r["source"], r["catalog_key"]))
    ordered.sort(key=lambda r: r["hosts"] if sort == "hosts" else r.get(sort, "").casefold(), reverse=desc)
    return {"total": len(ordered), "items": ordered[offset:offset + limit]}


async def product_card(db, sids, name):
    p = await db.get(EolProduct, name)
    if p is None:
        return None
    today = date.today()
    rels = (await db.execute(select(EolRelease).where(EolRelease.product == name).order_by(EolRelease.position))).scalars().all()
    found = dict((await db.execute(select(EolFinding.eol_release, func.count()).where(
        EolFinding.source_id.in_(sids), EolFinding.eol_product == name, EolFinding.status.in_(R.PROBLEM_STATUSES))
        .group_by(EolFinding.eol_release))).all())
    keys = R.product_device_keys(sids, product=name, by_release=True).subquery()
    counts = dict((await db.execute(select(keys.c.release, func.count()).group_by(keys.c.release))).all())
    out = []
    for r in rels:
        lc = classify(r, p.labels, today)
        out.append({"name": r.name, "label": r.label, "codename": r.codename, "release_date": r.release_date, "lts": r.is_lts, "eoas_from": r.eoas_from, "eol_from": r.eol_from, "eoes_from": r.eoes_from,
                    "discontinued_from": r.discontinued_from, "latest": r.latest_name, "status": lc.status, "status_ru": R.STATUS_RU.get(lc.status, lc.status), "severity": lc.severity, "condition": lc.condition,
                    "installed_hosts": counts.get(r.name, 0), "installed_items": found.get(r.name, 0)})
    return {"name": p.name, "label": p.label or p.name, "category": p.category, "tags": p.tags, "labels": p.labels, "links": p.links, "identifiers": p.identifiers, "aliases": p.aliases, "releases": out,
            "updated_at": p.updated_at}
