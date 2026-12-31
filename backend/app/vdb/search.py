"""Общий отбор внешних уязвимостей для поиска и отчёта."""
from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from ..models import EolFinding, VdbFinding as F, VdbFindingProduct as FP, VdbOvaldbCount, VdbSource, VdbVuln as V
from ..search import any_of, clean, cve_id, is_mask, local_like
from . import match as M
from .normalize import SEV_RANK, norm

VERSION_CANDIDATES = 2000
PROBLEM_EOL = ("eol", "extended", "upcoming")


class CatalogFilters(BaseModel):
    q: str = Field(default="", max_length=200)
    software: str = Field(default="", max_length=200)
    min_severity: Literal["", "critical", "high", "medium", "low"] = ""
    exploited: bool = False
    ovaldb_match: Literal["", "yes", "no"] = ""
    has_fix: bool | None = None
    score_min: float | None = Field(default=None, ge=0, le=10)
    score_max: float | None = Field(default=None, ge=0, le=10)
    no_score: bool = False
    version: str = Field(default="", max_length=60)
    source: Literal["", "nvd", "kev", "osv", "bdu"] = ""
    published_from: str = Field(default="", max_length=10)
    published_to: str = Field(default="", max_length=10)
    modified_from: str = Field(default="", max_length=10)
    modified_to: str = Field(default="", max_length=10)
    affects: bool = False
    finding: Literal["", "not_found", "confirmed", "potential", "clarify", "fixed", "insufficient"] = ""
    installs_min: int | None = Field(default=None, ge=0)
    installs_max: int | None = Field(default=None, ge=0)
    new_only: bool = False
    category: Literal["", "os", "system", "application", "unclassified"] = ""
    product_key: str = Field(default="", max_length=160)
    affected_software: str = Field(default="", max_length=200)
    eol: bool = False
    first_seen_from: str = Field(default="", max_length=10)
    first_seen_to: str = Field(default="", max_length=10)
    findings_order: bool = False
    sort: Literal["priority", "published", "modified", "score", "key", "products", "sources", "finding", "affected"] = "priority"
    desc: bool = True


def score_filter(stmt, score_min, score_max, no_score):
    if no_score:
        return stmt.where(V.score.is_(None))
    if score_min is not None:
        stmt = stmt.where(V.score >= score_min)
    if score_max is not None:
        stmt = stmt.where(V.score <= score_max)
    return stmt


def _text(term: str):
    ids = V.ids_text
    if cve := (cve_id(term) or "").lower():      # полный номер — только сама уязвимость, а не номера, которые с него начинаются, и не упоминания в чужих описаниях
        return or_(ids.like(cve), ids.like(f"{cve} %"), ids.like(f"% {cve}"), ids.like(f"% {cve} %"))
    p = local_like(term)
    fields = [func.lower(V.title).like(p, escape="\\"), V.products_text.like(p, escape="\\"), func.lower(V.description).like(p, escape="\\")]
    values = (p, f"% {p}", f"{p} %", f"% {p} %") if is_mask(term) else (p,)
    return or_(*fields, *(ids.like(x, escape="\\") for x in values))


def catalog_query(source_id, f: CatalogFilters, *, keys=()):
    stmt = select(V, F).outerjoin(F, (F.vuln_key == V.vuln_key) & (F.source_id == source_id))
    if keys:
        stmt = stmt.where(V.vuln_key.in_(keys))
    q = clean(f.q)
    for term in [q] if is_mask(q) else q.split()[:6]:
        stmt = stmt.where(_text(term))
    if software := local_like(f.software):
        parts = (software, f"%; {software}", f"{software}; %", f"%; {software}; %") if is_mask(f.software) else (software,)
        stmt = stmt.where(or_(*(V.products_text.like(value, escape="\\") for value in parts)))
    if f.min_severity:
        stmt = stmt.where(V.sev_rank >= SEV_RANK[f.min_severity])
    if f.exploited:
        stmt = stmt.where(V.exploited.is_(True))
    if f.ovaldb_match:
        loaded = select(VdbSource.key).where(VdbSource.key == "ovaldb", VdbSource.last_ok_at.is_not(None)).exists()
        present = select(VdbOvaldbCount.cve).where(VdbOvaldbCount.cve == V.vuln_key).exists()
        stmt = stmt.where(loaded, func.substr(V.vuln_key, 1, 4) == "CVE-", present if f.ovaldb_match == "yes" else ~present)
    stmt = score_filter(stmt, f.score_min, f.score_max, f.no_score)
    if f.has_fix is not None:
        stmt = stmt.where(V.has_fix.is_(True) if f.has_fix else or_(V.has_fix.is_(False), V.has_fix.is_(None)))
    if f.source:
        stmt = stmt.where(V.sources.like(f"%{f.source}%"))
    for col, start, end in ((V.published, f.published_from, f.published_to), (V.modified, f.modified_from, f.modified_to),
                            (F.first_seen_at, f.first_seen_from, f.first_seen_to)):
        if start:
            stmt = stmt.where(col >= datetime.combine(date.fromisoformat(start), time.min, timezone.utc))
        if end:
            last = date.fromisoformat(end)
            if last < date.max:
                stmt = stmt.where(col < datetime.combine(last + timedelta(days=1), time.min, timezone.utc))
    if f.affects:
        stmt = stmt.where(F.vuln_key.is_not(None))
    if f.new_only:
        stmt = stmt.where(F.vuln_key.is_not(None), F.seen_at.is_(None))
    product_status = f.findings_order and f.product_key and f.finding != "not_found"
    if f.finding and not product_status:
        stmt = stmt.where(F.vuln_key.is_(None) if f.finding == "not_found" else F.status == f.finding)
    if f.installs_min is not None:
        stmt = stmt.where(F.installs >= f.installs_min)
    if f.installs_max is not None:
        stmt = stmt.where(F.installs <= f.installs_max)
    if f.category or f.product_key or f.affected_software or f.eol:
        by_product = select(FP.vuln_key).where(FP.source_id == source_id)
        if f.category:
            by_product = by_product.where(FP.category == f.category)
        if f.product_key:
            by_product = by_product.where(FP.product_key == f.product_key)
        if product_status and f.finding:
            by_product = by_product.where(FP.status == f.finding)
        if (software := any_of(f.affected_software, FP.name, FP.product_key)) is not None:
            by_product = by_product.where(software)
        if f.eol:
            by_product = by_product.join(EolFinding, (EolFinding.source_id == source_id) & (EolFinding.kind == "app") &
                                        (EolFinding.subject == FP.product_key) & EolFinding.status.in_(PROBLEM_EOL))
        stmt = stmt.where(V.vuln_key.in_(by_product))
    # При текстовом отборе используем сортировку найденного вместо прохода индекса порядка по всей базе.
    w = (lambda c: func.coalesce(c, c)) if q or f.software else (lambda c: c)
    d = (lambda c: w(c).desc()) if f.desc else (lambda c: w(c).asc())
    priority = [d(V.exploited), d(V.sev_rank)]
    if not f.findings_order:
        priority.append(w(V.published).desc())
    order = {"priority": priority, "published": [d(V.published).nulls_last()], "modified": [d(V.modified).nulls_last()],
             "score": [d(V.score).nulls_last()], "key": [d(V.vuln_key)], "products": [d(func.nullif(V.products_text, "")).nulls_last()],
             "sources": [d(V.sources)], "finding": [d(F.status).nulls_last(), d(F.installs).nulls_last()],
             "affected": [d(func.lower(F.products[0]["name"].as_string())).nulls_last(), d(F.installs).nulls_last()]}[f.sort]
    if f.findings_order:
        order.append(F.first_seen_at.desc())
    return stmt.order_by(*order, V.vuln_key)



async def product_findings(db, source_id, product_key, keys):
    if not product_key or not keys:
        return {}
    stmt = select(FP).where(FP.source_id == source_id, FP.product_key == product_key, FP.vuln_key.in_(keys))
    return {f.vuln_key: f for f in await db.scalars(stmt)}

async def version_matches(db, stmt, q: str, version: str):
    if not any(c.isdigit() for c in version):
        raise ValueError("Версия должна содержать цифры, например 1.18.0")
    words = [w for w in (norm(x) for x in clean(q).replace("*", " ").split()) if w][:4]
    if not words:
        raise ValueError("Версию можно проверить только вместе с названием программы: введите его в поле поиска")
    cands = (await db.execute(stmt.limit(VERSION_CANDIDATES))).all()
    best: dict[str, str] = {}
    rank = {"yes": 2, "unknown": 1}
    for a in await M.affected_for(db, [v.vuln_key for v, _ in cands]):
        hay = " ".join((a.vendor_key, a.product_key, norm(a.pkg_name)))
        if not all(w in hay for w in words):
            continue
        result, _why = M.verdict(version, "dpkg" if a.ecosystem.startswith(("Debian", "Ubuntu")) else "numeric", a)
        if rank.get(result, 0) > rank.get(best.get(a.vuln_key, ""), 0):
            best[a.vuln_key] = result
    hits = [(v, finding) for v, finding in cands if v.vuln_key in best]
    hits.sort(key=lambda row: -rank[best[row[0].vuln_key]])
    return hits, best, len(cands) >= VERSION_CANDIDATES
