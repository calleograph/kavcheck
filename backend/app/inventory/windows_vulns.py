"""Оценки Windows и пробелы в охвате для раздела уязвимостей."""
from datetime import date
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field
from sqlalchemy import and_, case, func, literal, or_, select, union_all

from ..models import InvAsset as A, InvOsComponent as C, InvOsSnapshot as S, KscSource, ZcHost, ZcSource
from ..search import any_of, column_like
from ..sql_filters import utc_date_range
from .model import COMPUTERS, ST_ACTIVE
from .os_assessment import PossibleCve

STATES = {"possible": "Возможная подверженность", "review": "Требует проверки", "no_data": "Недостаточно данных"}
COLUMNS = {"name": "Компьютер", "cls": "Класс", "source": "Источник KSC", "observed_at": "Снимок Windows",
           "cve": "CVE", "state": "Состояние", "status": "Основание"}


class WindowsVulnFilters(BaseModel):
    q: str = Field("", max_length=200)
    cve: PossibleCve = ""
    cls: Literal["", "server", "vm", "workstation", "laptop", "servers"] = "servers"
    state: Literal["", "possible", "review", "no_data"] = ""
    source: str = Field("", max_length=120)
    status: str = Field("", max_length=200)
    observed_from: date | None = None
    observed_to: date | None = None
    sort: Literal["name", "cls", "source", "observed_at", "cve", "state", "status"] = "state"
    desc: bool = False


def source_ids(request, access):
    from fastapi import HTTPException

    value = request.headers.get("x-source-id")
    if value and value != "all":
        try:
            sid = UUID(value)
        except ValueError:
            raise HTTPException(422, "Некорректный источник KSC") from None
        if access.ksc_source_ids is not None and str(sid) not in access.ksc_source_ids:
            raise HTTPException(403, "Источник KSC недоступен")
        return [str(sid)]
    return sorted(access.ksc_source_ids) if access.ksc_source_ids is not None else None


async def evidence(db, source_id, cves):
    """Сохранённые оценки CVE по снимкам Windows компьютеров источника и компьютеры, чей снимок уже сопоставлен с каталогом Microsoft."""
    linked = (A.ksc_source_id == source_id, A.ksc_host_id.is_not(None), A.st_cls.in_(ST_ACTIVE))
    rows = (await db.execute(select(A.ksc_host_id.label("host_id"), C.name.label("cve"), C.possible, C.state, C.version, C.status, S.observed_at)
                             .join(C, C.asset_id == A.id).join(S, S.asset_id == A.id)
                             .where(*linked, C.kind == "assessment", C.name.in_(cves)))).mappings().all()
    covered = set(await db.scalars(select(A.ksc_host_id).join(S, S.asset_id == A.id).where(*linked, S.msrc_assessed_at.is_not(None))))
    return [dict(r) for r in rows], covered


async def page(db, access, sources, filters, offset, limit):
    wanted = ("server", "vm") if filters.cls == "servers" else (filters.cls,) if filters.cls else COMPUTERS
    ids = None if sources is None else [UUID(s) for s in sources]
    allowed = literal(True) if ids is None else or_(A.ksc_source_id.is_(None), A.ksc_source_id.in_(ids))
    ready = select(ZcHost.source_id, ZcHost.host_id, ZcHost.name, ZcHost.os).join(
        ZcSource, and_(ZcHost.source_id == ZcSource.source_id, ZcHost.gen == ZcSource.gen)).subquery()
    platform = ready.c
    usable = select(C.asset_id).where(C.asset_id == A.id, C.kind == "os", func.lower(C.name) == "windows",
                                      C.state == "present", C.version != "").exists()
    match = [C.asset_id == A.id, C.kind == "assessment"]
    if filters.cve:
        match.append(C.name == filters.cve)
    columns = (A.id.label("asset_id"), A.ksc_host_id.label("host_id"), A.ksc_source_id.label("source_id"),
               func.coalesce(func.nullif(A.ksc_name, ""), func.nullif(A.hostname, ""), func.nullif(A.name, ""), A.inv_no).label("name"),
               A.cls, func.coalesce(KscSource.name, "").label("source"), S.observed_at)
    base = (select(*columns).select_from(A).outerjoin(S, A.id == S.asset_id).outerjoin(KscSource, A.ksc_source_id == KscSource.id)
            .outerjoin(ready, and_(A.ksc_source_id == platform.source_id, A.ksc_host_id == platform.host_id))
            .where(allowed, A.cls.in_(wanted), A.st_cls.in_(ST_ACTIVE), or_(S.asset_id.is_not(None),
                   platform.os.is_(None), ~func.lower(platform.os).like("%linux%"))))
    if (location := access.asset_filter()) is not None:
        base = base.where(location)
    assessment = base.join(C, and_(*match, C.state != "absent")).add_columns(C.name.label("cve"),
        case((C.possible.is_(True), "possible"), else_="review").label("state"), C.status.label("status"))
    gaps = base.where(~select(C.asset_id).where(*match).exists(), or_(
        S.asset_id.is_(None), ~usable, S.msrc_assessed_at.is_(None), bool(filters.cve))).add_columns(
        literal(filters.cve).label("cve"), literal("no_data").label("state"),
        case((S.asset_id.is_(None), "Снимок Windows не загружен"),
             (~usable, "В снимке нет полной сборки Windows"),
             (S.msrc_assessed_at.is_(None), "Снимок ещё не сопоставлен с каталогом Microsoft"),
             else_="По выбранной CVE нет сохранённой оценки").label("status"))
    parts = [assessment, gaps]
    if not access.scopes:
        # KSC знает выпуск Windows Server, а исполнение ВМ или физический хост уточняется в учёте.
        existing = select(A.id).where(A.ksc_source_id == platform.source_id, A.ksc_host_id == platform.host_id).exists()
        parts.append(select(literal(None), platform.host_id, platform.source_id, platform.name, literal("server_unknown"),
                            KscSource.name, literal(None, type_=S.observed_at.type), literal(filters.cve), literal("no_data"),
                            literal("Сервер есть в KSC, снимок Windows не загружен")).join(
                                KscSource, KscSource.id == platform.source_id).where(
                            func.lower(platform.os).like("%windows server%"), ~existing,
                            KscSource.is_active.is_(True), filters.cls in ("servers", ""),
                            literal(True) if ids is None else platform.source_id.in_(ids)))
    rows = union_all(*parts).subquery()
    r = rows.c
    where = [v for v in (any_of(filters.q, r.name), column_like(r.source, filters.source),
                         column_like(r.status, filters.status)) if v is not None]
    where.extend(utc_date_range(r.observed_at, filters.observed_from, filters.observed_to))
    counts = dict.fromkeys(STATES, 0)
    counts.update((await db.execute(select(r.state, func.count()).where(*where).group_by(r.state))).all())
    if filters.state:
        where.append(r.state == filters.state)
    total = counts[filters.state] if filters.state else sum(counts.values())
    if filters.sort == "state":
        order = case((r.state == "possible", 0), (r.state == "review", 1), else_=2)
    elif filters.sort == "observed_at":
        order = r.observed_at
    else:
        order = func.lower(r[filters.sort])
    statement = select(rows).where(*where).order_by((order.desc() if filters.desc else order.asc()).nulls_last(),
        r.name, r.source_id, r.host_id, r.asset_id, r.cve).offset(offset).limit(limit)
    items = [dict(row) for row in (await db.execute(statement)).mappings()]
    return {"items": items, "total": total, "counts": counts}
