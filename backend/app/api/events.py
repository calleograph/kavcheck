"""События безопасности: сводка за период (кэш) и постраничный список с фильтрами."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ..auth.deps import SessionUser, current_source, get_db, require_user, source_scope
from ..detections import read as D
from ..ksc import events as E
from ..ksc import hosts as H
from ..ksc import queries as q
from ..ksc.driver import KscError
from ..models import KscSource, utcnow
from .schemas import DetectionColumns, SecurityEventColumns
from .vulns import _ksc, groups_cached, unsupported

router = APIRouter(prefix="/events", tags=["events"])
DAYS = Query(7, ge=1, le=90)


@router.get("/summary")
async def summary(request: Request, days: int = DAYS, refresh: bool = False, su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source)):
    miss = unsupported(src, "events")
    if miss:
        return {"unsupported": miss}
    client = request.app.state.sources.client(src)
    try:
        data, at = await request.app.state.cache.get((str(src.id), "events", days), request.app.state.settings.cache_ttl_seconds,
                                                     lambda: E.summary(client, days=days), refresh=refresh)
    except KscError as exc:
        raise _ksc(exc) from None
    return {**data, "fetched_at": datetime.fromtimestamp(at, timezone.utc)}


@router.get("")
async def events(request: Request, days: int = DAYS, type_: str = Query("", alias="type", max_length=200), host_id: int | None = Query(None, ge=1),
                 q_: str = Query("", alias="q", max_length=200), threat: str = Query("", max_length=300), offset: int = Query(0, ge=0, le=100_000),
                 limit: int = Query(50, ge=1, le=200), su: SessionUser = Depends(require_user), src: KscSource = Depends(current_source),
                 columns: SecurityEventColumns = Depends()):
    """События обнаружений за период: новые сверху. type — ключи из ksc.events.TYPES через запятую, threat — точное имя угрозы или атаки."""
    miss = unsupported(src, "events")
    if miss:
        return {"items": [], "total": 0, "offset": offset, "limit": limit, "unsupported": miss}
    try:
        return await E.page(request.app.state.sources.client(src), days=days, types=[t.strip() for t in type_.split(",") if t.strip()], host_id=host_id, qtext=q_, threat=threat, offset=offset, limit=limit, columns=columns.model_dump())
    except (ValueError, OverflowError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except KscError as exc:
        raise _ksc(exc) from None


@router.get("/hosts")
async def event_hosts(request: Request, days: int = DAYS, group: Literal["", "attacks", "detections", "notcured", "resolved"] = "",
                      threat: str = Query("", max_length=300), computer: str = Query("", max_length=200),
                      sort: Literal["name", "last_connected", "os"] = "name", desc: bool = False,
                      offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=200), src: KscSource = Depends(current_source)):
    miss = unsupported(src, "events")
    if miss:
        raise HTTPException(status_code=409, detail="Журнал событий не поддерживается этим источником")
    client = request.app.state.sources.client(src)
    column = {"name": "h.wstrDisplayName", "last_connected": "h.tmLastNagentConnected", "os": "h.wstrOSName"}[sort]
    try:
        where, params = E.where(days=days, types=E.GROUP_TYPES.get(group, []), host_id=None, qtext="", threat=threat, columns={"computer": computer})
        rows = await client.run(q.EVENTS_HOSTS_PAGE.format(where=where, order=f"{column} {'DESC' if desc else 'ASC'}"),
                                {**params, "offset": offset, "limit": limit}, max_rows=limit)
        groups = await groups_cached(request, src) if any(r["group_id"] for r in rows) else {}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except KscError as exc:
        raise _ksc(exc) from None
    return {"items": [{"host_id": r["host_id"], "name": E.host_label(r["host_id"], r["name"]), "ip": H.ip_str(r["ip_int"]),
                       "os": r["os"], "group": H.group_path(groups, r["group_id"]), "last_connected": H._utc(r["last_connected"]),
                       "online": H.online(r["status_bits"]), "events": r["events"], "host_known": r["name"] is not None}
                      for r in rows], "total": rows[0]["total"] if rows else 0}


@router.get("/detections")
async def detections(start: datetime | None = None, end: datetime | None = None, period: str = "week",
                     category: str = Query("", max_length=12), group: str = Query("", max_length=512),
                     snapshot: str | None = Query(None, max_length=16000), device_q: str = Query("", max_length=200),
                     count_min: int | None = Query(None, ge=0, le=2**31 - 1), count_max: int | None = Query(None, ge=0, le=2**31 - 1), db=Depends(get_db),
                     sources: list[KscSource] = Depends(source_scope)):
    source_ids = [s.id for s in sources]
    try:
        token = json.loads(snapshot) if snapshot is not None else None
        if (start is None) != (end is None):
            raise ValueError("Укажите обе границы периода")
        if start is None:
            selected = await D.scans(db, source_ids, token)
            until = min((s.until_at for s in selected.values() if s.until_at), default=None)
            start, end = D.period_bounds(period, utcnow(), until)
            token = {str(sid): selected[sid].revision if sid in selected else 0 for sid in source_ids}
        return await D.summary(db, source_ids, start, end, category=category, group=group, snapshot=token, device_q=device_q, count_min=count_min, count_max=count_max)
    except (ValueError, OverflowError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


class DetectionDetailsIn(DetectionColumns):
    start: datetime
    end: datetime
    snapshot: dict[str, Annotated[int, Field(strict=True, ge=0, le=2**31 - 1)]] = Field(max_length=1000)
    category: str = Field(default="", max_length=12)
    group: str = Field(default="", max_length=512)
    host_id: int | None = Field(default=None, ge=1, le=2**63 - 1)
    top_only: bool = False
    offset: int = Field(default=0, ge=0, le=2**31 - 1)
    limit: int = Field(default=50, ge=1, le=200)


@router.post("/detections/details")
async def detection_details(body: DetectionDetailsIn, db=Depends(get_db), sources: list[KscSource] = Depends(source_scope)):
    ids = [s.id for s in sources if str(s.id) in body.snapshot]
    if not ids or len(ids) != len(body.snapshot):
        raise HTTPException(status_code=422, detail="Срез относится к другому набору источников")
    try:
        data = await D.detail_page(db, ids, **body.model_dump())
    except (ValueError, OverflowError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    for row in data["items"]:
        row["event_id"] = str(row["event_id"])
        row["host_id"] = str(row["host_id"])
    return data
