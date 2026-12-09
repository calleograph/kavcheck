"""Чтение фиксированного среза. API, файлы и письма используют одинаковые границы и ревизии."""
from __future__ import annotations

import calendar
import uuid
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import and_, case, false, func, or_, select, tuple_

from ..models import Detection as D, DetectionScan as Scan, KscSource
from ..search import any_of, column_like
from . import POLL_INTERVAL
from .classify import CATEGORIES


def years_ago(at: datetime, years: int) -> datetime:
    year = at.year - years
    return at.replace(year=year, day=min(at.day, calendar.monthrange(year, at.month)[1]))


def period_bounds(period: str, now: datetime, until: datetime | None = None):
    if period == "week":
        local = now.astimezone(ZoneInfo("Europe/Moscow"))
        monday = local.date() - timedelta(days=local.weekday())
        end = datetime.combine(monday, time(10), tzinfo=local.tzinfo)
        if end > local:
            end -= timedelta(days=7)
        end = end.astimezone(timezone.utc)
        return end - timedelta(days=7), end
    end = until if until and now - POLL_INTERVAL <= until <= now else now
    if period == "rolling_week":
        return end - timedelta(days=7), end
    if period == "ten_years":
        return years_ago(end, 10), end
    if period == "month":
        year, month = (end.year, end.month - 1) if end.month > 1 else (end.year - 1, 12)
        return end.replace(year=year, month=month, day=min(end.day, calendar.monthrange(year, month)[1])), end
    raise ValueError("Неизвестный период отчёта")


def _uuids(source_ids):
    return list(dict.fromkeys(uuid.UUID(str(s)) for s in source_ids))


async def scans(db, source_ids, snapshot=None):
    ids = _uuids(source_ids)
    if snapshot is None:
        latest = (select(Scan.revision).where(Scan.source_id == KscSource.id).order_by(Scan.revision.desc()).limit(1).correlate(KscSource).scalar_subquery())
        pairs = select(KscSource.id, latest).where(KscSource.id.in_(ids))
    else:
        if not isinstance(snapshot, dict) or set(snapshot) != {str(s) for s in ids}:
            raise ValueError("Срез относится к другому набору источников")
        if not all(type(r) is int and 0 <= r <= 2**31 - 1 for r in snapshot.values()):
            raise ValueError("Некорректный номер среза")
        pairs = [(s, snapshot[str(s)]) for s in ids]
    result = {row.source_id: row for row in (await db.scalars(select(Scan).where(tuple_(Scan.source_id, Scan.revision).in_(pairs)))).all()}
    if snapshot is not None and any(snapshot[str(s)] and s not in result for s in ids):
        raise ValueError("Сохранённый срез источника недоступен")
    return result


def validate_period(start, end):
    if not all(isinstance(d, datetime) and d.utcoffset() is not None for d in (start, end)) or not start < end:
        raise ValueError("Укажите начало и конец периода с часовым поясом")
    try:
        start, end = start.astimezone(timezone.utc), end.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        raise ValueError("Границы периода выходят за диапазон дат UTC") from None
    if end.year > 10 and start < years_ago(end, 10):
        raise ValueError("Допустим период до десяти лет")
    return start, end


def validate_scope(source_ids, host_id, top_only):
    if host_id is not None and (top_only or len(source_ids) != 1):
        raise ValueError("Для срабатываний одного ПК укажите ровно один источник")


async def _selection(db, source_ids, start, end, *, category, group, snapshot, host_id=None, top_only=False, device_q="", count_min=None, count_max=None,
                     row_device="", detection_q="", action_q="", event_from=None, event_to=None, detection_sort="at", detection_desc=True):
    start, end = validate_period(start, end)
    if category and category not in CATEGORIES:
        raise ValueError("Неизвестная группа срабатываний")
    ids = _uuids(source_ids)
    validate_scope(ids, host_id, top_only)
    selected = await scans(db, ids, snapshot)
    visible = [and_(D.source_id == sid, D.revision <= scan.revision,
                    or_(D.until_revision.is_(None), D.until_revision > scan.revision)) for sid, scan in selected.items()]
    base = [D.found_at >= start, D.found_at < end, or_(*visible) if visible else false()]
    conditions = base.copy()
    if category:
        conditions.append(D.category == category)
    if group:
        conditions.append(D.group_name == group)
    limits = []
    if (device := column_like(func.max(D.device), device_q)) is not None:
        limits.append(device)
    if count_min is not None:
        limits.append(func.count() >= count_min)
    if count_max is not None:
        limits.append(func.count() <= count_max)
    if limits:
        members = select(D.source_id, D.host_id).where(*conditions).group_by(D.source_id, D.host_id).having(*limits)
        conditions.append(tuple_(D.source_id, D.host_id).in_(members))
    if host_id is not None:
        conditions.append(D.host_id == host_id)
    if top_only:
        leaders = _rank_query(conditions, selected).limit(10).subquery()
        conditions.append(tuple_(D.source_id, D.host_id).in_(select(leaders.c.source_id, leaders.c.host_id)))
    for predicate in (column_like(D.device, row_device), any_of(detection_q, D.data["threat"].as_string(), D.data["type_name"].as_string()),
                      column_like(D.data["action"].as_string(), action_q)):
        if predicate is not None:
            conditions.append(predicate)
    if event_from:
        conditions.append(D.found_at >= datetime.combine(date.fromisoformat(event_from), time.min, ZoneInfo("Europe/Moscow")))
    if event_to and (last := date.fromisoformat(event_to)) < date.max:
        conditions.append(D.found_at < datetime.combine(last + timedelta(days=1), time.min, ZoneInfo("Europe/Moscow")))
    return ids, selected, base, conditions


def _rank_query(conditions, selected):
    name = func.max(D.device)
    count = func.count()
    labels = {sid: scan.source_name.casefold() for sid, scan in selected.items()}
    source_order = case(labels, value=D.source_id) if labels else D.source_id
    return (select(D.source_id, D.host_id, name.label("device"), count.label("count")).where(*conditions)
            .group_by(D.source_id, D.host_id)
            .order_by(count.desc(), func.lower(name), source_order, D.source_id, D.host_id))


def _rank_row(row, selected):
    return {**row, "source_id": str(row["source_id"]), "source_name": selected[row["source_id"]].source_name}


async def summary(db, source_ids, start, end, *, category="", group="", snapshot=None, host_id=None, top_only=False, **columns):
    ids, selected, base, where = await _selection(db, source_ids, start, end, category=category, group=group, snapshot=snapshot, host_id=host_id, top_only=top_only, **columns)
    missing = set(ids) - selected.keys()
    names = dict((await db.execute(select(KscSource.id, KscSource.name).where(KscSource.id.in_(missing)))).all()) if missing else {}
    coverage, token = [], {}
    for sid in ids:
        scan = selected.get(sid)
        token[str(sid)] = scan.revision if scan else 0
        good = bool(scan and not scan.error and scan.from_at and scan.from_at <= start and scan.until_at and scan.until_at >= end)
        coverage.append({"source_id": str(sid), "source_name": scan.source_name if scan else names.get(sid, ""),
                         "from_at": scan.from_at if scan else None, "until_at": scan.until_at if scan else None,
                         "error": scan.error if scan else "Источник ещё не опрошен", "complete": good})
    counts = dict((await db.execute(select(D.category, func.count()).where(*where).group_by(D.category))).all())
    ranking = _rank_query(where, selected).add_columns(func.count().over().label("device_total")).limit(10)
    leaders = [dict(r) for r in (await db.execute(ranking)).mappings()]
    devices = leaders[0]["device_total"] if leaders else 0
    for row in leaders:
        del row["device_total"]
    top = [dict(_rank_row(row, selected), host_key=str(row["host_id"])) for row in leaders]
    groups = (await db.scalars(select(D.group_name).where(*base, D.group_name != "").distinct().order_by(D.group_name))).all()
    return {"start": start, "end": end, "snapshot": token, "complete": bool(coverage) and all(c["complete"] for c in coverage),
            "coverage": coverage, "total": sum(counts.values()), "devices": devices, "groups": groups,
            "top": top, "categories": [{"key": k, "label": label, "count": counts.get(k, 0)} for k, label in CATEGORIES.items()]}


async def ranking(db, source_ids, start, end, *, category="", group="", snapshot=None, host_id=None, top_only=False, **columns):
    _, selected, _, where = await _selection(db, source_ids, start, end, category=category, group=group, snapshot=snapshot, host_id=host_id, top_only=top_only, **columns)
    rows = await db.stream(_rank_query(where, selected).execution_options(yield_per=500))
    try:
        async for row in rows.mappings():
            yield _rank_row(row, selected)
    finally:
        await rows.close()


def _detail_query(where, detection_sort="at", detection_desc=True):
    key = {
        "at": D.found_at,
        "device": func.lower(D.device),
        "threat": func.lower(D.data["threat"].as_string()),
        "action": func.lower(D.data["action"].as_string()),
    }[detection_sort]
    order = key.desc() if detection_desc else key.asc()
    return select(D).where(*where).order_by(order.nulls_last(), D.found_at.desc(), D.source_id, D.host_id, D.event_id)


def _detail_row(row, selected):
    return {**row.data, "source_id": str(row.source_id), "source_name": selected[row.source_id].source_name,
            "event_id": row.event_id, "host_id": row.host_id, "found_at": row.found_at, "device": row.device,
            "group": row.group_name, "category": row.category, "category_label": CATEGORIES[row.category]}


async def detail_page(db, source_ids, start, end, *, offset=0, limit=50, total=None, detection_sort="at", detection_desc=True, **filters):
    _, selected, _, where = await _selection(db, source_ids, start, end, **filters)
    if total is None:
        total = await db.scalar(select(func.count()).select_from(D).where(*where))
    rows = (await db.scalars(_detail_query(where, detection_sort, detection_desc).offset(offset).limit(limit))).all()
    return {"items": [_detail_row(row, selected) for row in rows], "total": total, "offset": offset, "limit": limit}


async def details(db, source_ids, start, end, *, category="", group="", snapshot=None, host_id=None, top_only=False, hosts=None, detection_sort="at", detection_desc=True, **columns):
    _, selected, _, where = await _selection(db, source_ids, start, end, category=category, group=group, snapshot=snapshot, host_id=host_id, top_only=top_only, **columns)
    if hosts is not None:
        where.append(tuple_(D.source_id, D.host_id).in_([(uuid.UUID(str(s)), h) for s, h in hosts]))
    rows = await db.stream_scalars(_detail_query(where, detection_sort, detection_desc).execution_options(yield_per=500))
    try:
        async for r in rows:
            yield _detail_row(r, selected)
    finally:
        await rows.close()


async def object_counts(db, source_ids, start, end, *, category="", group="", snapshot=None, host_id=None, top_only=False, **columns):
    _, _, _, where = await _selection(db, source_ids, start, end, category=category, group=group, snapshot=snapshot, host_id=host_id, top_only=top_only, **columns)
    threat, name = D.data["threat"].as_string(), D.data["type_name"].as_string()
    subtotals = select(threat.label("threat"), name.label("type_name")).where(*where).subquery()
    c = subtotals.c
    query = select(c.threat, c.type_name, func.count().label("count")).group_by(c.threat, c.type_name).order_by(func.count().desc(), c.threat, c.type_name)
    rows = await db.stream(query.execution_options(yield_per=500))
    try:
        async for row in rows.mappings():
            yield dict(row)
    finally:
        await rows.close()


async def evidence(db, source_ids, start, end, *, hosts, personal_groups=(), category="", group="", snapshot=None, **columns):
    """Признаки комментария по всему ПК и одна подтверждающая строка без персональных полей."""
    import re

    if not hosts:
        return []
    _, _, base, where = await _selection(db, source_ids, start, end, category=category, group=group, snapshot=snapshot, **columns)
    host_keys = [(uuid.UUID(str(s)), h) for s, h in hosts]
    device = [D.source_id, D.host_id]
    only_hosts = tuple_(*device).in_(host_keys)
    groups = {name.strip().casefold() for name in personal_groups if name.strip()}
    # Личная группа защищает весь ПК, включая случай, когда срез отфильтрован по другой группе или типу.
    private = set()
    if groups:
        pairs = await db.stream(select(*device, D.group_name).where(*base, only_hosts).distinct().execution_options(yield_per=200))
        try:
            async for sid, hid, name in pairs:
                if name.casefold() in groups:
                    private.add((sid, hid))
        finally:
            await pairs.close()
    path = func.lower(func.replace(D.data["object"].as_string(), "\\", "/"))
    local_path = or_(path.like("_:/%"), and_(path.like("/%"), ~path.like("//%")))
    codex = and_(local_path, or_(path.like("%/.codex/sessions/%"), path.like("%/.codex/shell_snapshots/%"),
                path.like("%/windowsapps/openai.codex!_%/app/%", escape="!"), path.like("%/programs/codex/codex.exe"),
                path.like("%/node_modules/@openai/codex/%"), path.like("%/packages/openai.codex!_%/localcache/%", escape="!")))
    outcome = D.data["result_event"].as_string()
    selected = (select(*device, D.category, D.data["threat"].as_string().label("threat"),
                       outcome.label("result_event"),
                       func.max(case((D.category == "ads", 1), else_=0)).over(partition_by=device).label("has_ads"),
                       func.max(case((D.category == "links", 1), else_=0)).over(partition_by=device).label("has_links"),
                       func.max(case((codex, 1), else_=0)).over(partition_by=device).label("codex"),
                       func.row_number().over(partition_by=device, order_by=[
                           case((outcome.in_(["GNRL_EV_OBJECT_CURED", "GNRL_EV_OBJECT_DELETED", "GNRL_EV_OBJECT_BLOCKED"]), 0), else_=1),
                           D.found_at.desc(), D.event_id.desc()]).label("pos"))
                .where(*where, only_hosts).subquery())
    c = selected.c
    query = select(selected).where(c.pos == 1)
    result = []
    for row in (await db.execute(query)).mappings():
        raw = row["threat"] or ""
        # Для URL KSC может записать сам адрес в поле «обнаруженный объект». В письмо допускаются только сигнатуры.
        safe_threat = raw if re.fullmatch(r"(?:[a-zA-Z]+:)*(?:Trojan|HEUR|Virus|Worm|AdWare|HackTool|Exploit|RiskTool|Backdoor|Hoax|UDS|not-a-virus)[.:\w-]{1,150}", raw, re.I) else ""
        broad_type = {"links": "Опасная ссылка", "tools": "Вредоносная утилита", "ads": "Приложение из группы «Реклама»",
                      "malware": "Вредоносная программа"}.get(row["category"], "")
        personal = (row["source_id"], row["host_id"]) in private
        result.append({"source_id": str(row["source_id"]), "host_id": row["host_id"], "personal": personal,
                       "has_links": bool(row["has_links"]), "has_ads": bool(row["has_ads"]), "codex": bool(row["codex"]),
                       "threat": "" if personal else (safe_threat or broad_type),
                       "result_event": row["result_event"] or ""})
    return result
