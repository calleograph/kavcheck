"""Ошибки установки патчей KES из журнала KSC. Страницы и отчёты читают локальный срез."""
from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timedelta

from sqlalchemy import delete, func, insert, or_, select

from ..ksc import queries
from ..ksc.driver import KscError
from ..ksc.hosts import _utc, activity, ip_str, online
from ..models import AppSetting, KesPatchEvent, KscSource, utcnow
from ..netsearch import parse
from ..search import any_of
from ..services.jobs import JOBS
from ..services.resources import RES

PERIOD = timedelta(days=365)
INTERVAL = timedelta(minutes=30)
OVERLAP = timedelta(days=7)
FULL_INTERVAL = timedelta(days=7)
PAGE = 500
MAX_EVENTS = 50_000
log = logging.getLogger(__name__)
_DEFENDER = re.compile(
    r"\b(?:(?:windows|microsoft)[\s-]+defender|защитник(?:ом|а)?\s+windows)\b", re.I,
)
_OTHER_DEFENDER_COMPONENT = re.compile(
    r"\b(?:windows|microsoft)[\s-]+defender[\s(]+(?:firewall|for\s+endpoint|smartscreen|application\s+guard)\b"
    r"|\bбрандмауэр\w*\s+(?:защитника\s+windows|windows\s+defender)\b", re.I,
)
_INCOMPATIBLE = re.compile(
    r"несовместим\w*\s+(?:программ\w*|приложен\w*|антивирус\w*)"
    r"|совместное\s+использование[^.]{0,240}невозможно"
    r"|incompatible\s+(?:software|applications?|programs?|antivirus)"
    r"|(?:applications?|programs?)\s+that\s+(?:are\s+incompatible|cannot\s+be\s+used\s+(?:together|alongside|with))",
    re.I,
)
EVIDENCE = {
    "confirmed": "В событии установки назван Microsoft Defender Antivirus",
    "possible": "В событии указана несовместимость ПО",
}


def classify(row):
    text = " ".join(str(row.get(field) or "") for field in ("description", *(f"par{i}" for i in range(1, 10))))
    if not _INCOMPATIBLE.search(text):
        return None
    return "confirmed" if _DEFENDER.search(_OTHER_DEFENDER_COMPONENT.sub(" ", text)) else "possible"


def state_key(sid):
    return f"kes:{sid.hex}"


async def collect(db, sid, client, lease, now, since=None):
    oldest = now - PERIOD
    start = max(oldest, since) if since else oldest
    await db.execute(delete(KesPatchEvent).where(KesPatchEvent.source_id == sid,
                     or_(KesPatchEvent.at >= start, KesPatchEvent.at < oldest)))
    start = start.replace(tzinfo=None)
    cursor = None
    seen = 0
    while True:
        at, event = cursor or (start, 0)
        rows = await client.run(queries.KES_PATCH_PAGE, {"start": start, "end": now.replace(tzinfo=None),
                                "cursor": at.replace(tzinfo=None), "event": event, "first": int(cursor is None),
                                "limit": PAGE}, max_rows=PAGE)
        seen += len(rows)
        if seen > MAX_EVENTS:
            raise ValueError("Превышен предел событий установки патчей")
        data = []
        for row in rows:
            key = (_utc(row["at"]), int(row["event_id"]))
            if cursor and (key[0].replace(tzinfo=None), key[1]) <= cursor:
                raise ValueError("Нарушен порядок событий KSC")
            cursor = (key[0].replace(tzinfo=None), key[1])
            issue = classify(row)
            if issue:
                data.append({"source_id": sid, "at": key[0], "event_id": key[1], "host_id": row["host_id"],
                             "confirmed": issue == "confirmed", "name": (row.get("name") or "")[:300],
                             "ip_num": int(row["ip_int"]) & 0xFFFFFFFF if row.get("ip_int") else None,
                             "os": (row.get("os") or "")[:200],
                             "group_name": (row.get("group_name") or "")[:512],
                             "last_connected": _utc(row.get("last_connected")), "online": online(row.get("status_bits"))})
        if data:
            await db.execute(insert(KesPatchEvent), data)
        if len(rows) < PAGE:
            break
        await lease.stage("Чтение ошибок установки патчей", str(seen))
        await RES.breathe("ошибки установки патчей KES")


async def _poll(sm, sources, src, journal):
    async with JOBS.run_heavy("kes_patch", str(src.id), task="ошибки установки патчей KES") as lease:
        if not lease:
            return
        now = utcnow()
        key = state_key(src.id)
        async with sm() as db:
            prior = await db.get(AppSetting, key)
            if prior and now - prior.updated_at < INTERVAL:
                return
            previous = (prior.value or {}) if prior else {}
            last_ready = previous.get("ready_at")
            last_full = previous.get("full_at")
            full = not last_full or now - datetime.fromisoformat(last_full) >= FULL_INTERVAL
            since = datetime.fromisoformat(last_ready) - OVERLAP if last_ready and not full else None
            try:
                supported = ((src.last_check or {}).get("features") or {}).get("events", {})
                if supported.get("ok") is False:
                    raise KscError("unsupported", "Журнал KSC недоступен для этого источника")
                await collect(db, src.id, sources.client(src), lease, now, since)
            except Exception as exc:
                await db.rollback()
                error = (exc.message if isinstance(exc, KscError) and exc.code == "unsupported"
                         else "Не удалось получить полный журнал ошибок установки KES")
                await journal.emit("ksc", "kes_patch_failed", level="warn", source=src.name, message=error)
            else:
                last_ready, error = now.isoformat(), ""
                if full:
                    last_full = last_ready
            state = await db.get(AppSetting, key)
            if state is None:
                state = AppSetting(group=key)
                db.add(state)
            state.value = {"ready_at": last_ready, "full_at": last_full, "error": error}
            state.updated_at = now
            await lease.fence(db)
            await db.commit()


async def loop(sm, sources, journal):
    while True:
        try:
            async with sm() as db:
                active = (await db.scalars(select(KscSource).where(KscSource.is_active.is_(True)))).all()
                states = await _states(db, [s.id for s in active])
            now = utcnow()
            for src in active:
                last = states.get(state_key(src.id))
                if not last or now - last.updated_at >= INTERVAL:
                    try:
                        await _poll(sm, sources, src, journal)
                    except Exception:
                        log.warning("Сбор ошибок установки KES отложен")
        except Exception:
            log.exception("Не удалось запланировать сбор ошибок установки KES")
        await asyncio.sleep(30)


async def _states(db, source_ids):
    rows = await db.scalars(select(AppSetting).where(AppSetting.group.in_([state_key(sid) for sid in source_ids])))
    return {row.group: row for row in rows}


def _status(states, sid, now):
    row = states.get(state_key(sid))
    if not row:
        return "Данные об ошибках установки KES ещё не собраны"
    if error := row.value.get("error"):
        return error
    if not row.value.get("ready_at"):
        return "Данные об ошибках установки KES ещё не собраны"
    if now - row.updated_at >= INTERVAL * 3:
        return "Срез ошибок установки KES устарел"
    return ""


def _hosts(source_ids, days, now):
    e = KesPatchEvent
    latest = select(e, func.row_number().over(
        partition_by=(e.source_id, e.host_id),
        order_by=(e.confirmed.desc(), e.at.desc(), e.event_id.desc()),
    ).label("rank")).where(e.source_id.in_(source_ids), e.at >= now - timedelta(days=days), e.at <= now).subquery()
    return latest


async def summary(db, source_ids, days):
    now = utcnow()
    states = await _states(db, source_ids)
    if not any(row.value.get("ready_at") for row in states.values()):
        return None
    hosts = _hosts(source_ids, days, now)
    counts = dict((await db.execute(select(hosts.c.confirmed, func.count()).where(hosts.c.rank == 1).group_by(hosts.c.confirmed))).all())
    return {"confirmed": counts.get(True, 0), "possible": counts.get(False, 0),
            "incomplete": any(_status(states, sid, now) for sid in source_ids)}


async def page(db, scope, days, q="", sort="name", desc=False, offset=0, limit=100):
    now = utcnow()
    names = {s.id: s.name for s in scope}
    hosts = _hosts(names.keys(), days, now)
    h = hosts.c
    cols = {"name": func.lower(h.name), "ip": h.ip_num, "os": func.lower(h.os), "group": func.lower(h.group_name),
            "last_connected": h.last_connected, "online": h.online, "source": func.lower(KscSource.name)}
    field = cols.get(sort, cols["name"])
    where = [h.rank == 1]
    terms = [h.ip_num.between(t.lo, t.hi) if t.is_net else any_of(t.text, h.name, h.os, h.group_name) for t in parse(q)]
    if terms:
        where.append(or_(*terms))
    total = await db.scalar(select(func.count()).select_from(hosts).where(*where))
    query = select(hosts).where(*where)
    if sort == "source":
        query = query.join(KscSource, KscSource.id == h.source_id)
    rows = (await db.execute(query.order_by((field.desc() if desc else field.asc()).nulls_last(), h.source_id, h.host_id)
                             .offset(offset).limit(limit))).mappings()
    items = []
    for row in rows:
        classification = "confirmed" if row["confirmed"] else "possible"
        items.append({"source_id": str(row["source_id"]), "source": names[row["source_id"]], "host_id": row["host_id"], "name": row["name"],
                      "ip": ip_str(row["ip_num"]), "os": row["os"], "group": row["group_name"], "last_connected": row["last_connected"],
                      "days_since_connection": activity(row["last_connected"], now)[0], "online": row["online"],
                      "patch_issue": {"classification": classification, "at": row["at"].isoformat(), "evidence": EVIDENCE[classification]}})
    states = await _states(db, names)
    errors = [{"id": str(sid), "name": name, "error": error} for sid, name in names.items() if (error := _status(states, sid, now))]
    return {"items": items, "total": total, "errors": errors, "offset": offset, "limit": limit}
