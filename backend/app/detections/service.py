"""Порционный сбор публичной истории KSC. Неполный проход оставляет прежнюю ревизию целой."""
from __future__ import annotations

import asyncio
import logging
from datetime import timedelta, timezone

from sqlalchemy import select, tuple_

from ..db import xact_lock
from ..ksc import queries
from ..ksc.driver import KscError
from ..ksc.hosts import ip_str
from ..models import Detection, DetectionScan, KscSource, utcnow
from ..services.jobs import JOBS, LeaseLost
from ..services.resources import RES
from .classify import TYPES, classify
from .read import scans, years_ago

log = logging.getLogger("app.detections")
PAGE = 250
INTERVAL = timedelta(minutes=15)
OVERLAP = timedelta(days=8)
KSC_ERRORS = {
    "auth": "KSC отклонил учётные данные источника",
    "connect": "Не удалось подключиться к источнику KSC",
    "unsupported": "Представление истории срабатываний недоступно в базе KSC",
    "query": "KSC не выполнил запрос истории срабатываний. Проверьте доступ и совместимость источника",
}


def _key(row):
    at = row["found_at"]
    return (at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at.astimezone(timezone.utc), int(row["event_id"]), int(row["host_id"]))


def _payload(row, old):
    device = row.get("device") or (old.device if old else "") or f"#{row['host_id']}"
    group = row.get("group_name") or ""
    dns = ".".join(s for s in (row.get("dns_name"), row.get("dns_domain")) if s)
    data = {k: str(row.get(k) or "") for k in ("type_id", "threat", "action", "result_event", "account", "product", "product_version")}
    data.update(type_name=TYPES.get(data["type_id"], data["type_id"] or "Неизвестный тип"),
                object=str(row.get("object_name") or ""), result_id=row.get("result_id"),
                local=None if row.get("is_local") is None else bool(row["is_local"]),
                ip=ip_str(row.get("ip_int")), dns=dns, virtual_server=str(row.get("virtual_server") or ""))
    if old:
        # Справочник KSC показывает сегодняшнюю группу ПК. Историческое обнаружение сохраняет уже известные реквизиты.
        device = old.device if old.device != f"#{row['host_id']}" else device
        group = old.group_name or group
        for field in ("ip", "dns", "virtual_server"):
            data[field] = old.data[field] or data[field]
    return device, group, classify(data["type_id"], data["threat"]), data


async def _save_page(db, sid, revision, rows, cursor):
    keys = [_key(row) for row in rows]
    if (cursor and keys[0] <= cursor) or any(current <= previous for previous, current in zip(keys, keys[1:])):
        raise ValueError("Нарушен порядок составного ключа KSC")
    existing = (await db.scalars(select(Detection).where(Detection.source_id == sid, Detection.until_revision.is_(None),
                                tuple_(Detection.found_at, Detection.event_id, Detection.host_id).in_(keys)))).all()
    old_rows = {(r.found_at, r.event_id, r.host_id): r for r in existing}
    for key, row in zip(keys, rows):
        old = old_rows.get(key)
        device, group, category, data = _payload(row, old)
        if old and (old.device, old.group_name, old.category, old.data) == (device, group, category, data):
            continue
        if old:
            old.until_revision = revision
        at, event, host = key
        db.add(Detection(source_id=sid, event_id=event, host_id=host, found_at=at, revision=revision,
                         device=device, group_name=group, category=category, data=data))
    await db.flush()
    return keys[-1]


async def collect(db, src, client, end, lease):
    await xact_lock(db, f"detections:{src.id}")
    old = (await scans(db, [src.id])).get(src.id)
    if old and end <= old.at:
        return
    full = not old or not old.last_full or end - old.last_full >= timedelta(days=30)
    start = years_ago(end, 10) if full else old.until_at - OVERLAP
    revision = old.revision + 1 if old else 1
    cursor = None
    seen = 0
    await lease.stage("Чтение истории срабатываний")
    while True:
        at, event, host = cursor or (start, 0, 0)
        page = await client.run(queries.DETECTIONS_PAGE, {"start": at.replace(tzinfo=None), "end": end.replace(tzinfo=None),
                                "first": int(cursor is None), "cursor": at.replace(tzinfo=None), "event": event,
                                "host": host, "limit": PAGE}, max_rows=PAGE)
        if page:
            cursor = await _save_page(db, src.id, revision, page, cursor)
            seen += len(page)
            if seen % (PAGE * 20) == 0:
                await lease.stage("Чтение истории срабатываний", f"Прочитано {seen} записей")
        if len(page) < PAGE:
            break
        await RES.breathe("история срабатываний")
    db.add(DetectionScan(source_id=src.id, source_name=src.name, revision=revision, at=end, error="",
                         from_at=min(old.from_at, start) if old and old.from_at else start,
                         until_at=end, last_full=end if full else old.last_full))
    await lease.fence(db)
    await db.commit()


async def _poll(sm, sources, src, journal):
    async with JOBS.run_heavy("detections", str(src.id), "Чтение истории срабатываний", task=f"срабатывания: {src.name}") as lease:
        if not lease:
            return
        async with sm() as db:
            try:
                missing = ((src.last_check or {}).get("features") or {}).get("detections", {})
                if missing.get("ok") is False:
                    raise KscError("unsupported", "Представление истории срабатываний недоступно в базе KSC")
                await collect(db, src, sources.client(src), utcnow(), lease)
            except LeaseLost:
                raise
            except Exception as exc:
                await db.rollback()
                # В журнал и сводку не попадают поля строки, параметры SQL и объекты обнаружений.
                msg = KSC_ERRORS.get(exc.code, "KSC не вернул полные данные") if isinstance(exc, KscError) else f"Сбор истории срабатываний не завершён ({type(exc).__name__})"
                await xact_lock(db, f"detections:{src.id}")
                old = (await scans(db, [src.id])).get(src.id)
                db.add(DetectionScan(source_id=src.id, source_name=src.name, revision=1 if not old else old.revision + 1,
                                     at=utcnow(), error=msg, from_at=old.from_at if old else None,
                                     until_at=old.until_at if old else None, last_full=old.last_full if old else None))
                await lease.fence(db)
                await db.commit()
                await journal.emit("ksc", "detections_failed", level="warn", source=src.name, message=msg)
                raise RuntimeError(msg) from None


async def loop(sm, sources, journal):
    pending = {}

    def finished(task):
        try:
            task.result()
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            log.warning("Сбор срабатываний отложен: %s", type(exc).__name__)

    try:
        while True:
            try:
                async with sm() as db:
                    active = (await db.scalars(select(KscSource).where(KscSource.is_active.is_(True)))).all()
                    last = await scans(db, [s.id for s in active])
                pending = {sid: t for sid, t in pending.items() if not t.done()}
                for src in active:
                    previous = last.get(src.id)
                    if src.id not in pending and (not previous or utcnow() - previous.at >= INTERVAL):
                        task = asyncio.create_task(_poll(sm, sources, src, journal))
                        pending[src.id] = task
                        task.add_done_callback(finished)
            except Exception:
                log.exception("Не удалось запланировать сбор срабатываний")
            await asyncio.sleep(30)
    finally:
        for task in pending.values():
            task.cancel()
        await asyncio.gather(*pending.values(), return_exceptions=True)
