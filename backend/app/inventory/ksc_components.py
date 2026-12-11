"""Установленные KB из KSC. Страницы и отчёты читают только внутреннюю БД."""
import asyncio
import logging
import re
from datetime import timedelta

from sqlalchemy import and_, delete, exists, insert, or_, select

from ..ksc import queries
from ..models import InvAsset, InvKscUpdates, KscSource, ZcHost, ZcSource, utcnow
from ..search import any_field, matcher
from ..services.jobs import JOBS
from ..services.resources import RES
from .geo_service import linked
from .os_assessment import assessments
from .os_components import KINDS

PAGE = 2000
BATCH = 64
log = logging.getLogger("kavcheck.inventory")


async def read_updates(client, ids):
    articles = {hid: {} for hid in ids}
    cursor = -1
    while True:
        rows = await client.run(queries.installed_windows_updates(ids), {"cursor": cursor, "n": PAGE}, max_rows=PAGE)
        for row in rows:
            match = re.fullmatch(r"(?:KB)?([0-9]{4,10})", str(row["kb"] or "").strip(), re.I)
            if match:
                key = "KB" + match[1]
                device = articles[row["host_id"]]
                # При нескольких пакетах одной статьи сохраняем требование перезагрузки.
                device[key] = max(device.get(key, 0), int(row["state"]))
        if len(rows) < PAGE:
            return articles
        cursor = int(rows[-1]["cursor_id"])
        await RES.breathe("чтение установленных KB")


async def collect(sm, src, client, lease):
    cursor = 0
    due = utcnow() - timedelta(hours=12)
    while True:
        async with sm() as db:
            ids = list(await db.scalars(select(InvAsset.ksc_host_id).outerjoin(InvKscUpdates, and_(
                InvKscUpdates.source_id == src.id, InvKscUpdates.host_id == InvAsset.ksc_host_id))
                .where(*linked(src.id), InvAsset.ksc_host_id > cursor,
                       or_(InvKscUpdates.read_at.is_(None), InvKscUpdates.read_at < due))
                .order_by(InvAsset.ksc_host_id).limit(BATCH)))
        if not ids:
            return
        articles = await read_updates(client, ids)
        async with sm() as db:
            await db.execute(delete(InvKscUpdates).where(InvKscUpdates.source_id == src.id, InvKscUpdates.host_id.in_(ids)))
            now = utcnow()
            await db.execute(insert(InvKscUpdates), [dict(source_id=src.id, host_id=hid, read_at=now, articles=a) for hid, a in articles.items()])
            await lease.fence(db)
            await db.commit()
        cursor = ids[-1]
        await lease.stage("чтение установленных обновлений Windows", str(cursor))
        await RES.breathe("инвентаризация Windows")


async def loop(sm, sources, journal):
    while True:
        try:
            async with sm() as db:
                targets = list(await db.scalars(select(KscSource).where(KscSource.is_active.is_(True),
                    exists(select(InvAsset.id).where(*linked(KscSource.id))))))
            for src in targets:
                try:
                    async with JOBS.run_heavy("inv_windows_kb", str(src.id), task="инвентаризация обновлений Windows") as lease:
                        if lease is not None:
                            await collect(sm, src, sources.client(src), lease)
                except Exception as exc:
                    await journal.emit("inventory", "windows_kb_unavailable", level="warn", source=src.name,
                                       message=f"Список установленных KB не обновлён ({type(exc).__name__}).")
        except Exception:
            log.exception("Не удалось запустить инвентаризацию обновлений Windows")
        await asyncio.sleep(3600)


async def select_ksc_rows(db, asset_id, filters, offset, limit):
    asset = await db.get(InvAsset, asset_id)
    sections = dict.fromkeys(KINDS, "unknown")
    items, observed, computer = [], None, ""
    if asset and asset.ksc_link in ("confirmed", "auto") and asset.ksc_host_id is not None and asset.ksc_source_id:
        sid, hid = asset.ksc_source_id, asset.ksc_host_id
        host = (await db.execute(select(ZcHost, ZcSource.built_at).join(ZcSource, and_(
            ZcHost.source_id == ZcSource.source_id, ZcHost.gen == ZcSource.gen))
            .where(ZcHost.source_id == sid, ZcHost.host_id == hid, ZcSource.gen > 0))).first()
        if host and ("windows" in host[0].os.casefold() or host[0].data.get("platform") == "windows"):
            h, observed = host
            computer = h.name
            sections["os"] = "partial"
            items.append(dict(kind="os", name=h.os or "Windows", state="present", version=h.data.get("os_version") or "",
                              status="Базовая сборка KSC, UBR неизвестен", start_type=""))
        installed = await db.get(InvKscUpdates, (sid, hid))
        if installed:
            computer = computer or asset.ksc_name or asset.hostname
            observed = installed.read_at if observed is None else min(observed, installed.read_at)
            sections["kb"] = "partial"
            for kb, state in installed.articles.items():
                items.append(dict(kind="kb", name=kb, state="present", version="", start_type="",
                                  status="Ожидает перезагрузки" if state == 7 else "Установлено"))
    if items:
        items.extend(assessments(items))
    if filters.kind:
        items = [r for r in items if r["kind"] == filters.kind]
    if filters.state:
        items = [r for r in items if r["state"] == filters.state]
    for key in ("name", "version", "status", "start_type"):
        if predicate := matcher(getattr(filters, key)):
            items = [r for r in items if predicate(r[key])]
    if predicate := any_field(filters.q):
        items = [r for r in items if predicate(r["name"], r["version"], r["status"], r["start_type"])]
    items.sort(key=lambda r: (r["kind"], r["name"]))
    items.sort(key=lambda r: r[filters.sort or "kind"].casefold(), reverse=filters.desc)
    return dict(source="Kaspersky Security Center" if observed else "", computer=computer,
                observed_at=observed.isoformat() if observed else None, sections=sections,
                total=len(items), items=items[offset:offset + limit])
