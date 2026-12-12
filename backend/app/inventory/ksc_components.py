"""Обновления и регистрации системного ПО Windows из KSC. Страницы и отчёты читают только внутреннюю БД."""
import asyncio
import logging
import re
from datetime import timedelta
from functools import cmp_to_key

from sqlalchemy import and_, delete, exists, insert, or_, select

from ..ksc import queries
from ..ksc.versions import compare_numeric
from ..models import InvAsset, InvKscSoftware, InvKscUpdates, KscSource, ZcHost, ZcSource, utcnow
from ..search import any_field, matcher, mssql_like
from ..services.jobs import JOBS
from ..services.resources import RES
from .geo_service import linked
from .os_assessment import assessments
from .os_components import KINDS

PAGE = 2000
BATCH = 64
log = logging.getLogger("kavcheck.inventory")


async def _pages(client, sql, **params):
    cursor = -1
    while True:
        rows = await client.run(sql, {**params, "cursor": cursor, "n": PAGE}, max_rows=PAGE)
        yield rows
        if len(rows) < PAGE:
            return
        if (next_id := int(rows[-1]["cursor_id"])) <= cursor:
            raise ValueError("Курсор KSC не продвинулся")
        cursor = next_id
        await RES.breathe("инвентаризация Windows")


async def read_updates(client, ids):
    articles = {hid: {} for hid in ids}
    async for rows in _pages(client, queries.installed_windows_updates(ids)):
        for row in rows:
            match = re.fullmatch(r"(?:KB)?([0-9]{4,10})", str(row["kb"] or "").strip(), re.I)
            if match:
                key = "KB" + match[1]
                device = articles[row["host_id"]]
                # При нескольких пакетах одной статьи сохраняем требование перезагрузки.
                device[key] = max(device.get(key, 0), int(row["state"]))
    return articles


# Имена продуктов из реестра ПО, без выводов о ролях Windows и состоянии служб.
_SYSTEM = re.compile(
    r"(?:Microsoft\s+)?(?:\.NET(?:\s*Core)?|ASP\.NET(?:\s*Core)?|IIS|Internet Information Services|"
    r"Visual C\+\+|Windows Desktop Runtime|PowerShell|Windows Management Framework|"
    r"Windows (?:App Runtime|SDK|Software Development Kit)|Edge WebView2 Runtime|"
    r"ODBC Driver|OLE DB Driver|SQL Server Native Client)(?![a-z])", re.I)


async def read_software(client, ids):
    products = {hid: {} for hid in ids}
    async for rows in _pages(client, queries.windows_software(ids), publisher=mssql_like("Microsoft*")):
        for row in rows:
            name = (row["name"] or "").strip()
            if _SYSTEM.match(name):
                products[row["host_id"]].setdefault(name, set()).add((row["version"] or "").strip())
    return {hid: {name: sorted(versions) for name, versions in names.items()} for hid, names in products.items()}


async def collect(sm, src, client, lease, *, software=False):
    model, field, read = (InvKscSoftware, "products", read_software) if software else (InvKscUpdates, "articles", read_updates)
    cursor = 0
    due = utcnow() - timedelta(hours=12)
    while True:
        async with sm() as db:
            ids = list(await db.scalars(select(InvAsset.ksc_host_id).outerjoin(model, and_(
                model.source_id == src.id, model.host_id == InvAsset.ksc_host_id))
                .where(*linked(src.id), InvAsset.ksc_host_id > cursor,
                       or_(model.read_at.is_(None), model.read_at < due))
                .order_by(InvAsset.ksc_host_id).limit(BATCH)))
        if not ids:
            return
        results = await read(client, ids)
        async with sm() as db:
            await db.execute(delete(model).where(model.source_id == src.id, model.host_id.in_(ids)))
            now = utcnow()
            await db.execute(insert(model), [{"source_id": src.id, "host_id": hid, "read_at": now, field: data} for hid, data in results.items()])
            await lease.fence(db)
            await db.commit()
        cursor = ids[-1]
        await lease.stage("чтение системного ПО Windows" if software else "чтение установленных обновлений Windows", str(cursor))
        await RES.breathe("инвентаризация Windows")


async def loop(sm, sources, journal):
    while True:
        try:
            async with sm() as db:
                targets = list(await db.scalars(select(KscSource).where(KscSource.is_active.is_(True),
                    exists(select(InvAsset.id).where(*linked(KscSource.id))))))
            for src in targets:
                for kind, task in (("kb", "Обновления Windows"), ("software", "Системное ПО Windows")):
                    try:
                        async with JOBS.run_heavy(f"inv_windows_{kind}", str(src.id), task=task) as lease:
                            if lease is not None:
                                await collect(sm, src, sources.client(src), lease, software=kind == "software")
                    except Exception as exc:
                        await journal.emit("inventory", f"windows_{kind}_unavailable", level="warn", source=src.name,
                                           message=f"{task}. Не удалось обновить сведения ({type(exc).__name__}).")
        except Exception:
            log.exception("Не удалось запустить инвентаризацию обновлений Windows")
        await asyncio.sleep(3600)


async def select_ksc_rows(db, asset_id, filters, offset, limit):
    asset = await db.get(InvAsset, asset_id)
    sections = dict.fromkeys((*KINDS, "software"), "unknown")
    software_at = None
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
        software = await db.get(InvKscSoftware, (sid, hid))
        if software and (software.products or sections["os"] == "partial"):
            software_at = software.read_at
            computer = computer or asset.ksc_name or asset.hostname
            observed = software_at if observed is None or filters.kind == "software" else min(observed, software_at)
            sections["software"] = "partial"
            for name, versions in software.products.items():
                items.extend(dict(kind="software", name=name, state="present", version=v, start_type="",
                                  status="Запись реестра ПО KSC") for v in versions)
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
    if filters.sort == "version":
        order = cmp_to_key(compare_numeric)
        items.sort(key=lambda r: order(r["version"]), reverse=filters.desc)
    else:
        items.sort(key=lambda r: r[filters.sort or "kind"].casefold(), reverse=filters.desc)
    return dict(source="Kaspersky Security Center" if observed else "", computer=computer,
                observed_at=observed.isoformat() if observed else None, software_read_at=software_at.isoformat() if software_at else None,
                sections=sections,
                total=len(items), items=items[offset:offset + limit])
