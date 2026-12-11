"""Загрузка официальных бюллетеней MSRC и пересчёт локальных снимков Windows."""
import asyncio
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta

import httpx
from sqlalchemy import delete, insert, or_, select

from ..models import AppSetting, InvOsComponent as Row, InvOsSnapshot as Snapshot, utcnow
from ..services.jobs import JOBS
from ..services.resources import RES
from .msrc_builds import evaluate, parse_cvrf, platform_key

BASE = "https://api.msrc.microsoft.com/cvrf/v3.0"
CATALOG = "inv_msrc_catalog"
PREFIX = "inv_msrc_doc_"
BUILTIN_CVES = ("CVE-2026-105519", "CVE-2026-142748")
# shortcut: два года помесячных бюллетеней; исторический охват расширяется отдельно.
MONTHS = 24


async def get_document(client, path):
    async with client.stream("GET", BASE + path) as response:
        response.raise_for_status()
        data = bytearray()
        async for part in response.aiter_bytes():
            data.extend(part)
            if len(data) > 32 * 1024 * 1024:
                raise ValueError("Документ MSRC превышает 32 МиБ")
    return json.loads(data)


async def refresh(sm, lease):
    async with sm() as db:
        catalog = await db.get(AppSetting, CATALOG)
        if catalog and catalog.value.get("checked_at"):
            if datetime.fromisoformat(catalog.value["checked_at"]) > utcnow() - timedelta(hours=24):
                return
        previous = catalog.value if catalog else {}
        cache = dict((await db.execute(select(AppSetting.group, AppSetting.value["version"].as_string())
                     .where(AppSetting.group.startswith(PREFIX, autoescape=True)))).all())

    now = utcnow()
    month = now.year * 12 + now.month - MONTHS
    since = f"{(month - 1) // 12:04d}-{(month - 1) % 12 + 1:02d}"
    async with httpx.AsyncClient(timeout=45, headers={"Accept": "application/json"}) as client:
        index = (await get_document(client, "/updates"))["value"]
        versions = {item["ID"]: item["CurrentReleaseDate"] for item in index
                    if item["InitialReleaseDate"][:7] >= since and re.fullmatch(r"[a-zA-Z0-9-]{1,24}", item["ID"])}
        if not versions:
            raise ValueError("Каталог MSRC не содержит бюллетеней за выбранный период")
        changes = {}
        for ident, version in sorted(versions.items()):
            key = PREFIX + ident
            if cache.get(key) == version:
                continue
            doc = await get_document(client, "/cvrf/" + ident)
            if "ProductTree" not in doc or "Vulnerability" not in doc:
                raise ValueError("Неизвестный формат бюллетеня MSRC")
            rows = await asyncio.to_thread(parse_cvrf, doc)
            changes[key] = {"version": version, "rules": rows}
            await lease.stage("чтение бюллетеней MSRC", ident)
            await RES.breathe("чтение бюллетеней MSRC")

    stamp = now.isoformat()
    value = {"since": since, "checked_at": stamp, "published_at": previous.get("published_at"),
             "docs": sorted(PREFIX + ident for ident in versions)}
    if changes or value["docs"] != previous.get("docs"):
        value["published_at"] = stamp
    async with sm() as db:
        for key, data in changes.items():
            await db.merge(AppSetting(group=key, value=data))
        if obsolete := set(cache) - set(value["docs"]):
            await db.execute(delete(AppSetting).where(AppSetting.group.in_(obsolete)))
        await db.merge(AppSetting(group=CATALOG, value=value))
        await lease.fence(db)
        await db.commit()


async def assess(sm, lease):
    async with sm() as db:
        catalog = await db.get(AppSetting, CATALOG)
        if not catalog or not catalog.value.get("published_at"):
            return
        published = datetime.fromisoformat(catalog.value["published_at"])
        due = or_(Snapshot.msrc_assessed_at.is_(None), Snapshot.msrc_assessed_at < published)
        if not await db.scalar(select(Snapshot.asset_id).where(due).limit(1)):
            return
        rules = defaultdict(list)
        documents = await db.stream_scalars(select(AppSetting.value).where(
            AppSetting.group.in_(catalog.value["docs"])).order_by(AppSetting.group).execution_options(yield_per=1))
        async for doc in documents:
            for rule in doc["rules"]:
                rules[rule["family"], rule["build"], rule["arch"]].append(rule)
    cursor = 0
    while True:
        async with sm() as db:
            snaps = list(await db.scalars(select(Snapshot).where(Snapshot.asset_id > cursor, due)
                        .order_by(Snapshot.asset_id).limit(24).with_for_update()))
            if not snaps:
                return
            for snapshot in snaps:
                fields = (Row.kind, Row.name, Row.state, Row.version, Row.status, Row.version_rank, Row.start_type)
                items = [dict(r) for r in (await db.execute(select(*fields).where(
                    Row.asset_id == snapshot.asset_id, Row.kind.in_(("os", "feature", "kb", "service", "file", "package"))))).mappings()]
                candidates = await asyncio.to_thread(evaluate, items, rules.get(platform_key(items), ()))
                ranks = {r["version"]: r["version_rank"] for r in items}
                await db.execute(delete(Row).where(Row.asset_id == snapshot.asset_id, Row.kind == "assessment", Row.name.not_in(BUILTIN_CVES)))
                candidates = [dict(r, asset_id=snapshot.asset_id, version_rank=ranks.get(r["version"], 0))
                              for r in candidates if r["name"] not in BUILTIN_CVES]
                if candidates:
                    await db.execute(insert(Row), candidates)
                snapshot.msrc_assessed_at = published
            cursor = snaps[-1].asset_id
            await lease.fence(db)
            await db.commit()
        await lease.stage("сопоставление Windows с бюллетенями", str(cursor))
        await RES.breathe("сопоставление Windows с бюллетенями")


async def loop(sm, journal):
    retry_at = utcnow()
    while True:
        try:
            async with sm() as db:
                active = await db.scalar(select(Snapshot.asset_id).limit(1))
            if active:
                async with JOBS.run_heavy("inv_msrc", task="бюллетени Windows MSRC") as lease:
                    if lease is not None:
                        if utcnow() >= retry_at:
                            retry_at = utcnow() + timedelta(hours=1)
                            try:
                                await refresh(sm, lease)
                            except (httpx.HTTPError, ValueError, KeyError) as exc:
                                await journal.emit("inventory", "msrc_unavailable", level="warn",
                                                   message=f"Каталог MSRC не обновлён ({type(exc).__name__})")
                        await assess(sm, lease)
        except Exception as exc:
            await journal.emit("inventory", "msrc_failed", level="warn",
                               message=f"Не удалось сопоставить снимки Windows с каталогом MSRC ({type(exc).__name__})")
        await asyncio.sleep(120)
