"""Отчёт по тому же общему списку компьютеров, который показывает страница."""
from __future__ import annotations

from sqlalchemy import select

from ..ksc.driver import KscError
from ..ksc.hosts_all import page
from ..models import KscSource
from .quick import Ctx, col, metric

COLS = [col("source", "Источник"), col("name", "Компьютер"), col("fqdn", "DNS-имя"), col("ip", "IP-адрес", "mono"), col("os", "ОС"),
        col("os_version", "Версия ОС"), col("group", "Группа администрирования"), col("zone", "Зона ответственности"),
        col("last_connected", "Подключение к KSC (UTC)", "date"), col("activity", "Связь"), col("online_state", "В сети")]


async def build_hosts_all(p: dict, ctx: Ctx) -> dict:
    names = {}
    params = {"days": p.get("active_days") or ctx.activity_days, "activity": "all" if p.get("include_inactive") else "inactive" if p.get("inactive_only") else "active",
              "q": p.get("q") or "", "group": p.get("group_contains") or "", "os": p.get("os_contains") or "", "zone": p.get("zone") or "", "host_refs": p.get("host_refs") or [],
              "ip": p.get("ip") or "", "connected_from": p.get("connected_from"), "connected_to": p.get("connected_to"), "online_state": p.get("online_state") or "",
              "sort": p.get("host_sort") or "name", "desc": p.get("host_desc", False)}
    async with ctx.sm() as db:
        names = {sid: name for sid, name in (await db.execute(select(KscSource.id, KscSource.name).where(KscSource.id.in_(ctx.source_ids or [])))).all()}
        out = await page(db, names, **params, now=ctx.now, limit=50 if ctx.light else 500)
        rows = out["items"]
        if not ctx.light:
            if out["total"] > ctx.max_rows:
                raise KscError("too_many_rows", f"Компьютеров больше предела отчёта ({ctx.max_rows}): сузьте условия")
            while len(rows) < out["total"]:
                if ctx.cancelled():
                    raise RuntimeError("cancelled")
                more = await page(db, names, **params, now=ctx.now, offset=len(rows), limit=500)
                if more["snapshot"] != out["snapshot"] or not more["items"]:
                    raise KscError("query", "Данные источников обновились во время формирования отчёта. Повторите построение.")
                rows.extend(more["items"])
                ctx.progress(f"Компьютеров: {len(rows)} из {out['total']}")
    for row in rows:
        row["online_state"] = {True: "да", False: "нет", None: "нет данных"}[row["online"]]
    notes = []
    if out["not_ready"]:
        notes.append("Итог неполный: ещё нет подготовленных данных для " + ", ".join(out["not_ready"]))
    if out["stale_sources"]:
        notes.append("Последние доступные данные после ошибки опроса: " + ", ".join(out["stale_sources"]))
    cond = [{"label": "Источники", "text": ", ".join(names.values())},
            {"label": "Связь с KSC", "text": {"all": "все", "inactive": "без связи", "active": "активные"}[params["activity"]]}]
    for label, key in (("Поиск", "q"), ("Группа", "group"), ("ОС", "os"), ("Зона ответственности", "zone"), ("IP-адрес", "ip"),
                       ("Подключение с (UTC)", "connected_from"), ("Подключение по (UTC)", "connected_to"), ("Онлайн", "online_state")):
        if params[key]:
            text = {"online": "в сети", "offline": "не в сети", "unknown": "нет данных"}.get(params[key], params[key]) if key == "online_state" else params[key]
            cond.append({"label": label, "text": "Без ответственного" if key == "zone" and text == "none" else text})
    return {"title": "Компьютеры", "conditions": cond, "metrics": [metric("hosts", "Компьютеров в отчёте", out["total"])], "notes": notes,
            "selection_total": out["total"], "tables": [{"id": "hosts", "title": "Компьютеры", "columns": COLS, "rows": rows}]}
