"""Один зафиксированный период для экрана, письма и файлов аналитики обнаружений."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from zoneinfo import ZoneInfo

from fastapi.encoders import jsonable_encoder

from ..detections import read
from ..services.jobs import touch_current
from . import detection_xlsx as excel
from .quick import col, metric

MSK = ZoneInfo("Europe/Moscow")
ACTIONS = {"GNRL_EV_OBJECT_CURED": "вылечено", "GNRL_EV_OBJECT_DELETED": "удалено",
           "GNRL_EV_OBJECT_BLOCKED": "заблокировано", "GNRL_EV_OBJECT_PASSED": "пропущено",
           "GNRL_EV_OBJECT_NOTCURED": "вылечить не удалось"}


def _at(value):
    return datetime.fromisoformat(value) if isinstance(value, str) else value


def period_text(start, end):
    return f"{_at(start).astimezone(MSK):%d.%m.%Y %H:%M} — {_at(end).astimezone(MSK):%d.%m.%Y %H:%M} МСК"


def _comment(row):
    if row.get("personal"):
        kinds = [name for key, name in (("has_ads", "реклама"), ("has_links", "опасные ссылки")) if row.get(key)]
        return ", ".join(["личный", *kinds])
    parts = [row.get("threat") or "Обнаружение KSC", ACTIONS.get(row.get("result_event"))]
    if row.get("codex"):
        parts.append("обнаружен артефакт OpenAI.Codex")
    return " · ".join(p for p in parts if p)


async def detection_summary(db, source_ids, start, end, *, group="", category="", snapshot=None, personal_groups=()):
    start, end = _at(start), _at(end)
    data = await read.summary(db, source_ids, start, end, group=group, category=category, snapshot=snapshot)
    hosts = [(r["source_id"], r["host_id"]) for r in data["top"]]
    evidence = await read.evidence(db, source_ids, start, end, hosts=hosts, personal_groups=personal_groups,
                                   category=category, group=group, snapshot=data["snapshot"]) if hosts else []
    by = {(str(r["source_id"]), r["host_id"]): r for r in evidence}
    data["top"] = [dict(r, comment=_comment(by.get((str(r["source_id"]), r["host_id"]), {}))) for r in data["top"]]
    data["selection"] = [(label, val) for label, val in (("Группа KSC", group), ("Вид срабатывания",
                        next((c["label"] for c in data["categories"] if c["key"] == category), category))) if val]
    return jsonable_encoder(data)


def document(data, start, end):
    top = data["top"]
    top_count = sum(r["count"] for r in top)
    share = f"{top_count / data['total']:.1%}".replace(".", ",") if data["total"] else "—"
    conditions = [{"label": "Период", "text": period_text(start, end)}, {"label": "Охват источников",
                  "text": "Выбранный период дочитан" if data["complete"] else "Неполные данные за выбранный период"}]
    conditions += [{"label": label, "text": val} for label, val in data.get("selection", [])]
    return {"title": "Топ-10 ПК по срабатываниям", "conditions": conditions, "detection_categories": data["categories"],
            "metrics": [metric("total", "Обнаружения", data["total"]), metric("hosts", "Устройства", data["devices"]),
                        metric("top", "В первой десятке", top_count), metric("share", "Доля первой десятки", share)],
            "notes": ["Каждая запись истории вирусной активности KSC учитывается один раз. Повторная обработка объекта обновляет результат.",
                      "Начало периода включено, конец исключён. Полный рейтинг и подробности доступны в Excel, все обнаружения — также в CSV."],
            "tables": [{"id": "ranking", "title": "Первые десять устройств", "columns": [col("device", "Устройство"), col("source_name", "Источник"),
                        col("count", "Срабатывания", "num")], "rows": top},
                       {"id": "coverage", "title": "Данные источников", "columns": [col("source_name", "Источник"), col("from_at", "Начало (UTC)", "date"),
                        col("until_at", "Дочитано до (UTC)", "date"), col("error", "Состояние сбора")], "rows": data["coverage"]}]}


def json_value(value):
    return value.isoformat() if isinstance(value, datetime) else str(value)


async def _thread(fn, *args):
    # Временные файлы должны дожить до завершения записи при остановке worker.
    task = asyncio.create_task(asyncio.to_thread(fn, *args))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        await task
        raise


async def _spool(path, rows, cancelled):
    with path.open("w", encoding="utf-8") as file:
        batch = []
        async for row in rows:
            batch.append(json.dumps(row, ensure_ascii=False, default=json_value) + "\n")
            if len(batch) == 512:
                touch_current()
                if cancelled():
                    raise RuntimeError("cancelled")
                await _thread(file.writelines, batch)
                batch.clear()
        if batch:
            await _thread(file.writelines, batch)


async def write_detection_report(db, *, path: Path, source_ids, start, end, group="", category="", snapshot=None,
                                 personal_groups=(), csv_path=None, cancelled=lambda: False):
    start, end = _at(start), _at(end)
    data = await detection_summary(db, source_ids, start, end, group=group, category=category, snapshot=snapshot, personal_groups=personal_groups)
    args = (db, source_ids, start, end)
    filters = dict(category=category, group=group, snapshot=data["snapshot"])
    # Длительная упаковка XML работает в отдельном потоке. В памяти только порция исходных строк и индекс устройств.
    with TemporaryDirectory(dir=path.parent) as tmp:
        folder = Path(tmp)
        for name, query in (("ranking", read.ranking), ("objects", read.object_counts), ("details", read.details)):
            await _spool(folder / name, query(*args, **filters), cancelled)
        await _thread(excel.render, path, folder, data, period_text(start, end), csv_path, cancelled)
    return data
