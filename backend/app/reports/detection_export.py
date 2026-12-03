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


async def detection_summary(db, source_ids, start, end, *, group="", category="", snapshot=None, personal_groups=(),
                            host_id=None, top_only=False, detail_limit=20, include_comments=True, columns=None):
    start, end = _at(start), _at(end)
    filters = dict(category=category, group=group, snapshot=snapshot, host_id=host_id, top_only=top_only, **(columns or {}))
    data = await read.summary(db, source_ids, start, end, **filters)
    filters["snapshot"] = data["snapshot"]
    if include_comments:
        hosts = [(r["source_id"], r["host_id"]) for r in data["top"]]
        evidence = await read.evidence(db, source_ids, start, end, hosts=hosts, personal_groups=personal_groups,
                                       category=category, group=group, snapshot=data["snapshot"], **(columns or {})) if hosts else []
        by = {(str(r["source_id"]), r["host_id"]): r for r in evidence}
        data["top"] = [dict(r, comment=_comment(by.get((str(r["source_id"]), r["host_id"]), {}))) for r in data["top"]]
    data["selection"] = [(label, val) for label, val in (("Группа KSC", group), ("Вид срабатывания",
                        next((c["label"] for c in data["categories"] if c["key"] == category), category))) if val]
    labels = {"device_q": "Устройство рейтинга", "count_min": "Срабатываний от", "count_max": "Срабатываний до",
              "row_device": "Устройство события", "detection_q": "Обнаружение", "action_q": "Действие", "event_from": "Событие с (МСК)", "event_to": "Событие по (МСК)"}
    data["selection"] += [(label, str(filters[key])) for key, label in labels.items() if filters.get(key) not in ("", None)]
    if host_id is not None or top_only:
        device = data["top"][0]["device"] if data["top"] else ""
        data["scope"] = "События топ-10 ПК" if top_only else f"Срабатывания ПК · {device or f'ID {host_id}'}"
        data["selection"].append(("Устройства", data["scope"]))
        data["details"] = (await read.detail_page(db, source_ids, start, end, limit=detail_limit, total=data["total"], **filters))["items"]
    return jsonable_encoder(data)


def document(data, start, end):
    top = data["top"]
    top_count = sum(r["count"] for r in top)
    share = f"{top_count / data['total']:.1%}".replace(".", ",") if data["total"] else "—"
    conditions = [{"label": "Период", "text": period_text(start, end)}, {"label": "Охват источников",
                  "text": "Выбранный период дочитан" if data["complete"] else "Неполные данные за выбранный период"}]
    conditions += [{"label": label, "text": val} for label, val in data.get("selection", [])]
    doc = {"title": data.get("scope", "Топ-10 ПК по срабатываниям"), "conditions": conditions, "detection_categories": data["categories"],
            "metrics": [metric("total", "Обнаружения", data["total"]), metric("hosts", "Устройства", data["devices"]),
                        metric("top", "В первой десятке", top_count), metric("share", "Доля первой десятки", share)],
            "notes": ["Каждая запись истории вирусной активности KSC учитывается один раз. Повторная обработка объекта обновляет результат.",
                      "Начало периода включено, конец исключён. Полный рейтинг и подробности доступны в Excel, все обнаружения — также в CSV."],
            "tables": [{"id": "ranking", "title": "Первые десять устройств", "columns": [col("device", "Устройство"), col("source_name", "Источник"),
                        col("count", "Срабатывания", "num")], "rows": top},
                       {"id": "coverage", "title": "Данные источников", "columns": [col("source_name", "Источник"), col("from_at", "Начало (UTC)", "date"),
                        col("until_at", "Дочитано до (UTC)", "date"), col("error", "Состояние сбора")], "rows": data["coverage"]}]}

    if "details" in data:
        doc["metrics"] = doc["metrics"][:2]
        doc["tables"][0]["title"] = "Рейтинг выбранных устройств"
        details = data["details"]
        if len(details) < data["total"]:
            doc["notes"].append(f"Показано {len(details)} из {data['total']} срабатываний. Все строки — в Excel и CSV.")
        doc["tables"].insert(0, {"id": "detections", "title": "Срабатывания", "rows": details, "columns": [
            col("found_at", "Время (UTC)", "date"), col("device", "Устройство"), col("source_name", "Источник"),
            col("category_label", "Категория"), col("threat", "Обнаружение"), col("object", "Путь или адрес"), col("action", "Обработка")]})
    return doc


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
                                 personal_groups=(), host_id=None, top_only=False, csv_path=None, cancelled=lambda: False, columns=None):
    start, end = _at(start), _at(end)
    args = (db, source_ids, start, end)
    filters = dict(category=category, group=group, snapshot=snapshot, host_id=host_id, top_only=top_only, **(columns or {}))
    data = await detection_summary(*args, category=category, group=group, snapshot=snapshot, host_id=host_id, top_only=top_only,
                                   columns=columns, personal_groups=personal_groups, detail_limit=100)
    filters["snapshot"] = data["snapshot"]
    # Длительная упаковка XML работает в отдельном потоке. В памяти только порция исходных строк и индекс устройств.
    with TemporaryDirectory(dir=path.parent) as tmp:
        folder = Path(tmp)
        for name, query in (("ranking", read.ranking), ("objects", read.object_counts), ("details", read.details)):
            await _spool(folder / name, query(*args, **filters), cancelled)
        await _thread(excel.render, path, folder, data, period_text(start, end), csv_path, cancelled)
    return data
