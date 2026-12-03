"""Журнал решений по уязвимостям с отбором из рабочего списка."""
from __future__ import annotations

from ..ksc.driver import KscError
from ..zones.triage import decision_page
from .quick import Ctx, col, metric


async def build_triage(_client, params: dict, ctx: Ctx) -> dict:
    async with ctx.sm() as db:
        total, rows = await decision_page(db, ctx.source_id, params, offset=0, limit=100 if ctx.light else ctx.max_rows)
    if not ctx.light and total > ctx.max_rows:
        raise KscError("too_many_rows", f"Под фильтры подходит больше {ctx.max_rows} решений: уточните условия")
    for row in rows:
        row["origin_ru"] = "KSC" if row["origin"] == "ksc" else "Внешние базы"
        row["target"] = row["host_name"] or row["product"] or row["zone_id"]
    cols = [col("vuln_key", "Уязвимость"), col("origin_ru", "Источник обнаружения"), col("scope_ru", "Область"), col("target", "Объект"), col("version", "Версия"),
            col("status_ru", "Решение"), col("reason_ru", "Основание"), col("comment", "Комментарий"), col("created_by", "Кто"), col("updated_at", "Изменено (UTC)", "date"),
            col("review_until", "Пересмотр (UTC)", "date"), col("recheck_reason", "Причина повторной проверки")]
    return {"title": "Решения по уязвимостям", "conditions": [{"label": "Источник KSC", "text": ctx.source_name}],
            "metrics": [metric("total", "Решений", total)], "selection_total": total, "notes": [],
            "tables": [{"id": "decisions", "title": "Решения", "columns": cols, "rows": rows}]}
