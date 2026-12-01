"""Общий отчёт подтверждённых KSC уязвимостей, с отдельной идентичностью записей источника."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace

from sqlalchemy import select

from ..ksc.driver import KscError
from ..models import KscSource
from ..services.sources import deduplicate_sources
from .quick import Ctx, SEV_RANK, build_vulns, col


def select_params(params: dict, sources: list[KscSource]) -> dict[str, dict]:
    grouped: dict[str, dict] = {}
    allowed = {str(s.id) for s in sources}
    if not params.get("source_refs"):
        if len(allowed) > 1 and any(params.get(key) for key in ("host_ids", "vp_ids", "descr_ids")):
            raise KscError("params", "Для записей KSC укажите их источники")
        return {key: params for key in allowed}
    for sid, key, value in params["source_refs"]:
        if sid not in allowed:
            raise KscError("params", "Выбранная запись относится к источнику вне области отчёта")
        typed = value if key == "product_names" else int(value)
        grouped.setdefault(sid, defaultdict(list))[key].append(typed)
    return {sid: {**params, **fields} for sid, fields in grouped.items()}


async def build_scope(params: dict, ctx: Ctx) -> dict:

    async with ctx.sm() as db:
        sources = list((await db.scalars(select(KscSource).where(KscSource.id.in_(ctx.source_ids or []), KscSource.is_active.is_(True)).order_by(KscSource.position, KscSource.name, KscSource.id))).all())
    removed = set(ctx.source_ids or []) - {s.id for s in sources}
    sources, _ = deduplicate_sources(sources)
    selected = select_params(params, sources)
    bad: list[str] = ["удалён или выключен источник"] if removed else []

    async def one(src, remaining):
        sid = str(src.id)
        flags = (src.last_check or {}).get("features") or {}
        if flags.get("vulnerabilities", {}).get("ok") is False:
            return src, None
        local = replace(ctx, source_id=src.id, source_name=src.name, source_ids=None, features=flags, max_rows=max(remaining, 1))
        zone = params.get("zone")
        if zone and ctx.records_for:
            local.zone_hosts, local.zone_name = await ctx.records_for(src)
        try:
            return src, await build_vulns(ctx.client_for(src), selected[sid], local)
        except KscError as exc:
            if exc.code not in ("connect", "auth", "query"):
                raise
            return src, None

    docs, total, considered = [], 0, 0
    for src in sources:
        if str(src.id) not in selected:
            continue
        _src, doc = await one(src, ctx.max_rows - total)
        considered += 1
        if doc is None:
            bad.append(src.name)
            continue
        total += len(doc["tables"][0]["rows"])
        if total > ctx.max_rows:
            raise KscError("too_many_rows", f"Обнаружений больше предела отчёта ({ctx.max_rows}). Уточните фильтры.")
        docs.append((src, doc))
    if not docs:
        raise KscError("connect", "Нет доступных источников данных об уязвимостях")
    if considered == 1 and not bad:
        return docs[0][1]
    result = docs[0][1]
    for tab in result["tables"]:
        key = tab["id"]
        rows = []
        for src, doc in docs:
            rows.extend({**r, "source_id": str(src.id), "source": src.name} for t in doc["tables"] if t["id"] == key for r in t["rows"])
        if key == "rows":
            rows.sort(key=lambda r: (-SEV_RANK[r["severity"]], r["kla_id"], r["name"].lower(), r["source_id"]))
        tab["rows"], tab["columns"] = rows, [col("source", "Источник"), *tab["columns"]]

    def by_key(doc, entry):
        return {v["key"]: v["value"] for v in doc[entry]}

    counts = [by_key(doc, "metrics") for _, doc in docs]
    result["metrics"] = [{**m, "value": sum(c[m["key"]] for c in counts)} for m in result["metrics"]]
    detected = result["tables"][0]["rows"]
    for m in result["metrics"]:
        if m["key"] == "descr":
            m["label"] = "Различных записей уязвимостей KSC (по источникам)"
            m["hint"] = f"различных CVE: {len({c for r in detected for c in r['cve_list']})}"
        elif m["key"] == "online":
            seen = {(r["source_id"], r["host_id"]): r.get("online") for r in detected}
            m["hint"] = f"не в сети: {sum(v == 'не в сети' for v in seen.values())}; нет данных: {sum(v == 'нет данных' for v in seen.values())}"
    for level in result["severity"]["levels"]:
        key = level["key"]
        level["value"] = sum(by_key(doc["severity"], "levels")[key] for _, doc in docs)
        matched = [r for r in detected if r["severity"] == key]
        level["hint"] = f"обнаружений {len(matched)}, записей KSC {len({(r['source_id'], r['descr_id']) for r in matched})}"
    result["title"] = "Действующие уязвимости KSC по источникам"
    result["conditions"] = [{"label": "Источники с данными", "text": ", ".join(s.name for s, _ in docs)}, *result["conditions"][1:]]
    result["notes"] = list(dict.fromkeys(f"{s.name}: {note}" for s, doc in docs for note in doc["notes"]))
    if bad:
        result["notes"].insert(0, "Данные неполные. Не ответили или несовместимы источники: " + ", ".join(bad))
    return result
