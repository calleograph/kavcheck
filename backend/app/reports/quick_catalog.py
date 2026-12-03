"""Отчёт по текущему представлению каталога, только по сохранённым данным."""
from sqlalchemy import select

from ..ksc.driver import KscError
from ..models import KscSource
from ..services import catalog
from ..services.catalog_filters import CatalogFilters, PublisherFilters
from .quick import Ctx, col, metric


async def build_catalog(client, params: dict, ctx: Ctx) -> dict:
    if ctx.sm is None or not ctx.source_ids:
        raise KscError("params", "Выберите источник каталога")
    firms = params["view"] == "publishers"
    opts = {"q": params["q"], "all_hosts": params["all_hosts"], "limit": 20 if ctx.light else ctx.max_rows}
    async with ctx.sm() as db:
        names = {str(sid): name for sid, name in (await db.execute(select(KscSource.id, KscSource.name).where(KscSource.id.in_(ctx.source_ids)))).all()}
        if firms:
            data = await catalog.publishers(db, ctx.source_ids, cols=PublisherFilters.model_validate(params), **opts)
        else:
            data = await catalog.query(db, ctx.source_ids, publisher_key=params["publisher"], platform=params["platform"], sort=params["catalog_sort"],
                                       desc=params["catalog_desc"], roots=params["roots"], components=params["components"],
                                       cols=CatalogFilters.model_validate(params), full=True, **opts)
    if not ctx.light and data["total"] > ctx.max_rows:
        raise KscError("params", f"В выборке больше {ctx.max_rows} строк. Уточните фильтры.")
    rows = data["items"]
    for row in rows:
        row["source"] = names.get(row["source_id"], "")
        if firms:
            row["top_products"] = ", ".join(row["top"])
        else:
            row["platform_names"] = ", ".join(row["platforms"])
            row["branch_names"] = ", ".join(b["branch"] for b in row["branches"])
            counts = row["vuln_counts"]
            row["vulnerabilities"] = counts["total"] if counts is not None else None
            row["kev"] = counts["kev"] if counts is not None else None
    cols = ([col("publisher", "Производитель"), col("products", "Продуктов", "num"), col("top_products", "Основные продукты"),
             col("max_hosts", "Компьютеров у самого распространённого продукта", "num")]
            if firms else [col("name", "Программа"), col("publisher", "Производитель"), col("platform_names", "Платформы"), col("branch_names", "Ветки"),
                           col("versions_count", "Версий", "num"), col("latest_version", "Новейшая версия"), col("oldest_version", "Старейшая версия"),
                           col("hosts", "Компьютеров", "num"), col("vulnerabilities", "Известных уязвимостей", "num"), col("kev", "В CISA KEV", "num")])
    title = "Производители программ" if firms else "Каталог программ"
    conditions = [{"label": "Область", "text": "Все компьютеры" if params["all_hosts"] else "Активные компьютеры по готовому каталогу"}]
    if params["q"]:
        conditions.append({"label": "Поиск", "text": params["q"]})
    notes = ["Версии и активность компьютеров взяты из последнего сохранённого каталога."] if firms else [
        "Версии и активность компьютеров взяты из последнего сохранённого каталога.",
        "Известные уязвимости показаны по последнему готовому анализу внешних баз. Пустое значение означает, что расчёт для каталога недоступен.",
    ]
    doc = {"title": title, "subtitle": "Сохранённые данные каталога KSC", "severity": None, "notes": notes,
           "conditions": conditions, "metrics": [metric("rows", "Производителей" if firms else "Программ", data["total"])],
           "tables": [{"id": "rows", "title": title, "columns": [*cols, col("source", "Источник")], "rows": rows}]}
    if ctx.light:
        doc["selection_total"] = data["total"]
    return doc
