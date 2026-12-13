"""Отчёты справочника EOL и ручных сопоставлений."""
from sqlalchemy import select

from ..eol import catalog as E
from ..ksc.driver import KscError
from ..models import KscSource
from .quick import Ctx, col, metric


async def build_catalog(p: dict, ctx: Ctx, sids: list) -> dict:
    view = p["catalog_view"]
    limit = 20 if ctx.light else ctx.max_rows
    async with ctx.sm() as db:
        sources = (await db.scalars(select(KscSource).where(KscSource.id.in_(sids)).order_by(KscSource.name, KscSource.id))).all()
        ctx.source_name = ", ".join(s.name for s in sources)
        if view == "products":
            title = "Продукты базы EOL"
            data = await E.products(db, sids, q=p["q"] or "", category=p["category"], vendor=p["vendor"], state=p["state"],
                                    sort=p["catalog_sort"], desc=p["catalog_desc"], cols=E.ProductFilters.model_validate(p), limit=limit)
            cols = [col("label", "Продукт"), col("name", "Идентификатор"), col("category", "Категория"), col("releases", "Веток", "num"),
                    col("supported", "Поддерживается", "num"), col("installed_hosts", "Устройств в EOL-срезе", "num"), col("link", "Ссылка")]
        elif view == "releases":
            product = await E.product_card(db, sids, p["product"])
            if product is None:
                raise KscError("params", "Продукт не найден в базе EOL")
            title = f"Ветки продукта · {product['label']}"
            releases = product["releases"]
            if key := p.get("release_sort"):
                releases = sorted(releases, key=lambda row: (row[key] is not None, row[key]), reverse=p.get("release_desc", False))
            data = {"items": releases[:limit], "total": len(releases)}
            cols = [col("name", "Ветка"), col("status_ru", "Состояние"), col("eol_from", "Стандартная поддержка до", "date"),
                    col("eoes_from", "Расширенная поддержка до", "date"), col("latest", "Последняя версия", "mono"),
                    col("installed_hosts", "Устройств в EOL-срезе", "num"), col("condition", "Основание")]
        elif view == "mappings":
            title = "Решения по сопоставлению EOL"
            data = await E.mappings(db, cols=E.MappingFilters.model_validate(p), limit=limit,
                                    sort=p.get("mapping_sort", "created_at"), desc=p.get("mapping_desc", True))
            cols = [col("catalog_name", "Программа каталога"), col("catalog_key", "Ключ программы"), col("decision", "Решение"),
                    col("eol_label", "Продукт EOL"), col("note", "Основание"), col("created_by", "Кто принял решение"), col("created_at", "Дата решения", "date")]
            for m in data["items"]:
                m["decision"] = "Не проверять EOL" if m["action"] == "exclude" else "Сопоставить"
                m["eol_label"] = m["eol_label"] or m["eol_product"]
        else:
            title = "Спорные соответствия EOL" if view == "ambiguous" else "Программы без соответствия EOL"
            data = await E.candidates(db, sources, q=p["q"] or "", cols=E.MatchFilters.model_validate(p), ambiguous=view == "ambiguous", limit=limit,
                                      sort=p.get("candidate_sort", "hosts"), desc=p.get("candidate_desc", True))
            cols = [col("name", "Программа"), col("catalog_key", "Ключ программы"), col("publisher", "Производитель"), col("hosts", "Устройств", "num"),
                    col("source", "Источник")]
            if view == "ambiguous":
                cols.append(col("reason", "Причина"))
    if not ctx.light and data["total"] > limit:
        raise KscError("params", f"В выборке больше {limit} строк. Уточните фильтры.")
    return {"title": title, "subtitle": "Справочник жизненного цикла endoflife.date", "severity": None,
            "notes": ["EOL-срез включает программы и ОС с завершённой, расширенной или заканчивающейся поддержкой. Устройство учитывается один раз на продукт."] if view == "products" else [],
            "conditions": [{"label": "Поиск", "text": p["q"]}] if p["q"] else [],
            "metrics": [metric("rows", "Записей", data["total"])], "selection_total": data["total"],
            "tables": [{"id": "rows", "title": title, "columns": cols, "rows": data["items"]}]}
