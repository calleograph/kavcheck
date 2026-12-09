"""Отчёт по текущему представлению каталога, только по сохранённым данным."""
from sqlalchemy import select

from ..ksc.driver import KscError
from ..models import KscSource
from ..services import catalog, os_inventory
from ..services.catalog_filters import CatalogFilters, PublisherFilters
from .quick import Ctx, col, metric

OS_PLATFORMS = {"windows": "Windows", "linux": "Linux", "other": "Прочие"}
OS_FIELDS = [("q", "Поиск"), ("os_name", "Операционная система"), ("os_version", "Версия"), ("os_build", "Сборка"),
             ("computers_min", "Компьютеров от"), ("computers_max", "Компьютеров до"),
             ("host_name", "Компьютер"), ("ip", "IP-адрес"), ("host_group", "Группа KSC"), ("source_name", "Источник KSC"),
             ("connected_from", "Подключение с (UTC)"), ("connected_to", "Подключение по (UTC)")]
OS_RELEASE_COLUMNS = [col("name", "Операционная система"), col("platform_label", "Платформа"), col("version", "Версия выпуска", "mono"),
                      col("build", "Код сборки", "mono"), col("computers", "Компьютеров", "num")]
OS_HOST_COLUMNS = [col("name", "Компьютер"), col("fqdn", "Полное имя"), col("ip", "IP-адрес", "mono"), col("group", "Группа KSC"),
                   col("os_name", "Операционная система"), col("platform_label", "Платформа"), col("version", "Версия выпуска", "mono"),
                   col("build", "Код сборки", "mono"), col("source", "Источник KSC"),
                   col("last_connected", "Последнее подключение к KSC (UTC)", "date")]


async def _build_os(params: dict, ctx: Ctx) -> dict:
    hosts_view = params["view"] == "os_hosts"
    filters = os_inventory.OsFilters.model_validate(params)
    fetch = os_inventory.list_hosts if hosts_view else os_inventory.list_releases
    title = "Компьютеры с операционными системами" if hosts_view else "Операционные системы"
    sort = params.get("os_sort") or ("name" if hosts_view else "computers")
    desc = params.get("os_desc")
    async with ctx.sm() as db:
        rows = await fetch(db, ctx.source_ids, filters, sort=sort, desc=not hosts_view if desc is None else desc,
                           limit=20 if ctx.light else ctx.max_rows)
        details = None
        if not ctx.light:
            if rows["total"] > ctx.max_rows:
                raise KscError("params", f"В выборке больше {ctx.max_rows} строк. Уточните фильтры.")
            if not hosts_view and params.get("detail", "full") == "full":
                details = await os_inventory.list_hosts(db, ctx.source_ids, filters, limit=ctx.max_rows)
                if details["total"] > ctx.max_rows:
                    raise KscError("params", f"В выборке больше {ctx.max_rows} компьютеров. Уточните фильтры.")

    tables = [{"id": "rows", "title": title, "columns": OS_HOST_COLUMNS if hosts_view else OS_RELEASE_COLUMNS, "rows": rows["items"]}]
    if details is not None:
        tables.append({"id": "installations", "title": "Установки ОС по компьютерам", "columns": OS_HOST_COLUMNS, "rows": details["items"]})
    for table in tables:
        for row in table["rows"]:
            row["platform_label"] = OS_PLATFORMS.get(row["platform"], "")
    conditions = [{"label": "Область", "text": "Все компьютеры" if filters.all_hosts else "Активные компьютеры по готовому снимку KSC"}]
    if filters.platform:
        conditions.append({"label": "Платформа", "text": OS_PLATFORMS[filters.platform]})
    if filters.release_name:
        conditions.extend({"label": label, "text": text or "Не указано"} for label, text in (
            ("Выбранная ОС", filters.release_name), ("Версия выпуска", filters.release_version), ("Код сборки", filters.release_build)))
    for key, label in OS_FIELDS:
        value = getattr(filters, key)
        if value is not None and value != "":
            conditions.append({"label": label, "text": str(value)})
    metrics = [metric("hosts" if hosts_view else "rows", "Компьютеров" if hosts_view else "Выпусков ОС", rows["total"])]
    if details is not None:
        metrics.append(metric("hosts", "Компьютеров", details["total"]))
    doc = {"title": title, "subtitle": "Последние сохранённые снимки KSC", "severity": None,
           "notes": ["Пустая версия или сборка означает, что сведения о выпуске отсутствуют."],
           "conditions": conditions, "metrics": metrics, "tables": tables}
    if ctx.light:
        doc["selection_total"] = rows["total"]
    return doc


async def build_catalog(client, params: dict, ctx: Ctx) -> dict:
    if ctx.sm is None or not ctx.source_ids:
        raise KscError("params", "Выберите источник каталога")
    if params["view"] in ("os", "os_hosts"):
        return await _build_os(params, ctx)
    firms = params["view"] == "publishers"
    opts = {"q": params["q"], "all_hosts": params["all_hosts"], "limit": 20 if ctx.light else ctx.max_rows}
    async with ctx.sm() as db:
        names = {str(sid): name for sid, name in (await db.execute(select(KscSource.id, KscSource.name).where(KscSource.id.in_(ctx.source_ids)))).all()}
        if firms:
            data = await catalog.publishers(db, ctx.source_ids, cols=PublisherFilters.model_validate(params),
                                            sort=params.get("publisher_sort", "max_hosts"), desc=params.get("publisher_desc", True), **opts)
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
