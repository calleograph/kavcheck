"""Быстрый отчёт «EOL в инфраструктуре»: программы и операционные системы, у которых закончилась или заканчивается поддержка производителя (по базе endoflife.date), и устройства, на которых они найдены.
Данные берутся из готовых результатов KAV Checker (PostgreSQL), к KSC отчёт не обращается. Несколько источников — в одном отчёте, у каждой строки указан источник; в таблице устройств список полный (без сокращений «+N»)."""
from __future__ import annotations

import uuid

from sqlalchemy import and_, case, func, select

from ..eol import read as R
from ..eol.os_labels import label_join, os_display
from ..ksc.driver import KscError, SourceClient
from ..models import EolFinding, EolHost, EolOsLabel, KscSource, ZcHost, ZcHostZone, ZcSource
from ..search import any_of
from .quick import ONLINE_RU, Ctx, col, metric

SEV_LABEL = {"critical": "Критическая", "high": "Высокая", "warning": "Предупреждение"}
FINDING_COLS = [col("severity_ru", "Критичность", "sev"), col("source", "Источник"), col("kind_ru", "Тип"), col("title", "Программа или ОС"), col("publisher", "Производитель"), col("version", "Версия", "mono"),
                col("eol_label", "Продукт endoflife.date"), col("eol_release", "Ветка", "mono"), col("status_ru", "Состояние поддержки"), col("eol_from", "Стандартная поддержка до", "date"),
                col("eoes_from", "Расширенная поддержка до", "date"), col("confirmed_ru", "Подтверждено"), col("condition", "Пояснение"), col("hosts", "Устройств", "num"), col("hosts_active", "Из них активных", "num"),
                col("link", "Ссылка на политику поддержки")]
DEVICE_COLS = [col("severity_ru", "Критичность", "sev"), col("source", "Источник"), col("name", "Устройство"), col("ip", "IP-адрес", "mono"), col("os", "ОС"), col("group", "Группа администрирования"),
               col("zones", "Зоны ответственности"), col("last_connected", "Последнее подключение к KSC (UTC)", "date"), col("active", "Связь за период"), col("kind_ru", "Тип"), col("title", "Программа или ОС"),
               col("version", "Версия", "mono"), col("status_ru", "Состояние поддержки"), col("eol_from", "Стандартная поддержка до", "date"), col("online", "В сети сейчас")]


async def build_eol(client: SourceClient, p: dict, ctx: Ctx) -> dict:
    if ctx.sm is None or not (ctx.source_ids or ctx.source_id):
        raise KscError("params", "Отчёт EOL недоступен: нет доступа к локальной базе")
    sids = list(ctx.source_ids or [ctx.source_id])
    if p.get("catalog_view"):
        from .eol_catalog import build_catalog

        return await build_catalog(p, ctx, sids)
    if p.get("host_bucket") or p.get("product_hosts"):
        return await build_affected(p, ctx, sids)
    host_q = p.get("host_q") or ""
    statuses = [s for s in (p.get("statuses") or ["eol", "extended", "upcoming"]) if s in (*R.PROBLEM_STATUSES, R.UNDETERMINED)]
    kinds = p.get("kinds") or ["app", "os"]
    async with ctx.sm() as db:
        names = {s.id: s.name for s in (await db.execute(select(KscSource).where(KscSource.id.in_(sids)))).scalars()}
        cond = [EolFinding.source_id.in_(sids), EolFinding.status.in_(statuses), EolFinding.kind.in_(kinds)]
        cond.extend(R.finding_text_conditions(p.get("q"), p.get("product"), p.get("publisher"), p.get("severity"), p))
        fnd = p.get("finding")
        if fnd:                                         # отчёт по устройствам одной находки (из боковой панели)
            try:
                cond.append(and_(EolFinding.source_id == uuid.UUID(str(fnd["source_id"])), EolFinding.kind == str(fnd["kind"]), EolFinding.subject == str(fnd["subject"]), EolFinding.version == str(fnd.get("version") or "")))
            except (KeyError, ValueError):
                raise KscError("params", "Неверно указана находка EOL") from None
        zone = p.get("zone") or ""
        all_hosts = bool(p.get("include_inactive"))
        host_id = p.get("host_id")
        if not fnd and not host_id:
            if zone and any(p.get(key) is not None for key in ("hosts_min", "hosts_max")):
                scoped = R.zone_agg_query(zone, sids).cte("eol_zone_count")
                shown = scoped.c.hosts_all if all_hosts else scoped.c.hosts_active
                cond.append(select(scoped.c.source_id).where(
                    scoped.c.source_id == EolFinding.source_id, scoped.c.kind == EolFinding.kind,
                    scoped.c.subject == EolFinding.subject, scoped.c.version == EolFinding.version,
                    *R.finding_count_conditions(shown, p)).exists())
            elif not zone:
                shown = EolFinding.hosts_all if all_hosts else EolFinding.hosts_active
                cond.extend(R.finding_count_conditions(shown, p))
        # Устройство и его поиск берутся из тех же подготовленных данных, что и боковая панель EOL.
        J = (EolHost.__table__.join(EolFinding.__table__, R.host_finding_join())
             .outerjoin(ZcSource.__table__, and_(ZcSource.source_id == EolHost.source_id, ZcSource.gen > 0))
             .outerjoin(ZcHost.__table__, and_(ZcHost.source_id == EolHost.source_id, ZcHost.host_id == EolHost.host_id, ZcHost.gen == ZcSource.gen)))
        dcond = list(cond)
        if host_id:
            dcond.append(EolHost.host_id == host_id)
        if zone:
            J = J.join(ZcHostZone.__table__, and_(ZcHostZone.source_id == EolHost.source_id, ZcHostZone.host_id == EolHost.host_id, ZcHostZone.gen == ZcSource.gen, ZcHostZone.zone_id == zone))
        if host_q:
            dcond.append(any_of(host_q, ZcHost.name, ZcHost.search))
        counts: dict[tuple, tuple[int, int]] = {}
        if host_id:
            counts = {tuple(r[:4]): (1, int(r.active)) for r in (await db.execute(
                select(EolHost.source_id, EolHost.kind, EolHost.subject, EolHost.version, EolHost.active)
                .select_from(J).where(*dcond))).all()}
            findings = (await db.scalars(select(EolFinding).select_from(J).where(*dcond))).all()
        elif fnd:
            n, active = (await db.execute(select(func.count(), func.coalesce(func.sum(case((EolHost.active.is_(True), 1), else_=0)), 0)).select_from(J).where(*dcond))).one()
            findings = (await db.scalars(select(EolFinding).where(*cond))).all()
            counts = {(f.source_id, f.kind, f.subject, f.version): (int(n), int(active)) for f in findings}
        elif zone:                                        # отчёт по зоне: считаются только устройства зоны (по подготовленным данным зон)
            agg = await R.zone_agg(db, zone, sids)
            findings = [f for f in (await db.execute(select(EolFinding).where(*cond).order_by(R.SEV_ORDER.desc(), EolFinding.title))).scalars() if (f.source_id, f.kind, f.subject, f.version) in agg]
            counts = {(f.source_id, f.kind, f.subject, f.version): agg[(f.source_id, f.kind, f.subject, f.version)] for f in findings}
        else:
            findings = (await db.execute(select(EolFinding).where(*cond).order_by(R.SEV_ORDER.desc(), EolFinding.title))).scalars().all()
        n_of = lambda f: counts.get((f.source_id, f.kind, f.subject, f.version), (f.hosts_all, f.hosts_active))  # noqa: E731
        if fnd or not p.get("include_inactive"):
            findings = [f for f in findings if n_of(f)[0 if p.get("include_inactive") else 1] > 0]
        if sort := p.get("finding_sort"):
            key = (lambda f, n: names.get(f.source_id, "").lower()) if sort == "source" else R.SORTS[sort]
            findings = sorted(findings, key=lambda f: key(f, n_of(f)[0 if all_hosts else 1]), reverse=p.get("finding_desc", True))
        labels = await R.labels_for(db, {f.eol_product for f in findings if f.eol_product})
        rows = []
        for f in findings:
            o = R.finding_out(f, *n_of(f), names, labels)
            o["confirmed_ru"] = "да" if f.confirmed else "нет: зависит от подписки или договора, либо соответствие по названию"
            rows.append(o)
        devices: list[dict] = []
        est = sum(r["hosts"] if p.get("include_inactive") else r["hosts_active"] for r in rows)         # строк в таблице устройств (устройство × проблема)
        if p.get("devices", True) and est > ctx.max_rows:
            raise KscError("too_many_rows", f"Строк в таблице устройств около {est}, предел отчёта — {ctx.max_rows}: отключите таблицу устройств, выберите зону, состояние или критичность либо повысьте предел в «Администрирование → Общие настройки»")
        if not p.get("include_inactive"):
            dcond.append(EolHost.active.is_(True))
        agg_hosts: tuple[int, dict[int, int]] | None = None
        if p.get("devices", True):
            # одним потоковым запросом
            if fnd:
                order = R.finding_host_order(p.get("host_sort") or "name")
                sort = ((order.desc() if p.get("host_desc") else order.asc()).nulls_last(), EolHost.host_id)
            else:
                sort = (R.SEV_ORDER.desc(), func.lower(ZcHost.name), EolFinding.title, EolHost.host_id)
            q = (select(EolHost.source_id, EolHost.host_id, EolFinding.severity, EolFinding.kind, EolFinding.title, EolFinding.version, EolFinding.status, EolFinding.eol_from, ZcHost.host_id.label("zh"), ZcHost.name,
                        os_display(ZcHost).label("os"), ZcHost.last_connected, EolHost.active, ZcHost.online, ZcHost.data["ip"].as_string().label("ip"), ZcHost.data["group"].as_string().label("grp"), ZcHost.data["zones"].as_json().label("zones"))
                 .select_from(J.outerjoin(EolOsLabel, label_join(EolHost))).where(*dcond)
                 .order_by(*sort))
            async for r in await db.stream(q.execution_options(yield_per=5000)):
                hid, known = int(r.host_id), r.zh is not None
                devices.append({"severity": r.severity, "severity_ru": R.SEV_RU.get(r.severity, ""), "source": names.get(r.source_id, ""), "name": (r.name if known else f"#{hid}"), "ip": r.ip or "",
                                "os": (r.os if known else "") or "", "group": r.grp or "", "zones": ", ".join(str(z) for z in (r.zones or [])), "last_connected": r.last_connected if known else None,
                                "online": ONLINE_RU[r.online], "active": ("да" if r.active else "нет") if known else "нет данных", "kind_ru": R.KIND_RU.get(r.kind, r.kind), "title": r.title, "version": r.version,
                                "status_ru": R.STATUS_RU.get(r.status, r.status), "eol_from": r.eol_from, "host_key": (str(r.source_id), hid)})
        else:                                           # краткий отчёт: число устройств и распределение по наихудшей критичности — агрегатом в самой базе, без построчного списка
            sub = select(EolHost.source_id, EolHost.host_id, func.max(R.SEV_ORDER).label("w")).select_from(J).where(*dcond).group_by(EolHost.source_id, EolHost.host_id).subquery()
            by_w = {int(w): int(n) for w, n in (await db.execute(select(sub.c.w, func.count()).group_by(sub.c.w))).all()}
            agg_hosts = (sum(by_w.values()), by_w)
    rank = {"critical": 3, "high": 2, "warning": 1}
    worst: dict[tuple, int] = {}                                              # у устройства учитывается наивысшая критичность: сумма по уровням равна числу устройств
    for r in devices:
        worst[r["host_key"]] = max(worst.get(r["host_key"], 0), rank.get(r["severity"], 0))
    level = {k: sum(1 for v in worst.values() if v == rank[k]) for k in rank}
    uniq = {r.pop("host_key") for r in devices}
    n_hosts = agg_hosts[0] if agg_hosts else len(uniq)
    if agg_hosts:
        level = {k: agg_hosts[1].get(rank[k], 0) for k in rank}
    metrics = [metric("hosts", "Устройств с проблемой поддержки", n_hosts, "устройство с несколькими проблемами считается один раз", "danger" if n_hosts else "ok"),
               metric("items", "Программ и ОС (версий)", len(rows)), metric("eol", "Стандартная поддержка закончилась", sum(1 for r in rows if r["status"] == "eol"), "", "danger" if any(r["status"] == "eol" for r in rows) else "ok"),
               metric("extended", "Только расширенная (платная) поддержка", sum(1 for r in rows if r["status"] == "extended"), "не подтверждено: зависит от подписки или договора"),
               metric("upcoming", "Скоро заканчивается", sum(1 for r in rows if r["status"] == "upcoming"))]
    if any(r["status"] == R.UNDETERMINED for r in rows):
        metrics.append(metric("undetermined", "ОС: не удалось определить EOL", sum(1 for r in rows if r["status"] == R.UNDETERMINED), "причина указана в столбце «Пояснение»; такие ОС не считаются ни проблемой, ни поддерживаемыми"))
    notes = ["Сроки поддержки взяты из базы endoflife.date (https://endoflife.date). «EOL» присваивается, только когда закончилась стандартная поддержка безопасности; расширенная поддержка "
             "(платная или по договору) показывается отдельно и не считается подтверждённой. Продукты без дат в базе в отчёт не попадают."]
    if p.get("devices", True) and not devices and rows:
        notes.append("Список устройств пуст: подготовленные данные источника ещё не рассчитаны или устройства неактивны за период.")
    conditions = [{"label": "Источники", "text": ", ".join(names.get(s, "?") for s in sids)}, {"label": "Состояние", "text": ", ".join(R.STATUS_RU.get(s, s) for s in statuses)}]
    if zone:
        conditions.append({"label": "Зона ответственности", "text": zone})
    if host_q:
        conditions.append({"label": "Поиск по устройствам", "text": host_q})
    for key, label in {"q": "Поиск", "publisher": "Производитель", "severity": "Критичность", "product": "Код продукта EOL",
                       "title_text": "Программа или ОС", "product_text": "Продукт EOL или ветка", "eol_from": "Окончание поддержки с",
                       "eol_to": "Окончание поддержки по", "hosts_min": "Устройств от", "hosts_max": "Устройств до"}.items():
        if (value := p.get(key)) is not None and value != "":
            conditions.append({"label": label, "text": SEV_LABEL.get(value, value) if key == "severity" else str(value)})
    tables = [{"id": "rows", "title": "Программы и ОС с EOL", "columns": FINDING_COLS, "rows": rows,
               "note": "Одна строка — программа (версия каталога) или ОС источника. «Устройств» — все, «Из них активных» — со связью за период."},
              {"id": "devices", "title": "Устройства", "columns": DEVICE_COLS, "rows": devices, "note": "Одна строка — устройство × программа или ОС. Список полный."}]
    if fnd and p.get("devices", True):
        tables.reverse()
    return {"title": "EOL в инфраструктуре", "subtitle": "Программы и операционные системы с закончившейся или приближающейся датой окончания поддержки", "conditions": conditions,
        "metrics": metrics, "severity": {"title": "Устройства по наивысшей критичности", "levels": [{"key": k, "label": SEV_LABEL[k], "value": level[k], "hint": ""} for k in ("critical", "high", "warning")]},
        "notes": notes, "tables": tables}


async def build_affected(p: dict, ctx: Ctx, sids: list) -> dict:
    bucket, product = p.get("host_bucket") or "", p.get("product") or ""
    detailed = p.get("devices", True)
    async with ctx.sm() as db:
        names = dict((await db.execute(select(KscSource.id, KscSource.name).where(KscSource.id.in_(sids)))).all())
        data = await R.affected_hosts(db, sids, names, bucket=bucket, product=product, release=p.get("release") or "",
                                      zone=p.get("zone") or "", q=p.get("host_q") or "", sort=p.get("host_sort") or "name",
                                      desc=p.get("host_desc", False), limit=(60 if ctx.light else ctx.max_rows) if detailed else 0)
        label = (await R.labels_for(db, {product})).get(product, product) if product else R.STATUS_RU.get(bucket, bucket)
    total = data["total"]
    if detailed and not ctx.light and total > ctx.max_rows:
        raise KscError("too_many_rows", f"Устройств в выборке {total}, предел отчёта {ctx.max_rows}. Уточните отбор.")
    conditions = [{"label": "Источники", "text": ", ".join(names.values())},
                  {"label": "Продукт" if product else "Состояние", "text": label}]
    for key, name in (("zone", "Зона ответственности"), ("release", "Ветка"), ("host_q", "Поиск по устройствам")):
        if p.get(key):
            conditions.append({"label": name, "text": str(p[key])})
    for row in data["items"]:
        row["zones"] = ", ".join(map(str, row["zones"]))
        row["online"] = ONLINE_RU[row["online"]]
    cols = [c for c in DEVICE_COLS if c["key"] in ("source", "name", "ip", "os", "group", "zones", "last_connected", "online")]
    return {"title": f"Устройства · {label}", "conditions": conditions, "notes": [],
            "metrics": [metric("hosts", "Устройств", total)], "severity": None, "selection_total": total,
            "tables": [{"id": "hosts", "title": "Устройства", "columns": cols, "rows": data["items"]}]}
