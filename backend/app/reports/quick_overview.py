"""Быстрый отчёт «Сводка инфраструктуры» — то, что показывает главная страница: активные компьютеры за выбранный период, серверы и станции, защита, лицензии, источники данных.
Условия те же, что на странице (источники, период, показатель); при выбранном показателе подробный отчёт содержит полный список его устройств. Числа считаются теми же
предикатами (`overview.calc`), что и страница и боковая панель, поэтому совпадают с ними."""
from __future__ import annotations

import asyncio

from sqlalchemy import select

from ..eol.os_labels import attach_os_labels
from ..ksc import protection as P
from ..ksc.driver import KscError, SourceClient
from ..models import KscSource
from ..services.sources import deduplicate_sources
from ..overview import calc as C, kes_patch
from ..overview.service import DB_METRICS, _db_hosts, licenses_block
from .quick import ONLINE_RU, Ctx, col, metric

HOST_COLS = [col("source", "Источник"), col("name", "Компьютер"), col("ip", "IP-адрес", "mono"), col("os", "ОС"), col("kind_ru", "Тип"), col("group", "Группа администрирования"),
             col("last_connected", "Последнее подключение к KSC (UTC)", "date"), col("days", "Суток с подключения", "num"), col("av_ru", "Защитный продукт"), col("rtp_ru", "Постоянная защита"),
             col("bases", "Базы (UTC)", "date"), col("info", "Сведения об устройстве обновлены (UTC)", "date"), col("online", "В сети сейчас")]
SRC_COLS = [col("name", "Источник"), col("total", "Всего в KSC", "num"), col("active", "Активные", "num"), col("servers", "Серверы", "num"), col("workstations", "Рабочие станции", "num"),
            col("mobile", "Мобильные", "num"), col("other_os", "Тип не определён", "num"), col("protected", "Защищены", "num"), col("no_av", "Без защиты", "num"), col("license", "Лицензии: использовано / лимит"), col("synced", "Данные получены (UTC)", "date")]
PERIOD_COLS = [col("days", "Период, сут", "num"), col("connected", "Подключались к KSC", "num"), col("visible", "Видны в сети", "num"), col("servers", "Серверы", "num"), col("workstations", "Станции", "num"),
               col("av_installed", "Защита установлена", "num"), col("av_running", "Защита работает", "num")]
LIC_COLS = [col("product", "Продукт"), col("kind", "Тип"), col("limit", "Лимит", "num"), col("used", "Использовано", "num"), col("free", "Свободно", "num"), col("expires", "Срок действия (UTC)", "date"),
            col("state_ru", "Состояние"), col("scope", "Принадлежность"), col("sources", "Источники"), col("basis", "Данные")]
STATE_RU = {"active": "действует", "expiring": "скоро истекает", "expired": "истекла", "unknown": "срок не указан", "perpetual": "бессрочная"}
PATCH_COLS = [*HOST_COLS[:4], col("group", "Группа администрирования"),
              col("classification", "Причина по данным KSC"), col("evidence", "Основание"), col("at", "Событие (UTC)", "date"), col("online", "В сети сейчас")]


def _lic_rows(groups: list[dict]) -> list[dict]:
    out = []
    for g in groups:
        out.append({"product": g["product"], "kind": g["kind"], "limit": g["limit"], "used": g["used"], "free": g["free"], "expires": g["expires_at"], "state_ru": STATE_RU.get(g["state"], g["state"]),
                    "scope": "общий пул" if g["shared"] else "отдельный источник", "sources": "; ".join(s["name"] for s in g["sources"]),
                    "basis": "внесено вручную" if g["origin"] == ["manual"] else "из KSC" if g["origin"] == ["ksc"] else "из KSC и вручную"})
    return out


async def build_overview(client: SourceClient | None, p: dict, ctx: Ctx) -> dict:
    only = p.get("metric") or ""
    if ctx.sm is None or (ctx.records_for is None and only != "kes_patch"):
        raise KscError("params", "Сводка недоступна: нет доступа к данным источников")
    days = int(p.get("days") or 30)
    query = p.get("q") or ""
    full = p.get("detail") != "summary"
    sort = p.get("host_sort") or "name"
    desc = bool(p.get("host_desc"))
    # Для собственной сортировки и группировки конструктора нужны все строки до shape().
    sample = ctx.light and full and not (p.get("sort") or p.get("group_by") or p.get("group"))
    preview_size = 60
    overflow = f"Устройств больше предела отчёта ({ctx.max_rows}): уточните поиск или повысьте предел в «Администрирование → Общие настройки»"
    if only and only not in C.METRICS and only not in DB_METRICS:
        raise KscError("params", "Неизвестный показатель главной")
    async with ctx.sm() as db:
        if only == "kes_patch" and db.bind.dialect.name == "postgresql":
            await db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        srcs = list((await db.execute(select(KscSource).where(KscSource.id.in_(list(ctx.source_ids or [ctx.source_id])), KscSource.is_active.is_(True)).order_by(KscSource.position, KscSource.name))).scalars())
        scope, skipped = deduplicate_sources(srcs)
        if only == "kes_patch":
            return await _patch_report(db, scope, days, query, p, ctx, overflow)
        lic = await licenses_block(db, scope)
        patch_summary = await kes_patch.summary(db, [s.id for s in scope], days) if not only else None
    tot = {k: 0 for k in C.METRICS}
    rows, hosts, errors = [], [], []
    list_n = 0
    periods = {d: {"days": d, "connected": 0, "visible": 0, "servers": 0, "workstations": 0, "av_installed": 0, "av_running": 0} for d in C.PERIODS}
    for i, s in enumerate(scope):
        ctx.progress(f"источник {i + 1} из {len(scope)}: {s.name}")
        try:
            recs, at = await ctx.records_for(s)
        except KscError as exc:
            errors.append(f"{s.name}: {exc.message}")
            rows.append({"name": s.name, "synced": None})
            continue
        sm = await asyncio.to_thread(C.summarize, recs, days, at)
        for k in C.METRICS:
            tot[k] += sm[k]
        for pr in sm["periods"]:
            for k in pr:
                if k != "days":
                    periods[pr["days"]][k] += pr[k]
        lb = lic["by_source"].get(str(s.id)) or {}
        rows.append({"name": s.name, **{k: sm[k] for k in ("total", "active", "servers", "workstations", "mobile", "other_os", "protected", "no_av")},
                     "license": (f"{lb['used'] if lb.get('used') is not None else '—'} / {lb['limit']}" + (f" (свободно {lb['free']})" if lb.get("free") is not None else "") if lb.get("limit") is not None else "нет данных"), "synced": at})
        selected = [] if only in DB_METRICS else C.pick(recs, only or "active", days, at, q=query)
        list_n += len(selected)
        if full and selected:
            if list_n > ctx.max_rows:
                raise KscError("too_many_rows", overflow)
            # У источника не может быть больше preview_size строк в начале общего списка.
            # Сортировка по ОС требует сначала подставить названия выпусков Linux.
            if sample and sort != "os":
                if only and sort != "source":
                    selected = C.order_hosts(selected, sort, desc)
                selected = selected[:preview_size]
            selected = [{**r, "kind_ru": C.KIND_RU[C.kind_of(r)]} for r in selected]
            async with ctx.sm() as db:
                await attach_os_labels(db, s.id, selected)
            for r in selected:
                av = r.get("av") or {}
                rtp = "нет данных" if P.state_unknown(r, at) else P.rtp_display(r, ["rtp_off"] if P.rtp_off(r, at) else [])
                hosts.append({"source": s.name, "name": r["name"], "ip": r["ip"], "os": r["os"], "kind_ru": r["kind_ru"], "group": r["group"], "last_connected": r["last_connected"],
                              "days": r["days_since_connection"], "online": r.get("online"), "av_ru": av.get("product") or ("нет" if P.no_av(r) else "нет сведений"),
                              "rtp_ru": rtp, "bases": av.get("bases"), "info": r.get("last_info_update")})
    unavailable = len(errors) == len(scope)
    missing_hosts = unavailable
    if only and only not in DB_METRICS:
        hosts = C.order_hosts(hosts, sort, desc)
    if only in DB_METRICS:                                              # устройства из подготовленных данных зон и результатов EOL (не из записей защиты)
        async with ctx.sm() as db:
            chunk = preview_size if sample else 500
            view = await _db_hosts(db, scope, only, days, query, sort, desc, 0, chunk if full else 0)
            list_n = view["total"]
            missing_hosts = len(view["errors"]) == len(scope)
            errors.extend(f"{s['name']}: {s['error']}" for s in view["errors"] if not any(e.startswith(s["name"] + ":") for e in errors))
            if full and list_n > ctx.max_rows:
                raise KscError("too_many_rows", overflow)
            fetch_n = len(view["items"]) if sample or not full else list_n
            for offset in range(0, fetch_n, chunk):
                page = view if offset == 0 else await _db_hosts(db, scope, only, days, query, sort, desc, offset, chunk, known_total=list_n)
                for h in page["items"]:
                    hosts.append({"source": h["source"], "name": h["name"], "ip": h["ip"], "os": h["os"], "kind_ru": "", "group": h["group"], "last_connected": h["last_connected"], "days": h["days_since_connection"], "online": h.get("online"),
                                  "av_ru": "", "rtp_ru": "", "bases": None, "info": None})
    if sample:
        hosts = hosts[:preview_size]
    for host in hosts:
        host["online"] = ONLINE_RU[host.get("online")]
    lt = lic["totals"]
    metrics = [metric("hosts", (C.METRICS.get(only) or (DB_METRICS.get(only, ""),))[0] if only else f"Активные компьютеры за {days} сут", list_n, "в списке отчёта" if only else "Агент подключался к Серверу администрирования; основной показатель", "ok" if not only else ""),
               metric("active", f"Активные компьютеры за {days} сут", tot["active"], "Агент подключался к Серверу администрирования; основной показатель", "ok"),
               metric("servers", "Активные серверы", tot["servers"]), metric("workstations", "Активные рабочие станции", tot["workstations"]),
               *([metric("mobile", "Активные мобильные устройства", tot["mobile"], "Android и iOS: по названию ОС, если нет правила имени")] if tot["mobile"] else []),
               metric("other_os", "Тип не определён", tot["other_os"], "нет правила имени, и по названию ОС тип не виден: например, Linux без редакции"),
               metric("inactive", "Неактивные компьютеры", tot["inactive"], f"без связи с KSC дольше {days} сут", "warn" if tot["inactive"] else ""), metric("total", "Всего объектов в KSC", tot["total"]),
               metric("protected", "Защищены", tot["protected"], "защита работает, базы не старше 3 сут"), metric("no_av", "Без защиты", tot["no_av"], "", "danger" if tot["no_av"] else "ok"),
               metric("rtp_off", "Защита не работает", tot["rtp_off"], "KSC сообщает остановку защиты; отсутствие связи сюда не входит", "danger" if tot["rtp_off"] else "ok"),
               metric("bases_old", "Устаревшие базы", tot["bases_old"], "по фактической дате баз, независимо от связи"),
               metric("offline", "Нет связи", tot["offline"], "активные за период, которых KSC сейчас не видит; защита на них не считается остановленной", "warn" if tot["offline"] else ""),
               metric("unknown", "Состояние неизвестно", tot["unknown"], "последний отчёт похож на остановку, но компьютер не на связи (так выглядит и выключение)", "warn" if tot["unknown"] else ""),
               metric("stale_info", "Сведения давно не поступали", tot["stale_info"], f"активные, сведения об устройстве не обновлялись дольше {C.STALE_DAYS} сут"),
               metric("lic_limit", "Лимит действующих лицензий", lt["limit"] if lt["limit"] is not None else "нет данных", "на сегодня; общие пулы считаются один раз, истёкшие и со сроком «не указан» не входят"),
               metric("lic_used", "Лицензий использовано", lt["used"] if lt["used"] is not None else "нет данных", "по действующим; данные KSC или внесённые вручную"),
               metric("lic_free", "Лицензий свободно", lt["free"] if lt["free"] is not None else "нет данных", "считается, только если использование известно по всем действующим"),
               metric("lic_unknown", "Лицензий со сроком «не указан»", lt["unknown_limit"] if lt["unknown_limit"] is not None else lt["unknown"], "лимит; в лимит действующих не входит", "warn" if lt["unknown"] else ""),
               metric("lic_expired", "Истёкших лицензий", lt["expired"], "остаются в списке, в лимит действующих не входят", "warn" if lt["expired"] else "ok")]
    for m in metrics:
        if m["key"].startswith("lic_"):
            continue
        missing = missing_hosts if m["key"] == "hosts" else unavailable
        if missing:
            m.update(value="нет данных", tone="")
    if unavailable:
        periods.clear()
    if not only and patch_summary is None:
        metrics.append(metric("kes_patch", DB_METRICS["kes_patch"], "нет данных"))
    elif patch_summary is not None:
        metrics.extend([
            metric("kes_patch", DB_METRICS["kes_patch"], patch_summary["confirmed"] + patch_summary["possible"],
                   f"устройства с событиями за {days} сут"),
            metric("kes_patch_confirmed", "Defender указан в событии", patch_summary["confirmed"]),
            metric("kes_patch_possible", "Несовместимость ПО", patch_summary["possible"]),
        ])
    cond = [{"label": "Источники", "text": ", ".join(s.name for s in scope) or "—"}, {"label": "Период активности", "text": f"{days} сут (Агент подключался к KSC)"}]
    if only:
        cond.append({"label": "Показатель", "text": (C.METRICS.get(only) or (DB_METRICS[only],))[0]})
    if query:
        cond.append({"label": "Поиск по компьютеру", "text": query})
    notes = ["Активный компьютер — Агент подключался к Серверу администрирования за выбранный период (tmLastNagentConnected). «Виден в сети», «Агент установлен», «защита работает» и «лицензия» считаются отдельно и активность не заменяют.",
             "Если KSC передал только «Linux», выпуск уточняется по данным EOL. Сервер или рабочая станция — по правилу имени компьютера («Инвентаризация → Настройки → Имена компьютеров»), без правила — по названию ОС."]
    notes += [f"Источник «{n}» — повторное подключение «{o}», в итоги не входит." for n, o in [(s.name, skipped[str(s.id)]) for s in srcs if str(s.id) in skipped]]
    notes += [f"Нет данных по источнику — {e}" for e in errors]
    if patch_summary and patch_summary["incomplete"]:
        notes.append("Данные об ошибках обновления KES получены не из всех источников.")
    if lt["limit"] is None:
        notes.append("Сведений о лицензиях нет: KSC их не передал или они не прочитаны; администратор может внести их вручную («Администрирование → Лицензии»).")
    return {**({"selection_total": list_n} if sample else {}), "title": "Сводка инфраструктуры", "subtitle": f"Активные компьютеры за {days} сут, защита и лицензии", "conditions": cond, "metrics": metrics, "severity": None, "notes": notes,
            "tables": [
                       {"id": "hosts", "title": (C.METRICS.get(only or "active") or (DB_METRICS.get(only, ""),))[0] + " (список)", "columns": HOST_COLS, "rows": hosts, "note": "Одна строка — компьютер."},
                       {"id": "sources", "title": "Источники данных", "columns": SRC_COLS, "rows": rows, "note": "Одна строка — источник KSC."},
                       {"id": "periods", "title": "Активность по периодам", "columns": PERIOD_COLS, "rows": list(periods.values()), "note": "Периоды вложены: подключавшиеся за 7 сут входят в 30 и т. д."},
                       {"id": "licenses", "title": "Лицензии Kaspersky", "columns": LIC_COLS, "rows": _lic_rows(lic["groups"]), "note": "Общий пул считается один раз: лимит общий, использование — сумма по серверам."}]}


async def _patch_report(db, scope, days, query, p, ctx, overflow):
    full = p.get("detail") != "summary"
    chunk = 20 if ctx.light else 500
    sort = p.get("host_sort") or p.get("sort") or "name"
    desc = bool(p.get("host_desc") if p.get("host_sort") else p.get("desc"))
    load = kes_patch.page
    view = await load(db, scope, days, query, sort, desc, 0, chunk)
    total = view["total"]
    if full and not ctx.light and total > ctx.max_rows:
        raise KscError("too_many_rows", overflow)
    items = list(view["items"]) if full else []
    if full and not ctx.light:
        for offset in range(chunk, total, chunk):
            if ctx.cancelled():
                raise KscError("cancelled", "Отчёт отменён")
            items.extend((await load(db, scope, days, query, sort, desc, offset, chunk))["items"])
    rows = []
    for h in items:
        issue = h["patch_issue"]
        rows.append({**{key: h[key] for key in ("source", "source_id", "host_id", "name", "ip", "os", "group")},
                     "online": ONLINE_RU[h.get("online")], "classification": "Defender указан в событии" if issue["classification"] == "confirmed" else "Несовместимость ПО",
                     "at": issue["at"], "evidence": issue["evidence"]})
    notes = ["Список основан на событиях KSC за выбранный период. Событие может относиться к уже устранённой ошибке.",
             "Причина «Defender» показана, когда он прямо назван в событии несовместимости."]
    notes += [f"{s['name']}: {s['error']}" for s in view["errors"]]
    title = DB_METRICS["kes_patch"]
    filters = [{"label": "Источники", "text": ", ".join(s.name for s in scope) or "—"},
               {"label": "Период событий", "text": f"{days} сут"}]
    if query:
        filters.append({"label": "Поиск по компьютеру", "text": query})
    value: int | str = total
    if not total and view["errors"] and await kes_patch.summary(db, [s.id for s in scope], days) is None:
        value = "нет данных"
    return {"title": title, "conditions": filters, "metrics": [metric("hosts", "Устройства с событиями", value)],
            "notes": notes, "selection_total": total,
            "tables": [{"id": "hosts", "title": title, "columns": PATCH_COLS, "rows": rows, "note": "Одна строка на компьютер в источнике KSC."}]}
