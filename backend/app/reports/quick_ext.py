"""Быстрый отчёт «Уязвимости по внешним базам»: выбранные уязвимости (CVE, БДУ) или продукты каталога → компьютеры KSC с потенциально затронутым ПО.

Сопоставление выполняется по каталогу установленного ПО (vdb/match.py), компьютеры берутся из реестра ПО KSC (только чтение) по записям реестра подходящих версий.
Это НЕ уязвимости, подтверждённые KSC: статус каждого совпадения («подтверждено источником», «потенциально затронуто», «требуется уточнение», «исправлено», «данных недостаточно»)
и его основание указаны в каждой строке."""
from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from ipaddress import AddressValueError, IPv4Address

from sqlalchemy import func, select, text

from ..ksc import hosts as H
from ..ksc import queries as q
from ..ksc import vulns as V
from ..ksc.driver import KscError, Session, SourceClient
from ..models import VdbFinding, VdbFindingProduct, VdbRecord, VdbSource, VdbVuln, ZcHost, ZcSource
from ..netsearch import parse_token
from ..vdb import match as M
from ..vdb import ovaldb
from ..vdb.normalize import SEV_RANK, SEV_RU
from ..vdb.plan import EOL_NAMES, PlanFilters, plan_page
from ..vdb.classify import CATEGORY_RU
from ..vdb.sources import INFO
from ..vdb.store import active
from ..vdb.search import CatalogFilters, catalog_query, product_findings, version_matches
from . import audit
from .quick import Ctx, _days, col, metric, apply_scope, host_part, scope_conditions, scope_notes

LEVEL = {4: "critical", 3: "high"}
OVALDB_COL = col("ovaldb", "Сверка CVE с OVALdb")
EXT_COLS = [col("severity_ru", "Опасность", "sev"), col("vuln_key", "Уязвимость", "mono"), col("ids", "Идентификаторы", "mono"), col("title", "Название"), col("kev", "В каталоге CISA KEV"),
            col("status_ru", "Результат сопоставления"), col("found_by", "Чем найдено"), col("basis", "Основание"), col("program", "Программа"), col("installed_version", "Установленная версия", "mono"),
            col("name", "Компьютер"), col("ip", "IP-адрес", "mono"), col("os", "ОС"), col("group", "Группа администрирования"), col("last_connected", "Последнее подключение к KSC (UTC)", "date"),
            col("active", "Связь за период"), col("online", "В сети сейчас"), col("sources", "Источники сведений"), col("fix", "Исправление"), OVALDB_COL]
SEV_LABEL = {"critical": "Критическая", "high": "Высокая", "warning": "Средняя и ниже"}
CATALOG_COLS = [col("key", "Уязвимость", "mono"), col("title", "Название"), col("severity", "Критичность"), col("score", "CVSS", "num"),
                col("software", "Продукты"), col("sources", "Источники"), col("published", "Опубликована", "date"), col("first_seen_at", "Найдена", "date"),
                col("status", "Сопоставление с инфраструктурой"),
                col("installs", "Установок", "num"), OVALDB_COL]


async def _add_ovaldb(ctx: Ctx, catalog: list[dict], vulns: list[dict], detections: list[dict], notes: list[str]) -> None:
    """Сверяем уникальные ключи итоговой выборки один раз, независимо от количества установок."""
    keys = {r["key"] for r in catalog} | {r["vuln_key"] for r in vulns}
    if not keys:
        return
    async with ctx.sm() as db:
        if db.bind.dialect.name == "postgresql":
            await db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
        refs = await ovaldb.lookup(db, sorted(keys))
    labels = {}
    for key, ref in refs.items():
        if not ref["available"]:
            labels[key] = "База не загружена"
        else:
            labels[key] = f"Определений: {ref['count']}" if ref["matched"] else "Совпадений нет"
        if ref["last_failed"]:
            labels[key] += " (ошибка обновления)"
    for rows, field in ((catalog, "key"), (vulns, "vuln_key"), (detections, "vuln_key")):
        for row in rows:
            row["ovaldb"] = labels.get(row[field], "Нет номера CVE")
    if refs:
        updated = next(iter(refs.values()))["updated_at"]
        when = f" Последняя успешная загрузка {updated:%d.%m.%Y %H:%M} UTC." if updated else ""
        notes.append("OVALdb сверяется по номеру CVE. Наличие определения не подтверждает применимость к установленной версии." + when)


async def _catalog_selection(db, sid, filters: CatalogFilters, keys: list[str]):
    try:
        stmt = catalog_query(sid, filters, keys=keys)
        if version := filters.version.strip():
            hits, _, approximate = await version_matches(db, stmt, filters.q, version)
            if approximate:
                raise KscError("params", "Для полного отчёта уточните поиск по версии. Сейчас поиск охватывает первые 2 000 кандидатов.")
        else:
            hits = (await db.execute(stmt.limit(301))).all()
    except ValueError as exc:
        raise KscError("params", str(exc)) from None
    if len(hits) > 300:
        raise KscError("too_many_rows", "В выборке больше 300 уязвимостей. Уточните фильтры или отметьте нужные строки.")
    return hits


async def _build_plan(ctx: Ctx, f: PlanFilters) -> dict:
    rows = []
    async with ctx.sm() as db:
        if db.bind.dialect.name == "postgresql":
            await db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
        page = await plan_page(db, ctx.source_id, f, limit=0)
        if page["total"] > ctx.max_rows:
            raise KscError("too_many_rows", f"Продуктов в плане {page['total']}. Уточните фильтры до {ctx.max_rows} продуктов.")
        for offset in range(0, page["total"], 500):
            if ctx.cancelled():
                raise KscError("cancelled", "Формирование отчёта отменено")
            ctx.progress(f"Подготовлено продуктов плана {offset} из {page['total']}")
            batch = await plan_page(db, ctx.source_id, f, offset=offset, limit=500, detailed=True)
            for r in batch["items"]:
                rows.append({**r, "eol_state": (r["eol"] or {}).get("status_ru", ""), "version_list": ", ".join(v["version"] for v in r["versions"])})
    conditions = [{"label": "Источник KSC", "text": ctx.source_name}]
    for key, title in {"product_key": "Ключ продукта", "q": "Продукт", "version": "Затронутая версия", "vulns_min": "Уязвимостей от", "vulns_max": "Уязвимостей до",
                       "kev_min": "В KEV от", "kev_max": "В KEV до", "hosts_min": "Компьютеров от", "hosts_max": "Компьютеров до"}.items():
        if (value := getattr(f, key)) is not None and value != "":
            conditions.append({"label": title, "text": str(value)})
    for key, title, labels in (("category", "Категория", CATEGORY_RU), ("min_severity", "Критичность от", SEV_RU),
                               ("status", "Достоверность сопоставления", M.STATUS_RU), ("eol_status", "Состояние поддержки", {**EOL_NAMES, "none": "Нет сведений EOL"})):
        if value := getattr(f, key):
            conditions.append({"label": title, "text": labels[value]})
    for enabled, title in ((f.new_only, "Только новые"), (f.exploited, "Только CISA KEV"), (f.eol, "Только продукты с EOL")):
        if enabled:
            conditions.append({"label": title, "text": "Да"})
    return {"title": "План устранения уязвимостей", "conditions": conditions,
            "metrics": [metric("products", "Продуктов", page["total"]), metric("vulns", "Уникальных уязвимостей", page["vulns"])],
            "notes": ["Число компьютеров рассчитано по версиям каталога. Компьютер с несколькими затронутыми версиями учитывается в каждой из них."],
            "severity": None, "tables": [{"id": "rows", "title": "План устранения", "rows": rows,
              "columns": [col("name", "Продукт"), col("category_ru", "Категория"), col("severity_ru", "Критичность"),
                          col("vulns", "Уязвимостей", "num"), col("kev", "В CISA KEV", "num"), col("version_list", "Затронутые версии"),
                          col("hosts", "Компьютеров по каталогу", "num"), col("eol_state", "EOL")]}]}


def _level(rank: int) -> str:
    return LEVEL.get(rank, "warning")


async def resolve_map(db, ids: list[str]) -> dict[str, str | None]:
    """Введённый идентификатор (CVE, BDU:…, OSV/GHSA…) → общий ключ уязвимости; любой идентификатор записи подходит, None — в локальной базе нет.
    Сначала списком по точному ключу и по номеру записи источника (БДУ, GHSA) — оба по индексу; поиск по псевдонимам (около 0,1 с на номер) — только для оставшихся."""
    want = list(dict.fromkeys(i.strip().upper() for i in ids if i and i.strip()))
    have: set[str] = set()
    for i in range(0, len(want), 400):
        have |= set((await db.execute(select(VdbVuln.vuln_key).where(VdbVuln.vuln_key.in_(want[i:i + 400])))).scalars().all())
    by_ext: dict[str, str] = {}
    rest = [r for r in want if r not in have]
    for i in range(0, len(rest), 400):
        part = rest[i:i + 400]
        ids = part + ["GHSA" + r[4:].lower() for r in part if r.startswith("GHSA-")]       # в OSV буквы после GHSA строчные
        by_ext |= {e.upper(): k for e, k in (await db.execute(select(VdbRecord.ext_id, VdbRecord.vuln_key).join(VdbSource, active(VdbRecord)).join(VdbVuln, VdbVuln.vuln_key == VdbRecord.vuln_key).where(VdbRecord.ext_id.in_(ids)))).all()}
    out: dict[str, str | None] = {}
    for raw in want:
        if raw in have or raw in by_ext:
            out[raw] = raw if raw in have else by_ext[raw]
            continue
        t = like_escape(raw.lower())
        row = (await db.execute(select(VdbVuln.vuln_key).where(VdbVuln.ids_text.like(f"% {t} %", escape="\\") | VdbVuln.ids_text.like(f"{t} %", escape="\\")
                                                              | VdbVuln.ids_text.like(f"% {t}", escape="\\") | (VdbVuln.ids_text == raw.lower())).limit(1))).scalar_one_or_none()
        out[raw] = row
    return out


async def resolve_keys(db, ids: list[str]) -> tuple[list[str], list[str]]:
    return split_keys(await resolve_map(db, ids))


def split_keys(got: dict[str, str | None]) -> tuple[list[str], list[str]]:
    """Общие ключи без повторов и идентификаторы, которых нет в локальной базе."""
    return list(dict.fromkeys(k for k in got.values() if k)), [raw for raw, k in got.items() if k is None]


def ip_number(ip: str) -> int | None:
    try:
        return int(IPv4Address(ip or ""))
    except AddressValueError:
        return None


async def area_parts(client: SourceClient, p: dict, ctx: Ctx) -> list[tuple[str, str, Callable[[int, dict], bool]]]:
    """Части области отчёта: (вид, название, условие). Компьютер входит в отчёт, если подходит хотя бы под одну; пустой список — все компьютеры источника."""
    parts: list[tuple[str, str, Callable[[int, dict], bool]]] = []
    for t in map(parse_token, p.get("nets") or []):
        parts.append(("Подсеть", t.text, lambda _hid, h, t=t: (n := ip_number(h.get("ip"))) is not None and t.lo <= n <= t.hi))
    for name, ids in ctx.zone_sets:
        parts.append(("Зона ответственности", name, lambda hid, _h, ids=ids: hid in ids))
    picked = list(dict.fromkeys(int(i) for i in p.get("host_ids") or []))
    if picked:
        names = {int(r["host_id"]): r["name"] for r in await client.run(q.HOSTS_BY_IDS.format(ids=q.ids_list(picked)), max_rows=1000)}
        for i in picked:
            parts.append(("Компьютер", names.get(i) or f"№ {i} (нет в KSC)", lambda hid, _h, i=i: hid == i))
    return parts


def area_summary(parts: list, rows: list[dict]) -> list[dict]:
    """Строка на каждую часть области, в том числе без затронутых компьютеров: по ней видно, что подсеть, зона или компьютер проверены."""
    by_host: dict[int, list[dict]] = {}              # условие проверяется на компьютер, а не на каждое из сотен тысяч обнаружений
    for r in rows:
        by_host.setdefault(r["host_id"], []).append(r)
    out = []
    for kind, name, match in parts:
        hit = [r for hid, rs in by_host.items() if match(hid, rs[0]) for r in rs]
        vulns = sorted({r["vuln_key"] for r in hit})
        rank = max((r["rank"] for r in hit), default=-1)
        out.append({"kind": kind, "area": name, "hosts": len({r["host_id"] for r in hit}), "vulns": len(vulns), "kev": len({r["vuln_key"] for r in hit if r["kev"]}),
                    "worst": SEV_RU[next((k for k, v in SEV_RANK.items() if v == rank), "")] if hit else "", "vuln_list": ", ".join(vulns)})
    return out


AREA_COLS = [col("kind", "Область"), col("area", "Подсеть, зона или компьютер"), col("hosts", "Затронуто компьютеров", "num"), col("vulns", "Уязвимостей", "num"),
             col("kev", "Из них в каталоге CISA KEV", "num"), col("worst", "Наивысшая опасность", "sev"), col("vuln_list", "Какие уязвимости", "mono")]


def like_escape(t: str) -> str:
    return t.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def summarize_hosts(out: list[dict]) -> list[dict]:
    """Строки таблицы «Компьютеры»: единица подсчёта во всех столбцах — уникальная уязвимость (общий ключ CVE/БДУ/OSV); несколько установок одной программы не удваивают число,
    поэтому «из них в KEV» и «из них подтверждено» — подмножества «уязвимостей». «Обнаружений» — строки таблицы обнаружений (установка × уязвимость)."""
    by_host: dict[int, dict] = {}
    for r in out:
        h = by_host.setdefault(r["host_id"], {**{k: r[k] for k in ("name", "ip", "os", "group", "last_connected", "active", "online")}, "rank": 0, "vulns": set(), "kev": set(), "confirmed": set(), "rows": 0, "programs": set()})
        h["rank"] = max(h["rank"], r["rank"])
        h["vulns"].add(r["vuln_key"])                    # единица подсчёта во всех столбцах — уникальная уязвимость (общий ключ CVE/БДУ/OSV): повторы из-за нескольких установок не удваивают число
        h["rows"] += 1
        if r["kev"]:
            h["kev"].add(r["vuln_key"])
        if r["status"] == "confirmed":
            h["confirmed"].add(r["vuln_key"])
        h["programs"].add(f"{r['program']} {r['installed_version']}")

    def _list(keys: set[str], cap: int = 12) -> str:
        ks = sorted(keys)
        return ", ".join(ks[:cap]) + (f" и ещё {len(ks) - cap}" if len(ks) > cap else "")

    host_rows = sorted(({**{k: v for k, v in h.items() if k != "kev"}, "worst": SEV_RU[next((k for k, v in SEV_RANK.items() if v == h["rank"]), "")], "vulns": len(h["vulns"]), "kev_n": len(h["kev"]), "confirmed": len(h["confirmed"]),
                         "kev_list": _list(h["kev"]), "vuln_list": _list(h["vulns"], 20), "programs": "; ".join(sorted(h["programs"]))[:300]} for h in by_host.values()),
                       key=lambda h: (-int(h["kev_n"] > 0), -h["rank"], h["name"].lower()))
    return host_rows


async def _build_sources(ctx: Ctx, keys: list[str]) -> dict:
    async with ctx.sm() as db:
        by_key = {r.key: r for r in await db.scalars(select(VdbSource).where(VdbSource.key.in_(keys)))}
    records = [by_key[key] for key in dict.fromkeys(keys) if key in by_key]
    status = {"ok": "Загружен", "running": "Идёт загрузка", "error": "Ошибка"}
    rows = [{"title": INFO[r.key]["title"], "status": status.get(r.status, "Не загружался") if r.enabled or r.key == "ovaldb" else "Выключен",
             "last_ok_at": r.last_ok_at, "records": r.records,
             "duration": round(r.last_duration_ms / 1000, 1) if r.last_duration_ms is not None else None}
            for r in records]
    return {"title": "Источники базы уязвимостей", "conditions": [],
            "metrics": [metric("sources", "Источников", len(rows))], "notes": [], "severity": None,
            "tables": [{"id": "vdb_sources", "title": "Источники и обновление", "rows": rows,
                        "columns": [col("title", "Источник"), col("status", "Состояние"), col("last_ok_at", "Последняя загрузка (UTC)", "date"),
                                    col("records", "Записей", "num"), col("duration", "Длительность, с", "num")]}]}


WINDOWS_PART = re.compile(r"windows(?:_(?:server|rt|\d).*)?|(?:microsoft_)?net_framework.*|internet_information.*")
EXT, KSC, WIN = "Внешние базы", "Kaspersky", "Снимок Windows"


async def _kaspersky(client: SourceClient, names: dict[str, str], p: dict, ctx: Ctx, notes: list[str]) -> tuple[dict[int, dict], list[dict]]:
    """Действующие обнаружения Kaspersky по запрошенным CVE. `names`: CVE → ключ строки отчёта."""
    if (ctx.features.get("vulnerabilities") or {}).get("ok") is False:
        notes.append("Kaspersky: в базе этого источника нет сведений об уязвимостях, в отчёт они не вошли.")
        return {}, []
    try:
        found = await V.resolve_cves(client, list(names))
        ids = sorted({i for v in found.values() for i in v})
        if not ids:
            return {}, []
        only = [int(i) for i in p.get("host_ids") or []] if not p.get("nets") and not ctx.zone_sets else []
        ctx.progress("чтение обнаружений Kaspersky")
        raw = await V.detail_rows(client, descr_ids=ids, vp_ids=[], product_names=[], host_ids=only, severity=None, patchable=False, max_rows=ctx.max_rows, progress=ctx.progress, cancelled=ctx.cancelled)
        info = await V.names_for(client, ids)
        groups = await H.groups_map(client)
    except KscError as exc:
        if exc.code == "too_many_rows":
            raise
        notes.append(f"Kaspersky: обнаружения прочитать не удалось, в отчёт они не вошли ({exc.message}).")
        return {}, []
    asked: dict[int, list[str]] = {}
    for cve, descr in found.items():
        for i in descr:
            asked.setdefault(i, []).append(names[cve])
    hosts, rows = {}, []
    for r in raw:
        if ctx.exclude_slaves and r.get("is_slave"):
            continue
        hid, did = int(r["host_id"]), int(r["descr_id"])
        if hid not in hosts:
            hosts[hid] = H.host_row(r, groups, ctx.now)
        nm = info.get(did, {"cve": [], "kb": []})
        kb = ", ".join(f"KB{k}" if str(k).isdigit() else str(k) for k in nm["kb"])
        many = f", в записи CVE: {len(nm['cve'])}" if len(nm["cve"]) > 1 else ""
        for key in asked.get(did, []):
            rows.append({"host_id": hid, "vuln_key": key, "product_id": r.get("inv_id") or f"ksc:{r.get('vp_id')}", "found_by": KSC, "status": "confirmed", "status_ru": "Обнаружено Kaspersky",
                         "basis": f"Kaspersky: запись {r.get('kla_id') or did}{many}", "program": r.get("product") or r.get("app_name") or "(программа не определена)",
                         "installed_version": r.get("app_version") or r.get("product_version") or "", "rank": {4: 4, 2: 3}.get(r.get("severity"), 2),
                         "fix": f"доступно по данным Kaspersky{f' ({kb})' if kb else ''}" if r.get("patches_available") else ""})
    return hosts, rows


async def _windows(client: SourceClient, db, names: dict[str, str], ctx: Ctx) -> tuple[dict[int, dict], list[dict], set[int], dict[str, set[int]]]:
    """Оценка компонентов Windows по снимкам: возможная подверженность, компьютеры со снимком и компьютеры, где нужна ручная проверка."""
    from ..inventory.windows_vulns import evidence  # noqa: PLC0415

    found, covered = await evidence(db, ctx.source_id, list(names))
    rows, review = [], {}
    for r in found:
        key = names[r["cve"]]
        if r["state"] != "absent" and not r["possible"]:
            review.setdefault(key, set()).add(int(r["host_id"]))
        elif r["possible"] and r["state"] != "absent":
            rows.append({"host_id": int(r["host_id"]), "vuln_key": key, "product_id": "windows", "found_by": WIN, "status": "potential", "status_ru": "Возможно, по снимку Windows",
                         "basis": f"{r['status']} Снимок от {r['observed_at']:%d.%m.%Y}.", "program": "Компоненты Windows", "installed_version": r["version"], "rank": 0, "fix": "обновление Windows"})
    hosts: dict[int, dict] = {}
    ids = sorted({r["host_id"] for r in rows})
    groups = await H.groups_map(client) if ids else {}
    for i in range(0, len(ids), 1000):
        for h in await client.run(q.HOSTS_BY_IDS.format(ids=q.ids_list(ids[i:i + 1000])), max_rows=1000):
            if not (ctx.exclude_slaves and h.get("is_slave")):
                hosts[int(h["host_id"])] = H.host_row(h, groups, ctx.now)
    return hosts, rows, covered, review


async def _windows_hosts(db, p: dict, ctx: Ctx, area: list) -> set[int]:
    """Компьютеры с Windows в области отчёта по подготовленным данным зон; пусто — зоны ещё не рассчитаны или таких компьютеров нет."""
    rows = (await db.execute(select(ZcHost.host_id, ZcHost.ip_num, ZcHost.days_since).join(ZcSource, (ZcHost.source_id == ZcSource.source_id) & (ZcHost.gen == ZcSource.gen))
                             .where(ZcHost.source_id == ctx.source_id, func.lower(ZcHost.os).like("%windows%")))).all()
    picked = {int(i) for i in p.get("host_ids") or []}
    return {hid for hid, ip, days in rows
             if (hid in picked or p.get("include_inactive") or days is not None and days <= _days(p, ctx)) and (ctx.zone_hosts is None or hid in ctx.zone_hosts)
             and (not area or any(match(hid, {"ip": str(IPv4Address(ip)) if ip else ""}) for _k, _n, match in area))}


def windows_note(total: set[int], covered: set[int], review: set[int], allowed: bool) -> str:
    """Что известно о компоненте Windows: список программ KSC его версию не показывает, поэтому «не найдено» без пояснения читалось бы как «не затронуто»."""
    if not allowed:
        return "Компонент Windows: по списку программ не определяется. Снимки Windows в отчёт не вошли, для них нужен доступ к разделу «Инвентаризация»."
    parts = ["Компонент Windows: по списку программ не определяется"]
    if blind := len(total - covered):
        parts.append(f"нет снимка Windows у {blind} из {len(total)} компьютеров, по ним ответа нет")
    if hand := len(total & review):
        parts.append(f"проверить вручную по снимку: {hand}")
    if not total:
        parts.append("загрузите снимки Windows в карточках оборудования")
    return "; ".join(parts) + ". Мера — установить обновления Windows."


async def build_extvulns(client: SourceClient, p: dict, ctx: Ctx) -> dict:
    if ctx.sm is not None and p.get("source_keys") is not None:
        return await _build_sources(ctx, p["source_keys"])
    if ctx.sm is None or ctx.source_id is None:
        raise KscError("params", "Отчёт по внешним базам недоступен: нет доступа к локальной базе уязвимостей")
    if p.get("plan_filters") is not None:
        return await _build_plan(ctx, PlanFilters.model_validate(p["plan_filters"]))
    notes: list[str] = []
    want = set(p.get("statuses") or M.AFFECTED)
    criteria = CatalogFilters.model_validate(p["search_filters"]) if p.get("search_filters") is not None else None
    catalog_rows = []
    async with ctx.sm() as db:
        prods, maps = await M.load_context(db, ctx.source_id)
        if not prods and criteria is None:
            raise KscError("params", "Каталог программ источника ещё не построен: сопоставление невозможно. Дождитесь построения каталога (Программы → Каталог).")
        if not prods:
            notes.append("Каталог программ источника ещё не построен. В отчёте доступны сведения из внешних баз.")
        matcher = M.Matcher(prods, maps)
        pkeys = [k for k in p.get("product_keys") or [] if k]
        asked = await resolve_map(db, p.get("vuln_keys") or [])
        keys, missing = split_keys(asked)
        if criteria is not None:
            matches = await _catalog_selection(db, ctx.source_id, criteria, keys) if keys or not missing else []
            keys = [v.vuln_key for v, _ in matches]
            products: dict[str, list[str]] = {}
            if criteria.findings_order and keys:
                fp = VdbFindingProduct
                stmt = select(fp.vuln_key, fp.name).where(fp.source_id == ctx.source_id, fp.vuln_key.in_(keys)).order_by(fp.vuln_key, fp.name)
                if criteria.product_key:
                    stmt = stmt.where(fp.product_key == criteria.product_key)
                for key, name in await db.execute(stmt):
                    products.setdefault(key, []).append(name)
            scoped = await product_findings(db, ctx.source_id, criteria.product_key, keys)
            catalog_rows = [{"key": v.vuln_key, "title": v.title, "severity": SEV_RU[next((k for k, rank in SEV_RANK.items() if rank == v.sev_rank), "")],
                             "score": v.score, "software": "; ".join(products.get(v.vuln_key, [])) if criteria.findings_order else v.products_text,
                             "sources": v.sources, "published": v.published, "first_seen_at": f.first_seen_at if f is not None else None,
                             "status": M.STATUS_RU.get(found.status, found.status) if (found := scoped.get(v.vuln_key, f)) is not None else "Не найдено",
                             "installs": found.installs if found is not None else None} for v, f in matches]
        if p.get("all_known"):              # отчёт по зоне: все известные находки источника (оценка по каталогу), без выбора уязвимостей
            keys = list((await db.execute(select(VdbFinding.vuln_key).where(VdbFinding.source_id == ctx.source_id))).scalars().all())
        if pkeys and not p.get("vuln_keys") and criteria is None:
            sel = [x for x in prods if x.key in set(pkeys)]
            keys = sorted(set(keys) | {a.vuln_key for a in await M.reverse_affected(db, sel, maps)})
        affs = await M.affected_for(db, keys)
        if criteria is not None and not criteria.findings_order:
            products_by_key: dict[str, set[str]] = {}
            for a in affs:
                name = " ".join(x for x in (a.vendor, a.product or a.pkg_name) if x)
                if name:
                    products_by_key.setdefault(a.vuln_key, set()).add(name)
            for row in catalog_rows:
                if products := products_by_key.get(row["key"]):
                    row["software"] = "; ".join(sorted(products))
        product_selection = set(pkeys)
        if criteria and criteria.product_key:
            product_selection = {criteria.product_key} if not pkeys else product_selection & {criteria.product_key}
        filter_products = bool(pkeys or criteria and criteria.product_key)
        matches = [m for m in M.matches_from(matcher, affs)
                   if m.status in want and (not filter_products or m.product_key in product_selection)]
        meta = {v.vuln_key: v for i in range(0, len(keys), 400) for v in (await db.execute(select(VdbVuln).where(VdbVuln.vuln_key.in_(keys[i:i + 400])))).scalars().all()}
        states = {s.key: s for s in (await db.execute(select(VdbSource))).scalars().all() if s.key != "ovaldb"}
        aff_ids: dict[str, set[str]] = {}
        for a in affs:
            aff_ids.setdefault(a.vuln_key, set()).add(a.source)
    min_rank = SEV_RANK.get(p.get("min_severity") or "", 0)
    if min_rank or p.get("exploited_only"):
        matches = [m for m in matches if (meta.get(m.vuln_key) is not None and meta[m.vuln_key].sev_rank >= min_rank) and (not p.get("exploited_only") or meta[m.vuln_key].exploited)]
    groups: dict[tuple[str, str], list[M.Match]] = {}
    for m in matches:
        groups.setdefault((m.product_key, m.version), []).append(m)
    items = [{"kind": "product", "product_key": k[0], "product_name": g[0].product_name, "op": "any", "value": None, "branches": [], "product_ids": sorted(set(g[0].product_ids))}
             for k, g in groups.items() if g[0].product_ids]
    glist = [g for k, g in groups.items() if g[0].product_ids]
    rows_src: list[dict] = []
    if items:
        ctx.progress(f"чтение реестра ПО KSC: версий для проверки {len(items)}")

        def work():
            with Session(client.params) as conn:
                return audit.build_source(conn, source_name=ctx.source_name, items=items, rules={}, active_days=None, include_inactive=True, exclude_slaves=ctx.exclude_slaves,
                                          max_rows=ctx.max_rows, progress=ctx.progress, cancelled=ctx.cancelled)

        async with client._sem:  # noqa: SLF001
            rows_src, summ = await asyncio.to_thread(work)
        if summ.get("excluded_not_computers"):
            notes.append(f"Не вошли записи кластеров и подчинённых серверов (не компьютеры): {summ['excluded_not_computers']}.")
    area = await area_parts(client, p, ctx)
    hosts: dict[int, dict] = {}
    for r in rows_src:
        hosts.setdefault(int(r["host_id"]), r)
    # Список уязвимостей — один ответ из трёх источников: обнаружения Kaspersky, программы по внешним базам, компоненты Windows по снимкам
    joint = bool(asked) and criteria is None and not pkeys
    names = {k: k for raw, key in asked.items() if (k := key or raw).startswith("CVE-")} if joint else {}
    evidence: list[dict] = []
    covered, review, win_keys, win_hosts = set(), {}, set(), set()
    if joint:
        win_keys = {a.vuln_key for a in affs if a.vendor_key.startswith("microsoft") and WINDOWS_PART.fullmatch(a.product_key)}
    if names:
        found, rows = await _kaspersky(client, names, p, ctx, notes)
        hosts, evidence = {**found, **hosts}, rows
        async with ctx.sm() as db:
            if ctx.windows:
                found, rows, covered, review = await _windows(client, db, names, ctx)
                hosts, evidence = {**found, **hosts}, evidence + [r for r in rows if r["host_id"] in found or r["host_id"] in hosts]
                win_keys |= review.keys() | {r["vuln_key"] for r in rows}
            if win_keys:
                win_hosts = await _windows_hosts(db, p, ctx, area)
    if area:
        hosts = {hid: h for hid, h in hosts.items() if any(match(hid, h) for _k, _n, match in area)}
    picked = {int(i) for i in p.get("host_ids") or []}
    keep, info = apply_scope({k: h for k, h in hosts.items() if k not in picked}, p, ctx)
    if picked:                          # выбранный поимённо компьютер проверяется и при давней связи с KSC: иначе отчёт показал бы его незатронутым
        own, own_info = apply_scope({k: h for k, h in hosts.items() if k in picked}, {**p, "include_inactive": True}, ctx)
        keep |= own
        info = {**info, "hidden_offline": info["hidden_offline"] + own_info["hidden_offline"], "online_unavailable": info["online_unavailable"] or own_info["online_unavailable"]}
    notes += scope_notes(info, p, ctx)
    out: list[dict] = []
    seen: dict[tuple, dict] = {}
    for r in rows_src:
        if r["host_id"] not in keep:
            continue
        hp = host_part({**r, "os_version": ""}, p, ctx)
        for m in glist[r["item"]]:
            k = (r["host_id"], r["product_id"], m.vuln_key)
            if k in seen:
                continue
            v = meta.get(m.vuln_key)
            rank = v.sev_rank if v else 0
            srcs = sorted(aff_ids.get(m.vuln_key, set()))
            seen[k] = {**hp, "vuln_key": m.vuln_key, "ids": (v.ids_text.upper() if v else m.vuln_key)[:120], "title": (v.title if v else "")[:200], "severity": _level(rank), "rank": rank,
                        "severity_ru": SEV_RU[next((k2 for k2, r2 in SEV_RANK.items() if r2 == rank), "")], "kev": "да" if v and v.exploited else "", "status": m.status,
                        "status_ru": M.STATUS_RU[m.status], "found_by": EXT, "basis": m.basis, "program": m.product_name, "installed_version": r["app_version"], "sources": ", ".join(srcs),
                        "fix": "есть сведения об исправлении" if v and v.has_fix else "нет сведений", "product_id": r["product_id"], "score": v.score if v else None}
            out.append(seen[k])
    for e in evidence:
        v = meta.get(e["vuln_key"])
        rank = v.sev_rank if v and v.sev_rank else e["rank"]
        if e["host_id"] not in keep or e["status"] not in want or rank < min_rank or p.get("exploited_only") and not (v and v.exploited):
            continue
        k = (e["host_id"], e["product_id"], e["vuln_key"])
        if cur := seen.get(k):                  # та же установка уже найдена: одна строка с обоими основаниями, а не вторая находка
            if e["found_by"] not in cur["found_by"]:
                cur.update(found_by=f"{cur['found_by']}, {e['found_by']}", basis=f"{e['basis']}; {cur['basis']}", status=e["status"], status_ru=e["status_ru"], fix=e["fix"] or cur["fix"])
            continue
        seen[k] = {**host_part({**hosts[e["host_id"]], "os_version": ""}, p, ctx), **e, "ids": (v.ids_text.upper() if v else e["vuln_key"])[:120], "title": (v.title if v else "")[:200], "severity": _level(rank), "rank": rank,
                   "severity_ru": SEV_RU[next((k2 for k2, r2 in SEV_RANK.items() if r2 == rank), "")], "kev": "да" if v and v.exploited else "", "sources": ", ".join(sorted(aff_ids.get(e["vuln_key"], set()))),
                   "fix": e["fix"] or ("есть сведения об исправлении" if v and v.has_fix else "нет сведений"), "score": v.score if v else None}
        out.append(seen[k])
    if len(out) > ctx.max_rows:
        raise KscError("too_many_rows", f"Обнаружений больше предела отчёта ({ctx.max_rows}): выберите меньше уязвимостей, повысьте порог опасности или сузьте статусы")
    out.sort(key=lambda x: (-int(bool(x["kev"])), -x["rank"], x["vuln_key"], x["name"].lower()))
    hosts_u = {r["host_id"] for r in out}
    installs = {(r["host_id"], r["product_id"]) for r in out}
    vulns_u = {r["vuln_key"] for r in out}
    if unknown := [k for k in missing if k not in vulns_u]:
        notes.append(f"В локальной базе нет уязвимости с идентификатором: {', '.join(unknown)}. Обновите базу (Администрирование → База уязвимостей) или проверьте идентификатор.")
    by_status = {s: len({r["host_id"] for r in out if r["status"] == s}) for s in M.AFFECTED}
    kev_hosts = len({r["host_id"] for r in out if r["kev"]})
    worst: dict[int, str] = {}
    for r in out:
        lvl = "critical" if r["kev"] or r["rank"] >= 4 else _level(r["rank"])        # наличие в каталоге CISA KEV — наивысший приоритет независимо от оценки
        cur = worst.get(r["host_id"], "warning")
        worst[r["host_id"]] = lvl if ("warning", "high", "critical").index(lvl) > ("warning", "high", "critical").index(cur) else cur
    lv = {k: sum(1 for w in worst.values() if w == k) for k in ("critical", "high", "warning")}
    last_ok = [states[k].last_ok_at for k in states if states[k].enabled and states[k].last_ok_at]
    label = ", ".join(sorted(vulns_u)[:3]) + (f" и ещё {len(vulns_u) - 3}" if len(vulns_u) > 3 else "") if vulns_u else (", ".join(p.get("vuln_keys") or [])[:60] or "по продуктам")
    if criteria is not None:
        label = "по условиям поиска"
    elif asked:                          # в заголовке — запрошенный список, а не только то, что нашлось
        label = ", ".join(list(asked)[:3]) + (f" и ещё {len(asked) - 3}" if len(asked) > 3 else "")
    conds = [{"label": "Что проверено", "text": f"все известные уязвимости из внешних баз (с находками по каталогу источника): {len(keys)}" if p.get("all_known") else
             ("уязвимости: " + ", ".join(list(asked or keys)[:10]) + (f" и ещё {len(asked or keys) - 10}" if len(asked or keys) > 10 else "")) if (asked or keys) and not pkeys else
             ("программы: " + ", ".join(x.name for x in prods if x.key in set(pkeys))[:300]) if pkeys else "—"},
             {"label": "Источники сведений", "text": ", ".join(f"{k.upper()} (обновлено {s.last_ok_at:%d.%m.%Y %H:%M} UTC)" for k, s in sorted(states.items()) if s.enabled and s.last_ok_at) or "локальная база пуста — загрузите источники"},
             {"label": "Статусы сопоставления", "text": ", ".join(M.STATUS_RU[s] for s in M.AFFECTED if s in want)}]
    if keys and pkeys:
        conds.append({"label": "Уязвимости", "text": ", ".join(keys[:10])})
    conds += scope_conditions(p, ctx)
    for kind, title in (("Подсеть", "Подсети"), ("Зона ответственности", "Зоны ответственности"), ("Компьютер", "Компьютеры")):
        if names := [n for k, n, _m in area if k == kind]:
            conds.append({"label": title, "text": ", ".join(names[:20]) + (f" и ещё {len(names) - 20}" if len(names) > 20 else "")})
    if p.get("min_severity"):
        conds.append({"label": "Опасность не ниже", "text": SEV_RU[p["min_severity"]]})
    if p.get("exploited_only"):
        conds.append({"label": "Каталог CISA KEV", "text": "только уязвимости из каталога CISA KEV (известна эксплуатация в реальных атаках)"})
    if criteria is not None:
        for key, title in {"q": "Поиск", "software": "Продукт", "source": "Источник", "published_from": "Опубликована с",
                           "published_to": "Опубликована по", "modified_from": "Изменена с", "modified_to": "Изменена по", "version": "Версия программы",
                           "score_min": "CVSS от", "score_max": "CVSS до", "installs_min": "Установок от", "installs_max": "Установок до",
                           "affected_software": "Затронутое ПО", "first_seen_from": "Найдена с", "first_seen_to": "Найдена по",
                           "product_key": "Код продукта", "category": "Категория ПО"}.items():
            if (value := getattr(criteria, key)) is not None and value != "":
                conds.append({"label": title, "text": str(value)})
        if criteria.finding:
            conds.append({"label": "Наша инфраструктура", "text": M.STATUS_RU.get(criteria.finding, "Не найдено")})
        if criteria.min_severity:
            conds.append({"label": "Опасность в базе", "text": SEV_RU[criteria.min_severity]})
        if criteria.ovaldb_match:
            conds.append({"label": "Сверка с OVALdb", "text": "CVE есть в выгрузке" if criteria.ovaldb_match == "yes" else "CVE нет в выгрузке"})
        for checked, title, value in ((criteria.affects, "Наша инфраструктура", "Только сопоставленные"),
                                      (criteria.exploited, "CISA KEV", "Известна эксплуатация"), (criteria.no_score, "CVSS", "Оценки нет"),
                                      (criteria.eol, "EOL", "Только продукты с проблемой поддержки"), (criteria.new_only, "Статус просмотра", "Только новые"),
                                      (criteria.has_fix is not None, "Исправление", "Есть сведения" if criteria.has_fix else "Сведений нет")):
            if checked:
                conds.append({"label": title, "text": value})
    notes = ["Ответ собран из трёх источников. Kaspersky — обнаружения на компьютерах: под одной записью KLA бывает несколько CVE. Внешние базы (NVD, CISA KEV, OSV, БДУ ФСТЭК) — совпадения по названию и версии программы, "
             "такие находки НЕ подтверждены Kaspersky Security Center. Снимок Windows — оценка сборки и компонентов по бюллетеням Microsoft. Источник и основание указаны в каждой строке."] + notes if joint else ["Это потенциальные уязвимости, найденные KAV Checker по внешним базам (NVD, CISA KEV, OSV, БДУ ФСТЭК) и каталогу установленного ПО; они НЕ подтверждены Kaspersky Security Center. "
             "Статус сопоставления и основание указаны в каждой строке; совпадение по одному названию программы подтверждением не считается."] + notes
    if by_status["clarify"] or by_status["potential"]:
        notes.append(f"Требуют ручной проверки: «потенциально затронуто» — компьютеров {by_status['potential']}, «требуется уточнение» — {by_status['clarify']} "
                     "(зависимость от среды или редакции, пакеты Linux с возможным переносом исправлений, версии без границ).")
    if not out:
        notes.append("По выбранным условиям затронутых компьютеров не найдено: нет совпадающих версий ПО в каталоге, либо версии исправлены, либо устройства вне периода связи.")
    metrics = [metric("hosts", "Затронуто компьютеров (уникальных)", len(hosts_u), "компьютер с несколькими уязвимостями или программами считается один раз", "danger" if hosts_u else "ok"),
               metric("installs", "Затронутых установок (компьютер × программа)", len(installs)), metric("vulns", "Различных уязвимостей", len(vulns_u)),
               metric("rows", "Обнаружений (компьютер × уязвимость × установка)", len(out)), metric("kev", "Компьютеров с уязвимостями из каталога CISA KEV", kev_hosts, "каталог CISA KEV — уязвимости с известной эксплуатацией в реальных атаках; это не означает, что эксплуатация идёт на этом компьютере", "danger" if kev_hosts else ""),
               metric("confirmed", "Подтверждено источником (компьютеров)", by_status["confirmed"]), metric("online", "Из затронутых в сети сейчас", sum(1 for h in hosts_u if hosts[h].get("online") is True),
                                                                                                                 f"не в сети: {sum(1 for h in hosts_u if hosts[h].get('online') is False)}; нет данных: {sum(1 for h in hosts_u if hosts[h].get('online') is None)}")]
    host_rows = summarize_hosts(out)
    by_prog: dict[tuple, dict] = {}
    for r in out:
        g = by_prog.setdefault((r["program"], r["installed_version"]), {"program": r["program"], "installed_version": r["installed_version"], "hosts": set(), "vulns": set(), "rank": 0, "best": ""})
        g["hosts"].add(r["host_id"])
        g["vulns"].add(r["vuln_key"])
        g["rank"] = max(g["rank"], r["rank"])
        g["best"] = max([g["best"] or "insufficient", r["status"]], key=lambda s: M.STATUS_RANK[s])
    prog_rows = sorted(({"program": g["program"], "installed_version": g["installed_version"], "hosts": len(g["hosts"]), "vulns": len(g["vulns"]), "status_ru": M.STATUS_RU[g["best"]],
                         "worst": SEV_RU[next((k for k, v in SEV_RANK.items() if v == g["rank"]), "")]} for g in by_prog.values()), key=lambda g: (-g["hosts"], g["program"].lower()))
    by_vuln: dict[str, dict] = {}
    for r in out:
        g = by_vuln.setdefault(r["vuln_key"], {"vuln_key": r["vuln_key"], "ids": r["ids"], "title": r["title"], "severity_ru": r["severity_ru"], "rank": r["rank"], "kev": r["kev"], "score": r["score"],
                                                "hosts": set(), "installs": set(), "best": "insufficient", "sources": r["sources"], "fix": r["fix"], KSC: set(), EXT: set(), WIN: set()})
        g["hosts"].add(r["host_id"])
        for who in r["found_by"].split(", "):
            g[who].add(r["host_id"])
        g["installs"].add((r["host_id"], r["product_id"]))
        g["best"] = max([g["best"], r["status"]], key=lambda s: M.STATUS_RANK[s])
    vuln_rows = sorted(({**{k: g[k] for k in ("vuln_key", "ids", "title", "severity_ru", "kev", "score", "sources", "fix")}, "hosts": len(g["hosts"]), "installs": len(g["installs"]), "by_ksc": len(g[KSC]), "by_ext": len(g[EXT]), "by_win": len(g[WIN]), "note": "",
                         "status_ru": M.STATUS_RU[g["best"]], "_r": g["rank"], "_k": bool(g["kev"])} for g in by_vuln.values()), key=lambda g: (-int(g["_k"]), -g["_r"], -g["hosts"]))
    for g in vuln_rows:
        g.pop("_r"), g.pop("_k")
    none = {"hosts": 0, "installs": 0, "by_ksc": 0, "by_ext": 0, "by_win": 0, "note": ""}
    if p.get("vuln_keys") and criteria is None:      # каждая запрошенная уязвимость — строкой, даже если никого не затрагивает: «проверено, не найдено» тоже результат
        for k in keys:
            if k in by_vuln:
                continue
            v = meta.get(k)
            skipped = v is not None and (v.sev_rank < min_rank or p.get("exploited_only") and not v.exploited)
            vuln_rows.append({"vuln_key": k, "ids": (v.ids_text.upper() if v else k)[:120], "title": (v.title if v else "")[:200], "severity_ru": SEV_RU[next((s for s, rank in SEV_RANK.items() if v and rank == v.sev_rank), "")],
                              "kev": "да" if v and v.exploited else "", "score": v.score if v else None, "sources": ", ".join(sorted(aff_ids.get(k, set()))), "fix": "есть сведения об исправлении" if v and v.has_fix else "нет сведений",
                              **none, "status_ru": "Не входит в условия отчёта" if skipped else "Затронутых компьютеров не найдено"})
        vuln_rows += [{"vuln_key": k, "ids": k, "title": "", "severity_ru": "", "kev": "", "score": None, "sources": "", "fix": "", **none, "status_ru": "Нет в локальной базе: не проверена"} for k in missing if k not in by_vuln]
    for g in vuln_rows:
        if g["vuln_key"] in win_keys and g["status_ru"] != "Не входит в условия отчёта":
            g["note"] = windows_note(win_hosts, covered, review.get(g["vuln_key"], set()), ctx.windows)
            if not g["hosts"] and (not win_hosts or win_hosts - covered or win_hosts & review.get(g["vuln_key"], set())):
                g["status_ru"] = "Компонент Windows: данных для ответа мало"
    await _add_ovaldb(ctx, catalog_rows, vuln_rows, out, notes)
    by_key = {g["vuln_key"]: g for g in vuln_rows}
    checked = [{"id": raw, **{f: by_key[key or raw][f] for f in ("hosts", "status_ru", "severity_ru", "title", "kev", "by_ksc", "by_ext", "by_win", "note")}, "known": key is not None} for raw, key in asked.items() if (key or raw) in by_key]
    area_rows = area_summary(area, out)
    if criteria is not None:
        metrics.append(metric("catalog", "Уязвимостей в выборке внешней базы", len(catalog_rows)))
    catalog_table = [{"id": "catalog", "title": "Уязвимости из внешней базы", "columns": CATALOG_COLS, "rows": catalog_rows}] if criteria is not None else []
    return {"title": f"{'Проверка уязвимостей' if joint else 'Уязвимости по внешним базам'}: {label}", "subtitle": "Компьютеры по данным Kaspersky, внешних баз и снимков Windows" if joint else "Потенциально затронутые компьютеры по сведениям NVD, CISA KEV, OSV и БДУ ФСТЭК и каталогу установленного ПО",
            "conditions": conds, "metrics": metrics,
            "severity": {"title": "Компьютеры по наивысшему приоритету (сумма = затронуто компьютеров; наличие уязвимости в каталоге CISA KEV приравнено к критической)",
                         "levels": [{"key": k, "label": SEV_LABEL[k], "value": lv[k], "hint": ""} for k in ("critical", "high", "warning")]},
            "checked": checked, "area": [{k: r[k] for k in ("kind", "area", "hosts", "vulns")} for r in area_rows],
            "notes": notes, "tables": [
                *catalog_table,
                {"id": "rows", "title": "Обнаружения", "columns": EXT_COLS, "rows": out, "note": "Одна строка — компьютер × уязвимость × установленная программа; у каждой строки указаны статус сопоставления и его основание. В таблице «Компьютеры» уязвимости считаются уникально (одна уязвимость на нескольких установках — одна), «Обнаружений» — строки этой таблицы."},
                {"id": "hosts", "title": "Компьютеры", "columns": [col("name", "Компьютер"), col("ip", "IP-адрес", "mono"), col("os", "ОС"), col("group", "Группа администрирования"), col("worst", "Наивысшая опасность", "sev"),
                                                                   col("vulns", "Уязвимостей (уникальных)", "num"), col("kev_n", "Из них в каталоге CISA KEV", "num"), col("confirmed", "Из них подтверждено источником", "num"), col("rows", "Обнаружений (установка × уязвимость)", "num"),
                                                                   col("kev_list", "Какие из них в KEV", "mono"), col("vuln_list", "Идентификаторы уязвимостей", "mono"), col("programs", "Программы и версии"),
                                                                   col("last_connected", "Последнее подключение к KSC (UTC)", "date"), col("active", "Связь за период"), col("online", "В сети сейчас")], "rows": host_rows},
                *([{"id": "area", "title": "По области", "columns": AREA_COLS, "rows": area_rows, "note": "Компьютер, который входит в несколько частей области, учтён в каждой; общее число уникальных компьютеров — в сводке."}] if area else []),
                {"id": "programs", "title": "Программы", "columns": [col("program", "Программа"), col("installed_version", "Установленная версия", "mono"), col("hosts", "Компьютеров", "num"), col("vulns", "Уязвимостей", "num"),
                                                                    col("status_ru", "Лучший статус"), col("worst", "Наивысшая опасность", "sev")], "rows": prog_rows},
                {"id": "vulns", "title": "Уязвимости", "columns": [col("vuln_key", "Уязвимость", "mono"), col("ids", "Идентификаторы", "mono"), col("title", "Название"), col("severity_ru", "Опасность", "sev"), col("score", "CVSS", "num"),
                                                                    col("kev", "В каталоге CISA KEV"), col("hosts", "Компьютеров", "num"),
                                                                    *([col("by_ksc", "Нашёл Kaspersky", "num"), col("by_ext", "По внешним базам", "num"), col("by_win", "По снимку Windows", "num")] if joint else []),
                                                                    col("installs", "Установок", "num"), col("status_ru", "Лучший статус"), *([col("note", "Пояснение")] if joint else []),
                                                                    col("sources", "Источники"), col("fix", "Исправление"), OVALDB_COL], "rows": vuln_rows}]}


class ExtIndex:
    """Сопоставление «установленная запись реестра → потенциальные уязвимости» для источника в компактном виде. Считается порциями по уязвимостям и хранит не все совпадения,
    а по каждой версии каталога: итоги (по уровням, KEV, подтверждённые), самые приоритетные совпадения (не более `cap`) и совпадения с уязвимостями, по которым есть решения специалистов.
    Память зависит от числа версий каталога, а не от числа уязвимостей, у компьютера стандартное «потенциальных 6000» не раздувает память и время."""

    def __init__(self, cap: int):
        self.cap = cap
        self.by_pid: dict[int, int] = {}
        self.versions: list[tuple[str, str]] = []
        self.agg: list[list[int]] = []                 # по версии: [критич., высок., предупр., всего, KEV, подтверждено источником]
        self.top: list[list[tuple]] = []               # по версии: (kev, -уровень, -статус, уязвимость, статус, основание_id), по возрастанию (лучшее первым), не более cap
        self.tk: list[list[tuple]] = []                # по версии: совпадения с уязвимостями, по которым есть решения: (уязвимость, статус, основание_id, уровень, kev, подтверждено)
        self.bases: list[str] = []
        self.srcs: dict[str, str] = {}
        self.sev: dict[str, tuple[int, bool]] = {}     # уязвимость → (уровень 3/2/1, в KEV)
        self.pnames: dict[str, str] = {}
        self.notes: list[str] = []
        self.total_matches = 0

    def stats(self) -> dict:
        return {"installs": len(self.by_pid), "versions": len(self.versions), "matches": self.total_matches, "vulns": len(self.sev), "stored": sum(len(t) for t in self.top)}


LEVEL_I = {"critical": 3, "high": 2, "warning": 1}


async def build_ext_index(ctx: Ctx, statuses: tuple[str, ...] = M.AFFECTED, *, res=None, tkeys: frozenset | set = frozenset(), cap: int = 300) -> ExtIndex:
    """Индекс по подготовленным результатам анализа (`vdb_version_hits`), без повторного сопоставления баз с каталогом: результат зависит только от версии каталога, а не от компьютера.
    Версии без активных компьютеров в индекс не входят (как и прежде). Читает версии порциями: память зависит от числа версий каталога, а не от числа уязвимостей."""
    from ..models import CatalogProduct, VdbAffected, VdbVersionHit as H  # noqa: PLC0415
    from ..vdb import hostext as HX  # noqa: PLC0415
    from sqlalchemy import tuple_  # noqa: PLC0415

    idx = ExtIndex(cap)
    if ctx.sm is None or ctx.source_id is None:
        idx.notes.append("Внешние базы недоступны: нет доступа к локальной базе уязвимостей")
        return idx
    bas_id: dict[str, int] = {}
    vid_of: dict[tuple[str, str], int] = {}
    async with ctx.sm() as db:
        info = await HX.state(db, ctx.source_id)
        cat = (await db.execute(select(CatalogProduct.key, CatalogProduct.name, CatalogProduct.versions).where(CatalogProduct.source_id == ctx.source_id))).all()
        if not cat:
            idx.notes.append("Каталог программ источника ещё не построен: потенциальные совпадения с внешними базами не рассчитаны")
            return idx
        if info["state"] == "none":
            idx.notes.append("Проверка по внешним базам ещё не подготовлена (фоновый расчёт не завершался для этого источника): потенциальные совпадения не рассчитаны")
            return idx
        pids: dict[tuple[str, str], list] = {}
        names = {key: name for key, name, _v in cat}
        for key, _name, versions in cat:
            for v in versions or []:
                if v.get("hosts_active"):
                    pids[(key, v.get("version") or "")] = list(v.get("product_ids") or [])
        fnd = (await db.execute(select(VdbFinding.vuln_key, VdbFinding.sev_rank, VdbFinding.exploited).where(VdbFinding.source_id == ctx.source_id).order_by(VdbFinding.vuln_key))).all()
        for k, rank, ex in fnd:
            idx.sev[k] = (3 if (ex or rank >= 4) else LEVEL_I[_level(rank)], bool(ex))
        matched: set[str] = set()
        pairs = sorted(pids)
        for i in range(0, len(pairs), 200):
            rows = (await db.execute(select(H.product_key, H.version, H.vuln_key, H.status, H.basis).where(H.source_id == ctx.source_id, H.status.in_(statuses),
                                                                                                          tuple_(H.product_key, H.version).in_(pairs[i:i + 200])))).all()
            for pk, ver, vk, status, basis in rows:
                k = (pk, ver)
                vid = vid_of.get(k)
                if vid is None:
                    vid = vid_of[k] = len(idx.versions)
                    idx.versions.append(k)
                    idx.agg.append([0, 0, 0, 0, 0, 0])
                    idx.top.append([])
                    idx.tk.append([])
                    for pid in pids[k]:
                        idx.by_pid[int(pid)] = vid
                    idx.pnames[pk] = names[pk]
                sev, kev = idx.sev.get(vk, (1, False))
                conf = status == "confirmed"
                a = idx.agg[vid]
                a[0 if sev == 3 else 1 if sev == 2 else 2] += 1
                a[3] += 1
                a[4] += 1 if kev else 0
                a[5] += 1 if conf else 0
                bid = bas_id.get(basis)
                if bid is None:
                    bid = bas_id[basis] = len(idx.bases)
                    idx.bases.append(basis)
                t = idx.top[vid]
                t.append((0 if kev else 1, -sev, -M.STATUS_RANK[status], vk, status, bid))
                if len(t) > cap * 2:
                    t.sort()
                    del t[cap:]
                if vk.upper() in tkeys:
                    idx.tk[vid].append((vk, status, bid, sev, kev, conf))
                idx.total_matches += 1
                matched.add(vk)
            del rows
            if res is not None:
                await res.breathe("индекс внешних баз")
            if ctx.cancelled():
                raise RuntimeError("cancelled")
        ks = sorted(matched)
        for i in range(0, len(ks), 1000):                    # источники сведений — по записям, у которых есть затронутые продукты (как и прежде)
            by_src: dict[str, set[str]] = {}
            for vk, src in (await db.execute(select(VdbAffected.vuln_key, VdbAffected.source).join(VdbSource, active(VdbAffected)).where(VdbAffected.vuln_key.in_(ks[i:i + 1000])).distinct())).all():
                by_src.setdefault(vk, set()).add(src)
            for vk in ks[i:i + 1000]:
                idx.srcs[vk] = ", ".join(sorted(by_src.get(vk, set())))
    for t in idx.top:
        t.sort()
        del t[cap:]
    return idx


async def ext_meta(ctx: Ctx, keys: list[str]) -> dict[str, tuple]:
    """Сведения об уязвимостях для сохраняемых строк: (ранг, заголовок, идентификаторы, есть исправление, оценка) — только нужные столбцы."""
    out: dict[str, tuple] = {}
    async with ctx.sm() as db:
        for i in range(0, len(keys), 400):
            for k, rank, title, ids, fix, score in (await db.execute(select(VdbVuln.vuln_key, VdbVuln.sev_rank, VdbVuln.title, VdbVuln.ids_text, VdbVuln.has_fix, VdbVuln.score).where(VdbVuln.vuln_key.in_(keys[i:i + 400])))).all():
                out[k] = (rank, title, ids, fix, score)
    return out


def ext_row(index: ExtIndex, vk: str, status: str, bid: int, pkey: str, inst: dict, meta: dict[str, tuple]) -> dict:
    """Строка потенциального совпадения (как в быстром отчёте по внешним базам) без полей компьютера."""
    rank, title, ids, fix, score = meta.get(vk, (0, "", vk, None, None))
    sev, kev = index.sev.get(vk, (1, False))
    return {"vuln_key": vk, "ids": (ids.upper() if ids else vk)[:120], "title": (title or "")[:200], "severity": {3: "critical", 2: "high", 1: "warning"}[sev], "rank": rank,
            "severity_ru": SEV_RU[next((k2 for k2, r2 in SEV_RANK.items() if r2 == rank), "")], "kev": "да" if kev else "", "status": status, "status_ru": M.STATUS_RU[status], "basis": index.bases[bid],
            "program": index.pnames.get(pkey, pkey), "installed_version": inst.get("version") or "", "sources": index.srcs.get(vk, ""), "fix": "есть сведения об исправлении" if fix else "нет сведений",
            "product_id": int(inst["product_id"]), "score": score, "app_name": inst.get("name") or "", "publisher": inst.get("publisher") or ""}
