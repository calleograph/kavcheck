"""Быстрые контекстные отчёты: уязвимости (по CVE и программам), компьютеры, состояние защиты, события безопасности — и проверка версий в том же виде.

Каждый построитель возвращает документ (`doc`): заголовок, условия, показатели, распределение по опасности, замечания о достоверности и таблицы
(первая — основная). Один документ рисуют все выгрузки (XLSX, HTML, CSV) и предварительный просмотр в интерфейсе, поэтому числа везде одинаковы.

Правила подсчёта (подписаны в показателях):
* компьютеры — уникальные: компьютер с несколькими уязвимыми программами считается один раз;
* установки — уникальные пары «компьютер × установленная программа»;
* обнаружения — записи KSC «компьютер × уязвимость × программа»;
* «связывался с KSC за N суток» и «в сети сейчас» — разные состояния (второе — флаг KSC «видимо», нет значения — «нет данных»).
Подтверждённые KSC уязвимости (vapm) и результат проверки версий по условию пользователя — разные вещи и подписаны по-разному."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Callable

from ..eol.os_labels import attach_os_labels, matching_label_ids
from ..ksc import events as EV
from ..ksc import hosts as H
from ..ksc import protection as P
from ..ksc import queries as q
from ..ksc import vulns as V
from ..ksc.driver import KscError, SourceClient
from ..overview.calc import KIND_RU, kind_of
from ..search import any_field, cve_id, matcher

QUICK_KINDS = ("quick_catalog", "quick_triage", "quick_detections", "quick_sessions", "quick_vulns", "quick_hosts", "quick_protection", "quick_events", "quick_extvulns", "quick_eol", "quick_devices", "quick_overview", "quick_pentest", "quick_hunt", "quick_bi", "quick_hier", "quick_ad", "quick_adaudit", "quick_admin", "quick_inv", "quick_employee_protection")
NO_KSC = ("quick_pentest", "quick_hunt", "quick_bi", "quick_hier", "quick_ad", "quick_adaudit", "quick_admin", "quick_inv", "quick_employee_protection")          # строятся без источника KSC (своя внутренняя база)
GROUP_FILTER_KINDS = {"quick_ad", "quick_events"}
LOCAL_SOURCE_NAMES = {"quick_bi": "BI", "quick_hier": "Иерархия", "quick_ad": "Active Directory",
                      "quick_adaudit": "Аудит домена", "quick_admin": "KAV Checker", "quick_inv": "Инвентаризация",
                      "quick_employee_protection": "Защита сотрудников"}
KIND_TITLE = {"quick_catalog": "Каталог программ", "quick_triage": "Решения по уязвимостям", "quick_detections": "Топ-10 ПК по срабатываниям", "quick_sessions": "Сейчас в системе", "quick_zone": "Состояние безопасности зоны", "quick_vulns": "Уязвимости", "quick_hosts": "Компьютеры", "quick_protection": "Состояние защиты", "quick_events": "События безопасности", "quick_extvulns": "Уязвимости по внешним базам", "quick_eol": "EOL в инфраструктуре", "quick_devices": "Устройства и пользователи", "quick_overview": "Сводка инфраструктуры", "quick_pentest": "Результаты Pentest", "quick_hunt": "Результаты целевого поиска уязвимостей", "quick_bi": "Владельцы устройств (BI)", "quick_hier": "Иерархия. Предприятие", "quick_ad": "Active Directory", "quick_adaudit": "Аудит домена", "quick_admin": "Администрирование", "quick_inv": "Инвентаризация", "quick_employee_protection": "Антивирусная защита сотрудников"}
SEV_RU = {"critical": "Критическая", "high": "Высокая", "warning": "Предупреждение"}
SEV_RANK = {"critical": 3, "high": 2, "warning": 1}
ONLINE_RU = {True: "в сети", False: "не в сети", None: "нет данных"}


@dataclass
class Ctx:
    source_name: str
    activity_days: int
    exclude_slaves: bool = True
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    max_rows: int = 100_000
    progress: Callable[[str], None] = lambda _t: None
    cancelled: Callable[[], bool] = lambda: False
    protection_loader: Callable | None = None         # асинхронный источник набора «Состояния защиты» (кэш страницы); без него набор читается из KSC
    vuln_list_loader: Callable | None = None
    vuln_hosts_loader: Callable | None = None
    vuln_products_loader: Callable | None = None
    sm: object | None = None                          # фабрика сессий внутренней базы (отчёты по внешним базам уязвимостей)
    source_id: object | None = None
    zone_name: str = ""
    zone_hosts: set | None = None                      # компьютеры выбранной зоны (фильтр «Зона ответственности»); None — без отбора
    windows: bool = False                              # показать оценки снимков Windows из «Инвентаризации» (права автора проверены в API)
    zone_sets: list = field(default_factory=list)      # зоны области отчёта (`zones`): (название, идентификаторы компьютеров)
    hw_cfg: object | None = None                       # настройки контроля аппаратных ресурсов Linux-серверов (None — без оценки)
    kinds: object | None = None                        # правила имён: сервер или рабочая станция (inventory/naming.Kinds)
    source_ids: list | None = None                     # источники отчёта, не привязанного к одному (EOL); None — только source_id
    records_for: Callable | None = None                # асинхронно: источник → (записи защиты, время получения); отчёт «Сводка инфраструктуры» (главная)
    org: dict = field(default_factory=dict)            # данные организации для шапки и подвала (настройки «Организация и оформление отчётов»)
    settings: object | None = None                     # настройки приложения (отчёт «Компоненты»: версии установленных частей)
    ad: object | None = None                           # служба просмотра AD (ad.service.AdService): отчёты по каталогу
    features: dict = field(default_factory=dict)       # признаки состава источника (last_check.features): раздел без нужных объектов назван, а не показан нулями
    hier_cfg: object | None = None                     # настройки раздела «Иерархия» (правила очистки выгрузки)
    client_for: Callable | None = None                 # источник → клиент KSC (отчёты по нескольким источникам с живым запросом: «Сейчас в системе»)
    light: bool = False                                # предпросмотр: только быстрые разделы (без чтения ПО, уязвимостей, событий и оборудования по каждому компьютеру); полный состав — в файле


def col(key: str, title: str, kind: str = "text") -> dict:
    return {"key": key, "title": title, "type": kind}


def _days(p: dict, ctx: Ctx) -> int:
    return int(p.get("active_days") or ctx.activity_days)


def scope_conditions(p: dict, ctx: Ctx) -> list[dict]:
    n = _days(p, ctx)
    out = [{"label": "Источник KSC", "text": ctx.source_name},
           {"label": "Давность связи", "text": "все устройства, включая давно не подключавшиеся к KSC" if p.get("include_inactive") else f"только устройства, связывавшиеся с KSC за последние {n} сут"},
           {"label": "Состояние «в сети»", "text": "только устройства, которые KSC видит в сети сейчас" if p.get("online_only") else "не используется как фильтр (колонка «В сети сейчас» показывает текущее состояние)"}]
    if p.get("group_contains"):
        out.append({"label": "Группа администрирования", "text": f"содержит «{p['group_contains']}»"})
    if p.get("q"):
        out.append({"label": "Поиск по компьютеру", "text": f"«{p['q']}»"})
    if p.get("zone"):
        out.append({"label": "Зона ответственности", "text": "Без ответственного" if p["zone"] == "none" else (ctx.zone_name or p["zone"])})
    return out


def host_part(hr: dict, p: dict, ctx: Ctx) -> dict:
    """Общие поля компьютера: имя, адрес, ОС, группа, связь с KSC (за N суток) и состояние «в сети»."""
    days = hr.get("days_since_connection")
    return {"host_id": hr["host_id"], "name": hr["name"], "fqdn": hr["fqdn"], "ip": hr["ip"], "os": (hr["os"] + (" " + hr["os_version"] if hr.get("os_version") else "")).strip(),
            "group": hr["group"], "last_connected": hr["last_connected"], "active": "да" if days is not None and days <= _days(p, ctx) else "нет",
            "online": ONLINE_RU[hr.get("online")], "online_raw": hr.get("online")}


def apply_scope(hosts: dict[int, dict], p: dict, ctx: Ctx) -> tuple[set[int], dict]:
    """Какие компьютеры входят в отчёт по давности связи и сети; сколько не вошло и почему."""
    n = _days(p, ctx)
    online_known = any(h.get("online") is not None for h in hosts.values())
    keep, hidden, offline = set(), 0, 0
    if ctx.zone_hosts is not None:
        hosts = {k: v for k, v in hosts.items() if k in ctx.zone_hosts}
    for hid, h in hosts.items():
        d = h.get("days_since_connection")
        if not p.get("include_inactive") and (d is None or d > n):
            hidden += 1
            continue
        if p.get("online_only") and online_known and h.get("online") is not True:
            offline += 1
            continue
        keep.add(hid)
    return keep, {"hidden_inactive": hidden, "hidden_offline": offline, "online_known": online_known, "online_unavailable": bool(p.get("online_only") and not online_known and hosts)}


def scope_notes(info: dict, p: dict, ctx: Ctx) -> list[str]:
    out = []
    if info["hidden_inactive"]:
        out.append(f"Не вошло компьютеров без связи с KSC дольше {_days(p, ctx)} сут: {info['hidden_inactive']}. Чтобы увидеть их, включите «Все устройства».")
    if info["hidden_offline"]:
        out.append(f"Не вошло компьютеров, которых KSC сейчас не видит в сети: {info['hidden_offline']}.")
    if info["online_unavailable"]:
        out.append("KSC не передаёт статус «в сети» для этих устройств: фильтр «только онлайн» не применён.")
    return out


def metric(key: str, label: str, value, hint: str = "", tone: str = "") -> dict:
    return {"key": key, "label": label, "value": value, "hint": hint, "tone": tone}


def _unique_online(rows: list[dict]) -> tuple[int, int, int]:
    seen: dict[int, bool | None] = {}
    for r in rows:
        seen.setdefault(r["host_id"], r.get("online_raw"))
    return (sum(1 for v in seen.values() if v is True), sum(1 for v in seen.values() if v is False), sum(1 for v in seen.values() if v is None))


# ------------------------------------------------------------------------------------------------ уязвимости
VULN_COLS = [col("severity_ru", "Опасность", "sev"), col("kla_id", "Уязвимость (KLA)", "mono"), col("cve", "CVE", "mono"), col("product", "Программа"),
             col("installed_version", "Установленная версия", "mono"), col("name", "Компьютер"), col("ip", "IP-адрес", "mono"), col("os", "ОС"), col("group", "Группа администрирования"),
             col("last_connected", "Последнее подключение к KSC (UTC)", "date"), col("active", "Связь за период"), col("online", "В сети сейчас"), col("detected", "Обнаружена (UTC)", "date"),
             col("fix", "Исправление"), col("binding", "Привязка к версии (KSC)")]


def order_affected_hosts(doc: dict, params: dict) -> dict:
    key = params.get("drawer_sort")
    if not key:
        return doc
    from ..overview.calc import order_hosts

    for table in doc["tables"]:
        if table["id"] in ("rows", "hosts"):
            table["rows"] = order_hosts(table["rows"], key, bool(params.get("drawer_desc")), online_field="online_raw")
    return doc


async def build_vulns(client: SourceClient, p: dict, ctx: Ctx) -> dict:
    descr_ids = [int(i) for i in p.get("descr_ids") or []]
    notes: list[str] = []
    cves = [c for c in (p.get("cves") or []) if c]
    if cves:
        res = await V.resolve_cves(client, cves)
        missing = [c for c, ids in res.items() if not ids]
        descr_ids += [i for ids in res.values() for i in ids]
        if missing:
            notes.append(f"В KSC нет уязвимости с идентификатором: {', '.join(missing)}. По ним в отчёте данных нет.")
    sev = {"critical": 4, "high": 2, "warning": 1}.get(p.get("severity") or "")
    vp_ids, host_ids, names = [int(i) for i in p.get("vp_ids") or []], [int(i) for i in p.get("host_ids") or []], list(p.get("product_names") or [])
    groups = await H.groups_map(client)
    if p.get("describe_hosts"):
        ctx.progress("отбор компьютеров по условиям списка")
        filters = {"cve": p.get("cve_like") or "", "product": p.get("product_like") or "",
                   "product_id": vp_ids[0] if vp_ids else None, "product_name": names[0] if names else None, "descr_id": None}
        if ctx.vuln_hosts_loader:
            aggregate = await ctx.vuln_hosts_loader(ctx.source_id, filters)
        else:
            rows = await V.hosts_aggregate(client, **filters)
            aggregate = V.host_aggregate_rows(rows, groups, ctx.now, ctx.exclude_slaves)
        selected = set(host_ids)
        candidates = {r["host_id"]: r for r in aggregate if not selected or r["host_id"] in selected}
        allowed, _ = apply_scope(candidates, p, ctx)
        matched = V.select_hosts([r for hid, r in candidates.items() if hid in allowed], q=p.get("q"), group=p.get("group_contains"), severity=p.get("severity"),
                                  patchable=bool(p.get("patchable")), columns=p)
        host_ids = [r["host_id"] for r in matched]
        if len(host_ids) > 5000:
            raise KscError("too_many_rows", f"Компьютеров в выборке {len(host_ids)}. Уточните фильтры до 5 000 компьютеров.")
    if p.get("describe_selection"):
        days = None if p.get("include_inactive") else _days(p, ctx)
        ctx.progress("отбор уязвимостей по условиям списка")
        base = await ctx.vuln_list_loader(ctx.source_id, days) if ctx.vuln_list_loader else await V.descr_list(client, active_days=days, exclude_slaves=ctx.exclude_slaves)
        eligible = {r["descr_id"] for r in V.select_descriptions(base, p)}
        descr_ids = sorted(eligible.intersection(descr_ids) if descr_ids else eligible)
        if len(descr_ids) > 5000:
            raise KscError("too_many_rows", f"Уязвимостей в выборке {len(descr_ids)}. Уточните фильтры до 5 000 уязвимостей.")
    unidentified_product = V.PRODUCT_NOT_IDENTIFIED in names
    if unidentified_product:
        names = [name for name in names if name != V.PRODUCT_NOT_IDENTIFIED]
    if p.get("describe_products"):
        days = None if p.get("include_inactive") else _days(p, ctx)
        cve = p.get("cve_like") or ""
        ctx.progress("отбор программ по условиям списка")
        base = (await ctx.vuln_products_loader(ctx.source_id, days, cve) if ctx.vuln_products_loader
                else await V.products_aggregate(client, active_days=days, exclude_slaves=ctx.exclude_slaves, cve=cve))
        chosen_ids, chosen_names = set(vp_ids), set(names)
        matching = V.select_products(V.product_aggregate_rows(base), p)
        if chosen_ids or chosen_names:
            matching = [r for r in matching if r["product_id"] in chosen_ids or (r["product_id"] is None and r["name"] in chosen_names)]
        vp_ids = [r["product_id"] for r in matching if r["product_id"] is not None]
        names = [r["name"] for r in matching if r["product_id"] is None and r["name"] != V.PRODUCT_NOT_IDENTIFIED]
        unidentified_product = any(r["product_id"] is None and r["name"] == V.PRODUCT_NOT_IDENTIFIED for r in matching)
        if len(vp_ids) > 5000 or len(names) > 50:
            raise KscError("too_many_rows", "Уточните фильтры. В отчёт может войти до 5 000 программ справочника KSC и до 50 программ без кода справочника.")
    no_selection = ((p.get("describe_selection") and not descr_ids) or (p.get("describe_hosts") and not host_ids)
                    or (p.get("describe_products") and not (vp_ids or names or unidentified_product)))
    if no_selection or (cves and not (descr_ids or vp_ids or host_ids or names)):
        raw = []
    else:
        extra_scope = {}
        if p.get("cve_like"):
            extra_scope["cve_like"] = p["cve_like"]
        if p.get("product_like") and not p.get("describe_products"):
            extra_scope["product_like"] = p["product_like"]
        if unidentified_product:
            extra_scope["unidentified_product"] = True
        # В списках компьютеров и программ опасность относится к группе обнаружений.
        # У компьютера исправление может относиться к другой уязвимости этой же группы.
        row_severity = None if p.get("describe_hosts") or p.get("describe_products") else sev
        row_patchable = bool(p.get("patchable") and not p.get("describe_hosts"))
        raw = await V.detail_rows(client, descr_ids=descr_ids, vp_ids=vp_ids, product_names=names, host_ids=host_ids, severity=row_severity, patchable=row_patchable,
                                  max_rows=ctx.max_rows, progress=ctx.progress, cancelled=ctx.cancelled, **extra_scope)
    hosts: dict[int, dict] = {}
    not_computers = 0
    for r in raw:
        hid = int(r["host_id"])
        if hid in hosts:
            continue
        hosts[hid] = H.host_row(r, groups, ctx.now)
        hosts[hid]["is_slave"] = bool(r.get("is_slave"))
    keep, info = apply_scope({h: v for h, v in hosts.items() if not (ctx.exclude_slaves and v["is_slave"])}, p, ctx)
    not_computers = len({h for h, v in hosts.items() if ctx.exclude_slaves and v["is_slave"]})
    needle, gneedle = any_field(p.get("q")), matcher(p.get("group_contains"))
    used = [r for r in raw if int(r["host_id"]) in keep]
    if needle:
        used = [r for r in used if needle(*(hosts[int(r["host_id"])][k] for k in ("name", "fqdn", "ip")))]
    if gneedle:
        used = [r for r in used if gneedle(hosts[int(r["host_id"])]["group"])]
    names = await V.names_for(client, sorted({int(r["descr_id"]) for r in used}))
    if find := any_field(cve_id(p.get("finding_search")) or p.get("finding_search")):
        used = [r for r in used if find(r.get("kla_id"), r.get("product"), r.get("app_name"), r.get("product_version"), r.get("app_version"),
                                      *names.get(int(r["descr_id"]), {}).get("cve", []),
                                      *(f"KB{k}" if k.isdigit() else k for k in names.get(int(r["descr_id"]), {}).get("kb", [])))]
    rows: list[dict] = []
    for r in used:
        hr = hosts[int(r["host_id"])]
        did = int(r["descr_id"])
        nm = names.get(did, {"cve": [], "kb": []})
        sk = V.SEVERITY_KEY.get(r.get("severity"), "warning")
        kb = [f"KB{k}" if str(k).isdigit() else str(k) for k in nm["kb"]]
        installed = r.get("app_version") or r.get("product_version") or ""
        confirmed = bool(r.get("app_name"))
        rows.append({**host_part(hr, p, ctx), "severity": sk, "severity_ru": SEV_RU[sk], "kla_id": r.get("kla_id") or "", "descr_id": did, "cve": ", ".join(sorted(nm["cve"])), "cve_list": sorted(nm["cve"]),
                     "product": r.get("product") or r.get("app_name") or "(программа не определена)", "installed_version": installed, "app_name": r.get("app_name") or "", "publisher": r.get("publisher") or "",
                     "vp_id": r.get("vp_id"), "detected": r.get("detected"), "url": r.get("url") or "", "occurrence_id": int(r["occurrence_id"]),
                     "fix": ("Исправление доступно" + (f" ({', '.join(kb)})" if kb else "")) if r.get("patches_available") else "Сведений об исправлении в KSC нет",
                     "patch": bool(r.get("patches_available")),
                     "binding": "подтверждено KSC: найдена программа в реестре" if confirmed else "KSC не определил установленную версию: указана версия из справочника уязвимости",
                     "confirmed": confirmed, "install_key": f"{hr['host_id']}:{r.get('inv_id') or ''}:{r.get('vp_id') or ''}:{r.get('app_name') or r.get('product') or ''}:{installed}"})
    rows.sort(key=lambda r: (-SEV_RANK[r["severity"]], r["kla_id"], r["name"].lower()))
    # показатели: уникальные компьютеры, установки и обнаружения считаются раздельно
    hosts_u = {r["host_id"] for r in rows}
    installs = {r["install_key"] for r in rows}
    descrs = {r["descr_id"] for r in rows}
    cve_set = {c for r in rows for c in r["cve_list"]}
    worst: dict[int, str] = {}
    for r in rows:
        if SEV_RANK[r["severity"]] > SEV_RANK.get(worst.get(r["host_id"], ""), 0):
            worst[r["host_id"]] = r["severity"]
    on, off, nodata = _unique_online(rows)
    sev_stat = {k: {"hosts_worst": sum(1 for v in worst.values() if v == k), "rows": sum(1 for r in rows if r["severity"] == k),
                    "vulns": len({r["descr_id"] for r in rows if r["severity"] == k})} for k in SEV_RANK}
    metrics = [metric("hosts", "Затронуто компьютеров (уникальных)", len(hosts_u), "компьютер с несколькими уязвимостями или программами считается один раз", "danger" if hosts_u else "ok"),
               metric("installs", "Уязвимых установок (компьютер × программа)", len(installs), "одна и та же программа на одном компьютере — одна установка"),
               metric("rows", "Обнаружений (запись KSC: компьютер × уязвимость × программа)", len(rows)),
               metric("descr", "Различных уязвимостей (KLA)", len(descrs), f"различных CVE: {len(cve_set)}"),
               metric("online", "Из затронутых компьютеров в сети сейчас", on, f"не в сети: {off}; нет данных: {nodata}")]
    # название отчёта
    sel = sorted({r["kla_id"] for r in rows}) if p.get("descr_ids") or cves else []
    label = ", ".join(cves[:3]) + (f" и ещё {len(cves) - 3}" if len(cves) > 3 else "") if cves else ", ".join(sel[:3]) + (f" и ещё {len(sel) - 3}" if len(sel) > 3 else "") if sel \
        else ", ".join(sorted({r["product"] for r in rows})[:3]) if p.get("vp_ids") or p.get("product_names") else f"компьютеров: {len(p.get('host_ids') or [])}"
    conds = [{"label": "Что проверено", "text": ("уязвимости: " + (", ".join(cves) if cves else ", ".join(sel[:10]) or "выбранные") if descr_ids else
                                             "уязвимые программы: " + (", ".join(sorted({r['product'] for r in rows})[:10]) or "выбранные") if p.get("vp_ids") or p.get("product_names") else
                                             f"все действующие уязвимости на выбранных компьютерах ({len(p.get('host_ids') or [])})")}]
    if search := p.get("finding_search"):
        conds.append({"label": "Поиск обнаружений", "text": search})
    if p.get("severity"):
        group_severity = p.get("describe_hosts") or p.get("describe_products")
        conds.append({"label": "Опасность хотя бы одного обнаружения" if group_severity else "Опасность", "text": SEV_RU[p["severity"]]})
    if p.get("patchable"):
        conds.append({"label": "Исправление", "text": "компьютеры хотя бы с одной уязвимостью с доступным исправлением" if p.get("describe_hosts")
                      else "только уязвимости, для которых KSC сообщает о доступном исправлении"})
    if p.get("describe_selection"):
        for key, title in {"vuln_search": "Поиск уязвимостей", "software": "Затронутая программа", "hosts_min": "Компьютеров от", "hosts_max": "Компьютеров до",
                           "detections_min": "Обнаружений от", "detections_max": "Обнаружений до"}.items():
            if (value := p.get(key)) is not None and value != "":
                conds.append({"label": title, "text": str(value)})
        if fix := p.get("fix"):
            conds.append({"label": "Исправление в карточке", "text": "доступно" if fix == "available" else "сведений нет"})
    if p.get("describe_hosts"):
        for key, title in {**V.HOST_COLUMN_LABELS, "cve_like": "CVE", "product_like": "Затронутая программа"}.items():
            if (value := p.get(key)) is not None and value != "":
                conds.append({"label": title, "text": str(value)})
    if p.get("describe_products"):
        for key, title in {**V.PRODUCT_COLUMN_LABELS, "cve_like": "CVE", "product_like": "Программа"}.items():
            if (value := p.get(key)) is not None and value != "":
                conds.append({"label": title, "text": str(value)})
    conds += scope_conditions(p, ctx)
    notes += scope_notes(info, p, ctx)
    if not_computers:
        notes.append(f"Не вошли записи кластеров и подчинённых серверов (не компьютеры): {not_computers}.")
    unconfirmed = sum(1 for r in rows if not r["confirmed"])
    notes.append("Источник данных — действующие уязвимости, найденные Kaspersky Security Center (не проверка версий по условию пользователя). Безопасная версия в KSC не хранится: "
                 "для каждой уязвимости показано только наличие исправления.")
    if unconfirmed:
        notes.append(f"У {unconfirmed} обнаружений KSC не связал уязвимость с установленной программой реестра: версия взята из справочника уязвимости и может не совпадать с фактической.")
    if not rows:
        notes.append("По выбранным условиям затронутых компьютеров не найдено.")
    # таблицы: основная, по компьютерам, по программам, по уязвимостям
    by_host: dict[int, dict] = {}
    for r in rows:
        h = by_host.setdefault(r["host_id"], {**{k: r[k] for k in ("host_id", "name", "ip", "os", "group", "last_connected", "active", "online", "online_raw")}, "critical": 0, "high": 0, "warning": 0, "total": 0,
                                              "patchable": 0, "programs": set(), "worst": "", "_w": 0})
        h[r["severity"]] += 1
        h["total"] += 1
        h["patchable"] += 1 if r["patch"] else 0
        h["programs"].add(f"{r['product']} {r['installed_version']}".strip())
        if SEV_RANK[r["severity"]] > h["_w"]:
            h["_w"], h["worst"] = SEV_RANK[r["severity"]], SEV_RU[r["severity"]]
    host_rows = sorted(({**h, "programs": "; ".join(sorted(h["programs"]))[:500]} for h in by_host.values()), key=lambda h: (-h["_w"], -h["total"], h["name"].lower()))
    by_prog: dict[tuple[str, str], dict] = {}
    for r in rows:
        k = (r["product"], r["installed_version"])
        g = by_prog.setdefault(k, {"product": k[0], "installed_version": k[1], "hosts": set(), "descr": set(), "rows": 0, "_w": 0, "worst": ""})
        g["hosts"].add(r["host_id"])
        g["descr"].add(r["kla_id"])
        g["rows"] += 1
        if SEV_RANK[r["severity"]] > g["_w"]:
            g["_w"], g["worst"] = SEV_RANK[r["severity"]], SEV_RU[r["severity"]]
    prog_rows = sorted(({**g, "hosts": len(g["hosts"]), "vulns": len(g["descr"])} for g in by_prog.values()), key=lambda g: (-g["_w"], -g["hosts"], g["product"].lower()))
    by_vuln: dict[int, dict] = {}
    for r in rows:
        g = by_vuln.setdefault(r["descr_id"], {"kla_id": r["kla_id"], "cve": r["cve"], "severity_ru": r["severity_ru"], "_w": SEV_RANK[r["severity"]], "hosts": set(), "products": set(), "patch": 0, "rows": 0,
                                                "url": r["url"]})
        g["hosts"].add(r["host_id"])
        g["products"].add(r["product"])
        g["rows"] += 1
        g["patch"] += 1 if r["patch"] else 0
    vuln_rows = sorted(({**g, "hosts": len(g["hosts"]), "products": "; ".join(sorted(g["products"]))[:300], "fix": "доступно" if g["patch"] else "нет сведений"} for g in by_vuln.values()),
                       key=lambda g: (-g["_w"], -g["hosts"], g["kla_id"]))
    return {"title": f"Уязвимости: {label}" if rows or label else "Уязвимости", "subtitle": "Действующие уязвимости, найденные Kaspersky Security Center", "conditions": conds, "metrics": metrics,
            "severity": {"title": "Компьютеры по наивысшему уровню опасности (сумма = затронуто компьютеров)", "levels": [{"key": k, "label": SEV_RU[k], "value": sev_stat[k]["hosts_worst"],
                                                                                                                             "hint": f"обнаружений {sev_stat[k]['rows']}, уязвимостей {sev_stat[k]['vulns']}"} for k in ("critical", "high", "warning")]},
            "notes": notes, "tables": [
                {"id": "rows", "title": "Обнаружения", "columns": VULN_COLS, "rows": rows, "note": "Одна строка — одно обнаружение KSC: компьютер × уязвимость × программа."},
                {"id": "hosts", "title": "Компьютеры", "columns": [col("name", "Компьютер"), col("ip", "IP-адрес", "mono"), col("os", "ОС"), col("group", "Группа администрирования"), col("worst", "Наивысшая опасность", "sev"),
                                                                  col("critical", "Критических", "num"), col("high", "Высоких", "num"), col("warning", "Предупреждений", "num"), col("total", "Всего обнаружений", "num"),
                                                                  col("patchable", "С исправлением", "num"), col("programs", "Программы и версии"), col("last_connected", "Последнее подключение к KSC (UTC)", "date"),
                                                                  col("active", "Связь за период"), col("online", "В сети сейчас")], "rows": host_rows},
                {"id": "programs", "title": "Программы", "columns": [col("product", "Программа"), col("installed_version", "Установленная версия", "mono"), col("hosts", "Компьютеров", "num"),
                                                                    col("vulns", "Уязвимостей", "num"), col("rows", "Обнаружений", "num"), col("worst", "Наивысшая опасность", "sev")], "rows": prog_rows},
                {"id": "vulns", "title": "Уязвимости", "columns": [col("kla_id", "Уязвимость (KLA)", "mono"), col("cve", "CVE", "mono"), col("severity_ru", "Опасность", "sev"), col("hosts", "Компьютеров", "num"),
                                                                    col("rows", "Обнаружений", "num"), col("products", "Программы"), col("fix", "Исправление"), col("url", "Описание")], "rows": vuln_rows}]}


# ------------------------------------------------------------------------------------------------ компьютеры
async def _host_protection(client: SourceClient, ids: list[int], groups: dict, ctx: Ctx) -> dict[int, dict]:
    out: dict[int, dict] = {}
    for k in range(0, len(ids), 500):
        chunk = ids[k:k + 500]
        hosts = await client.run(q.PROTECTION_HOSTS.format(where=f"h.nId IN ({q.ids_list(chunk)})"), max_rows=1000)
        prods: dict[int, list[dict]] = defaultdict(list)
        for pr in await client.run(q.PROTECTION_PRODUCTS_FOR.format(ids=q.ids_list(chunk)), max_rows=10_000):
            prods[int(pr["host_id"])].append(pr)
        for h in hosts:
            out[int(h["host_id"])] = P.record(h, prods.get(int(h["host_id"]), []), groups, ctx.now)
    return out


async def _hosts_by_filter(client: SourceClient, p: dict, ctx: Ctx) -> list[int]:
    """Компьютеры по условиям страницы (без ручного выбора): все подходящие, постранично, не больше предела отчёта; зона — по подготовленному составу."""
    os_labels = []
    os = p.get("os_contains") or ""
    if os and ctx.sm is not None and ctx.source_id is not None:
        async with ctx.sm() as db:
            os_labels = await matching_label_ids(db, ctx.source_id, os, limit=30_001)
        if len(os_labels) > 30_000:
            raise KscError("params", "По выпуску ОС найдено больше 30 000 компьютеров: сузьте условие")
    where, params = H.hosts_where(qtext=p.get("q") or "", group_contains=p.get("group_contains") or "", os_contains=os, os_labels=os_labels,
                                  active_days=None if p.get("include_inactive") else _days(p, ctx), inactive_only=bool(p.get("inactive_only")), exclude_slaves=ctx.exclude_slaves,
                                  search_users=ctx.features.get("users", {}).get("ok", False), ip=p.get("ip") or "", connected_from=p.get("connected_from"), connected_to=p.get("connected_to"), online_state=p.get("online_state") or "")
    if ctx.zone_hosts is not None:
        where += f" AND h.nId IN ({q.ids_list(sorted(ctx.zone_hosts))})" if ctx.zone_hosts else " AND 1 = 0"
    out: list[int] = []
    while True:
        if ctx.cancelled():
            raise RuntimeError("cancelled")
        limit = min(2000, ctx.max_rows - len(out) + 1)
        rows = await client.run(q.HOSTS_PAGE.format(where=where, order="h.nId"), {**params, "offset": len(out), "limit": limit}, max_rows=limit)
        out += [int(r["host_id"]) for r in rows]
        if len(out) > ctx.max_rows:
            raise KscError("too_many_rows", f"Под условия подходит больше {ctx.max_rows} компьютеров: сузьте условия или повысьте предел в «Администрирование → Общие настройки»")
        ctx.progress(f"компьютеры: {len(out)}")
        if len(rows) < limit:
            return out


EVENT_DAYS = 30                 # как вкладка «События» карточки компьютера
VULN_MIN_PER_HOST = 200      # нижняя граница построчного списка CVE на компьютер в отчёте по компьютерам
HOST_SECTIONS = ("software", "vulns", "protection", "eol", "events", "hardware")
HOST_SECTION_TITLE = (("protection", "состояние защиты"), ("software", "установленное ПО"), ("vulns", "уязвимости"), ("eol", "EOL"), ("events", "события (30 суток)"), ("hardware", "аппаратная часть"))
HOST_TABS = (("hosts", "Общие сведения"), ("protection", "Состояние защиты"), ("software", "Установленное ПО"), ("vulns", "Уязвимости"), ("vulns_groups", "Уязвимости по программам"), ("eol", "EOL"),
             ("events", "События безопасности"), ("hardware", "Аппаратная часть"))


def _missing(ctx: Ctx, feature: str) -> list[str] | None:
    """Объекты базы KSC, которых нет на этом источнике (проверка состава при подключении); None — раздел доступен."""
    f = (ctx.features or {}).get(feature)
    return f.get("missing") or [feature] if f and not f.get("ok", True) else None


def _vuln_hosts(rows: list[dict]) -> dict[int, str]:
    """Наивысший уровень опасности по каждому компьютеру (для сводки «по наивысшему уровню»)."""
    worst: dict[int, str] = {}
    for r in rows:
        cur = worst.get(r["host_id"])
        if cur is None or SEV_RANK[r["severity"]] > SEV_RANK[cur]:
            worst[r["host_id"]] = r["severity"]
    return worst


async def build_hosts(client: SourceClient, p: dict, ctx: Ctx) -> dict:
    """Отчёт по компьютерам — тот же состав данных, что карточка компьютера: ПО, защита, уязвимости KSC и по внешним базам (как `services/hostvulns.merge`),
    EOL, события за 30 суток, аппаратная часть. Недоступный раздел назван в примечании; его счётчики пустые, а не нулевые."""
    if p.get("prepared"):
        from .quick_hosts_all import build_hosts_all  # noqa: PLC0415

        return await build_hosts_all(p, ctx)
    from ..ksc import hardware as HW  # noqa: PLC0415

    ids = [int(i) for i in p.get("host_ids") or []]
    if len(ids) > 500:
        raise KscError("too_many_rows", "Выбрано больше 500 компьютеров: уточните выбор.")
    by_filter = not ids
    if by_filter:
        ids = await _hosts_by_filter(client, p, ctx)
        if not ids:
            raise KscError("no_data", "По условиям не найдено ни одного компьютера")
    groups = await H.groups_map(client)
    recs = await _host_protection(client, ids, groups, ctx)
    if ctx.sm is not None and ctx.source_id is not None:
        async with ctx.sm() as db:
            await attach_os_labels(db, ctx.source_id, recs.values())
    if host_sort := p.get("host_sort"):
        column = "last_connected" if host_sort == "activity" else host_sort
        keys = {}
        for hid, row in recs.items():
            value = row.get(column)
            if isinstance(value, str) and value:
                value = int(ip_address(value)) if column == "ip" else value.casefold()
            if value is not None and value != "":
                keys[hid] = value
        ids = sorted(sorted(hid for hid in ids if hid in keys), key=keys.__getitem__, reverse=p.get("host_desc", False)) + sorted(hid for hid in ids if hid not in keys)
    secs = set(p.get("sections") or (["protection"] if by_filter else HOST_SECTIONS))
    if by_filter and len(ids) > 500 and secs & {"software", "vulns", "eol", "events", "hardware"}:
        raise KscError("too_many_rows", f"Под условия подходит {len(ids)} компьютеров: разделы, кроме защиты, формируются не более чем для 500 — отключите их или сузьте условия")
    bases_days, scan_days = int(p.get("bases_days") or 3), int(p.get("scan_days") or 30)
    notes: list[str] = []
    missing_ids = [i for i in ids if i not in recs]
    if missing_ids:
        notes.append(f"Не найдены в KSC: {len(missing_ids)} из выбранных компьютеров.")
    names = {hid: recs[hid]["name"] for hid in recs}
    soft_rows: list[dict] = []
    vrows: list[dict] = []
    eol_rows: list[dict] = []
    ev_rows: list[dict] = []
    hw_rows: list[dict] = []
    avail = {"software": "software" in secs, "vulns": "vulns" in secs, "eol": "eol" in secs, "events": "events" in secs, "hardware": "hardware" in secs}
    asked = dict(avail)
    if ctx.light:                      # предпросмотр не читает данные по каждому компьютеру: состав выбранных разделов называется, содержимое формируется в файле
        avail = dict.fromkeys(avail, False)
        notes.append("Предварительный просмотр показывает компьютеры и состояние защиты. Разделы " + ", ".join(label if label == "EOL" else label.lower() for key, label in HOST_SECTION_TITLE if key != "protection" and asked.get(key))
                     + " формируются при создании файла (быстро, из подготовленных данных); их счётчики появятся в готовом отчёте." if any(asked.values()) else "Предварительный просмотр показывает компьютеры и состояние защиты.")
    # --- уязвимости: KSC и внешние базы — так же, как карточка компьютера (по умолчанию внешние базы включены)
    if avail["vulns"]:
        miss = _missing(ctx, "vulnerabilities")
        if miss:
            avail["vulns"] = False
            notes.append("Уязвимости KSC на этом источнике недоступны: в базе нет объектов " + ", ".join(miss) + ". Раздел не включён, а не равен нулю.")
    from ..api.vdb import host_ext_items  # noqa: PLC0415
    from ..services import hostvulns as HV  # noqa: PLC0415
    from ..vdb import hostext as HX  # noqa: PLC0415

    host_vc: dict[int, Counter] = {}                             # опасность по ВСЕМ уязвимостям компьютера (таблица может быть сокращена, счётчики — нет)
    vgroups: list[dict] = []                                     # полная сводка «компьютер × программа × версия»
    vcut: list[tuple[str, int, int]] = []                        # компьютеры, у которых построчный список сокращён: (имя, показано, всего)
    capped_ksc: list[str] = []                                   # компьютеры, у которых KSC вернул уязвимостей больше предела выдачи
    vsev: Counter = Counter()
    vtotal = 0
    soft_by: dict[int, list[dict]] = {}
    ext_info: dict | None = None
    ext_missing = False                                          # внешние результаты не подготовлены: счётчики уязвимостей неполны и не показываются нулями
    if avail["software"] or avail["vulns"]:
        for i in range(0, len(ids), 100):                  # записи реестра ПО читаются один раз и группами: из них и список программ, и подготовленные результаты внешних баз
            if ctx.cancelled():
                raise RuntimeError("cancelled")
            for r in await client.run(q.SOFTWARE_ON_HOSTS.format(ids=q.ids_list(ids[i:i + 100])), max_rows=2_000_000):
                soft_by.setdefault(int(r["host_id"]), []).append(r)
            ctx.progress(f"программы: компьютеров {min(i + 100, len(ids))} из {len(ids)}")
    mobile_by: dict[int, list[dict]] = {}                        # приложения KES для Android: только в список ПО, в сопоставление с внешними базами не входят (как в карточке)
    if avail["software"] and not _missing(ctx, "mobile_apps"):
        got = await H.mobile_apps(client, ids, max_rows=ctx.max_rows)
        if got is None:
            notes.append("Приложения мобильных устройств не включены в «Установленное ПО»: их список в базе KSC не удалось прочитать.")
        mobile_by = got or {}
    if avail["vulns"]:
        per_host = max(VULN_MIN_PER_HOST, ctx.max_rows // max(1, len(ids)))        # построчный список — не более этого числа самых опасных на компьютер (предел отчёта делится поровну); счётчики и сводка — полные
        async with ctx.sm() as db:
            for hid in ids:
                if ctx.cancelled():
                    raise RuntimeError("cancelled")
                ksc = await V.on_host(client, hid)
                if len(ksc) >= V.HOST_VULNS_CAP:
                    capped_ksc.append(names.get(hid, str(hid)))
                ext, info = await host_ext_items(db, client, ctx.source_id, hid, soft=soft_by.get(hid, []))
                ext_info = ext_info or info
                rows_h = HV.merge(ksc, ext)                          # отсортирован: самые важные первыми
                if filters := p.get("host_vuln_filters"):
                    rows_h = HV.filter_rows(rows_h, **filters)
                host_vc[hid] = Counter(x["severity"] for x in rows_h)
                vsev.update(host_vc[hid])
                vtotal += len(rows_h)
                name = names.get(hid, str(hid))
                for g in HV.groups(rows_h):
                    vgroups.append({"host": name, "product": g["product"], "version": g["version"], "severity": g["severity"], "severity_ru": g["severity_ru"], "cves": g["cves"], "kev": g["kev"],
                                    "confirmed_ksc": g["confirmed_ksc"], "external_only": g["external_only"], "sample": ", ".join(g["sample"]) + (f" и ещё {g['more']}" if g["more"] else "")})
                if len(rows_h) > per_host:
                    vcut.append((name, per_host, len(rows_h)))
                vrows += [{**r, "host_id": hid, "host": name, "cve": ", ".join(k for k in r["keys"] if str(k).upper().startswith("CVE")),
                           "sources_text": ", ".join(r["sources"]), "exploited_text": "да" if r["exploited"] else "",
                           "patch": "исправление доступно" if (r.get("ksc") or {}).get("patches_available") else ""} for r in rows_h[:per_host]]
                del rows_h, ext
                ctx.progress(f"уязвимости: компьютеров {len(host_vc)} из {len(ids)}, найдено {vtotal}")
        if capped_ksc:
            notes.append(f"У {len(capped_ksc)} компьютеров уязвимостей KSC больше {V.HOST_VULNS_CAP}: учтены первые {V.HOST_VULNS_CAP} (например {capped_ksc[0]}).")
        if vcut:
            notes.append(f"У {len(vcut)} компьютеров построчный список CVE в таблице «Уязвимости» сокращён до самых опасных (на компьютер — не более {vcut[0][1]}; например {vcut[0][0]}: {vcut[0][1]} из {vcut[0][2]}). "
                         "Счётчики в отчёте — по всем уязвимостям. Полная сводка по каждой программе и версии — в таблице «Уязвимости по программам»; полный список CVE одного компьютера — в его карточке или в отчёте только по этому компьютеру.")
        if ext_info is not None:
            ext_missing = not ext_info["catalog"] or ext_info["state"] == "none"
            if not ext_info["catalog"]:
                notes.append("Каталог программ источника ещё не построен: проверка по внешним базам не выполнялась.")
            elif HX.state_note(ext_info):
                notes.append(HX.state_note(ext_info))
            if ext_info.get("truncated"):
                notes.append("Результатов по внешним базам у части компьютеров больше предела: показаны наиболее важные.")
    # --- программы, EOL, события, аппаратная часть — по каждому компьютеру
    if avail["eol"]:
        from ..eol import read as EOLR  # noqa: PLC0415
        from ..models import EolState  # noqa: PLC0415

        async with ctx.sm() as db:
            eol_state = await db.get(EolState, ctx.source_id)
            if eol_state is None or eol_state.computed_at is None:
                avail["eol"] = False
                notes.append("EOL для этого источника ещё не рассчитан (расчёт выполняется по расписанию). Раздел не включён, а не равен нулю.")
            else:
                for hid in ids:
                    for f in await EOLR.host_items(db, ctx.source_id, hid):
                        eol_rows.append({"host_id": hid, "host": names.get(hid, str(hid)), "kind_ru": f["kind_ru"], "title": f["title"], "version": f["version"], "status_ru": f["status_ru"],
                                         "severity_ru": f["severity_ru"], "eol_from": f["eol_from"], "days_left": f["days_left"], "eol_label": f["eol_label"] or "", "link": f["link"] or ""})
    for hid in ids:
        if ctx.cancelled():
            raise RuntimeError("cancelled")
        if avail["software"]:
            for s in soft_by.get(hid, []):
                soft_rows.append({"host_id": hid, "name": names.get(hid, str(hid)), "program": s.get("name") or "", "version": s.get("version") or "",
                                  "publisher": s.get("publisher") or "", "install_date": s.get("install_date")})
            for a in mobile_by.get(hid, []):
                soft_rows.append({"host_id": hid, "name": names.get(hid, str(hid)), "program": a["name"], "version": a["version"], "publisher": a["package"], "install_date": None})
        if avail["events"]:
            for e in await EV.all_rows(client, days=EVENT_DAYS, types=[], host_id=hid, max_rows=ctx.max_rows):
                ev_rows.append({"host_id": hid, "host": names.get(hid, str(hid)), "at": e["at"], "type_ru": e["type_title"], "threat": e["threat"] or "",
                                "target": (f"{e['attacker'] or '?'} → порт {e['port']} ({e['protocol']})" if e["type"] == "attack" else e["object"]) or "", "product": e["product"] or "",
                                "ip": e["ip"] or ""})
        if avail["hardware"] and not _missing(ctx, "hardware"):
            try:
                hw_src = await client.run(q.HW_HOST, {"id": hid}, max_rows=2000)
            except KscError as exc:                       # на источнике нет таблиц оборудования: раздел назван недоступным, отчёт не падает
                avail["hardware"] = False
                hw_rows.clear()
                notes.append(f"Аппаратная часть недоступна на этом источнике ({exc.message}). Раздел не включён, а не равен нулю.")
                continue
            hw = HW.finish(HW.summarize(hw_src))
            r = recs.get(hid) or {}
            linux = "linux" in str(r.get("platform") or r.get("os") or "").lower()
            probs = HW.evaluate(hw, ctx.hw_cfg, names.get(hid, "")) if linux and hw["known"] and ctx.hw_cfg is not None else []      # ключи: title, level_ru
            hw_rows.append({"host_id": hid, "host": names.get(hid, str(hid)), "line": hw["line"], "cores": hw.get("cores"), "ram_mb": hw.get("ram_mb"), "disk_total_gb": hw.get("disk_total_gb"),
                            "virtual": "да" if hw.get("virtual") else "нет", "problems": "; ".join(x["title"] for x in probs)})
    # --- строки по компьютерам
    soft_n = Counter(r["host_id"] for r in soft_rows)
    vuln_n = Counter(r["host_id"] for r in vrows)
    eol_n = Counter(r["host_id"] for r in eol_rows)
    ev_n = Counter(r["host_id"] for r in ev_rows)
    hw_by = {r["host_id"]: r for r in hw_rows}
    worst = _vuln_hosts(vrows)
    rows, prot_rows = [], []
    for hid in ids:
        r = recs.get(hid)
        if r is None:
            continue
        pr = P.problems(r, ctx.now, bases_days=bases_days, scan_days=scan_days)
        vc = host_vc.get(hid, Counter())
        prot = _protection_fields(r, pr, P.state_unknown(r, ctx.now))
        prot_rows.append({"host_id": hid, "host": r["name"], **prot})
        rows.append({**host_part(r, p, ctx), **prot,
                     "software": soft_n.get(hid, 0) if avail["software"] else None,
                     "v_critical": vc["critical"] if avail["vulns"] and not ext_missing else None, "v_high": vc["high"] if avail["vulns"] and not ext_missing else None,
                     "v_warning": vc["warning"] if avail["vulns"] and not ext_missing else None, "v_total": sum(vc.values()) if avail["vulns"] and not ext_missing else None,
                     "eol_n": eol_n.get(hid, 0) if avail["eol"] else None, "events_n": ev_n.get(hid, 0) if avail["events"] else None,
                     "hardware": hw_by[hid]["line"] if hid in hw_by else None, "is_slave": r["is_slave"]})
    on = sum(1 for r in rows if r["online_raw"] is True)
    base_notes = ["Состояние защиты — по последним отчётам Агентов администрирования в KSC; время — UTC.",
                  "Уязвимости — как в карточке компьютера: подтверждённые KSC и потенциальные по внешним базам (не подтверждены KSC); «Подтверждено KSC» и «Подтверждено внешней базой» различаются в таблице.",
                  "Счётчики уязвимостей — по объединённому списку, как в карточке."]
    notes = base_notes + notes
    conds = [{"label": "Компьютеры", "text": ", ".join(r["name"] for r in rows[:10]) + (f" и ещё {len(rows) - 10}" if len(rows) > 10 else "")},
             {"label": "Разделы", "text": ", ".join(label for key, label in HOST_SECTION_TITLE if key == "protection" or (asked if ctx.light else avail).get(key))},
             {"label": "Источник KSC", "text": ctx.source_name}, {"label": "Порог баз / полной проверки", "text": f"{bases_days} / {scan_days} сут"}]
    if by_filter:
        for key, label in (("q", "Поиск"), ("group_contains", "Группа администрирования"), ("os_contains", "ОС"),
                           ("zone", "Зона ответственности"), ("ip", "IP-адрес"), ("connected_from", "Подключение с (UTC)"), ("connected_to", "Подключение по (UTC)")):
            if value := p.get(key):
                conds.append({"label": label, "text": (ctx.zone_name or value) if key == "zone" else value})
        if state := p.get("online_state"):
            conds.append({"label": "Онлайн", "text": P.ONLINE_LABEL[state]})
    metrics = [metric("hosts", "Компьютеров в отчёте", len(rows)), metric("online", "В сети сейчас", on, f"не в сети: {sum(1 for r in rows if r['online_raw'] is False)}; нет данных: {sum(1 for r in rows if r['online_raw'] is None)}"),
               metric("problems", "С проблемами защиты", sum(1 for r in rows if r["problems_n"]), "", "danger" if any(r["problems_n"] for r in rows) else "ok")]
    if avail["software"]:
        metrics.append(metric("software", "Установленных программ (записей)", len(soft_rows)))
    if avail["vulns"]:
        if ext_missing:        # не «0»: уязвимости по внешним базам не рассчитаны, видны только подтверждённые KSC
            metrics += [metric("vhosts", "Компьютеров с уязвимостями", "нет данных", "внешние базы не подготовлены: известны только уязвимости, подтверждённые KSC", "danger"),
                        metric("vrows", "Уязвимостей в объединённом списке", "нет данных", f"только KSC: {len(vrows)}; по внешним базам расчёта нет (журнал: Администрирование → База уязвимостей)", "danger")]
        else:
            metrics += [metric("vhosts", "Компьютеров с уязвимостями", len(worst), "уникальных"), metric("vrows", "Уязвимостей в объединённом списке", vtotal, "строка: уязвимость × программа × источник" + (f"; в таблице «Уязвимости» показано {len(vrows)} самых опасных, остальные — в сводке по программам" if vcut else ""))]
    if avail["eol"]:
        metrics.append(metric("eolhosts", "Компьютеров с EOL", len(eol_n), "программы или ОС без поддержки или с её окончанием"))
    if avail["events"]:
        metrics.append(metric("events", f"Событий за {EVENT_DAYS} сут", len(ev_rows)))
    host_cols = [col("name", "Компьютер"), col("ip", "IP-адрес", "mono"), col("os", "ОС"), col("group", "Группа администрирования"),
                 col("last_connected", "Последнее подключение к KSC (UTC)", "date"), col("active", "Связь за период"), col("online", "В сети сейчас"),
                 col("ksc_status", "Статус KSC"), col("problems", "Проблемы защиты"), col("av", "Защитный продукт"), col("av_build", "Версия", "mono"),
                 col("rtp", "Постоянная защита"), col("bases", "Базы (UTC)", "date"), col("last_full_scan", "Полная проверка (UTC)", "date"),
                 col("agent", "Агент", "mono"), col("software", "Программ", "num"), col("v_critical", "Критических", "num"), col("v_high", "Высоких", "num"),
                 col("v_warning", "Предупреждений", "num"), col("v_total", "Уязвимостей", "num"), col("eol_n", "EOL", "num"), col("events_n", "Событий (30 сут)", "num"),
                 col("hardware", "Аппаратная часть"), col("reasons", "Причины статуса KSC")]
    tables = [{"id": "hosts", "title": "Компьютеры", "columns": host_cols, "rows": rows}]
    tables.append({"id": "protection", "title": "Состояние защиты", "columns": [col("host", "Компьютер"), col("problems", "Проблемы защиты"), col("av", "Защитный продукт"),
                                                                        col("av_build", "Версия", "mono"), col("rtp", "Постоянная защита"), col("bases", "Базы (UTC)", "date"),
                                                                        col("last_full_scan", "Полная проверка (UTC)", "date"), col("agent", "Агент", "mono"), col("ksc_status", "Статус KSC"),
                                                                        col("reasons", "Причины статуса KSC")], "rows": prot_rows})
    if avail["software"]:
        tables.append({"id": "software", "title": "Установленное ПО", "columns": [col("name", "Компьютер"), col("program", "Программа"), col("version", "Версия", "mono"), col("publisher", "Производитель (Android — пакет)"),
                                                                                  col("install_date", "Установлена", "date")], "rows": soft_rows})
    if avail["vulns"]:
        tables.append({"id": "vulns", "title": "Уязвимости", "columns": [col("host", "Компьютер"), col("severity_ru", "Опасность", "sev"), col("kla_id", "Уязвимость (KLA)", "mono"),
                                                                       col("cve", "CVE", "mono"), col("product", "Программа"), col("version", "Версия", "mono"), col("verdict_ru", "Достоверность"),
                                                                       col("basis", "Основание"), col("sources_text", "Источники"), col("exploited_text", "Эксплуатируется"), col("patch", "Исправление")],
                       "rows": vrows, "note": "Одна строка — уязвимость на компьютере (программа и версия). Потенциальные — найдены по внешним базам по установленной версии, KSC их не подтвердил."})
    if avail["vulns"] and vgroups:
        tables.append({"id": "vulns_groups", "title": "Уязвимости по программам", "columns": [col("host", "Компьютер"), col("product", "Программа"), col("version", "Версия", "mono"), col("severity_ru", "Наивысшая опасность", "sev"),
                                                                                           col("cves", "Уникальных уязвимостей", "num"), col("kev", "Из них эксплуатируемых (KEV)", "num"), col("confirmed_ksc", "Подтверждено KSC", "num"),
                                                                                           col("external_only", "Только по внешним базам", "num"), col("sample", "Примеры идентификаторов", "mono")], "rows": vgroups,
                       "note": "Одна строка — установленная программа и версия на компьютере: по ней посчитаны ВСЕ уязвимости (построчная таблица «Уязвимости» может быть сокращена до самых опасных)."})
    if avail["eol"]:
        tables.append({"id": "eol", "title": "EOL", "columns": [col("host", "Компьютер"), col("kind_ru", "Вид"), col("title", "Программа или ОС"),
                                                                                            col("version", "Версия", "mono"), col("status_ru", "Поддержка"), col("severity_ru", "Критичность"),
                                                                                            col("eol_from", "Окончание поддержки", "date"), col("days_left", "Дней до окончания", "num"),
                                                                                            col("eol_label", "Продукт в каталоге EOL"), col("link", "Ссылка")], "rows": eol_rows,
                       "note": "Данные — как в карточке компьютера (расчёт EOL по источнику)."})
    if avail["events"]:
        tables.append({"id": "events", "title": "События безопасности", "columns": [col("host", "Компьютер"), col("at", "Время (UTC)", "date"), col("type_ru", "Событие"), col("threat", "Угроза"),
                                                                                  col("target", "Объект или цель"), col("product", "Программа"), col("ip", "IP-адрес", "mono")], "rows": ev_rows,
                       "note": f"События за {EVENT_DAYS} сут — как на вкладке карточки компьютера."})
    if avail["hardware"]:
        tables.append({"id": "hardware", "title": "Аппаратная часть", "columns": [col("host", "Компьютер"), col("line", "Сводка"), col("cores", "Ядер CPU", "num"), col("ram_mb", "ОЗУ, МБ", "num"),
                                                                              col("disk_total_gb", "Диски, ГБ", "num"), col("virtual", "Виртуальная машина"), col("problems", "Недостаточно ресурсов")], "rows": hw_rows,
                       "note": "Данные инвентаризации Агента. «Нет данных» — Агент не передал сведения; это не означает отсутствия оборудования."})
    if filters := p.get("host_vuln_filters"):
        for key, label in (("product", "Программа"), ("version", "Версия"), ("q", "Поиск")):
            if value := filters.get(key):
                conds.append({"label": label, "text": value})
        if severity := filters.get("severity"):
            conds.append({"label": "Критичность", "text": HV.SEV_RU[severity]})
        if verdict := filters.get("verdict"):
            conds.append({"label": "Источник обнаружения", "text": "Подтверждено KSC" if verdict == "confirmed_ksc" else "Только внешние базы"})
        if filters.get("kev_only"):
            conds.append({"label": "CISA KEV", "text": "Только записи из каталога эксплуатируемых уязвимостей"})
    sev = None
    if avail["vulns"] and not ext_missing:
        sev = {"title": "Компьютеры по наивысшему уровню опасности (сумма = затронуто компьютеров)",
               "levels": [{"key": k, "label": SEV_RU[k], "value": sum(1 for v in worst.values() if v == k), "hint": f"уязвимостей {vsev[k]}"} for k in ("critical", "high", "warning")]}
    tabs = [{"id": tid, "title": title} for tid, title in HOST_TABS if any(t["id"] == tid for t in tables)]
    return {"title": f"Компьютеры: {rows[0]['name']}" if len(rows) == 1 else f"Компьютеры: {len(rows)}", "subtitle": "Состояние, защита, программы, уязвимости, EOL, события и аппаратная часть",
            "conditions": conds, "metrics": metrics, "severity": sev, "notes": notes, "tables": tables, "tabs": tabs}


# ------------------------------------------------------------------------------------------------ состояние защиты
def _protection_fields(h: dict, problems: list[str], unknown: bool) -> dict:
    av = h["av"] or {}
    labels = [P.PROBLEMS[x][0] for x in problems]
    if unknown:
        labels.insert(0, "Состояние защиты неизвестно")
    return {"problems": "; ".join(labels) or "нет замечаний по проверенным правилам", "problems_n": len(problems),
            "av": av.get("product") or ("нет" if "no_av" in problems else "нет сведений"), "av_build": av.get("build") or "",
            "rtp": P.rtp_display(h, problems) or "—", "bases": av.get("bases"),
            "last_full_scan": h["last_full_scan"] if av else None, "agent": h["agent_build"],
            "ksc_status": h["ksc_status"] or "—", "reasons": "; ".join(P.status_reasons(h["mask"]))}


async def build_protection(client: SourceClient, p: dict, ctx: Ctx) -> dict:
    if ctx.protection_loader:
        base = await ctx.protection_loader()
    else:
        base = await P.load(client, exclude_slaves=ctx.exclude_slaves, groups=await H.groups_map(client), hw_cfg=ctx.hw_cfg, kinds=ctx.kinds)
    bases_days, scan_days = int(p.get("bases_days") or 3), int(p.get("scan_days") or 30)
    if ctx.zone_hosts is not None:
        base = [h for h in base if h["host_id"] in ctx.zone_hosts]
    if kind := p.get("device_kind"):
        base = [h for h in base if kind_of(h) == kind]
    hosts, sc = P.scope(base, now=ctx.now, activity_days=_days(p, ctx), include_inactive=bool(p.get("include_inactive")), online_only=bool(p.get("online_only")), bases_days=bases_days, scan_days=scan_days)
    problem = p.get("problem") or ""
    items = P.pick(hosts, problem=problem, product=p.get("product") or "", build=p.get("build") or "", q=p.get("q") or "", group=p.get("group_contains") or "",
                   host_ids=[int(i) for i in p.get("host_ids") or []], hw_level=p.get("hw_level") or "", columns=p)
    counts = Counter(x for h in items for x in h["problems"])
    rows = []
    ordered = P.sorted_hosts(items, p["protection_sort"], p.get("protection_desc", True)) if p.get("protection_sort") else sorted(
        items, key=lambda h: (not h["problems"], [list(P.PROBLEMS).index(x) for x in h["problems"]][:1] or [99], h["name"].lower()))
    for h in ordered:
        rows.append({**host_part(h, p, ctx), "kind": KIND_RU[kind_of(h)], **_protection_fields(h, h["problems"], h["state_unknown"])})
    await _people(ctx, rows, pd=bool(p.get("pd", True)))
    title = P.PROBLEMS[problem][0] if problem in P.PROBLEMS else {
        "ok": "Без замечаний", "unknown": "Состояние защиты неизвестно", "hw": "Недостаток аппаратных ресурсов",
    }.get(problem, "Состояние защиты")
    conds = [{"label": "Категория", "text": title if problem else "все компьютеры области"}]
    if kind:
        conds.append({"label": "Тип компьютера", "text": KIND_RU[kind]})
    if p.get("product"):
        conds.append({"label": "Версия продукта", "text": f"{p['product']} {p.get('build') or ''}".strip()})
    if reason := p.get("status_reason"):
        conds.append({"label": "Причина статуса KSC", "text": P.STATUS_MASK[int(reason)]})
    for key, label in P.COLUMN_LABELS.items():
        if value := p.get(key):
            conds.append({"label": label, "text": P.ONLINE_LABEL[value] if key == "online_state" else str(value)})
    if p.get("hw_level"):
        conds.append({"label": "Уровень проблемы ресурсов", "text": "Критический" if p["hw_level"] == "critical" else "Предупреждение"})
    if p.get("host_ids"):
        conds.append({"label": "Выбрано компьютеров", "text": str(len(p["host_ids"]))})
    conds += scope_conditions(p, ctx) + [{"label": "Порог баз / полной проверки", "text": f"{bases_days} / {scan_days} сут"}]
    on, off, nodata = _unique_online(rows)
    protected = sum(1 for h in items if P.protected(h))
    metrics = [metric("hosts", "Компьютеров в отчёте", len(rows), f"в области отчёта всего: {len(hosts)}", "danger" if problem not in ("", "ok") and rows else ""),
               metric("online", "Из них в сети сейчас", on, f"не в сети: {off}; нет данных: {nodata}"),
               metric("protected", "Защищены в выборке", f"{round(protected / len(items) * 100)}%" if items else "—", f"{protected} из {len(items)}: антивирус работает, базы свежее {bases_days} сут")]
    notes = scope_notes({"hidden_inactive": sc["hidden"], "hidden_offline": sc["offline"], "online_known": sc["online_data"], "online_unavailable": bool(p.get("online_only") and not sc["online_data"])}, p, ctx)
    notes.append("Состояние защиты — по последним отчётам Агентов администрирования в KSC; у устройств, которых нет в сети, оно может быть устаревшим (см. «Подключение к KSC»).")
    prob_rows = [{"problem": P.PROBLEMS[k][0], "hosts": counts.get(k, 0), "share": f"{round(counts.get(k, 0) / len(items) * 100) if items else 0}%"} for k in P.PROBLEMS]
    return {"title": f"Состояние защиты: {title}" if problem else "Состояние защиты", "subtitle": "Компьютеры по проблемам защиты Kaspersky", "conditions": conds, "metrics": metrics, "severity": None,
            "notes": notes, "tables": [
                {"id": "hosts", "title": "Компьютеры", "columns": [col("name", "Компьютер"), col("ip", "IP-адрес", "mono"), col("owner", "Владелец"), col("owner_src", "Источник сведений о владельце"),
                                                                  col("user", "Пользователь (по спискам вошедших KSC)"), col("kind", "Тип"), col("os", "ОС"), col("group", "Группа администрирования"), col("online", "В сети сейчас"),
                                                                  col("last_connected", "Последнее подключение к KSC (UTC)", "date"), col("active", "Связь за период"), col("problems", "Проблемы защиты"),
                                                                  col("av", "Защитный продукт"), col("av_build", "Версия", "mono"), col("rtp", "Постоянная защита"), col("bases", "Базы (UTC)", "date"),
                                                                  col("last_full_scan", "Полная проверка (UTC)", "date"), col("agent", "Агент", "mono"), col("ksc_status", "Статус KSC"),
                                                                  col("reasons", "Причины статуса KSC")], "rows": rows},
                {"id": "problems", "title": "Проблемы в выборке", "columns": [col("problem", "Проблема"), col("hosts", "Компьютеров", "num"), col("share", "Доля")], "rows": prob_rows}]}


async def _people(ctx: Ctx, rows: list[dict], pd: bool = True) -> None:
    """Владелец и пользователь в строках отчёта — так же, как в списке на странице (BI, иначе карточка учёта; пользователь — сейчас в системе или последний замеченный)."""
    if ctx.sm is None or ctx.source_id is None:
        return
    from ..api.hosts import people_of  # noqa: PLC0415

    async with ctx.sm() as db:
        for i in range(0, len(rows), 2000):
            part = rows[i:i + 2000]
            await people_of(db, ctx.source_id, part, pd=pd)
            for r in part:
                o, u = r.pop("owner", None), r.pop("user", None)
                r["owner"] = ((o["name"] + (f" · {o['department']}" if o.get("department") else "") + (f" · {o['email']}" if o.get("email") else "")) if o else "не определён")
                r["owner_src"] = "" if not o else "карточка учёта" if o["level"] == "inv" else "BI, " + {"confirmed": "подтверждено", "auto": "предполагаемое"}.get(o["level"], "по актуальной записи KSC этого устройства") \
                    + ("" if o["state"] == "current" else f" ({o['state_ru'].lower()})")
                r["user"] = (u["login"] + ("" if u["now"] else " (последний замеченный)")) if u else ""


# ------------------------------------------------------------------------------------------------ события безопасности
async def build_events(client: SourceClient, p: dict, ctx: Ctx) -> dict:
    days = int(p.get("days") or 7)
    types = [t for t in EV.GROUP_TYPES.get(p.get("group") or "", []) + list(p.get("types") or [])]
    event_ids = [int(i) for i in p.get("event_ids") or []]
    ctx.progress("чтение событий")
    try:
        rows_raw = await EV.all_rows(client, days=days, types=types, host_id=p.get("host_id") or None, qtext=p.get("q") or "", threat=p.get("threat") or "", event_ids=event_ids, max_rows=ctx.max_rows, columns=p)
    except KscError as exc:
        if exc.code != "too_many_rows":
            raise
        raise KscError("too_many_rows", f"Событий больше предела отчёта ({ctx.max_rows}): сузьте период или фильтр") from None
    ctx.progress(f"событий прочитано: {len(rows_raw)}")
    rows = [{**r, "at": r["at"], "type_ru": r["type_title"], "ip": r["ip"] or "нет данных", "target": (f"{r['attacker'] or '?'} → порт {r['port']} ({r['protocol']})" if r["type"] == "attack" else r["object"])} for r in rows_raw]
    hosts_u = {r["host_id"] or r["host"] for r in rows}
    n_deleted = len({r["host_id"] or r["host"] for r in rows if not r["host_known"]})
    ev_deleted = sum(1 for r in rows if not r["host_known"])
    threats = Counter(r["threat"] for r in rows if r["threat"])
    by_type = Counter(r["type_title"] for r in rows)
    notcured = sum(1 for r in rows if r["type"] == "notcured")
    metrics = [metric("rows", "Событий в отчёте", len(rows)), metric("hosts", "Затронуто компьютеров (уникальных)", len(hosts_u), f"из них устройств, которых уже нет в KSC: {n_deleted}" if n_deleted else ""),
               metric("threats", "Различных угроз и атак", len(threats)), metric("notcured", "Событий «не вылечен»", notcured, "", "danger" if notcured else "ok")]
    conds = [{"label": "Период", "text": "последние сутки" if days == 1 else f"последние {days} сут"}, {"label": "Источник KSC", "text": ctx.source_name}]
    if p.get("group"):
        conds.append({"label": "Результат", "text": {"detections": "обнаружения", "notcured": "не вылечено", "resolved": "обработано", "attacks": "сетевые атаки"}.get(p["group"], p["group"])})
    if p.get("threat"):
        conds.append({"label": "Угроза", "text": p["threat"]})
    if p.get("q"):
        conds.append({"label": "Поиск", "text": f"«{p['q']}»"})
    for key, label in EV.COLUMN_LABELS.items():
        if value := p.get(key):
            conds.append({"label": label, "text": EV.TYPES[value][1] if key == "event_type" else value})
    if event_ids:
        conds.append({"label": "Выбрано событий", "text": str(len(event_ids))})
    top_h: dict = {}
    for r in rows:
        k = r["host_id"] or r["host"]
        g = top_h.setdefault(k, {"name": r["host"], "ip": r["ip"], "n": 0, "notcured": 0, "last": r["at"]})
        g["n"] += 1
        g["notcured"] += 1 if r["type"] == "notcured" else 0
    return {"title": "События безопасности" + (f": {p['threat']}" if p.get("threat") else ""), "subtitle": "Обнаружения угроз и сетевые атаки из журнала событий KSC", "conditions": conds, "metrics": metrics,
            "severity": None, "notes": ["Время события задаёт устройство; в отчёте — UTC.", "События — из журнала KSC за указанный период."]
            + ([f"События устройств, которых уже нет в KSC: {ev_deleted} (устройств: {n_deleted}). Имя и IP-адрес на момент события в публичном представлении KSC недоступны — указан идентификатор устройства, в столбце IP-адрес — «нет данных»."] if ev_deleted else [])
            + ([] if rows else ["По выбранным условиям событий не найдено."]), "tables": [
                {"id": "rows", "title": "События", "columns": [col("at", "Время (UTC)", "date"), col("host", "Компьютер"), col("ip", "IP-адрес", "mono"), col("type_ru", "Событие"), col("threat", "Угроза или атака", "mono"),
                                                              col("threat_kind", "Вид"), col("target", "Объект / источник атаки"), col("user", "Пользователь")], "rows": rows},
                {"id": "hosts", "title": "Компьютеры", "columns": [col("name", "Компьютер"), col("ip", "IP-адрес", "mono"), col("n", "Событий", "num"), col("notcured", "Не вылечено", "num"), col("last", "Последнее (UTC)", "date")],
                 "rows": sorted(top_h.values(), key=lambda g: -g["n"])},
                {"id": "threats", "title": "Угрозы", "columns": [col("threat", "Угроза или атака", "mono"), col("n", "Событий", "num"), col("type", "Типы событий")],
                 "rows": [{"threat": t, "n": n, "type": ", ".join(sorted({r["type_title"] for r in rows if r["threat"] == t}))} for t, n in threats.most_common()]},
                {"id": "types", "title": "Типы событий", "columns": [col("type", "Событие"), col("n", "Событий", "num")], "rows": [{"type": t, "n": n} for t, n in by_type.most_common()]}]}


# ------------------------------------------------------------------------------------------------ проверка версий в том же виде
AUDIT_VIEW_COLS = [col("program", "Программа"), col("product", "Продукт каталога"), col("app_version", "Установленная версия", "mono"), col("condition", "Условие проверки"), col("target_version", "Целевая версия", "mono"),
                   col("name", "Компьютер"), col("ip", "IP-адрес", "mono"), col("os", "ОС"), col("group", "Группа администрирования"), col("last_connected", "Последнее подключение к KSC (UTC)", "date"),
                   col("active", "Связь за период"), col("online", "В сети сейчас"), col("app_name", "Запись реестра KSC"), col("publisher", "Производитель")]


def doc_from_audit(rows: list[dict], summary: dict, ctx_info: dict) -> dict:
    """Документ для проверки версий (version_audit): те же показатели и таблицы, что в быстрых отчётах; условие — дословно заданное пользователем."""
    days = summary.get("active_days")
    view = []
    for r in rows:
        d = r.get("days_since_connection")
        view.append({**r, "active": "да" if d is not None and (summary.get("include_inactive") or (days is not None and d <= days)) else "нет", "online": ONLINE_RU[r.get("online")], "online_raw": r.get("online"),
                     "product": r.get("product") or ""})
    progs = summary.get("programs", [])
    on, off, nodata = _unique_online(view)
    metrics = [metric("hosts", "Компьютеров, соответствующих условию (уникальных)", summary.get("hosts", 0), "компьютер с несколькими подходящими установками считается один раз", "danger" if summary.get("hosts") else "ok"),
               metric("rows", "Установок, соответствующих условию (компьютер × запись реестра)", summary.get("rows", 0)),
               metric("programs", "Программ проверено", len(progs), f"с находками: {sum(1 for x in progs if x['hosts'])}"),
               metric("online", "Из подходящих компьютеров в сети сейчас", on, f"не в сети: {off}; нет данных: {nodata}")]
    conds = [{"label": f"Условие: {x['program']}", "text": x["condition"] + (f" → целевая версия {x['target_version']}" if x.get("target_version") else "")} for x in progs]
    conds += [{"label": "Источники KSC", "text": ", ".join(s["source"] for s in summary.get("sources", [])) or ctx_info.get("source", "")},
              {"label": "Давность связи", "text": "все устройства" if summary.get("include_inactive") else f"только устройства, связывавшиеся с KSC за последние {days} сут"},
              {"label": "Состояние «в сети»", "text": "только устройства, которые KSC видит в сети сейчас" if summary.get("online_only") else "не используется как фильтр"}]
    notes = ["Результат проверки версий — соответствие установленной версии заданному условию, а не подтверждённая уязвимость. Подтверждённые KSC уязвимости — в разделе «Уязвимости» и в отчётах по CVE."]
    notes += list(summary.get("notes") or [])
    if summary.get("hidden_inactive_hosts") and not summary.get("include_inactive"):
        notes.append(f"Не вошло компьютеров без связи с KSC дольше {days} сут: {summary['hidden_inactive_hosts']}.")
    if summary.get("hidden_offline_hosts"):
        notes.append(f"Не вошло компьютеров, которых KSC сейчас не видит в сети: {summary['hidden_offline_hosts']}.")
    notes += [f"{x['program']}: {x['explain']}" for x in progs if x.get("explain")]
    prog_rows = [{"program": x["program"], "condition": x["condition"], "target": x.get("target_version") or "", "hosts": x["hosts"], "installs": x["installs"], "found": len(x.get("found", [])),
                  "matched": sum(1 for f in x.get("found", []) if f["matched"]), "explain": x.get("explain") or ""} for x in progs]
    found_rows = [{"program": x["program"], "name": f["name"], "version": f["version"], "compared": f.get("compared_version") or "", "publisher": f.get("publisher") or "", "product": f.get("product") or "",
                   "matched": "да" if f["matched"] else "нет"} for x in progs for f in x.get("found", [])]
    by_host: dict = {}
    for r in view:
        g = by_host.setdefault((r.get("source"), r["host_id"]), {**{k: r.get(k) for k in ("source", "name", "ip", "os", "group", "last_connected", "active", "online")}, "programs": set(), "n": 0})
        g["programs"].add(f"{r['program']} {r['app_version']}")
        g["n"] += 1
    groups = by_host.values() if summary.get("install_host_sort") else sorted(by_host.values(), key=lambda g: g["name"].lower())
    host_rows = [{**g, "programs": "; ".join(sorted(g["programs"]))[:500]} for g in groups]
    return {"kind": "version_audit", "org": ctx_info.get("org") or {}, "title": ctx_info.get("title") or "Проверка версий", "subtitle": "Компьютеры, версия программы на которых соответствует условию проверки", "conditions": conds, "metrics": metrics, "severity": None,
            "notes": notes, "tables": [
                {"id": "rows", "title": "Компьютеры и установки", "columns": AUDIT_VIEW_COLS, "rows": view, "note": "Одна строка — одна установка, подходящая под условие."},
                {"id": "programs", "title": "Итог по программам", "columns": [col("program", "Программа"), col("condition", "Условие проверки"), col("target", "Целевая версия", "mono"), col("hosts", "Компьютеров", "num"),
                                                                              col("installs", "Установок", "num"), col("found", "Найдено записей реестра", "num"), col("matched", "Подходят под условие", "num"),
                                                                              col("explain", "Пояснение")], "rows": prog_rows},
                {"id": "hosts", "title": "Компьютеры", "columns": [col("name", "Компьютер"), col("ip", "IP-адрес", "mono"), col("os", "ОС"), col("group", "Группа администрирования"),
                                                                  col("last_connected", "Последнее подключение к KSC (UTC)", "date"), col("active", "Связь за период"), col("online", "В сети сейчас"),
                                                                  col("n", "Установок", "num"), col("programs", "Программы и версии")], "rows": host_rows},
                {"id": "found", "title": "Найденные пакеты и версии", "columns": [col("program", "Программа"), col("name", "Запись реестра KSC"), col("version", "Версия", "mono"),
                                                                                    col("compared", "Сравниваемая версия", "mono"), col("publisher", "Производитель"), col("product", "Продукт каталога"),
                                                                                    col("matched", "Подходит под условие")], "rows": found_rows}]}


BUILDERS = {"quick_vulns": build_vulns, "quick_hosts": build_hosts, "quick_protection": build_protection, "quick_events": build_events}


async def build(kind: str, client: SourceClient, params: dict, ctx: Ctx) -> dict:
    if kind == "quick_triage" and kind not in BUILDERS:
        from .quick_triage import build_triage

        BUILDERS[kind] = build_triage
    if kind == "quick_extvulns" and kind not in BUILDERS:
        from .quick_ext import build_extvulns  # noqa: PLC0415 — отложенный импорт: модуль использует помощники этого файла

        BUILDERS[kind] = build_extvulns
    if kind == "quick_eol" and kind not in BUILDERS:
        from .quick_eol import build_eol  # noqa: PLC0415

        BUILDERS[kind] = build_eol
    if kind == "quick_sessions" and kind not in BUILDERS:
        from .quick_sessions import build_sessions  # noqa: PLC0415

        BUILDERS[kind] = build_sessions
    if kind == "quick_devices" and kind not in BUILDERS:
        from .quick_devices import build_devices  # noqa: PLC0415

        BUILDERS[kind] = build_devices
    if kind == "quick_overview" and kind not in BUILDERS:
        from .quick_overview import build_overview  # noqa: PLC0415

        BUILDERS[kind] = build_overview
    if kind == "quick_pentest" and kind not in BUILDERS:
        from .quick_pentest import build_pentest  # noqa: PLC0415

        BUILDERS[kind] = build_pentest
    if kind == "quick_hunt" and kind not in BUILDERS:
        from .quick_hunt import build_hunt  # noqa: PLC0415

        BUILDERS[kind] = build_hunt
    if kind == "quick_catalog" and kind not in BUILDERS:
        from .quick_catalog import build_catalog  # noqa: PLC0415

        BUILDERS[kind] = build_catalog
    if kind == "quick_bi" and kind not in BUILDERS:
        from .quick_bi import build_bi  # noqa: PLC0415

        BUILDERS[kind] = build_bi
    if kind == "quick_hier" and kind not in BUILDERS:
        from .quick_hier import build_hier  # noqa: PLC0415

        BUILDERS[kind] = build_hier
    if kind == "quick_ad" and kind not in BUILDERS:
        from .quick_ad import build_ad  # noqa: PLC0415

        BUILDERS[kind] = build_ad
    if kind == "quick_adaudit" and kind not in BUILDERS:
        from .quick_adaudit import build_adaudit  # noqa: PLC0415
        BUILDERS[kind] = build_adaudit
    if kind == "quick_inv" and kind not in BUILDERS:
        from .quick_inv import build_inv  # noqa: PLC0415

        BUILDERS[kind] = build_inv
    if kind == "quick_employee_protection" and kind not in BUILDERS:
        from .quick_employee_protection import build_employee_protection

        BUILDERS[kind] = build_employee_protection
    if kind == "quick_admin" and kind not in BUILDERS:
        from .quick_admin import build_admin  # noqa: PLC0415

        BUILDERS[kind] = build_admin
    if kind not in BUILDERS:
        raise KscError("kind", f"Неизвестный вид быстрого отчёта: {kind}")
    if params.get("detail") == "summary" and kind == "quick_eol":
        params = {**params, "devices": False}                 # краткий отчёт не строит таблицу устройств (самая тяжёлая часть)
    if kind == "quick_vulns" and ctx.source_ids and ctx.client_for:
        from .quick_vuln_scope import build_scope
        doc = await build_scope(params, ctx)
    else:
        doc = await BUILDERS[kind](client, params, ctx)
    if (kind in ("quick_employee_protection", "quick_hosts", "quick_pentest") and ctx.light and doc.get("selection_total", 0) > len(doc["tables"][0]["rows"])
            and (params.get("sort") or params.get("group_by") or params.get("group"))):
        doc["notes"].append("Предпросмотр показывает образец строк. Сортировка и группировка применяются ко всему готовому отчёту.")
        params = {**params, "sort": "", "group_by": ""}
    doc.update(kind=kind, generated_at=ctx.now.isoformat(timespec="seconds"), source="" if kind in NO_KSC else ctx.source_name, org=ctx.org)      # автономный Pentest не принадлежит источнику KSC
    if kind == "quick_vulns":
        doc = order_affected_hosts(doc, params)
    return shape(kind, doc, params)


# Таблицы, которые входят только в подробный отчёт: построчные перечни (обнаружения, компьютеры, устройства, события). В кратком остаются сводные таблицы и показатели.
DETAIL_TABLES = {"quick_vulns": {"rows", "hosts"}, "quick_extvulns": {"rows", "hosts"}, "quick_hosts": {"hosts", "protection", "software", "vulns", "vulns_groups", "eol", "events", "hardware"}, "quick_protection": {"hosts"}, "quick_events": {"rows", "hosts"},
                 "quick_eol": {"devices", "hosts"}, "quick_devices": {"devices"}, "quick_overview": {"hosts"}, "quick_pentest": {"hosts", "ports", "hits", "skipped"}, "quick_hunt": {"coverage"}, "quick_bi": {"rows"}, "quick_catalog": {"rows"}, "quick_hier": {"rows"}, "quick_ad": {"rows"}, "quick_adaudit": {"rows"}, "quick_admin": {"rows"}, "quick_inv": {"rows"}, "quick_employee_protection": {"rows"}}


def shape(kind: str, doc: dict, p: dict) -> dict:
    """Настройки конструктора, общие для всех быстрых отчётов: подробность («summary» — показатели и сводные таблицы, «full» — все записи, полные перечни CVE, устройств и пользователей)
    и состав столбцов основной таблицы (`columns`: ключи в нужном порядке; неизвестные пропускаются, пусто — все). Числа и условия отчёта не меняются."""
    tables = list(doc["tables"])
    doc = {**doc, "columns_all": doc.get("columns_all") or ([{"key": c["key"], "title": c["title"]} for c in tables[0]["columns"]] if tables else [])}      # для выбора столбцов в конструкторе
    if p.get("detail") == "summary":
        keep = [t for t in tables if t["id"] not in DETAIL_TABLES.get(kind, set())]
        rows = [{"metric": m["label"], "value": m["value"], "hint": m.get("hint") or ""} for m in doc.get("metrics", [])]
        sev = doc.get("severity")
        if sev:
            rows += [{"metric": f"{sev['title']}: {lv['label']}", "value": lv["value"], "hint": lv.get("hint") or ""} for lv in sev["levels"]]
        summary = {"id": "summary", "title": "Сводка", "columns": [col("metric", "Показатель"), col("value", "Значение", "num"), col("hint", "Пояснение")], "rows": rows, "note": "Краткий отчёт: показатели без построчных перечней."}
        tables = [*keep, summary]
        doc["notes"] = [*doc.get("notes", []), "Краткий отчёт: построчные перечни (компьютеры, устройства, обнаружения) не включены — выберите «Подробный», чтобы получить все записи."]
    elif p.get("columns"):
        main = tables[0]
        by = {c["key"]: c for c in main["columns"]}
        picked = [by[k] for k in p["columns"] if k in by]
        if picked:
            tables[0] = {**main, "columns": picked}
    group_by = p.get("group_by")
    if group_by is None and kind not in GROUP_FILTER_KINDS:
        group_by = p.get("group")
    tables = _order_and_group(tables, p.get("sort") or "", bool(p.get("desc")), group_by or "")
    return {**doc, "tables": tables}


def _sort_key(v):
    """Ключ сортировки столбца: числа — как числа, даты и текст — строкой без учёта регистра; пустые — в конец."""
    if v is None or v == "":
        return (1, 0, "")
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return (0, v, "")
    return (0, 0, str(v).casefold())


def _order_and_group(tables: list[dict], srt: str, desc: bool, grp: str) -> list[dict]:
    """Сортировка и группировка основной таблицы по выбору пользователя в конструкторе: строки упорядочиваются (группа — первой), а к отчёту добавляется сводка «число строк по группам»."""
    main = tables[0] if tables else None
    keys = {c["key"] for c in main["columns"]} if main else set()
    if main is None or ((srt not in keys) and (grp not in keys)):
        return tables
    rows = list(main["rows"])
    if srt in keys:
        rows.sort(key=lambda r: _sort_key(r.get(srt)), reverse=desc)
    out = [{**main, "rows": rows}, *tables[1:]]
    if grp in keys:
        rows.sort(key=lambda r: _sort_key(r.get(grp)))                            # устойчивая: внутри группы порядок сортировки сохраняется
        title = next(c["title"] for c in main["columns"] if c["key"] == grp)
        cnt: dict[str, int] = {}
        for r in rows:
            v = r.get(grp)
            k = "не указано" if v in (None, "") else str(v)
            cnt[k] = cnt.get(k, 0) + 1
        out.append({"id": "grouped", "title": f"Группировка: {title}", "columns": [col("group", title), col("n", "Строк", "num")],
                    "rows": [{"group": k, "n": n} for k, n in cnt.items()], "note": f"Строки основной таблицы упорядочены по столбцу «{title}»."})
    return out


def brief(doc: dict) -> dict:
    """Документ без строк таблиц (для хранения в сводке отчёта и ответа предпросмотра): строки основной таблицы — отдельно, остальные — числом."""
    out = {k: v for k, v in doc.items() if k not in ("tables", "host_details", "pentest", "chart")}
    if out.get("org"):
        out["org"] = {k: v for k, v in out["org"].items() if k != "logo"}          # логотип в сводке отчёта не хранится
    return {**out, "tables": [{"id": t["id"], "title": t["title"], "columns": t["columns"], "n": len(t["rows"]), "note": t.get("note", "")} for t in doc["tables"]]}
