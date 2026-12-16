"""Отчёты по таблицам администрирования (только администратор; данные — внутренняя база, KSC не читается). Вид — параметр `view`:

* licenses — лицензии всех источников без двойного счёта (как «Администрирование → Лицензии»);
* journal — журнал событий с фильтрами страницы (текст, уровень, компонент, период);
* audit — журнал действий (текст, действие, период);
* users — учётные записи, роли, доступ к источникам, 2FA, последний вход;
* access_rules — назначения ролей и доступ к источникам по правилам каталога;
* components — компоненты, установленные и доступные версии, решения по обновлению;
* bi_imports — журнал импорта BI-источника.

Фильтры совпадают с таблицами страниц (общие выборки `services/logq.py`), записей — сколько подходит под условия, в пределах предела строк отчёта."""
from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from ..ksc.driver import KscError, SourceClient
from ..models import AccessRule, BiImport, BiSource, InvLocation, InvRef, KscSource, LdapConnection, User
from ..services.ldap_store import rule_out
from ..services.logq import SPANS, AuditColumns, JournalColumns, audit_order, audit_stmt, journal_order, journal_stmt
from ..services.userq import UserColumns, users_stmt
from .quick import Ctx, col, metric

TITLE = {"licenses": "Лицензии", "journal": "Журнал событий", "audit": "Журнал действий", "users": "Пользователи KAV Checker", "components": "Компоненты", "bi_imports": "Журнал импорта BI",
         "mail_schedules": "Расписания рассылок", "mail_outbox": "История рассылок", "geoip": "Географические базы", "inv_auto_fill": "Автозаполнение карточек", "inv_name_rules": "Правила имён компьютеров",
         "access_rules": "Правила доступа из каталога", "pt_checks": "Каталог проверок"}
LIC_STATE = {"active": "действует", "expiring": "скоро истекает", "expired": "истекла", "perpetual": "бессрочная", "unknown": "срок неизвестен"}
LEVEL_RU = {"debug": "отладка", "info": "сведения", "warn": "предупреждение", "error": "ошибка"}
ROLE_RU = {"admin": "Администратор", "security": "Специалист по ИБ", "analyst": "Аналитик", "viewer": "Просмотр", "zone": "Ответственный за зону"}
ROLE_SCOPE = {"admin": ROLE_RU["admin"], "non_admin": "Пользовательские роли"}
RESULT_RU = {"success": "успех", "denied": "отказ", "error": "ошибка"}
RANGE_RU = {"1h": "за час", "24h": "за сутки", "7d": "за 7 суток", "30d": "за 30 суток", "all": "за всё время"}
PAGE = 2000


def _cap(n: int, ctx: Ctx) -> None:
    if n > ctx.max_rows:
        raise KscError("too_many_rows", f"Записей больше предела отчёта ({ctx.max_rows}): сузьте условия или повысьте предел в «Администрирование → Общие настройки»")


async def _paged(db, stmt, order, ctx: Ctx) -> list:
    out, offset = [], 0
    while True:
        part = (await db.execute(stmt.order_by(*(order if isinstance(order, tuple) else (order,))).offset(offset).limit(PAGE))).scalars().all()
        out += part
        _cap(len(out), ctx)
        ctx.progress(f"записей: {len(out)}")
        if len(part) < PAGE:
            return out
        offset += PAGE


async def _licenses(db, p: dict, ctx: Ctx) -> dict:
    from ..overview.service import licenses_block  # noqa: PLC0415

    srcs = (await db.execute(select(KscSource).order_by(KscSource.position, KscSource.name))).scalars().all()
    lic = await licenses_block(db, list(srcs))
    rows = [{"product": g["product"], "kind": g["kind"], "limit": g["limit"], "used": g["used"], "free": g["free"], "expires_at": g["expires_at"], "state_ru": LIC_STATE.get(g["state"], g["state"]),
             "sources": "; ".join(s["name"] for s in g["sources"]), "pool": g["pool"] or ("общий ключ" if g["shared"] else "один ключ"), "origin": ", ".join("вручную" if o == "manual" else "KSC" for o in g["origin"])}
            for g in lic["groups"]]
    t = lic["totals"]
    by_state = Counter(r["state_ru"] for r in rows)
    nd = "нет данных"                                                   # неизвестное не заменяется нулём и не остаётся пустой ячейкой
    return {"metrics": [metric("limit", "Лимит действующих лицензий", nd if t.get("limit") is None else t["limit"], "истёкшие не входят"),
                        metric("used", "Использовано", nd if t.get("used") is None else t["used"], "только известные значения"),
                        metric("free", "Свободно", nd if t.get("free") is None else t["free"], "использование известно не по всем действующим" if t.get("free") is None else ""), metric("expired", "Истекли", by_state.get("истекла", 0), "", "danger" if by_state.get("истекла") else "ok"),
                        metric("expiring", "Скоро истекают", by_state.get("скоро истекает", 0))],
            "notes": ["Одна лицензия на нескольких серверах KSC считается один раз (по отпечатку или объединению в пул). Неизвестное использование не заменяется нулём."],
            "conditions": [{"label": "Источники", "text": "все источники KSC"}],
            "tables": [{"id": "rows", "title": "Лицензии", "columns": [col("product", "Продукт"), col("kind", "Тип"), col("limit", "Лимит", "num"), col("used", "Использовано", "num"), col("free", "Свободно", "num"),
                                                                    col("expires_at", "Срок (UTC)", "date"), col("state_ru", "Состояние"), col("sources", "Источники"), col("pool", "Пул"), col("origin", "Сведения")], "rows": rows}]}


def _period(p: dict) -> tuple[datetime | None, datetime | None]:
    try:
        bounds = [datetime.fromisoformat(str(x)) if x else None for x in (p.get("since"), p.get("until"))]
    except ValueError:
        raise KscError("params", "Неверная дата периода") from None
    since, until = (x.astimezone(timezone.utc) if x and x.tzinfo else x.replace(tzinfo=timezone.utc) if x else None for x in bounds)
    return since, until


def _period_label(since: datetime | None, until: datetime | None, default: str) -> str:
    labels = [f"с {since:%d.%m.%Y %H:%M}" if since else "", f"по {until:%d.%m.%Y %H:%M}" if until else ""]
    return " ".join(x for x in labels if x) + " UTC" if since or until else default


def _column_conditions(values, labels: dict[str, str]) -> list[dict]:
    return [{"label": label, "text": str(value)} for key, label in labels.items()
            if (value := getattr(values, key)) not in (None, "")]


async def _journal(db, p: dict, ctx: Ctx) -> dict:
    since, until = _period(p)
    columns = JournalColumns.model_validate(p.get("journal_columns") or {})
    stmt = journal_stmt(p.get("q") or "", p.get("level") or "", p.get("category") or "", p.get("range") or "24h", since, until, columns=columns)
    rows = [{"at": r.at, "level_ru": LEVEL_RU.get(r.level, r.level), "category": r.category, "event": r.event, "user": r.user or "", "source": r.source or "", "message": r.message or "",
             "duration_ms": r.duration_ms, "ip": r.ip or "", "request_id": r.request_id or ""} for r in await _paged(db, stmt, journal_order(columns), ctx)]
    lv = Counter(r["level_ru"] for r in rows)
    cond = [{"label": "Период", "text": _period_label(since, until, RANGE_RU.get(p.get("range") or "24h", "за сутки"))}]
    level = p.get("level") or ""
    cond += [{"label": k, "text": v} for k, v in (("Поиск", f"«{p['q']}»" if p.get("q") else ""), ("Уровень", "предупреждения и ошибки" if level == "warn" else LEVEL_RU.get("warn" if level == "warn_only" else level, "")),
                                                   ("Компонент", p.get("category") or "")) if v]
    cond += _column_conditions(columns, {"event_q": "Код события", "user_q": "Пользователь", "source_q": "Источник", "message_q": "Сообщение",
                                         "ip": "IP-адрес", "ms_min": "Длительность от, мс", "ms_max": "Длительность до, мс"})
    return {"metrics": [metric("n", "Записей", len(rows)), metric("errors", "Ошибок", lv.get("ошибка", 0), "", "danger" if lv.get("ошибка") else "ok"), metric("warn", "Предупреждений", lv.get("предупреждение", 0))],
            "conditions": cond, "notes": ["Время — UTC."],
            "tables": [{"id": "rows", "title": "События", "columns": [col("at", "Время (UTC)", "date"), col("level_ru", "Уровень"), col("category", "Компонент"), col("event", "Событие", "mono"), col("user", "Пользователь"),
                                                                   col("source", "Источник"), col("message", "Сообщение"), col("duration_ms", "мс", "num"), col("ip", "IP", "mono"), col("request_id", "Код запроса", "mono")], "rows": rows},
                       {"id": "by_event", "title": "Чаще всего", "columns": [col("event", "Событие", "mono"), col("n", "Записей", "num")],
                        "rows": [{"event": k, "n": v} for k, v in Counter(r["event"] for r in rows).most_common(20)]}]}


async def _audit(db, p: dict, ctx: Ctx) -> dict:
    span = SPANS.get(p.get("range") or "")
    since, until = _period(p)
    if span and not since and not until:
        since = ctx.now - timedelta(hours=span)
    columns = AuditColumns.model_validate(p.get("audit_columns") or {})
    stmt = audit_stmt(p.get("q") or "", p.get("action") or "", since, until, columns=columns)
    rows = [{"at": r.at, "actor": r.actor, "action": r.action, "target": f"{r.target_type} {r.target_id}".strip(), "details": "; ".join(f"{k}: {v}" for k, v in (r.details or {}).items() if v not in (None, "")),
             "result_ru": RESULT_RU.get(r.result, r.result), "ip": r.ip or "", "duration_ms": r.duration_ms, "request_id": r.request_id or ""} for r in await _paged(db, stmt, audit_order(columns), ctx)]
    cond = [{"label": k, "text": v} for k, v in (("Поиск", f"«{p['q']}»" if p.get("q") else ""), ("Действие", f"{p['action']}…" if p.get("action") else ""),
                                                  ("Период", _period_label(since, until, RANGE_RU.get(p.get("range") or "", "весь журнал")))) if v]
    cond += _column_conditions(columns, {"actor_q": "Кто", "target_q": "Объект", "details_q": "Подробности", "ip": "IP-адрес",
                                         "ms_min": "Длительность от, мс", "ms_max": "Длительность до, мс"})
    if columns.result:
        cond.append({"label": "Результат", "text": RESULT_RU[columns.result]})
    return {"metrics": [metric("n", "Действий", len(rows)), metric("actors", "Пользователей", len({r["actor"] for r in rows})),
                        metric("denied", "Отказов и ошибок", sum(1 for r in rows if r["result_ru"] != "успех"))],
            "conditions": cond, "notes": ["Пароли и секреты в журнал действий не записываются. Время — UTC."],
            "tables": [{"id": "rows", "title": "Действия", "columns": [col("at", "Время (UTC)", "date"), col("actor", "Кто"), col("action", "Действие", "mono"), col("target", "Объект", "mono"), col("details", "Подробности"),
                                                                    col("result_ru", "Результат"), col("ip", "IP", "mono"), col("duration_ms", "мс", "num"), col("request_id", "Код запроса", "mono")], "rows": rows}]}


async def _users(db, p: dict, ctx: Ctx) -> dict:
    role = p.get("role") or ""
    columns = UserColumns.model_validate(p.get("user_columns") or {})
    stmt = users_stmt(p.get("q") or "", role, columns)
    names = {str(id_): name for id_, name in await db.execute(select(KscSource.id, KscSource.name))}
    rows = [{"name": u.display_name, "login": u.username, "email": u.email or "", "auth": "локальная" if u.auth_source == "local" else "каталог (LDAPS)", "role": ROLE_RU.get(u.role, u.role),
             "sources": "все" if u.role == "admin" or u.all_sources else ", ".join(names.get(str(x), "удалённый") for x in (u.source_ids or [])) or "нет", "totp": "включена" if u.totp_enabled else "нет",
             "last_login_at": u.last_login_at, "active": "активен" if u.is_active else "отключён",
             "change_on_login": "требуется" if u.must_change_password else "не требуется"} for u in (await db.execute(stmt)).scalars()]
    roles = Counter(r["role"] for r in rows)
    conditions = [{"label": "Поиск", "text": f"«{p['q']}»"}] if p.get("q") else []
    if role:
        conditions.append({"label": "Роль", "text": ROLE_SCOPE[role]})
    conditions += _column_conditions(columns, {"email_q": "Почта", "login_from": "Последний вход с", "login_to": "Последний вход до"})
    for label, value, translations in (
        ("Вход", columns.auth_kind, {"local": "Локальный", "ldap": "Домен (LDAPS)"}),
        ("Роль", columns.role_filter, ROLE_RU),
        ("Доступ к источникам", columns.source_scope, {"all": "Все источники", "none": "Нет доступа", **names}),
        ("2FA", columns.totp, {"on": "Включена", "off": "Выключена"}),
        ("История входа", columns.login_state, {"known": "Входил", "never": "Нет записи о входе"}),
        ("Статус", columns.account_state, {"active": "Активен", "disabled": "Отключён"}),
        ("Смена пароля при входе", columns.password_change, {"required": "Требуется", "none": "Не требуется"}),
    ):
        if value:
            conditions.append({"label": label, "text": translations.get(value, value)})
    return {"metrics": [metric("n", "Учётных записей", len(rows)), metric("admins", "Администраторов", roles.get("Администратор", 0)), metric("totp", "С 2FA", sum(1 for r in rows if r["totp"] == "включена")),
                        metric("off", "Отключено", sum(1 for r in rows if r["active"] == "отключён"))],
            "conditions": conditions, "notes": ["Пароли и секреты второго фактора в отчёт не входят."],
            "tables": [{"id": "rows", "title": "Учётные записи", "columns": [col("name", "Пользователь"), col("login", "Логин", "mono"), col("email", "Почта"), col("auth", "Вход"), col("role", "Роль"),
                                                                          col("sources", "Источники KSC"), col("totp", "2FA"), col("last_login_at", "Последний вход (UTC)", "date"), col("active", "Статус"),
                                                                          col("change_on_login", "Смена пароля при входе")], "rows": rows}]}


async def _access_rules(db, p: dict, ctx: Ctx) -> dict:
    stmt = select(AccessRule).order_by(AccessRule.created_at)
    role = p.get("role")
    if role == "admin":
        stmt = stmt.where(AccessRule.role == "admin")
    elif role == "non_admin":
        stmt = stmt.where(AccessRule.role != "admin")
    connections = {str(id_): name for id_, name in await db.execute(select(LdapConnection.id, LdapConnection.name))}
    sources = {str(id_): name for id_, name in await db.execute(select(KscSource.id, KscSource.name))}
    rows = []
    for rule in await _paged(db, stmt, AccessRule.id, ctx):
        r = rule_out(rule, connections)
        rows.append({"kind": "учётная запись" if r["kind"] == "user" else "группа", "principal": r["group_dn"],
                     "role": ROLE_RU.get(r["role"], r["role"]), "connection": r["connection"], "note": r["note"],
                     "sources": "все" if r["role"] == "admin" or r["all_sources"] else ", ".join(sources.get(id_, "удалён") for id_ in r["source_ids"]) or "—"})
    return {"metrics": [metric("n", "Правил", len(rows))], "conditions": [{"label": "Роль", "text": ROLE_SCOPE[role]}] if role else [],
            "tables": [{"id": "rows", "title": "Правила каталога", "columns": [col("kind", "Тип"), col("principal", "Кому", "mono"), col("role", "Роль"),
                                                                           col("sources", "Источники KSC"), col("connection", "Подключение"), col("note", "Комментарий")], "rows": rows}]}


async def _components(db, p: dict, ctx: Ctx) -> dict:
    from ..services import components as C  # noqa: PLC0415

    t = await C.table(db, ctx.settings)
    cols = C.ComponentColumns.model_validate(p.get("component_columns") or {})
    items = C.filter_rows(t["items"], p.get("q") or "", p.get("status") or "", cols)
    rows = [{"title": i["title"], "purpose": i["purpose"], "group": i["group"], "running": "да" if i["running"] else "нет" if i["running"] is False else "—", "installed": i["installed"] or "", "latest": i["latest"] or "",
             "status_ru": i["status_ru"], "why": i["why"] or "", "decision": i["decision"] or ""} for i in items]
    st = Counter(r["status_ru"] for r in rows)
    conditions = [{"label": "Реестр рассмотрен для выпуска", "text": t["reviewed_for"]}]
    conditions += _column_conditions(cols, {"group": "Группа", "installed": "Установленная версия", "latest": "Доступная версия", "why": "Пояснение"})
    if cols.running:
        conditions.append({"label": "Работает", "text": {"yes": "да", "no": "нет", "unknown": "нет данных"}[cols.running]})
    if p.get("q"):
        conditions.append({"label": "Поиск", "text": p["q"]})
    if p.get("status"):
        conditions.append({"label": "Статус", "text": C.STATUS_RU.get(p["status"], p["status"])})
    return {"metrics": [metric("n", "Компонентов", len(rows)), *[metric(f"s{n}", k, v) for n, (k, v) in enumerate(st.most_common())]],
            "conditions": conditions, "notes": ["Доступные версии проверяет фоновая служба раз в сутки; обновление приложения — только проверенным выпуском."],
            "tables": [{"id": "rows", "title": "Компоненты", "columns": [col("title", "Компонент"), col("purpose", "Назначение"), col("group", "Группа"), col("running", "Работает"), col("installed", "Установлена", "mono"), col("latest", "Доступна", "mono"),
                                                                      col("status_ru", "Статус"), col("why", "Пояснение"), col("decision", "Решение")], "rows": rows}]}


async def _bi_imports(db, p: dict, ctx: Ctx) -> dict:
    from ..api.bi import imp_out  # noqa: PLC0415

    try:
        sid = uuid.UUID(str(p.get("source_id") or ""))
    except ValueError:
        raise KscError("params", "Выберите BI-источник") from None
    src = await db.get(BiSource, sid)
    if src is None:
        raise KscError("params", "BI-источник не найден")
    imps = [imp_out(i) for i in (await db.execute(select(BiImport).where(BiImport.source_id == sid).order_by(BiImport.started_at.desc()).limit(ctx.max_rows))).scalars()]
    rows = [{"started_at": i["started_at"], "file": i["file_name"] or "", "trigger": i["trigger"], "by": i["by"], "status_ru": i["status_ru"], "rows_read": i["rows_read"], "rows_valid": i["rows_valid"],
             "rows_new": i["rows_new"], "rows_changed": i["rows_changed"], "rows_rejected": i["rows_rejected"], "warnings": i["warnings_n"], "ms": i["ms"], "message": i["message"] or ""} for i in imps]
    st = Counter(r["status_ru"] for r in rows)
    return {"metrics": [metric("n", "Импортов", len(rows)), *[metric(f"s{n}", k, v) for n, (k, v) in enumerate(st.most_common())]],
            "conditions": [{"label": "BI-источник", "text": src.name}], "notes": ["Отклонённый импорт не меняет опубликованные данные: страницы показывают последний успешный снимок."],
            "tables": [{"id": "rows", "title": "Импорты", "columns": [col("started_at", "Начало (UTC)", "date"), col("file", "Файл"), col("trigger", "Запуск"), col("by", "Кто"), col("status_ru", "Итог"),
                                                                   col("rows_read", "Строк", "num"), col("rows_valid", "Записей", "num"), col("rows_new", "Новых", "num"), col("rows_changed", "Изменено", "num"),
                                                                   col("rows_rejected", "Отклонено", "num"), col("warnings", "Предупреждений", "num"), col("ms", "мс", "num"), col("message", "Сообщение")], "rows": rows}]}


async def _geoip(db, _p: dict, ctx: Ctx) -> dict:
    from ..inventory.geo_download import DBIP_EDITIONS, EDITIONS
    from ..inventory.geo_mirror import MIRROR_EDITIONS
    from ..inventory.geo_updater import info
    from ..inventory.geography import DBIP_CREDIT, GEOLITE_CREDIT, GEOIP_LABELS
    from ..security.secretbox import SecretBox, SecretBoxError
    from ..services.settings import SettingsService

    key = getattr(ctx.settings, "app_master_key", "")
    try:
        box = SecretBox(key) if key else None
    except SecretBoxError:
        box = None
    status = await info(db, SettingsService(box))
    provider, active = status["provider"], status["active_provider"]
    editions = {"dbip": DBIP_EDITIONS, "maxmind": EDITIONS, "mirror": MIRROR_EDITIONS}[active or provider]
    rows = []
    for edition in editions:
        tag = status["databases"].get(edition, {})
        epoch = tag.get("build_epoch")
        rows.append({"edition": edition, "built_at": datetime.fromtimestamp(epoch, timezone.utc) if epoch else None,
                     "modified_at": tag.get("last_modified")})
    conditions = [{"label": "Настроенный источник", "text": GEOIP_LABELS[provider]},
                  {"label": "Загруженный источник", "text": GEOIP_LABELS.get(active, "Ожидает загрузки")},
                  {"label": "Автообновление", "text": "включено" if status["enabled"] else "выключено"}]
    for label, value in (("Последняя проверка (UTC)", status["checked_at"]), ("Последняя успешная проверка (UTC)", status["success_at"]),
                         ("Следующая проверка (UTC)", status["next_check_at"]), ("Альтернативный HTTPS-каталог", status["mirror_url"])):
        if value:
            conditions.append({"label": label, "text": value})
    notes = [DBIP_CREDIT if active == "dbip" else GEOLITE_CREDIT] if active else []
    if status["mirror_expired"]:
        notes.append("Комплект GeoLite2 из зеркала устарел.")
    if status["error"]:
        notes.append(status["error"])
    return {"conditions": conditions, "notes": notes, "metrics": [metric("installed", "Загружено баз", len(status["databases"]))],
            "tables": [{"id": "rows", "title": "Географические базы",
                        "columns": [col("edition", "База"), col("built_at", "Сборка (UTC)", "date"), col("modified_at", "Публикация (UTC)", "date")], "rows": rows}]}


async def _inv_auto_fill(db, _p: dict, _ctx: Ctx) -> dict:
    from ..inventory.autofill import info
    from ..inventory.model import AUTO_FILL_FIELDS, FIELD_RU
    from ..services.settings import SettingsService

    status = await info(db, SettingsService(None))
    fields = set(status["fields"])
    counts = status.get("by_field", {})
    rows = [{"field": FIELD_RU[key], "enabled": "Да" if key in fields else "Нет", "changed": counts.get(key, 0)}
            for key in AUTO_FILL_FIELDS]
    conditions = [{"label": "Состояние", "text": "Выполняется" if status["running"] else "В очереди" if status["pending"] else
                   "Включено" if fields else "Выключено"}]
    if status.get("last_at"):
        conditions.append({"label": "Последний проход (UTC)", "text": status["last_at"]})
    return {"conditions": conditions, "notes": [status["error"]] if status.get("error") else [],
            "metrics": [metric(key, label, status.get(key, 0)) for key, label in
                        (("checked", "Проверено"), ("changed", "Изменено"), ("skipped", "Пропущено"))],
            "tables": [{"id": "rows", "title": "Поля автозаполнения",
                        "columns": [col("field", "Поле карточки"), col("enabled", "Автозаполнение"), col("changed", "Изменено карточек", "num")], "rows": rows}]}


async def _inv_name_rules(db, _p: dict, ctx: Ctx) -> dict:
    from ..inventory.core import Access
    from ..inventory.naming import plan
    from ..services.settings import SettingsService

    rules = (await SettingsService(None).get(db, "inventory")).name_rules
    res = await plan(db, rules, Access(frozenset({"view"})))
    refs = {r.id: r.name for r in (await db.scalars(select(InvRef).where(InvRef.kind == "type")))}
    locs = dict((await db.execute(select(InvLocation.id, InvLocation.path).where(InvLocation.id.in_({r.location_id for r in rules if r.location_id})))).all())
    rows = [{"mask": r.mask, "type": refs.get(r.type_id, ""), "location": locs.get(r.location_id, ""), "matched": x["matched"], "ksc": x["ksc"], "problem": x["problem"]}
            for r, x in zip(rules, res["rules"], strict=True)]
    return {"notes": ["Изменения показаны по сохранённым правилам и ещё не применены. Ноутбуки и виртуальные серверы сохраняют свой тип, заполненное местоположение не меняется."]
                     + ([f"Показаны первые {ctx.max_rows} изменений из {res['total']}."] if res["total"] > ctx.max_rows else []),
            "metrics": [metric("checked", "Карточек с именем", res["checked"]), metric("changes", "Изменится", res["total"]), metric("unmatched", "Без правила", res["unmatched"]),
                        metric("busy", "В открытых документах", res["busy"])],
            "tables": [{"id": "rows", "title": "Правила имён", "columns": [col("mask", "Имя компьютера", "mono"), col("type", "Тип"), col("location", "Местоположение"),
                                                                           col("matched", "Подошло карточек", "num"), col("ksc", "Подошло компьютеров KSC", "num"), col("problem", "Замечание")], "rows": rows},
                       {"id": "changes", "title": "Что изменится", "columns": [col("inv_no", "Инвентарный номер"), col("name", "Имя компьютера"), col("mask", "Правило", "mono"),
                                                                              col("type_old", "Тип сейчас"), col("type_new", "Новый тип"), col("location_new", "Новое местоположение")],
                        "rows": res["items"][:ctx.max_rows]}]}


async def _mail_schedules(db, _p: dict, ctx: Ctx) -> dict:
    from ..models import ReportSchedule, Zone
    from ..zones import detection_mail as DM
    from ..zones.schedule import describe

    zones = {str(i): n for i, n in await db.execute(select(Zone.id, Zone.name))}
    sources = {str(i): n for i, n in await db.execute(select(KscSource.id, KscSource.name))}
    rows = []
    for s in await _paged(db, select(ReportSchedule), ReportSchedule.name, ctx):
        filters = s.filters or {}
        weekly = filters.get("report_type") == DM.TYPE
        rows.append({"name": s.name, "type": DM.TITLE if weekly else "Отчёт по зонам", "enabled": "Да" if s.enabled else "Нет",
                     "sources": ", ".join(sources.get(v, v) for v in filters.get("source_ids", [])) or "Все источники",
                     "scope": (filters.get("group") or "Все группы") if weekly else (", ".join(zones.get(v, v) for v in s.zone_ids) or "Все зоны"),
                     "recipients": ", ".join(filters.get("recipients", [])) if weekly else "Получатели зон",
                     "when": describe(s.frequency, s.weekday, s.monthday, s.at_time, s.tz), "next": s.next_run_at, "last": s.last_run_at})
    return {"tables": [{"id": "rows", "title": TITLE["mail_schedules"], "columns": [col("name", "Название"), col("type", "Вид"), col("enabled", "Включено"),
                        col("sources", "Источники"), col("scope", "Область"), col("recipients", "Получатели"), col("when", "Когда"),
                        col("next", "Следующий запуск (UTC)", "date"), col("last", "Последний запуск (UTC)", "date")], "rows": rows}]}


async def _mail_outbox(db, p: dict, ctx: Ctx) -> dict:
    from ..services.logq import OutboxColumns, outbox_order, outbox_stmt

    states = {"accepted": "Принято", "sending": "Отправляется", "queued": "В очереди", "failed": "Не отправлено", "skipped": "Пропущено"}
    columns = OutboxColumns.model_validate(p.get("outbox_columns") or {})
    records = await _paged(db, outbox_stmt(p.get("status", ""), p.get("q", ""), columns=columns), outbox_order(columns), ctx)
    rows = [{"created": r.created_at, "name": r.zone_name, "period": r.period_key, "subject": r.subject,
             "to": ", ".join(r.to_addrs), "cc": ", ".join(r.cc_addrs), "status": states.get(r.status, r.status),
             "attempts": r.attempts, "sent": r.sent_at, "error": r.last_error, "refused": ", ".join(str(x.get("address") or "") for x in r.refused)} for r in records]
    return {"tables": [{"id": "rows", "title": TITLE["mail_outbox"], "columns": [col("created", "Создано (UTC)", "date"), col("name", "Отчёт"), col("period", "Период"),
                        col("subject", "Тема"), col("to", "Кому"), col("cc", "Копия"), col("status", "Статус"), col("attempts", "Попыток", "num"),
                        col("sent", "Принято (UTC)", "date"), col("error", "Ошибка"), col("refused", "Отклонённые получатели")], "rows": rows}]}



async def _pt_checks(db, p: dict, ctx: Ctx) -> dict:
    from ..models import PtCheck
    from ..pentest.columns import CheckColumns
    from ..pentest.read import checks_stmt

    stmt = checks_stmt(CheckColumns.model_validate(p.get("check_columns") or {}))
    records = await _paged(db, stmt, (PtCheck.engine, PtCheck.category, PtCheck.check_id), ctx)
    keys = ("engine", "category", "check_id", "name", "severity", "protocols", "impact", "requests", "policy", "state", "updated_at")
    rows = [{key: getattr(check, key) for key in keys} for check in records]
    cols = [col("engine", "Движок"), col("category", "Категория"), col("check_id", "Идентификатор"), col("name", "Проверка"), col("severity", "Критичность"),
            col("protocols", "Протоколы"), col("impact", "Воздействие"), col("requests", "Число запросов", "num"),
            col("policy", "Политика"), col("state", "Состояние"), col("updated_at", "Обновлена (UTC)", "date")]
    return {"tables": [{"id": "rows", "title": TITLE["pt_checks"], "columns": cols, "rows": rows}]}


VIEWS = {"pt_checks": _pt_checks, "mail_schedules": _mail_schedules, "mail_outbox": _mail_outbox, "licenses": _licenses, "journal": _journal, "audit": _audit, "users": _users, "access_rules": _access_rules, "components": _components,
         "bi_imports": _bi_imports, "geoip": _geoip, "inv_auto_fill": _inv_auto_fill, "inv_name_rules": _inv_name_rules}


async def build_admin(client: SourceClient, p: dict, ctx: Ctx) -> dict:
    view = p.get("view") or "journal"
    if ctx.sm is None or view not in VIEWS:
        raise KscError("params", "Отчёт администрирования недоступен")
    async with ctx.sm() as db:
        doc = await VIEWS[view](db, p, ctx)
    title = TITLE[view]
    if p.get("role") == "admin":
        title = {"users": "Администраторы KAV Checker", "access_rules": "Правила каталога для администраторов"}.get(view, title)
    return {"title": title, "subtitle": "Администрирование KAV Checker", "severity": None, "conditions": [], "notes": [], **doc}
