"""Аудит домена: состав привилегированных групп и изменения учётных записей между проверками.

Читаются только сохранённые проверки (каталог не опрашивается); общие для API раздела и отчётов `quick_adaudit` (виды groups, changes).
Изменения считаются в SQL (новые, удалённые, изменившиеся — соединением по objectGUID), в ответ попадают только подходящие записи (не больше LIMIT на вид)."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import String, and_, cast, exists, or_, select
from sqlalchemy.orm import aliased

from ..models import AdAuditAccount as A
from ..models import AdAuditRun
from ..search import any_of, column_like, matcher
from .columns import AccountColumns, ChangeColumns, GroupColumns
from . import checks as K
from . import query as Q

LIMIT = 2000
GROUP_ORDER = ["Enterprise Admins", "Domain Admins", "Schema Admins", "Administrators", "Account Operators", "Server Operators", "Backup Operators", "Print Operators"]
KIND_RU = {"new": "Новая учётная запись", "removed": "Удалена из каталога", "disabled": "Отключена", "enabled": "Включена снова", "category": "Сменилась категория",
           "moved": "Перемещена в другое подразделение (OU)", "priv_add": "Добавлена в привилегированные группы", "priv_del": "Исключена из привилегированных групп"}
GROUP_SORTS = ("login", "category_ru", "state", "last_logon", "pwd_age", "protected", "member_change")
CHANGE_SORTS = ("kind_ru", "login", "category_ru", "before", "after", "state")


def _sort_rows(rows, field, desc):
    values, missing = [], []
    for row in rows:
        value = row[field]
        if value is None or value == "":
            missing.append(row)
        else:
            values.append((value.casefold() if isinstance(value, str) else value, row))
    values.sort(key=lambda pair: pair[0], reverse=desc)
    return [row for _, row in values] + missing


def group_rows(group, sort="", desc=False):
    rows = ([{**m, "member_change": "added" if m["added"] else ""} for m in group["members"]]
            + [{**m, "member_change": "removed"} for m in group["removed"]])
    return _sort_rows(rows, sort, desc) if sort in GROUP_SORTS else rows


async def prev_run(db, run: AdAuditRun) -> AdAuditRun | None:
    return (await db.execute(select(AdAuditRun).where(AdAuditRun.status == "ok", AdAuditRun.started_at < run.started_at).order_by(AdAuditRun.started_at.desc()).limit(1))).scalar_one_or_none()


def _iso(d) -> str | None:
    return d.isoformat() if d else None


def mini(a: A, at) -> dict:
    return {"guid": a.guid, "login": a.login, "name": a.name, "ou": a.ou, "enabled": a.enabled, "locked": a.locked, "state": Q.account_state(a.enabled, a.locked, a.expires, at),
            "category": a.category, "category_ru": K.CATEGORY_RU.get(a.category, a.category), "last_logon": _iso(a.last_logon), "idle_days": a.idle_days, "pwd_age": a.pwd_age, "pne": a.pne,
            "protected": a.protected, "created": _iso(a.created)}


def _priv(t):
    return cast(t.privileged, String) != "[]"


async def groups(db, run: AdAuditRun, *, include_inactive=False, exclude_group=(), exclude_ou=(), cols: GroupColumns | None = None, acc: AccountColumns | None = None) -> dict:
    """Привилегированные группы проверки: участники (с учётом вложенности и первичной группы), добавленные и исключённые с предыдущей проверки."""
    prev = await prev_run(db, run)
    cur_q = Q.accounts(run, include_inactive=include_inactive, exclude_group=exclude_group, exclude_ou=exclude_ou).where(_priv(A))
    cur = (await db.execute(cur_q.order_by(A.login))).scalars().all()
    old_q = Q.accounts(prev, include_inactive=True, exclude_group=exclude_group, exclude_ou=exclude_ou).where(_priv(A)) if prev else None
    current = aliased(A)
    same = (current.run_id == run.id, current.guid == A.guid)
    if old_q is not None and not include_inactive:
        old_q = old_q.where(Q.active(A, prev.started_at),
                            select(1).where(*same, Q.active(current, run.started_at), *Q.scope_exclusions(current, exclude_group, exclude_ou)).exists())
    elif old_q is not None and (exclude_group or exclude_ou):
        old_q = old_q.where(~select(1).where(*same, ~and_(*Q.scope_exclusions(current, exclude_group, exclude_ou))).exists())
    old = (await db.execute(old_q.order_by(A.login))).scalars().all() if old_q is not None else []
    was = {(g, a.guid) for a in old for g in a.privileged}
    if prev is not None and cur and (exclude_group or exclude_ou):
        # Выход из исключённого OU или группы не означает добавление в привилегированную группу.
        membership = select(A.guid, A.privileged).where(A.run_id == prev.id, A.guid.in_(cur_q.with_only_columns(A.guid)))
        if not include_inactive:
            membership = membership.where(Q.active(A, prev.started_at))
        for guid, privileged in (await db.execute(membership)).all():
            was.update((g, guid) for g in privileged)
    now = {(g, a.guid) for a in cur for g in a.privileged}
    out: dict[str, dict] = {}
    for a in cur:
        for g in a.privileged:
            out.setdefault(g, {"group": g, "members": [], "removed": []})["members"].append({**mini(a, run.started_at), "added": prev is not None and (g, a.guid) not in was})
    for a in old:
        for g in a.privileged:
            if (g, a.guid) not in now:
                out.setdefault(g, {"group": g, "members": [], "removed": []})["removed"].append(mini(a, prev.started_at))
    if cols is not None or acc is not None:
        cols = cols or GroupColumns()
        acc = acc or AccountColumns()
        group_matches, member_matches, ou_matches = (matcher(s) for s in (cols.group_name, cols.member_query, cols.member_ou))
        states = {"enabled": "активна", "disabled": "отключена", "locked": "заблокирована", "expired": "истёк срок действия"}

        def keep(m, change):
            if cols.member_change and change != cols.member_change:
                return False
            if member_matches and not (member_matches(m["login"]) or member_matches(m["name"])):
                return False
            if ou_matches and not ou_matches(m["ou"]):
                return False
            if cols.member_category and m["category"] != cols.member_category:
                return False
            if acc.account_state and m["state"] != states[acc.account_state]:
                return False
            if cols.member_protected and m["protected"] is not {"yes": True, "no": False, "unknown": None}[cols.member_protected]:
                return False
            if cols.member_pne and m["pne"] != (cols.member_pne == "yes"):
                return False
            age = m["pwd_age"]
            if cols.pwd_age_min is not None and (age is None or age < cols.pwd_age_min):
                return False
            if cols.pwd_age_max is not None and (age is None or age > cols.pwd_age_max):
                return False
            logon = datetime.fromisoformat(m["last_logon"]) if m["last_logon"] else None
            if logon is not None and logon.tzinfo is None:
                logon = logon.replace(tzinfo=timezone.utc)
            return ((not acc.logon_missing or logon is None)
                    and (not acc.logon_from or logon is not None and logon >= acc.logon_from)
                    and (not acc.logon_to or logon is not None and logon < acc.logon_to))

        for group, info in list(out.items()):
            if group_matches and not group_matches(group):
                del out[group]
                continue
            info["members"] = [m for m in info["members"] if keep(m, "added" if m["added"] else "same")]
            info["removed"] = [m for m in info["removed"] if keep(m, "removed")]
            if not (info["members"] or info["removed"]):
                del out[group]
    rank = {g: i for i, g in enumerate(GROUP_ORDER)}
    items = sorted(out.values(), key=lambda x: (rank.get(x["group"], len(rank)), x["group"].casefold()))
    return {"prev": _iso(prev.started_at) if prev else None, "items": items}


async def changes(db, run: AdAuditRun, *, include_inactive=False, limit=LIMIT, exclude_group=(), exclude_ou=(), cols: ChangeColumns | None = None,
                  state="", kind="", sort="", desc=False) -> dict:
    """Изменения с предыдущей проверки, отфильтрованные до ограничения выдачи."""
    prev = await prev_run(db, run)
    if prev is None:
        return {"prev": None, "counts": {}, "items": [], "truncated": False}
    cols = cols or ChangeColumns()
    P = aliased(A)
    counts: dict[str, int] = {}
    items: list[dict] = []
    ranked: dict[str, list[dict]] = {}
    ordered = sort in CHANGE_SORTS
    before = matcher(cols.change_before)
    after = matcher(cols.change_after)

    def account_filters(table, at):
        if (match := any_of(cols.change_query, table.login, table.name)) is not None:
            yield match
        if (match := column_like(table.ou, cols.change_ou)) is not None:
            yield match
        if cols.change_category:
            yield table.category == cols.change_category
        yield Q.state_condition(table, at, state)

    def add(m, change, was, now):
        if kind and change != kind or before and not before(was) or after and not after(now):
            return
        count = counts.get(change, 0)
        counts[change] = count + 1
        if ordered or count < limit:
            row = {**m, "kind": change, "kind_ru": KIND_RU[change], "before": was, "after": now}
            if ordered:
                scope = ranked.setdefault(change, [])
                scope.append(row)
                if len(scope) >= 2 * limit:
                    ranked[change] = _sort_rows(scope, sort, desc)[:limit]
            else:
                items.append(row)

    scope = (Q.account_scope(A, run.started_at, include_inactive), *Q.scope_exclusions(A, exclude_group, exclude_ou), *account_filters(A, run.started_at))
    if kind in ("", "new"):
        new_w = (A.run_id == run.id, *scope, ~exists().where(P.run_id == prev.id, P.guid == A.guid))
        stmt = select(A).where(*new_w).order_by(A.created.desc().nulls_last(), A.login).execution_options(yield_per=250)
        async for a in await db.stream_scalars(stmt):
            add(mini(a, run.started_at), "new", "", f"категория «{K.CATEGORY_RU.get(a.category, a.category)}»")
    if include_inactive and kind in ("", "removed"):
        gone_w = (P.run_id == prev.id, *Q.scope_exclusions(P, exclude_group, exclude_ou), *account_filters(P, prev.started_at), ~exists().where(A.run_id == run.id, A.guid == P.guid))
        stmt = select(P).where(*gone_w).order_by(P.login).execution_options(yield_per=250)
        async for a in await db.stream_scalars(stmt):
            m = mini(a, prev.started_at)
            add({**m, "state": "нет в каталоге"}, "removed", m["state"], "")
    if kind not in ("new", "removed"):
        different = or_(A.enabled != P.enabled, A.category != P.category, A.ou != P.ou, cast(A.privileged, String) != cast(P.privileged, String))
        stmt = (select(A, P).join(P, and_(P.run_id == prev.id, P.guid == A.guid)).where(A.run_id == run.id, *scope, different)
                .order_by(A.login).execution_options(yield_per=250))
        async for a, b in await db.stream(stmt):
            m = mini(a, run.started_at)
            if a.enabled != b.enabled:
                add(m, "enabled" if a.enabled else "disabled", "активна" if b.enabled else "отключена", "активна" if a.enabled else "отключена")
            if a.category != b.category:
                add(m, "category", K.CATEGORY_RU.get(b.category, b.category), K.CATEGORY_RU.get(a.category, a.category))
            if a.ou != b.ou:
                add(m, "moved", b.ou or "корень домена", a.ou or "корень домена")
            added, dropped = sorted(set(a.privileged) - set(b.privileged)), sorted(set(b.privileged) - set(a.privileged))
            if added:
                add(m, "priv_add", ", ".join(b.privileged) or "нет", ", ".join(added))
            if dropped:
                add(m, "priv_del", ", ".join(dropped), ", ".join(a.privileged) or "нет")
    if ordered:
        items = _sort_rows([row for scope in ranked.values() for row in _sort_rows(scope, sort, desc)[:limit]], sort, desc)
    return {"prev": _iso(prev.started_at), "counts": counts, "items": items, "truncated": any(n > limit for n in counts.values())}
