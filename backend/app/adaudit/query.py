"""Общий отбор снимка аудита для раздела и отчётов."""
from datetime import date, datetime, timedelta

from sqlalchemy import String, and_, case, cast, func, literal, or_, select
from sqlalchemy.orm import aliased

from ..models import AdAuditAccount as A
from ..models import AdAuditDecision as D
from ..models import AdAuditFinding as F
from ..models import AdAuditRun as R
from ..models import AdPwdEvent as E
from ..search import any_of, clean, column_like
from .checks import CATEGORY_RU, SEV_RU
from .columns import AccountColumns, EventColumns, FindingColumns
from .group_scope import without_groups

ACCOUNT_VIEWS = ("enabled", "disabled", "locked", "must_change", "expired", "new", "pne", "privileged", "inactive", "never", "with_findings", "with_unresolved", "reset", "no_logs_op")
ACCOUNT_SORTS = ("name", "login", "category", "state", "pwd_last_set", "last_logon", "pwd_age", "idle", "created", "risk", "findings")
FINDING_SORTS = ("severity", "login", "category", "title", "basis", "first_seen", "decision")
EVENT_SORTS = ("at", "kind", "target", "by", "dc", "success")


def _order(column, desc):
    return (column.desc() if desc else column.asc()).nulls_last()


def _category_order(column):
    return func.lower(case(CATEGORY_RU, value=column, else_=column))


def account_order(at, sort, desc):
    state = case((A.enabled.is_(False), "отключена"), (A.locked.is_(True), "заблокирована"),
                 (A.expires <= at, "истёк срок действия"), else_="активна")
    column = {"name": func.lower(A.name), "login": func.lower(A.login), "category": _category_order(A.category),
              "state": state, "pwd_last_set": A.pwd_last_set, "last_logon": A.last_logon, "pwd_age": A.pwd_age,
              "idle": A.idle_days, "created": A.created, "risk": A.max_sev, "findings": A.findings_n}.get(sort, A.login)
    return _order(column, desc), A.login, A.guid


FINDING_COLUMNS = {"severity": F.sev_rank, "login": func.lower(F.login), "category": _category_order(F.category),
                   "title": func.lower(F.title), "basis": func.lower(F.basis), "first_seen": F.first_seen,
                   "decision": case({"open": "открыто", "in_progress": "в работе", "fixed": "отмечено устранённым",
                                     "exception": "согласованное исключение"}, value=D.state)}


def finding_order(sort, desc):
    fallback = (F.sev_rank.desc(), F.runs_n.desc(), F.login, F.id)
    return (_order(FINDING_COLUMNS[sort], desc), *fallback) if sort in FINDING_COLUMNS else fallback


async def domain_finding_index(db, stmt, domain, sort, desc):
    """Место доменного замечания среди отсортированных строк до пагинации."""
    if sort not in FINDING_COLUMNS:
        return 0
    column = FINDING_COLUMNS[sort]
    if sort == "decision":
        before = column.is_not(None)
    else:
        raw = domain[{"severity": "sev_rank", "category": "category_ru"}.get(sort, sort)]
        value = datetime.fromisoformat(raw) if sort == "first_seen" else func.lower(literal(raw)) if isinstance(raw, str) else raw
        before = column > value if desc else column < value
    return (await db.execute(select(func.count()).select_from(stmt.where(before).subquery()))).scalar_one()


def event_order(sort, desc):
    def qualified(domain, login):
        return func.lower(case((domain != "", domain + "\\" + login), else_=login))

    column = {"kind": case((E.kind == "reset", "сброс"), else_="смена"), "target": qualified(E.target_domain, E.target), "by": qualified(E.by_domain, E.by),
              "dc": func.lower(E.dc), "success": E.success}.get(sort, E.at)
    return _order(column, desc), E.at.desc(), E.id


def scope_exclusions(table, groups=(), ous=()):
    predicates = without_groups(table, groups)
    if not ous:
        return predicates
    # ou_path сохраняет путь от корня. Граница «/» отличает дочерний OU от соседнего с похожим именем.
    column = func.lower(func.coalesce(table.ou, ""))
    return (*predicates, *(
        and_(column != func.lower(path), func.substr(column, 1, len(path) + 1) != func.lower(path + "/"))
        for path in dict.fromkeys(ous)
    ))


def active(table, at):
    return and_(table.enabled.is_(True), table.locked.is_(False), or_(table.expires.is_(None), table.expires > at))


def account_state(enabled, locked, expires, at):
    if enabled is None:
        return ""
    if not enabled:
        return "отключена"
    if locked:
        return "заблокирована"
    return "истёк срок действия" if expires and expires <= at else "активна"


def account_scope(table, at, include_inactive=False, state=""):
    if state == "disabled":
        return table.enabled.is_(False)
    return True if include_inactive and state != "enabled" else active(table, at)


def state_condition(table, at, state):
    if state == "enabled":
        return active(table, at)
    if state == "disabled":
        return table.enabled.is_(False)
    if state == "locked":
        return and_(table.enabled.is_(True), table.locked.is_(True))
    if state == "expired":
        return and_(table.enabled.is_(True), table.locked.is_(False), table.expires <= at)
    return True


def range_conditions(col, low, high, *, exclusive_end=False):
    if low is not None:
        yield col >= low
    if high is not None:
        yield col < high if exclusive_end else col <= high


def account_columns(table, at, cols):
    yield state_condition(table, at, cols.account_state)
    if cols.pwd_status:
        yield {"pne": table.pne.is_(True), "must_change": table.must_change.is_(True),
               "unknown": and_(table.pwd_last_set.is_(None), table.must_change.is_(False))}[cols.pwd_status]
    if cols.logon_missing:
        yield table.last_logon.is_(None)
    for column, low, high in ((table.pwd_last_set, cols.pwd_from, cols.pwd_to), (table.last_logon, cols.logon_from, cols.logon_to),
                              (table.created, cols.created_from, cols.created_to)):
        yield from range_conditions(column, low, high, exclusive_end=True)
    yield from range_conditions(table.findings_n, cols.findings_min, cols.findings_max)


def accounts(run, *, include_inactive=False, q="", category="", view="", bucket="", ou="", ou_exact=False, exclude_group=(), exclude_ou=(), cols: AccountColumns | None = None):
    pol = run.policy or {}
    at = run.started_at
    stmt = select(A).where(A.run_id == run.id, *scope_exclusions(A, exclude_group, exclude_ou))
    if cols is not None:
        stmt = stmt.where(*account_columns(A, at, cols))
    text = any_of(q, A.login, A.name, A.upn, A.description, A.department, A.ou)
    if text is not None:
        stmt = stmt.where(text)
    unit = A.ou == ou if ou_exact else column_like(A.ou, ou)
    if unit is not None:
        stmt = stmt.where(unit)
    if category:
        stmt = stmt.where(A.category == category)
    if view in ("disabled", "locked", "expired"):
        return stmt.where(state_condition(A, at, view))
    stmt = stmt.where(account_scope(A, at, include_inactive, view))
    if bucket:
        stmt = stmt.where(A.pwd_bucket == bucket)
    condition = {
        "must_change": A.must_change.is_(True),
        "new": A.created >= at - timedelta(days=int(pol.get("new_days") or 30)),
        "pne": A.pne.is_(True),
        "privileged": A.category.in_(("admin", "service")),
        "inactive": A.idle_days > int(pol.get("inactive_days") or 90),
        "never": A.last_logon.is_(None),
        "with_findings": A.findings_n > 0,
        "with_unresolved": A.guid.in_(select(F.guid).outerjoin(D, D.key == F.key).where(F.run_id == run.id, unresolved())),
        "reset": A.guid.in_(select(F.guid).where(F.run_id == run.id, F.code == "reset")),
    }.get(view)
    return stmt.where(condition) if condition is not None else stmt


def expired(d):
    return d is not None and d.state == "exception" and d.due is not None and d.due < date.today()


def effective_decision():
    # Истёкшее исключение возвращается в открытые. В самой записи сохраняем исходное решение.
    return case((or_(D.key.is_(None), and_(D.state == "exception", D.due < date.today())), "open"), else_=D.state)


def unresolved():
    return effective_decision() != "exception"


def fixed_before_run(decision, run):
    """Решение должно предшествовать снимку. Применяется к модели в SQL и её экземпляру в отчёте."""
    return (decision.state == "fixed") & (decision.at < run.started_at)


def workload(groups, *, has_previous: bool, domain: bool) -> dict:
    """По фактической важности каждого замечания. API передаёт группы из SQL, отчёт — свои строки."""
    counts = dict.fromkeys(SEV_RU, 0)
    result = {"severity": counts, "open": 0, "fixed": 0, "in_progress": 0, "exception": 0,
              "carried": 0, "fresh": 0 if has_previous else None, "reopened": 0}
    for severity, decision, n, repeated, returned in groups:
        result[decision] += n
        result["reopened"] += returned
        if decision != "exception":
            counts[severity] += n
            result["carried"] += repeated
            if has_previous:
                result["fresh"] += n - repeated
    if domain:  # У доменного замечания KRBTGT нет истории проверок подряд.
        counts["critical"] += 1
        result["open"] += 1
    return result


def severity_condition(severity):
    return F.severity.in_(("critical", "high")) if severity == "high_or_critical" else F.severity == severity


def findings(run, *, include_inactive=False, q="", ou="", ou_exact=False, code="", severity="", status="", category="", decision="", carried=False, fresh=False,
             reopened=False, state="", exclude_group=(), exclude_ou=(), cols: FindingColumns | None = None):
    stmt = (select(F, D, A.ou, A.enabled, A.locked, A.expires)
            .outerjoin(D, D.key == F.key).outerjoin(A, and_(A.run_id == F.run_id, A.guid == F.guid))
            .where(F.run_id == run.id, account_scope(A, run.started_at, include_inactive, state), *scope_exclusions(A, exclude_group, exclude_ou)))
    text = any_of(q, F.login, F.name, A.ou)
    if text is not None:
        stmt = stmt.where(text)
    unit = A.ou == ou if ou_exact else column_like(A.ou, ou)
    if unit is not None:
        stmt = stmt.where(unit)
    for col, val in ((F.code, code), (F.status, status), (F.category, category)):
        if val:
            stmt = stmt.where(col == val)
    if severity:
        stmt = stmt.where(severity_condition(severity))
    if carried:
        stmt = stmt.where(F.runs_n > 1)
    if fresh:
        stmt = stmt.where(F.runs_n == 1, select(1).where(R.status == "ok", R.started_at < run.started_at).exists())
    if reopened:
        stmt = stmt.where(fixed_before_run(D, run))
    if cols is not None:
        stmt = stmt.where(*range_conditions(F.first_seen, cols.found_from, cols.found_to, exclusive_end=True),
                          *range_conditions(F.runs_n, cols.runs_min, cols.runs_max))
        if clean(cols.finding_basis):
            stmt = stmt.where(or_(column_like(F.title, cols.finding_basis.strip()), column_like(F.basis, cols.finding_basis.strip())))
        if clean(cols.decision_owner):
            stmt = stmt.where(column_like(D.owner, cols.decision_owner.strip()))
    if decision == "unresolved":
        stmt = stmt.where(unresolved())
    elif decision:
        stmt = stmt.where(effective_decision() == decision)
    return stmt


def resolved(stmt, current, *, include_inactive=False, state="", exclude_group=(), exclude_ou=()):
    prior = aliased(F)
    target = aliased(A)
    same = (target.run_id == current.id, target.guid == F.guid)
    stmt = stmt.where(~select(1).where(prior.run_id == current.id, prior.key == F.key).exists())
    if not include_inactive and state != "disabled":
        stmt = stmt.where(select(1).where(*same, active(target, current.started_at), *scope_exclusions(target, exclude_group, exclude_ou)).exists())
    elif exclude_group or exclude_ou:
        stmt = stmt.where(~select(1).where(*same, ~and_(*scope_exclusions(target, exclude_group, exclude_ou))).exists())
    return stmt


def event_query(run, *, include_inactive=False, kind="", success=None, q="", exclude_group=(), exclude_ou=(), cols: EventColumns | None = None):
    stmt = select(E)
    if not include_inactive or exclude_group or exclude_ou:
        if run is None:
            return stmt.where(False)
        exclusions = scope_exclusions(A, exclude_group, exclude_ou)
        allowed = ~and_(*exclusions) if include_inactive else and_(active(A, run.started_at), *exclusions)
        scope = (A.run_id == run.id, allowed)
        sids = select(A.sid).where(*scope, A.sid != "")
        logins = select(func.lower(A.login)).where(*scope, A.login != "")
        linked = or_(E.target_sid.in_(sids), and_(E.target_sid == "", func.lower(E.target).in_(logins)))
        stmt = stmt.where(~linked if include_inactive else linked)
    if kind:
        stmt = stmt.where(E.kind == kind)
    if success is not None:
        stmt = stmt.where(E.success.is_(success))
    text = any_of(q, E.target, E.by)
    if text is not None:
        stmt = stmt.where(text)
    if cols is not None:
        stmt = stmt.where(*range_conditions(E.at, cols.event_from, cols.event_to, exclusive_end=True))
        if cols.event_success is not None:
            stmt = stmt.where(E.success.is_(cols.event_success))
        if clean(cols.event_account):
            name = cols.event_account.strip()
            display = case((E.target_domain != "", E.target_domain + "\\" + E.target), else_=E.target)
            targets = [column_like(display, name)]
            if run is not None:
                targets.append(select(1).where(A.run_id == run.id, A.sid != "", A.sid == E.target_sid, column_like(A.name, name)).exists())
            stmt = stmt.where(or_(*targets))
        if clean(cols.event_actor):
            display = case((E.by_domain != "", E.by_domain + "\\" + E.by), else_=E.by)
            stmt = stmt.where(column_like(display, cols.event_actor.strip()))
        if clean(cols.event_dc):
            stmt = stmt.where(column_like(E.dc, cols.event_dc.strip()))
    return stmt


async def run_history(db, *, successful=False, include_inactive=False):
    stmt = select(R)
    if successful:
        stmt = stmt.where(R.status == "ok")
    rows = (await db.scalars(stmt.order_by(R.started_at.desc(), R.id.desc()).limit(120))).all()
    counts = {} if successful or include_inactive else await totals(db, [r for r in rows if r.status == "ok"])
    return rows, counts


async def totals(db, runs, *, include_inactive=False, exclude_group=(), exclude_ou=()):
    out = {} if exclude_group or exclude_ou or include_inactive else {run.id: run.stats["active_scope"] for run in runs if "active_scope" in (run.stats or {})}
    ids = [run.id for run in runs if run.id not in out]
    if not ids:
        return out
    scope = (A.run_id.in_(ids), account_scope(A, R.started_at, include_inactive), *scope_exclusions(A, exclude_group, exclude_ou))
    acc = (await db.execute(select(A.run_id, func.count(), func.sum(case((A.enabled.is_(True), 1), else_=0))).join(R, R.id == A.run_id)
                            .where(*scope).group_by(A.run_id))).all()
    found = (await db.execute(select(F.run_id, F.status, func.count()).join(A, and_(A.run_id == F.run_id, A.guid == F.guid))
                              .join(R, R.id == A.run_id).where(*scope).group_by(F.run_id, F.status))).all()
    out.update({rid: {"accounts": 0, "enabled": 0, "findings": 0, "f_violation": 0} for rid in ids})
    for run_id, n, en in acc:
        out[run_id].update(accounts=n, enabled=en)
    for run_id, status, n in found:
        out[run_id]["findings"] += n
        out[run_id][f"f_{status}"] = n
    return out


async def stats(db, run, *, include_inactive=False, exclude_group=(), exclude_ou=()):
    saved = run.stats or {}
    if include_inactive and not (exclude_group or exclude_ou):
        return {k: v for k, v in saved.items() if k != "active_scope"}
    if not (exclude_group or exclude_ou) and "active_scope" in saved:
        return saved["active_scope"]
    scope = (A.run_id == run.id, account_scope(A, run.started_at, include_inactive), *scope_exclusions(A, exclude_group, exclude_ou))
    pol = run.policy or {}
    inactive = int(pol.get("inactive_days") or 90)
    inactive_since = run.started_at - timedelta(days=inactive)
    enabled = A.enabled.is_(True)
    aggregate = {
        "enabled": enabled,
        "disabled": A.enabled.is_(False),
        "locked": and_(enabled, A.locked.is_(True)),
        "expired": and_(enabled, A.expires <= run.started_at),
        "pne": and_(enabled, A.pne.is_(True)),
        "must_change": and_(enabled, A.must_change.is_(True)),
        "inactive": and_(enabled, or_(A.idle_days > inactive, and_(A.last_logon.is_(None), A.created < inactive_since))),
        "privileged": and_(enabled, cast(A.privileged, String) != "[]"),
        "new": A.created >= run.started_at - timedelta(days=int(pol.get("new_days") or 30)),
    }
    counts = (await db.execute(select(func.count(), *(func.coalesce(func.sum(case((cond, 1), else_=0)), 0)
                                                    for cond in aggregate.values())).where(*scope))).one()
    result = dict(zip(aggregate, counts[1:]))
    result.update(accounts=counts[0], findings=0, f_violation=0, have_logs=saved.get("have_logs", 0))
    for col, prefix in ((A.category, "cat_"), (A.pwd_bucket, "pwd_"), (A.pwd_op["state"].as_string(), "op_")):
        pairs = (await db.execute(select(col, func.count()).where(*scope, enabled if prefix == "pwd_" else True).group_by(col))).all()
        result.update((f"{prefix}{key}", n) for key, n in pairs if key)
    joined = and_(A.run_id == F.run_id, A.guid == F.guid)
    found = (await db.execute(select(F.status, F.severity, F.code, func.count()).join(A, joined).where(*scope).group_by(F.status, F.severity, F.code))).all()
    for status, severity, code, count in found:
        result["findings"] = result.get("findings", 0) + count
        result[f"f_{status}"] = result.get(f"f_{status}", 0) + count
        result[f"sev_{severity}"] = result.get(f"sev_{severity}", 0) + count
        if code == "reset":
            result["reset_pending"] = count
    previous = (await db.execute(select(R).where(R.status == "ok", R.started_at < run.started_at)
                                 .order_by(R.started_at.desc()).limit(1))).scalar_one_or_none()
    if previous is not None:
        result["prev_run"] = str(previous.id)
        previous_keys = select(F.key).where(F.run_id == previous.id)
        result["new_since_prev"] = (await db.execute(select(func.count()).select_from(F).join(A, joined)
                                                    .where(*scope, F.key.not_in(previous_keys)))).scalar_one()
        fixed = resolved(findings(previous, include_inactive=include_inactive, exclude_group=exclude_group, exclude_ou=exclude_ou), run,
                         include_inactive=include_inactive, exclude_group=exclude_group, exclude_ou=exclude_ou).subquery()
        result["fixed_since_prev"] = (await db.execute(select(func.count()).select_from(fixed))).scalar_one()
    return result
