"""Журнал известных входов и наблюдений. Все выборки читают только внутреннюю БД."""
from __future__ import annotations

from sqlalchemy import Integer, String, and_, case, cast, func, literal, or_, select, type_coerce, union_all

from .. import models as M
from ..employee_protection.sources import dns_from_dn
from ..search import any_of, column_like
from .columns import LogonColumns
from .query import active, range_conditions, scope_exclusions

KIND_RU = {"windows": "Журнал Windows (4624)", "ksc": "Сеансы KSC", "ad_dc": "AD lastLogon", "ad_llt": "AD lastLogonTimestamp"}
PRECISION_RU = {"event": "Событие Windows", "compacted": "Сохранённое первое или последнее событие суток",
                "interval": "Между опросами KSC", "observed": "Первое наблюдение, вход неизвестен",
                "attribute": "Значение lastLogon контроллера", "replicated": "Приблизительно, атрибут репликации"}
AD_KINDS = ("ad_dc", "ad_llt")
SORTS = ("at", "login", "computer", "domain", "source", "logon_type", "ip")


def _text(expr):
    return func.coalesce(expr, "")


def _windows_archive(db, sids, filters):
    """Старые импорты сохраняли два наблюдения в сутки на человека и компьютер."""
    h, z, s, exact = M.InvLogonHistory, M.ZcHost, M.ZcSource, M.InvLogonEvent
    postgres = db.bind.dialect.name == "postgresql"
    if postgres:
        values = func.jsonb_array_elements(h.observations).table_valued("value").render_derived()
    else:
        values = func.json_each(h.observations).table_valued("value")

    data = type_coerce(values.c.value, M.JSONType)
    stamp = data["at"].as_string()
    if postgres:
        at = cast(stamp, M.UTCDateTime())
    else:
        # SQLite хранит UTCDateTime как YYYY-MM-DD HH:MM:SS.ffffff.
        clock = func.replace(func.substr(stamp, 1, 19), "T", " ")
        frac = case((func.substr(stamp, 20, 1) == ".", func.substr(stamp, 20, 7)), else_=".000000")
        at = type_coerce(clock + frac, M.UTCDateTime())
    sid, login, domain = (_text(data[key].as_string()) for key in ("sid", "login", "domain"))
    host = _text(z.name)
    source = M.KscSource
    has_exact = select(1).where(
        exact.source_id == h.source_id, exact.at == at,
        or_(func.lower(exact.computer) == func.lower(z.name),
            func.lower(exact.computer) == func.lower(z.data["fqdn"].as_string())),
        or_(and_(sid != "", func.upper(exact.sid) == func.upper(sid)),
            and_(sid == "", func.lower(exact.login) == func.lower(login), func.lower(exact.domain) == func.lower(domain))),
    ).correlate(h, values, z).exists()
    ident = literal("archive:") + cast(h.source_id, String) + ":" + cast(h.host_id, String) + ":" + stamp + ":" + sid + ":" + domain + ":" + login
    stmt = (select(*_row(ident, at, login, domain, host, "windows", source.name, "compacted", sid=sid))
            .select_from(h).join(values, literal(True)).join(source, source.id == h.source_id)
            .outerjoin(s, s.source_id == h.source_id)
            .outerjoin(z, and_(z.source_id == h.source_id, z.gen == s.gen, z.host_id == h.host_id))
            .where(h.source_id.in_(sids), stamp.is_not(None), ~has_exact))
    if filters.history_from is not None:
        stmt = stmt.where(h.to_at >= filters.history_from)
    if filters.history_to is not None:
        stmt = stmt.where(h.from_at < filters.history_to)
    return stmt


def _row(ident, at, login, domain, computer, kind, source, precision, *, since=None, sid=None, guid=None, name=None, ou=None, ip=None, logon_type=None):
    if since is None:
        since = literal(None, M.UTCDateTime())
    if logon_type is None:
        logon_type = literal(None, Integer())
    return (ident.label("id"), at.label("at"), since.label("since"), login.label("login"), domain.label("domain"),
            computer.label("computer"), (kind if not isinstance(kind, str) else literal(kind)).label("kind"), source.label("source"),
            (precision if not isinstance(precision, str) else literal(precision)).label("precision"), logon_type.label("logon_type"),
            (ip if ip is not None else literal("")).label("ip"), (sid if sid is not None else literal("")).label("sid"),
            (guid if guid is not None else literal("")).label("guid"), (name if name is not None else literal("")).label("name"),
            (ou if ou is not None else literal("")).label("ou"))


def _scope_statements(db, sids, f: LogonColumns, run=None):
    w, s, z, src = M.InvLogonEvent, M.ZcSource, M.ZcHost, M.KscSource
    u, d = M.DeviceUser, M.DeviceSession
    ad = M.AdLogonObservation
    if sids and f.history_kind in ("", "windows"):
        yield (select(*_row(literal("windows:") + w.id, w.at, w.login, w.domain, w.computer, "windows", src.name,
                            "event", sid=w.sid, ip=w.ip, logon_type=w.logon_type))
               .select_from(w).join(src, src.id == w.source_id).where(w.source_id.in_(sids)))
        if f.history_logon_type is None and not f.history_ip and f.history_precision in ("", "compacted"):
            yield _windows_archive(db, sids, f)
    if sids and f.history_kind in ("", "ksc"):
        yield (select(*_row(literal("ksc:") + cast(d.id, String), d.started_at, _text(u.login), _text(u.domain), _text(z.name),
                            "ksc", src.name, case((d.start_after.is_(None), "observed"), else_="interval"), since=d.start_after))
               .select_from(d).join(src, src.id == d.source_id)
               .outerjoin(u, and_(u.source_id == d.source_id, u.host_id == d.host_id, u.user_key == d.user_key))
               .outerjoin(s, s.source_id == d.source_id)
               .outerjoin(z, and_(z.source_id == d.source_id, z.gen == s.gen, z.host_id == d.host_id))
               .where(d.source_id.in_(sids)))
    if not f.history_kind or f.history_kind in AD_KINDS:
        ident = (literal("ad:") + cast(ad.connection_id, String) + ":" + ad.guid + ":" + cast(ad.at, String)
                 + ":" + ad.source + ":" + ad.dc)
        kind = case((ad.source == "dc", "ad_dc"), else_="ad_llt")
        precision = case((ad.source == "dc", "attribute"), else_="replicated")
        domain = ad.domain
        stmt = (select(*_row(ident, ad.at, ad.login, domain, literal(""), kind, func.coalesce(func.nullif(ad.dc, ""), domain),
                             precision, guid=ad.guid, name=ad.name, sid=ad.sid, ou=ad.ou)))
        if f.history_kind:
            stmt = stmt.where(ad.source == ("dc" if f.history_kind == "ad_dc" else "llt"))
        yield stmt
        if run is not None:
            a = M.AdAuditAccount
            sources = ("dc", "llt") if not f.history_kind else (("dc",) if f.history_kind == "ad_dc" else ("llt",))
            domain = dns_from_dn(run.domain.rpartition(" (")[2].removesuffix(")")) or ""
            kind = case((a.last_logon_src == "dc", "ad_dc"), else_="ad_llt")
            precision = case((a.last_logon_src == "dc", "attribute"), else_="replicated")
            ident = literal("audit:") + a.guid + ":" + cast(a.last_logon, String) + ":" + a.last_logon_src
            stored = select(1).where(ad.guid == a.guid, ad.at == a.last_logon,
                                     ad.source == a.last_logon_src).correlate(a).exists()
            yield (select(*_row(ident, a.last_logon, a.login, literal(domain), literal(""), kind, literal("Снимок аудита AD"),
                                precision, sid=a.sid, guid=a.guid, name=a.name, ou=a.ou))
                   .where(a.run_id == run.id, a.guid != "", a.last_logon.is_not(None), a.last_logon_src.in_(sources), ~stored))


def _account_lookup(run_id):
    a = M.AdAuditAccount
    accounts = select(a.id, a.guid, a.sid, a.upn).where(a.run_id == run_id).cte()
    keys = union_all(
        select(accounts.c.id, (literal("guid:") + accounts.c.guid).label("key")).where(accounts.c.guid != ""),
        select(accounts.c.id, literal("sid:") + func.upper(accounts.c.sid)).where(accounts.c.sid != ""),
        select(accounts.c.id, literal("upn:") + func.lower(accounts.c.upn)).where(accounts.c.upn != ""),
    ).subquery()
    return (select(keys.c.key, func.min(keys.c.id).label("id")).group_by(keys.c.key).having(func.count() == 1)).subquery()


def statement(db, run, source_ids, *, filters: LogonColumns, include_inactive=False, exclude_group=(), exclude_ou=()):
    f = filters
    if not source_ids and f.history_kind in ("ksc", "windows"):
        # Сохраняет форму результата для выбора недоступного вида данных.
        raw = next(_scope_statements(db, (), f.model_copy(update={"history_kind": "ad_dc"}))).where(False).subquery()
    else:
        branches = list(_scope_statements(db, source_ids, f, run))
        raw = (union_all(*branches) if len(branches) > 1 else branches[0]).subquery()
    r = raw.c
    name, guid = r.name, r.guid
    query = select()
    scope = []
    historical_ou = scope_exclusions(r, ous=exclude_ou)
    if run is not None:
        account, conn = M.AdAuditAccount, M.LdapConnection
        # SID/GUID являются точными ключами. Логин связываем только с доказанным доменным адресом.
        realms = (select(func.lower(conn.netbios).label("netbios"), func.min(func.lower(conn.domain_dns)).label("dns"))
                  .where(conn.enabled.is_(True), conn.netbios != "", conn.domain_dns != "")
                  .group_by(func.lower(conn.netbios)).having(func.count(func.distinct(func.lower(conn.domain_dns))) == 1)).subquery()
        domain = func.lower(r.domain)
        lookup = _account_lookup(run.id)
        key = case((r.guid != "", literal("guid:") + r.guid),
                   (r.sid != "", literal("sid:") + func.upper(r.sid)),
                   (and_(r.login != "", r.domain != ""), literal("upn:") + func.lower(r.login) + "@" + func.coalesce(realms.c.dns, domain)))
        query = (query.select_from(raw)
                 .outerjoin(realms, and_(realms.c.netbios == domain, r.guid == "", r.sid == ""))
                 .outerjoin(lookup, lookup.c.key == key).outerjoin(account, account.id == lookup.c.id))
        name = func.coalesce(func.nullif(account.name, ""), r.name)
        guid = _text(account.guid)
        if f.account_guid:
            scope.append(account.guid == f.account_guid)
        account_conditions = scope_exclusions(account, exclude_group, exclude_ou)
        if not include_inactive:
            account_conditions = (*account_conditions, active(account, run.started_at))
        if account_conditions:
            scope.append(or_(and_(account.id.is_(None), *historical_ou), and_(account.id.is_not(None), *account_conditions)))
    else:
        scope.extend(historical_ou)
        if f.account_guid:
            scope.append(False)  # Без снимка AD нельзя подтвердить принадлежность записи.
    query = query.add_columns(r.id, r.at, r.since, r.login, name.label("name"), guid.label("guid"), r.domain, r.computer,
                              r.kind, r.source, r.precision, r.logon_type, r.ip)
    scope.extend(range_conditions(r.at, f.history_from, f.history_to, exclusive_end=True))
    for value, condition in ((f.history_logon_type, r.logon_type), (f.history_precision or None, r.precision)):
        if value is not None:
            scope.append(condition == value)
    terms = [any_of(f.q, r.login, name, r.computer, r.domain, r.source, r.ip)]
    terms.extend(column_like(column, value) for column, value in ((r.login, f.history_login), (name, f.history_name),
                  (r.computer, f.history_computer), (r.domain, f.history_domain), (r.source, f.history_source), (r.ip, f.history_ip)))
    scope.extend(term for term in terms if term is not None)
    return query.where(*scope)


async def page(db, stmt, *, offset=0, limit=50, count=True, sort="at", desc=True):
    sub = stmt.subquery()
    cols = sub.c
    fields = {"at": cols.at, "logon_type": cols.logon_type}
    for field in ("login", "computer", "domain", "source", "ip"):
        fields[field] = func.nullif(func.lower(cols[field]), "")
    value = fields.get(sort, cols.at)
    order = (value.desc() if desc else value.asc()).nulls_last()
    n = (await db.execute(select(func.count()).select_from(sub))).scalar_one() if count else None
    rows = (await db.execute(select(sub).order_by(order, cols.at.desc(), cols.id).offset(offset).limit(limit))).mappings()
    items = [{**row, "at": row["at"].isoformat(), "since": row["since"].isoformat() if row["since"] else None} for row in rows]
    return items, n


async def coverage(db, sources):
    w, h, poll, s, dev = M.InvLogonEvent, M.InvLogonHistory, M.AdLogonPollState, M.KscSource, M.DevicesState
    sids = [s.id for s in sources]
    ad = (await db.scalars(select(poll).order_by(poll.domain))).all()
    windows, ksc = [], []
    if sids:
        def edge(column, descending=False):
            return (select(column).where(w.source_id == s.id).order_by(column.desc() if descending else column.asc())
                    .limit(1).correlate(s).scalar_subquery())

        archived = select(1).where(h.source_id == s.id).correlate(s).exists()
        stored = (await db.execute(select(s.id, s.name, edge(w.at), edge(w.at, True), edge(w.received_at, True), archived,
                                          dev.first_poll_at, dev.polled_at)
                                   .outerjoin(dev, dev.source_id == s.id).where(s.id.in_(sids)).order_by(s.position, s.name))).all()
        for source_id, name, first, last, received, has_archive, first_poll, polled in stored:
            windows.append({"id": str(source_id), "name": name, "first_event_at": first, "last_event_at": last,
                            "last_received_at": received, "compacted": has_archive})
            ksc.append({"id": str(source_id), "name": name, "first_poll_at": first_poll, "last_poll_at": polled})
    return {
        "ksc_sources": ksc,
        "ad": [{"domain": p.domain, "last_attempt_at": p.last_attempt_at, "last_success_at": p.last_success_at,
                "dcs": (p.coverage or {}).get("dcs", []), "ok": (p.coverage or {}).get("ok", []),
                "discovery_complete": (p.coverage or {}).get("discovery_complete", False),
                "replicated_ok": (p.coverage or {}).get("replicated_ok", False),
                "first": (p.coverage or {}).get("first", {}), "cursors": (p.coverage or {}).get("cursors", {})} for p in ad],
        "windows": {"exact": any(row["first_event_at"] is not None for row in windows),
                    "compacted": any(row["compacted"] for row in windows), "sources": windows},
    }
