"""Доменная учётная запись на нескольких компьютерах по завершённым опросам KSC."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from uuid import NAMESPACE_OID, uuid5

from sqlalchemy import and_, select

from .. import models as M
from ..devices.users import VERIFIED_RETENTION_DAYS, qualified_address, split_login
from ..employee_protection.sources import dns_from_dn, key
from ..inventory.owner_evidence import (AD_SID, SYSTEM_SID_HASHES, aliases_of_observation, directory_accounts,
                                        observation_at)
from ..search import any_field
from ..services.settings import SettingsService
from .query import active, scope_exclusions

TITLE = "Параллельные сеансы"
NOTE = ("Текущая выборка объединяет последние успешные опросы KSC, выполненные в разное время. "
        "Серия считается в сутках UTC, если порог зафиксирован в одном опросе в каждые сутки. "
        "Это основание проверить сеансы и обстоятельства входов.")


async def select_rows(db, run, source_ids, filters, *, include_inactive=False, exclude_group=(), exclude_ou=(), now=None):
    now = now or M.utcnow()
    cfg = await SettingsService(None).get(db, "devices")
    fresh_after = now - timedelta(minutes=2 * cfg.interval_minutes)
    u, d, z, s, src = M.DeviceUser, M.DevicesState, M.ZcHost, M.ZcSource, M.KscSource
    states = (await db.execute(select(src.id, src.name, d.polled_at)
                              .outerjoin(d, d.source_id == src.id)
                              .where(src.id.in_(source_ids)).order_by(src.position, src.name))).all()
    polls = {i: t for i, _, t in states if t and fresh_after <= t <= now}
    coverage = [{"id": str(i), "name": name, "polled_at": t.isoformat() if t else None, "fresh": i in polls}
                for i, name, t in states]
    if not polls or (filters.account_guid and run is None):
        return [], coverage
    since = now - timedelta(days=VERIFIED_RETENTION_DAYS)
    stmt = (select(u, z.name, z.data["fqdn"].as_string())
            .outerjoin(s, s.source_id == u.source_id)
            .outerjoin(z, and_(z.source_id == u.source_id, z.gen == s.gen, z.host_id == u.host_id))
            .where(u.kind == "user", u.resolved.is_(True), u.login != ""))
    current_stmt = (stmt.join(d, d.source_id == u.source_id).where(
        u.source_id.in_(polls), u.session_now.is_(True), u.last_session_at == d.polled_at, d.polled_at >= fresh_after))
    observations, forms, short_names = [], set(), set()
    async for user, name, fqdn in await db.stream(current_stmt.execution_options(yield_per=500)):
        aliases, history, sid, short = identity_fields(user, name, fqdn)
        if aliases is not None:
            forms.update(aliases)
            if sid:
                short_names.add(short)
            observations.append((user, name, fqdn, aliases, history, sid, short))

    by_alias, by_sid = await directory_accounts(db, run.id, forms, short_names) if run else ({}, {})
    allowed = set()
    if run:
        a = M.AdAuditAccount
        scope = scope_exclusions(a, exclude_group, exclude_ou)
        if not include_inactive:
            scope = (*scope, active(a, run.started_at))
        allowed = set(await db.scalars(select(a.guid).where(a.run_id == run.id, *scope)))

    source_names = {i: name for i, name, _ in states}
    accounts = {}
    snapshots = defaultdict(lambda: defaultdict(set))
    current = defaultdict(dict)
    current_aliases = defaultdict(set)
    user_keys = defaultdict(set)
    known_sids = defaultdict(set)
    for user, name, fqdn, aliases, history, sid, short in observations:
        if user.last_session_at != polls[user.source_id]:
            continue  # Данные очередного опроса ещё не опубликованы.
        sid_matches = {g: a for g, a in by_sid.get(sid, {}).items() if key(split_login(a.login, a.upn)[0]) == short}
        candidates = {g: a for alias in aliases for g, a in by_alias.get(alias, {}).items()}
        candidates.update(sid_matches)
        if len(candidates) > 1:
            continue
        a = next(iter(candidates.values()), None)
        if a and (a.guid not in allowed or (sid and AD_SID.fullmatch(a.sid or "") and not sid_matches)):
            continue
        if not a and (not aliases or (run and (exclude_group or exclude_ou))):
            continue
        if not user.identity_verified and not sid_matches:
            continue
        observed_account = qualified_address(history.get("upn")) or next(iter(sorted(aliases)), "")
        ident = a.guid if a else (sid or observed_account)
        if not ident:
            continue
        account = (a.upn or a.login) if a else observed_account
        domain = (dns_from_dn(a.dn) or user.domain) if a else user.domain
        accounts[ident] = (account, a.name if a else "", domain, a.guid if a else "")
        poll = polls[user.source_id]
        host_key = computer_key(user, fqdn)
        snapshots[ident][poll].add(host_key)
        current[ident].setdefault(host_key, []).append({
            "host": name or fqdn or f"#{user.host_id}", "host_id": user.host_id,
            "source": source_names[user.source_id], "source_id": str(user.source_id),
            "at": poll.isoformat(),
        })
        user_keys[ident].add(user.user_key)
        if sid:
            known_sids[ident].add(sid)
        for alias in identity_aliases(aliases, sid, short):
            current_aliases[alias].add(ident)

    qualifying = {ident for ident, hosts in current.items() if len(hosts) > filters.parallel_more}
    if filters.account_guid:
        # Строим справочник псевдонимов по всем сеансам, иначе совпадающие имена станут однозначными.
        qualifying = {ident for ident in qualifying if accounts[ident][3] == filters.account_guid}
    keys = sorted({user_key for ident in qualifying for user_key in user_keys[ident]})
    last_success = {i: t for i, _, t in states if t and t <= now}
    for start in range(0, len(keys), 500):
        history_stmt = stmt.where(u.source_id.in_(last_success), u.last_session_at >= since, u.user_key.in_(keys[start:start + 500]))
        async for user, name, fqdn in await db.stream(history_stmt.execution_options(yield_per=500)):
            aliases, history, sid, short = identity_fields(user, name, fqdn)
            if aliases is None:
                continue
            sid_match = current_aliases.get(("sid", sid, short), set()) if sid else set()
            matches = {ident for alias in identity_aliases(aliases, sid, short) for ident in current_aliases[alias]}
            if len(matches) != 1 or (not user.identity_verified and not sid_match):
                continue
            ident = next(iter(matches))
            if ident not in qualifying or (sid and known_sids[ident] and sid not in known_sids[ident]):
                continue
            bound = last_success[user.source_id]
            stamps = history.get("stamps", ())
            if sid_match:
                stamps = [*stamps, *history.get("sid_stamps", ())]
            host_key = computer_key(user, fqdn)
            for value in stamps:
                if at := observation_at(value, since, bound):
                    snapshots[ident][at].add(host_key)

    rows = []
    find = any_field(filters.q)
    for ident, hosts in current.items():
        n = len(hosts)
        if ident not in qualifying or (filters.parallel_hosts_max is not None and n > filters.parallel_hosts_max):
            continue
        devices = sorted((max(seen, key=lambda x: (x["at"], x["source_id"])) for seen in hosts.values()),
                         key=lambda x: (key(x["host"]), x["source_id"], x["host_id"]))
        sources = sorted({h["source"] for seen in hosts.values() for h in seen}, key=key)
        last_at = max(datetime.fromisoformat(d["at"]) for d in devices)
        recent_days = {at.date() for at, seen in snapshots[ident].items() if len(seen) > filters.parallel_more}
        day = last_at.date()
        days = 0
        while day in recent_days:
            days += 1
            day -= timedelta(days=1)
        if days < filters.parallel_days_min or (filters.parallel_days_max is not None and days > filters.parallel_days_max):
            continue
        if (filters.parallel_from and last_at < filters.parallel_from) or (filters.parallel_to and last_at >= filters.parallel_to):
            continue
        account, name, domain, guid = accounts[ident]
        names = [h["host"] for h in devices]
        conditions = ((any_field(filters.parallel_account), (account, name, domain)),
                      (any_field(filters.parallel_hosts), names), (any_field(filters.parallel_sources), sources),
                      (find, (account, name, domain, *names, *sources)))
        if any(match is not None and not match(*values) for match, values in conditions):
            continue
        rows.append({"id": guid or str(uuid5(NAMESPACE_OID, ident)), "account": account, "guid": guid, "name": name, "domain": domain, "hosts_n": n,
                     "hosts": devices, "devices": ", ".join(names), "sources": ", ".join(sources),
                     "days": days, "last_at": last_at.isoformat()})
    sort = filters.parallel_sort
    rows.sort(key=lambda r: (key(r["account"]), r["id"]))
    rows.sort(key=lambda r: key(r[sort]) if isinstance(r[sort], str) else r[sort], reverse=filters.parallel_desc)
    return rows, coverage

def identity_fields(user, name, fqdn):
    aliases = aliases_of_observation(user, M.InvAsset(hostname=fqdn or "", ksc_name=name or ""), name or "")
    history = user.verified_observations or {}
    sid = history.get("sid_hash", "")
    if sid in SYSTEM_SID_HASHES:
        aliases = None
    return aliases, history, sid, key(split_login(user.login, "")[0])


def identity_aliases(aliases, sid, short):
    result = {("login", alias) for alias in aliases}
    if sid:
        result.add(("sid", sid, short))
    return result


def computer_key(user, fqdn):
    fqdn_key = key(fqdn).rstrip(".")
    return ("fqdn", fqdn_key) if "." in fqdn_key else (str(user.source_id), str(user.host_id))
