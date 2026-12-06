"""Подтверждённые доменные наблюдения Windows и KSC для назначения владельца."""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import func, or_, select

from ..ad.filters import sid_bytes
from ..devices.users import VERIFIED_RETENTION_DAYS, classify, qualified_address, split_login
from ..employee_protection.sources import CENSUS_AGE, dns_from_dn, key, qualified
from ..employee_protection.workplace import ASSIGNMENT_SPAN_DAYS, CURRENT_AGE, MIN_USAGE_DAYS, shared_reason
from ..models import (AdAuditAccount, AdAuditRun, DevicesState, DeviceUser, EmployeeWorkplaceDecision, InvAsset,
                      InvLogonEvent, InvLogonHistory, LdapConnection, ZcHost, ZcSource)
from ..services.settings import SettingsService
from .logon_import import INTERACTIVE, host_links, host_name

MAX_OBSERVATION_GAP = 7  # Опросы должны покрывать весь период, включая рабочие недели между крайними датами.
LOCAL_DOMAINS = {".", "localhost", "локальная", "workgroup", "builtin", "nt authority", "nt service"}
AD_SID = re.compile(r"S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}", re.IGNORECASE)


def sid_digest(sid: str) -> str:
    # KSC binSidHash is the MD5 digest of the binary SID.
    return hashlib.md5(sid_bytes(sid), usedforsecurity=False).hexdigest()


SYSTEM_SID_HASHES = {sid_digest(f"S-1-5-{rid}") for rid in (18, 19, 20)}


@dataclass(frozen=True)
class OwnerCandidate:
    guid: str
    full_name: str
    login: str
    email: str
    department: str
    title: str
    observed_days: int
    span_days: int
    last_at: datetime
    automatic: bool


def account_aliases(login, domain, upn) -> set[str]:
    return {qualified(login, domain), qualified_address(upn)} - {""}


def aliases_of_observation(u: DeviceUser, host: InvAsset, live_name: str) -> set[str] | None:
    login, login_domain = split_login(u.login, "")
    domain = key(u.domain or login_domain)
    hostnames = {key(n).rstrip(".") for n in (host.hostname, host.ksc_name, live_name) if n}
    local = LOCAL_DOMAINS | hostnames | {n.partition(".")[0] for n in hostnames}
    scopes = {d.rstrip(".") or d for d in (domain, login_domain)}
    if scopes & local or u.kind in {"system", "service"}:
        return None  # Подтверждённая служебная, системная или локальная запись.
    upn = (u.verified_observations or {}).get("upn")
    if not u.resolved or (login_domain and u.domain and key(login_domain) != key(u.domain)):
        return set()
    return account_aliases(login, domain, upn)


async def directory_accounts(db, rid: UUID, aliases: set[str], sid_logins: set[str]):
    if not aliases and not sid_logins:
        return {}, {}
    sam_names = {a.partition("@")[0] for a in aliases} | sid_logins
    realms = defaultdict(set)
    rows = await db.execute(select(LdapConnection.domain_dns, LdapConnection.netbios, LdapConnection.base_dn)
                            .where(LdapConnection.enabled.is_(True)))
    for dns, netbios, base_dn in rows:
        if netbios and (domain := key(dns_from_dn(base_dn) or dns)):
            realms[domain].add(key(netbios))
    by_realm = defaultdict(set)
    for domain, names in realms.items():
        for name in names:
            by_realm[name].add(domain)
    for domain, names in realms.items():
        realms[domain] = {name for name in names if len(by_realm[name]) == 1}

    equivalent = {alias: {alias} for alias in aliases}
    for domain, names in realms.items():
        names.add(domain)
        for alias in aliases:
            sam, _, observed = alias.partition("@")
            if observed in names:
                equivalent[alias].update(qualified(sam, d) for d in names)
    qualified_logins = set().union(*equivalent.values())
    logins = sam_names | qualified_logins | {f"{realm}\\{sam}" for sam, realm in (a.split("@", 1) for a in qualified_logins)}

    q = select(AdAuditAccount).where(AdAuditAccount.run_id == rid, or_(
        func.lower(AdAuditAccount.login).in_(logins), func.lower(AdAuditAccount.upn).in_(aliases)))
    by_alias = defaultdict(dict)
    by_sid = defaultdict(dict)
    async for a in (await db.stream_scalars(q.execution_options(yield_per=500))):
        domain = key(dns_from_dn(a.dn))
        sam, login_domain = split_login(a.login, a.upn)
        forms = account_aliases(sam, login_domain, a.upn)
        forms.update(qualified(sam, d) for d in realms[domain] | {domain})
        identity = a.guid or f"missing:{a.id}"
        for alias in aliases & forms:
            by_alias[alias][identity] = a
        if AD_SID.fullmatch(a.sid or ""):
            try:
                by_sid[sid_digest(a.sid)][identity] = a
            except (OverflowError, ValueError):
                continue
    return by_alias, by_sid


def observation_at(stamp, since: datetime, through: datetime) -> datetime | None:
    if not isinstance(stamp, str):
        return None
    try:
        value = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    return value if value.tzinfo is not None and since <= value <= through else None


def candidate_of(a: AdAuditAccount, days: int, span: int, last: datetime, automatic: bool) -> OwnerCandidate:
    sam, domain = split_login(a.login, a.upn)
    login = qualified_address(a.upn) or qualified(sam, domain or dns_from_dn(a.dn))
    return OwnerCandidate(a.guid, a.name or sam, login, qualified_address(a.mail), a.department, a.title, days, span, last, automatic)


def choose_candidate(observed, people, conflicts, poll: datetime, allow_auto: bool) -> OwnerCandidate | None:
    window = poll.date() - timedelta(days=ASSIGNMENT_SPAN_DAYS)
    recent = {guid: [t for t in stamps if t.date() >= window] for guid, stamps in observed.items()}
    by_days = sorted(((len({t.date() for t in stamps}), guid) for guid, stamps in recent.items() if stamps), reverse=True)
    if not by_days or (len(by_days) > 1 and by_days[0][0] == by_days[1][0]):
        return None
    _, guid = by_days[0]
    # Keep the last observation before the window to measure the span across weekends.
    anchor = max((t for t in observed[guid] if t.date() < window), default=None)
    stamps = sorted(recent[guid])
    if stamps[0].date() > window and anchor is not None and (stamps[0].date() - anchor.date()).days <= MAX_OBSERVATION_GAP:
        stamps.insert(0, anchor)
    start, last = stamps[0], stamps[-1]
    boundary = min(window, start.date())
    automatic = (allow_auto and len({t.date() for t in stamps}) >= MIN_USAGE_DAYS
                 and (last.date() - start.date()).days >= ASSIGNMENT_SPAN_DAYS and last >= poll - CURRENT_AGE
                 and len(by_days) == 1 and not any(t.date() >= boundary for t in conflicts)
                 and not any(g != guid and any(t.date() >= boundary for t in times) for g, times in observed.items())
                 and all((after.date() - before.date()).days <= MAX_OBSERVATION_GAP for before, after in zip(stamps, stamps[1:])))
    days = {t.date() for t in observed[guid]}
    return candidate_of(people[guid], len(days), (max(days) - min(days)).days, last, automatic)


async def directory_run(db, now: datetime) -> AdAuditRun | None:
    return await db.scalar(select(AdAuditRun).where(AdAuditRun.status == "ok", AdAuditRun.started_at.between(now - CENSUS_AGE, now),
                                                  AdAuditRun.finished_at <= now)
                           .order_by(AdAuditRun.finished_at.desc(), AdAuditRun.id.desc()).limit(1))


def active_human(a: AdAuditAccount, now: datetime) -> bool:
    return bool(a.guid and a.login and dns_from_dn(a.dn) and a.enabled and not a.locked
                and a.category == "user" and not a.privileged and not a.spn
                and (a.expires is None or a.expires > now))


def personal_profile(a: AdAuditAccount) -> bool:
    words = [word for word in a.name.split() if any(ch.isalpha() for ch in word)]
    return len(words) >= 2 or bool(a.department.strip() and a.title.strip()) or any(
        reason.startswith("решение администратора") for reason in a.category_basis or ())


async def directory_ready(db, run: AdAuditRun) -> bool:
    cfg = await SettingsService(None).get(db, "adaudit")
    if set(cfg.admin_groups) != set((run.policy or {}).get("admin_groups", ())):
        return False
    # При ограничении веткой часть привилегированных групп может не попасть в старый снимок.
    base_dn = run.domain.rpartition(" (")[2].removesuffix(")")
    legacy_group_scope = not base_dn or key(base_dn).startswith("dc=")
    return (run.coverage or {}).get("privileged_groups_complete", legacy_group_scope) and not any(
        note.startswith(("Группа «", "Группа правила «", "Каталог вернул больше")) for note in run.notes or ())


async def exact_logons(db, source_id, aliases, since, now):
    if not aliases:
        return {}
    event = InvLogonEvent
    day = func.date(func.timezone("UTC", event.at)) if db.bind.dialect.name == "postgresql" else func.date(event.at)
    identity = (event.computer, event.sid, event.domain, event.login)
    q = (select(*identity, func.min(event.at), func.max(event.at)).where(
        event.source_id == source_id, event.computer.in_(aliases), event.at.between(since, now),
        event.logon_type.in_([int(kind) for kind in INTERACTIVE]))
        .group_by(*identity, day))
    by_name = defaultdict(set)
    async for name, sid, domain, login, first, last in await db.stream(q.execution_options(yield_per=500)):
        by_name[name].update((stamp, sid, domain, login) for stamp in (first, last))
    if not by_name:
        return {}
    linked = await host_links(db, source_id, set(by_name))
    by_host = defaultdict(set)
    for name, host_id in linked.items():
        by_host[host_id].update(by_name[name])
    return by_host


async def logon_candidates(db, source_id: UUID, assets: list[InvAsset], now: datetime):
    hosts = {a.ksc_host_id: a for a in assets if a.ksc_link == "confirmed" and a.ksc_source_id == source_id
             and a.ksc_host_id is not None}
    if not hosts:
        return {}, set()
    since = now - timedelta(days=VERIFIED_RETENTION_DAYS)
    snapshot = await db.get(ZcSource, source_id)
    host_info, aliases = {}, set()
    if snapshot and snapshot.gen and snapshot.built_at and now - CURRENT_AGE <= snapshot.built_at <= now:
        rows = await db.execute(select(ZcHost.host_id, ZcHost.name, ZcHost.os, ZcHost.active, ZcHost.data["fqdn"].as_string()).where(
            ZcHost.source_id == source_id, ZcHost.gen == snapshot.gen, ZcHost.host_id.in_(hosts)))
        for host_id, name, os, active, fqdn in rows:
            host_info[host_id] = (name, os, active, fqdn)
            names = {host_name(value) for value in (name, fqdn) if value} - {""}
            aliases.update(names | {value.partition(".")[0] for value in names})
    exact = await exact_logons(db, source_id, aliases, since, now)
    archives = (await db.scalars(select(InvLogonHistory).where(
        InvLogonHistory.source_id == source_id, InvLogonHistory.host_id.in_(hosts),
        InvLogonHistory.to_at.between(since if exact else now - CURRENT_AGE, now)))).all()
    ends = {}
    evidence = {host_id: events for host_id, events in exact.items() if host_id in hosts}
    for archive in archives:
        host_id = archive.host_id
        if host_id not in evidence and archive.to_at < now - CURRENT_AGE:
            continue
        ends[host_id] = (archive.from_at, archive.to_at)
        target = evidence.setdefault(host_id, set())
        for event in archive.observations:
            if stamp := observation_at(event["at"], max(archive.from_at, since), archive.to_at):
                target.add((stamp, event["sid"], event["domain"], event["login"]))
    covered = {hosts[host_id].id for host_id in evidence}
    run = await directory_run(db, now) if evidence else None
    if not run:
        return {}, covered
    ready = await directory_ready(db, run)
    devices = await SettingsService(None).get(db, "devices")
    values = sorted({sid for events in evidence.values() for _, sid, _, _ in events if AD_SID.fullmatch(sid)})
    by_sid = defaultdict(dict)
    for offset in range(0, len(values), 500):
        q = select(AdAuditAccount).where(AdAuditAccount.run_id == run.id, AdAuditAccount.sid.in_(values[offset:offset + 500]))
        for account in await db.scalars(q):
            by_sid[account.sid][account.guid or f"missing:{account.id}"] = account
    result = {}
    for host_id, events in evidence.items():
        asset = hosts[host_id]
        name, os, active, fqdn = host_info.get(host_id, ("", "", False, ""))
        names = {key(n).rstrip(".") for n in (name, fqdn, asset.hostname, asset.ksc_name) if n}
        local = LOCAL_DOMAINS | names | {n.partition(".")[0] for n in names}
        observed, people, conflicts = defaultdict(set), {}, []
        for stamp, sid, domain, login in events:
            if (key(domain).rstrip(".") in local or domain.strip() == "."
                    or sid in {"S-1-5-18", "S-1-5-19", "S-1-5-20"}
                    or (login and classify(login, domain, devices.service_masks) != "user")):
                continue
            matches = by_sid.get(sid, {})
            account = next(iter(matches.values())) if len(matches) == 1 else None
            if account and (account.privileged or account.category in {"admin", "service"} or account.spn):
                continue
            if account and active_human(account, now) and personal_profile(account):
                people[account.guid] = account
                observed[account.guid].add(stamp)
            else:
                conflicts.append(stamp)
        if not observed:
            continue
        archive_start, archive_end = ends.get(host_id, (since, since))
        # Точная история устанавливает регулярность входов. Полнота интервала — свойство только полной выгрузки.
        poll = max(archive_end, max(stamp for stamps in observed.values() for stamp in stamps))
        can_assign = (ready and active and not shared_reason(asset, os)
                      and (host_id in exact or archive_end - archive_start >= timedelta(days=ASSIGNMENT_SPAN_DAYS)))
        candidate = choose_candidate(observed, people, conflicts, poll, can_assign)
        if candidate:
            # Свежесть входа определяется относительно момента назначения, а не конца выгрузки.
            result[asset.id] = replace(candidate, automatic=False) if candidate.last_at < now - CURRENT_AGE else candidate
    return result, covered


async def session_candidates(db, source_id: UUID, assets: list[InvAsset], now: datetime) -> dict[int, OwnerCandidate]:
    hosts = {a.ksc_host_id: a for a in assets if a.ksc_source_id == source_id and a.ksc_host_id is not None
             and a.ksc_link == "confirmed"}
    if not hosts:
        return {}
    state = await db.get(DevicesState, source_id)
    if not state or not state.polled_at or state.polled_at > now:
        return {}
    poll = state.polled_at
    since = poll - timedelta(days=VERIFIED_RETENTION_DAYS)
    run = await directory_run(db, now)
    if run is None:
        return {}

    snapshot = await db.get(ZcSource, source_id)
    host_info = {}
    if snapshot and snapshot.gen and snapshot.built_at and since <= snapshot.built_at <= now:
        rows = await db.execute(select(ZcHost.host_id, ZcHost.name)
                                .where(ZcHost.source_id == source_id, ZcHost.gen == snapshot.gen, ZcHost.host_id.in_(hosts)))
        host_info = dict(rows.all())

    q = select(DeviceUser).where(DeviceUser.source_id == source_id, DeviceUser.host_id.in_(hosts),
                                 DeviceUser.last_session_at >= since)
    observations = []
    aliases, sid_logins = set(), set()
    async for u in (await db.stream_scalars(q.execution_options(yield_per=500))):
        history = u.verified_observations or {}
        name = host_info.get(u.host_id, "")
        possible = aliases_of_observation(u, hosts[u.host_id], name)
        if possible is not None:
            stored_hash = history.get("sid_hash", "")
            if stored_hash in SYSTEM_SID_HASHES:
                continue
            short = key(split_login(u.login, "")[0]) if u.resolved and u.login else ""
            observations.append((u, possible, stored_hash, short))
            aliases.update(possible)
            if stored_hash and short:
                sid_logins.add(short)
    by_alias, by_sid = await directory_accounts(db, run.id, aliases, sid_logins)

    people = {}
    observed = defaultdict(lambda: defaultdict(set))
    for u, possible, stored_hash, short in observations:
        accounts = {guid: a for alias in possible for guid, a in by_alias.get(alias, {}).items()}
        exact_sid = {guid: a for guid, a in by_sid.get(stored_hash, {}).items()
                     if short and key(split_login(a.login, a.upn)[0]) == short}
        if exact_sid:
            accounts.update(exact_sid)
        a = next(iter(accounts.values())) if len(accounts) == 1 else None
        if not a or not a.guid or (stored_hash and AD_SID.fullmatch(a.sid or "") and not exact_sid):
            continue
        history = u.verified_observations or {}
        recorded = history.get("stamps", ())
        if exact_sid:
            recorded = [*recorded, *history.get("sid_stamps", ())]
        stamps = {t for stamp in recorded if (t := observation_at(stamp, since, poll))}
        exact = u.last_seen_at <= poll and u.identity_verified and u.last_session_at <= poll
        if (exact or stamps) and (a.privileged or a.category in {"admin", "service"} or a.spn):
            continue
        if not active_human(a, now) or not personal_profile(a):
            continue
        if exact:
            stamps.add(u.last_session_at)
        if stamps:
            people[a.guid] = a
            observed[u.host_id][a.guid].update(stamps)

    result = {}
    for host_id, found in observed.items():
        asset = hosts[host_id]
        # Один сеанс KSC может оставаться в текущем списке на протяжении многих опросов.
        candidate = choose_candidate(found, people, (), poll, False)
        if candidate:
            result[asset.id] = candidate
    return result


async def workplace_candidates(db, source_id: UUID, assets: list[InvAsset], now: datetime) -> tuple[dict[int, OwnerCandidate], set[int], dict[int, set[str]]]:
    """Решения администратора из рабочих мест, включая решения до привязки карточки к KSC."""
    devices = {f"inv:{a.id}": a.id for a in assets}
    devices.update({f"ksc:{source_id}:{a.ksc_host_id}": a.id for a in assets
                    if a.ksc_source_id == source_id and a.ksc_host_id is not None and a.ksc_link == "confirmed"})
    if not devices:
        return {}, set(), {}
    rows = await db.scalars(select(EmployeeWorkplaceDecision).where(EmployeeWorkplaceDecision.device_id.in_(devices))
                           .order_by(EmployeeWorkplaceDecision.decided_at, EmployeeWorkplaceDecision.device_id))
    effective = defaultdict(dict)
    for row in rows:
        effective[devices[row.device_id]][row.person_id] = row
    result, conflicts, rejected = {}, set(), {}
    selected = {}
    for asset_id, decisions in effective.items():
        assigned = [row for row in decisions.values() if row.decision == "assigned"]
        supported = assigned or [row for row in decisions.values() if row.decision == "confirmed"]
        if len(supported) == 1:
            selected[asset_id] = supported[0]
        elif supported:
            conflicts.add(asset_id)
        if blocked := {row.person_id for row in decisions.values() if row.decision == "rejected"}:
            rejected[asset_id] = blocked
    if not selected:
        return result, conflicts, rejected
    run = await directory_run(db, now)
    if not run:
        return result, conflicts | selected.keys(), rejected
    guids = {row.person_id for row in selected.values()}
    accounts = {a.guid: a for a in await db.scalars(select(AdAuditAccount).where(AdAuditAccount.run_id == run.id, AdAuditAccount.guid.in_(guids)))}
    for asset_id, row in selected.items():
        a = accounts.get(row.person_id)
        if a and active_human(a, now):
            result[asset_id] = candidate_of(a, 0, 0, row.decided_at, row.decision == "assigned")
        else:
            conflicts.add(asset_id)
    return result, conflicts, rejected
