"""Подтверждённые доменные наблюдения KSC для назначения владельца."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import func, or_, select

from ..devices.users import VERIFIED_RETENTION_DAYS, qualified_address, split_login
from ..employee_protection.sources import CENSUS_AGE, dns_from_dn, key, qualified
from ..employee_protection.workplace import CURRENT_AGE, MIN_USAGE_DAYS, shared_reason
from ..models import (AdAuditAccount, AdAuditRun, DevicesState, DeviceUser, EmployeeWorkplaceDecision, InvAsset, LdapConnection, ZcHost, ZcSource)
from ..services.settings import SettingsService

OWNER_SPAN_DAYS = 30
MAX_OBSERVATION_GAP = 7  # Опросы должны покрывать весь период, включая рабочие недели между крайними датами.
LOCAL_DOMAINS = {".", "localhost", "локальная"}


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
    if domain in LOCAL_DOMAINS or u.kind in {"system", "service"}:
        return None  # Подтверждённая служебная, системная или локальная запись.
    upn = (u.verified_observations or {}).get("upn")
    hostnames = {key(n).split(".", 1)[0] for n in (host.hostname, host.ksc_name, live_name) if n}
    if not u.identity_verified and not upn and domain and domain in hostnames | {"workgroup"}:
        return None
    if not u.resolved or (login_domain and u.domain and key(login_domain) != key(u.domain)):
        return set()
    return account_aliases(login, domain, upn)


async def directory_accounts(db, rid: UUID, aliases: set[str]) -> dict[str, dict[str, AdAuditAccount]]:
    if not aliases:
        return {}
    sam_names = {a.partition("@")[0] for a in aliases}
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
    async for a in (await db.stream_scalars(q.execution_options(yield_per=500))):
        domain = key(dns_from_dn(a.dn))
        sam, login_domain = split_login(a.login, a.upn)
        forms = account_aliases(sam, login_domain, a.upn)
        forms.update(qualified(sam, d) for d in realms[domain] | {domain})
        for alias in aliases & forms:
            by_alias[alias][a.guid or f"missing:{a.id}"] = a
    return by_alias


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
    by_days = sorted(((len({t.date() for t in stamps}), guid) for guid, stamps in observed.items()), reverse=True)
    if not by_days or (len(by_days) > 1 and by_days[0][0] == by_days[1][0]):
        return None
    days, guid = by_days[0]
    stamps = sorted(observed[guid])
    start, last = stamps[0], stamps[-1]
    span = (last.date() - start.date()).days
    if last < poll - timedelta(days=OWNER_SPAN_DAYS):
        return None
    automatic = (allow_auto and days >= MIN_USAGE_DAYS and span >= OWNER_SPAN_DAYS and last >= poll - CURRENT_AGE
                 and len(by_days) == 1 and not any(t >= start for t in conflicts)
                 and all((after.date() - before.date()).days <= MAX_OBSERVATION_GAP for before, after in zip(stamps, stamps[1:])))
    return candidate_of(people[guid], days, span, last, automatic)


async def directory_run(db, now: datetime) -> AdAuditRun | None:
    return await db.scalar(select(AdAuditRun).where(AdAuditRun.status == "ok", AdAuditRun.started_at.between(now - CENSUS_AGE, now),
                                                  AdAuditRun.finished_at <= now)
                           .order_by(AdAuditRun.finished_at.desc(), AdAuditRun.id.desc()).limit(1))


def active_human(a: AdAuditAccount, now: datetime) -> bool:
    return bool(a.enabled and not a.locked and a.category == "user" and not a.privileged and not a.spn
                and (a.expires is None or a.expires > now))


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

    sources = SettingsService(None)
    device_cfg = await sources.get(db, "devices")
    ad_cfg = await sources.get(db, "adaudit")
    current_policy = set(ad_cfg.admin_groups) == set((run.policy or {}).get("admin_groups", ()))
    # Аудит ищет привилегированные группы в Base DN подключения. При ограничении веткой часть групп может не попасть в снимок.
    base_dn = run.domain.rpartition(" (")[2].removesuffix(")")
    groups_ready = (not base_dn or key(base_dn).startswith("dc=")) and not any(
        note.startswith(("Группа «", "Группа правила «", "Каталог вернул больше")) for note in run.notes or ())
    ready = (device_cfg.enabled and device_cfg.retention_days >= VERIFIED_RETENTION_DAYS
             and current_policy and groups_ready and not state.error and poll >= now - CURRENT_AGE)
    snapshot = await db.get(ZcSource, source_id)
    host_info = {}
    if snapshot and snapshot.gen and snapshot.built_at and since <= snapshot.built_at <= now:
        rows = await db.execute(select(ZcHost.host_id, ZcHost.name, ZcHost.os, ZcHost.active)
                                .where(ZcHost.source_id == source_id, ZcHost.gen == snapshot.gen, ZcHost.host_id.in_(hosts)))
        host_info = {i: (name, os, active) for i, name, os, active in rows}

    q = select(DeviceUser).where(DeviceUser.source_id == source_id, DeviceUser.host_id.in_(hosts),
                                 DeviceUser.last_session_at >= since)
    observations = []
    aliases = set()
    async for u in (await db.stream_scalars(q.execution_options(yield_per=500))):
        name = host_info.get(u.host_id, ("", "", False))[0]
        possible = aliases_of_observation(u, hosts[u.host_id], name)
        if possible is not None:
            observations.append((u, possible))
            aliases.update(possible)
    by_alias = await directory_accounts(db, run.id, aliases)

    people = {}
    observed = defaultdict(lambda: defaultdict(set))
    conflicts = defaultdict(list)
    for u, possible in observations:
        accounts = {guid: a for alias in possible for guid, a in by_alias.get(alias, {}).items()}
        a = next(iter(accounts.values())) if len(accounts) == 1 else None
        if not a or not a.guid:
            conflicts[u.host_id].append(u.last_session_at)
            continue
        history = u.verified_observations or {}
        stamps = {t for stamp in history.get("stamps", ()) if (t := observation_at(stamp, since, poll))}
        if uncertain := observation_at(history.get("uncertain_at"), since, poll):
            conflicts[u.host_id].append(uncertain)
        exact = u.last_seen_at <= poll and u.identity_verified and u.last_session_at <= poll
        if (exact or stamps) and (a.privileged or a.category in {"admin", "service"} or a.spn):
            continue
        if not active_human(a, now):
            conflicts[u.host_id].append(u.last_session_at)
            continue
        if exact:
            stamps.add(u.last_session_at)
        else:
            conflicts[u.host_id].append(u.last_session_at)
        if stamps:
            people[a.guid] = a
            observed[u.host_id][a.guid].update(stamps)

    result = {}
    for host_id, found in observed.items():
        asset = hosts[host_id]
        _name, os, active = host_info.get(host_id, ("", "", False))
        can_assign = ready and active and not shared_reason(asset, os)
        candidate = choose_candidate(found, people, conflicts[host_id], poll, can_assign)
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
