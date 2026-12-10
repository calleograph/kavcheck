"""Снимок городов AD. Открытие карточки и расчёт географии читают только PostgreSQL."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from collections import defaultdict
from datetime import timedelta
from uuid import UUID

from sqlalchemy import delete, insert, or_, select

from ..ad import client as A
from ..ad import filters as F
from ..auth.ldap import LdapError
from ..db import xact_lock
from ..devices.users import qualified_address
from ..inventory.place_names import place_labels
from ..models import AdCityIdentity, AdCityState, LdapConnection, utcnow
from ..services.jobs import JOBS
from ..services.resources import RES

log = logging.getLogger("app.adaudit.city")
INTERVAL = timedelta(hours=1)
RETRY = timedelta(minutes=10)
MAX_USERS = 300_000
BATCH = 1000


def scope(cfg):
    fields = (cfg.protocol, cfg.host, cfg.port, cfg.base_dn, cfg.user_filter, cfg.domain_dns, cfg.netbios, cfg.login_attribute)
    return hashlib.sha256(repr(fields).encode()).hexdigest()


def read(cfg):
    login_attr = cfg.login_attribute if cfg.login_attribute and not F.is_secret(cfg.login_attribute) else "sAMAccountName"
    attrs = list(dict.fromkeys(["objectGUID", "userPrincipalName", "mail", login_attr, "sAMAccountName", "l", "c", "st"]))
    flt = cfg.user_filter or "(&(objectCategory=person)(objectClass=user))"
    rows, partial = A.run_search(cfg, cfg.base_dn, flt.replace("{login}", "*"), attrs, max_n=MAX_USERS, page=1000, time_limit=180)
    if partial or not rows:
        return None
    data = {}
    for entry in rows:
        values = F.values(entry)
        try:
            guid = str(UUID(F.first(values, "objectGUID")))
        except ValueError:
            return None
        country = F.first(values, "c").strip().upper()
        upn, mail = (qualified_address(F.first(values, field)) for field in ("userPrincipalName", "mail"))
        login = (F.first(values, login_attr) or F.first(values, "sAMAccountName")).strip().casefold()
        result = {
            "guid": guid,
            "upn": upn if len(upn) <= 320 else "",
            "mail": mail if len(mail) <= 320 else "",
            "login": login if len(login) <= 256 else "",
            "city": F.first(values, "l").strip()[:200],
            "country_code": country if re.fullmatch(r"[A-Z]{2}", country) else "",
            "region": F.first(values, "st").strip()[:200],
        }
        if guid in data and data[guid] != result:
            return None
        data[guid] = result
    return list(data.values())


def due(state, signature, now):
    if not state or state.attempted_scope != signature:
        return True
    interval = INTERVAL if state.last_good_at == state.last_attempt_at else RETRY
    return state.last_attempt_at + interval <= now


async def refresh(sm, cfg, journal, now):
    connection_id = UUID(cfg.id)
    signature = scope(cfg)
    async with sm() as db:
        if not due(await db.get(AdCityState, connection_id), signature, now):
            return
    async with JOBS.run_heavy("ad_city", cfg.id, "чтение городов из AD", task="Города сотрудников AD", lane="bi") as lease:
        if lease is None:
            return
        async with sm() as db:
            if not due(await db.get(AdCityState, connection_id), signature, now):
                return
        try:
            rows = await asyncio.to_thread(read, cfg)
        except LdapError:
            rows = None
        await lease.stage("сохранение городов из AD")
        async with sm() as db:
            conn = await db.get(LdapConnection, connection_id)
            if not conn or not conn.enabled or scope(conn) != signature:
                return
            await xact_lock(db, f"ad-city:{connection_id}")
            await lease.fence(db)
            state = await db.get(AdCityState, connection_id)
            if state is None:
                state = AdCityState(connection_id=connection_id)
                db.add(state)
            state.attempted_scope, state.last_attempt_at = signature, now
            if rows is not None:
                await db.execute(delete(AdCityIdentity).where(AdCityIdentity.connection_id == connection_id))
                for i in range(0, len(rows), BATCH):
                    await db.execute(insert(AdCityIdentity), [{"connection_id": connection_id, **r} for r in rows[i:i + BATCH]])
                    lease.touch()
                    await RES.breathe("сохранение городов из AD")
                state.scope, state.last_good_at = signature, now
            await db.commit()
        if rows is None and journal is not None:
            await journal.emit("adaudit", "ad_city_partial", level="warn",
                               message="Города AD прочитать не удалось. Сохранён последний полный снимок.", source=cfg.name)


async def loop(sm, ldap, journal):
    await asyncio.sleep(15)
    while True:
        try:
            async with sm() as db:
                bundle = await ldap.ca_bundle(db)
                configs = [ldap.config(c, bundle) for c in await ldap.connections(db) if c.enabled and c.host]
            for cfg in configs:
                try:
                    await refresh(sm, cfg, journal, utcnow())
                except Exception:
                    log.exception("Не удалось обновить снимок городов AD")
        except Exception:
            log.exception("Не удалось прочитать список подключений для снимка городов AD")
        await asyncio.sleep(300)


def owner_guid(person):
    prefix, _, value = person.ext_key.partition(":")
    if prefix != "ad":
        return ""
    try:
        return str(UUID(value))
    except ValueError:
        return ""


def domain_login(value):
    realm, sep, login = value.strip().casefold().partition("\\")
    return (realm, login) if sep and realm and login and not re.search(r"[\\@\s]", realm + login) else ("", "")


async def cities_for_owners(db, people) -> dict:
    people = [person for person in people if person and person.active]
    if not people:
        return {}
    rows = (await db.execute(select(LdapConnection, AdCityState)
                              .outerjoin(AdCityState, AdCityState.connection_id == LdapConnection.id)
                              .where(LdapConnection.enabled.is_(True), LdapConnection.host != ""))).all()
    conns = {c.id: c for c, st in rows if st and st.last_good_at and st.scope == scope(c)}
    if not conns:
        return {}
    by_guid, by_address, by_login = defaultdict(list), defaultdict(list), defaultdict(list)
    keys = [(p.id, owner_guid(p), {qualified_address(p.login), qualified_address(p.email)} - {""}, domain_login(p.login)) for p in people]
    guids = {g for _, g, _, _ in keys if g}
    # Пока домен не прочитан полностью, совпадение адреса между доменами исключить нельзя.
    all_ready = len(conns) == len(rows)
    aliases = {a for _, g, addresses, _ in keys if not g for a in addresses} if all_ready else set()
    logins = {login for _, g, _, (_, login) in keys if not g and login} if all_ready else set()
    model = AdCityIdentity
    q = select(model).where(model.connection_id.in_(conns), or_(
        model.guid.in_(guids), model.upn.in_(aliases), model.mail.in_(aliases), model.login.in_(logins)))
    for row in await db.scalars(q):
        by_guid[row.guid].append(row)
        for value in {row.upn, row.mail} & aliases:
            by_address[value].append(row)
        if row.login in logins:
            conn = conns[row.connection_id]
            for realm in {conn.domain_dns.casefold(), conn.netbios.casefold()} - {""}:
                by_login[(realm, row.login)].append(row)
    result = {}
    for person_id, guid, addresses, login in keys:
        found = by_guid[guid] if guid else [r for a in addresses for r in by_address[a]] + by_login[login]
        if len({r.guid for r in found}) != 1:
            continue
        places = {}
        for row in found:
            name, country, region = place_labels(row.city, row.country_code, row.region)
            if not name and row.region:
                # Москва одновременно город и субъект РФ. Остальные регионы не указывают город.
                regional = place_labels(row.region, row.country_code, "")
                if regional[:2] == ("Москва", "Россия"):
                    name, country, region = regional
            code = "RU" if country == "Россия" else row.country_code
            places[name.casefold(), code, region.casefold()] = {"city": name, "country_code": code, "region": region}
        if len(places) == 1 and (place := next(iter(places.values())))["city"]:
            result[person_id] = place
    return result
