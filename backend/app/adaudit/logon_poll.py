"""Фоновый опрос дат входа в AD. Значения атрибутов не заменяют журнал событий."""
from __future__ import annotations

import asyncio
import hashlib
import logging
from dataclasses import replace
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import delete, select, tuple_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from ..ad import client as C
from ..ad import filters as F
from ..auth.ldap import LdapError
from ..inventory.logon_import import EVENT_RETENTION
from ..models import AdLogonObservation, AdLogonPollState, InvLogonEvent, utcnow
from ..services.jobs import JOBS
from ..services.resources import RES
from .collect import discover_dcs
from .service import AuditError

log = logging.getLogger("app.adaudit.logon_poll")
INTERVAL = timedelta(hours=1)
OVERLAP = timedelta(minutes=5)
REPLICATION_OVERLAP = timedelta(days=1)
MAX_CATCHUP = timedelta(days=1)
RETAIN = timedelta(days=90)
MAX_ROWS = 50_000


def observations(cfg, ldap_filter: str, dc: str, begin: datetime, end: datetime) -> tuple[list[dict], bool]:
    attr = "lastLogon" if dc else "lastLogonTimestamp"
    base = cfg.user_filter or "(&(objectCategory=person)(objectClass=user))"
    flt = f"(&{base}{ldap_filter}({attr}>={F.to_filetime(begin)})({attr}<={F.to_filetime(end)}))"
    login_attr = "sAMAccountName" if not cfg.login_attribute or F.is_secret(cfg.login_attribute) else cfg.login_attribute
    name_attr = "displayName" if not cfg.display_name_attribute or F.is_secret(cfg.display_name_attribute) else cfg.display_name_attribute
    attrs = list(dict.fromkeys([attr, "objectGUID", "objectSid", "sAMAccountName", "displayName", "cn", login_attr, name_attr]))
    rows, partial = C.run_search(replace(cfg, host=dc) if dc else cfg, cfg.base_dn, flt, attrs,
                                 max_n=MAX_ROWS, page=1000, time_limit=90)
    result = []
    for row in rows:
        v = F.values(row)
        stamp = F.filetime(F.first(v, attr))
        guid = F.first(v, "objectGUID")
        if not (guid and stamp):
            partial = True
            continue
        at = datetime.fromisoformat(stamp)
        if not begin <= at <= end:
            continue
        result.append({"guid": guid[:40], "at": at, "source": "dc" if dc else "llt", "dc": dc,
                       "domain": (cfg.domain_dns or cfg.base_dn)[:500],
                       "sid": F.first(v, "objectSid")[:190],
                       "login": (F.first(v, login_attr) or F.first(v, "sAMAccountName"))[:256],
                       "name": (F.first(v, name_attr) or F.first(v, "displayName") or F.first(v, "cn"))[:300],
                       "ou": F.ou_path(str(row.get("dn") or ""))[:1000]})
    return result, partial


async def persist(sm, lease, connection_id, rows):
    if not rows:
        return
    async with sm() as db:
        await lease.fence(db)
        insert = pg_insert if db.bind.dialect.name == "postgresql" else sqlite_insert
        stmt = insert(AdLogonObservation).on_conflict_do_nothing(
            index_elements=["connection_id", "guid", "at", "source", "dc"])
        for offset in range(0, len(rows), 1000):
            await db.execute(stmt, [{"connection_id": connection_id, **row} for row in rows[offset:offset + 1000]])
        await db.commit()


async def collect(sm, lease, cfg, ldap_filter, per_dc, now, prior):
    scope = hashlib.sha256(repr((cfg.host, cfg.port, cfg.protocol, cfg.base_dn, cfg.user_filter, ldap_filter)).encode()).hexdigest()
    prior = prior if prior.get("scope") == scope else {}
    cursors = (prior.get("cursors") or {}).copy()
    first = (prior.get("first") or {}).copy()
    errors = {}
    dcs, discovery_complete = [], False
    if per_dc:
        await lease.stage("поиск контроллеров домена")
        try:
            dcs, partial = await asyncio.to_thread(discover_dcs, cfg)
            discovery_complete = bool(dcs) and not partial
            if not discovery_complete:
                errors["discovery"] = "Перечень контроллеров не получен полностью"
        except LdapError as exc:
            errors["discovery"] = exc.message
            dcs = prior.get("dcs", [])
    end = now.replace(microsecond=0)
    ok, gaps = [], []
    began, replicated_ok = {}, False
    connection_id = UUID(cfg.id)
    for dc in [*dcs, ""]:
        if not dc and discovery_complete and len(ok) == len(dcs):
            break
        label = dc or "replicated"
        await lease.stage("опрос дат входа", dc or "lastLogonTimestamp")
        cursor = datetime.fromisoformat(cursors[label]) if label in cursors else end - INTERVAL
        floor = end - MAX_CATCHUP
        begin = max(floor, cursor - (OVERLAP if dc else REPLICATION_OVERLAP))
        if cursor < floor:
            gaps.append(label)
        began[label] = begin.isoformat()
        try:
            rows, partial = await asyncio.to_thread(observations, cfg, ldap_filter, dc, begin, end)
            await persist(sm, lease, connection_id, rows)
            if partial:
                errors[label] = "Каталог вернул неполную выборку дат входа"
            else:
                cursors[label] = end.isoformat()
                if label not in first or label in gaps:
                    first[label] = begin.isoformat()
                if dc:
                    ok.append(dc)
                else:
                    replicated_ok = True
        except LdapError as exc:
            errors[label] = exc.message
        await RES.breathe("опрос журнала входов AD")
    return {"scope": scope, "dcs": dcs, "ok": ok, "errors": errors, "cursors": cursors, "first": first,
            "begin": began, "finished": end.isoformat(), "gaps": gaps, "replicated_ok": replicated_ok,
            "replicated_attempted": "replicated" in began, "discovery_complete": discovery_complete, "per_dc": per_dc}


async def tick(audit, now=None):
    now = now or utcnow()
    cfg = await audit.cfg()
    try:
        ldap = await audit._ldap_cfg(cfg)
    except AuditError:
        return
    key = UUID(ldap.id)
    sm = audit._sm
    async with sm() as db:
        state = await db.get(AdLogonPollState, key)
        if state and state.last_attempt_at + INTERVAL > now:
            return
    async with JOBS.run_heavy("ad_logon_poll", str(key), "опрос дат входа", task="Аудит домена: даты входа", lane="bi") as lease:
        if lease is None:
            return
        async with sm() as db:
            state = await db.get(AdLogonPollState, key)
            if state and state.last_attempt_at + INTERVAL > now:
                return
            prior = state.coverage if state else {}
        coverage = await collect(sm, lease, ldap, cfg.ldap_filter, cfg.per_dc_logon, now, prior)
        async with sm() as db:
            await lease.fence(db)
            state = await db.get(AdLogonPollState, key)
            if state is None:
                state = AdLogonPollState(connection_id=key)
                db.add(state)
            state.domain = (ldap.domain_dns or ldap.base_dn)[:500]
            state.last_attempt_at = now
            state.coverage = coverage
            if coverage["replicated_ok"] or coverage["ok"]:
                state.last_success_at = now
            await db.commit()
        if coverage["errors"]:
            await audit._emit("logon_poll_partial", "Даты входа AD получены не полностью. Подробности — в охвате опроса.", level="warn")


async def prune(sm, now=None):
    now = now or utcnow()
    ad = AdLogonObservation
    windows = InvLogonEvent
    tables = ((ad, (ad.connection_id, ad.guid, ad.at, ad.source, ad.dc), RETAIN),
              (windows, (windows.id,), EVENT_RETENTION))
    async with JOBS.run("ad_logon_retention", "", "срок хранения истории входов") as lease:
        if lease is None:
            return
        for model, columns, retention in tables:
            expired = select(*columns).where(model.at < now - retention).order_by(model.at, *columns).limit(10_000)
            stmt = delete(model).where(tuple_(*columns).in_(expired)).execution_options(synchronize_session=False)
            while True:
                async with sm() as db:
                    await lease.fence(db)
                    result = await db.execute(stmt)
                    await db.commit()
                if result.rowcount < 10_000:
                    break
                lease.touch()
                await RES.breathe("срок хранения истории входов")

async def loop(audit):
    await asyncio.sleep(30)
    next_cleanup = utcnow()
    while True:
        try:
            if utcnow() >= next_cleanup:
                await prune(audit._sm)
                next_cleanup = utcnow() + INTERVAL
            await tick(audit)
        except Exception:
            log.exception("Опрос дат входа Active Directory завершился ошибкой")
        await asyncio.sleep(300)
