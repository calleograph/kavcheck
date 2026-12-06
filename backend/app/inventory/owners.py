"""Подтверждённые владельцы и предложения по данным BI, AD и KSC."""
from __future__ import annotations

import asyncio
import logging
from datetime import timedelta
from uuid import uuid4

from sqlalchemy import exists, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from ..db import xact_lock
from ..devices.users import qualified_address
from ..employee_protection import service as protection
from ..models import AppSetting, InvAsset, InvDoc, InvDocItem, InvOwnerCandidate, InvPerson, KscSource, utcnow
from ..services.audit import write_audit
from ..services.jobs import JOBS
from ..services.resources import RES
from . import core as C, model as M, owner_bi, owner_evidence

KIND = "inv_owners"
POLICY = 4
INTERVAL = timedelta(minutes=30)
BATCH = 100
ACTOR = "KAV Checker (закрепление владельца)"
PUBLIC_FIELDS = ("name", "login", "basis", "days", "span_days", "automatic")
DOMAIN_HISTORY = "windows_logon"
log = logging.getLogger(__name__)


def eligible():
    open_doc = exists(select(1).select_from(InvDocItem).join(InvDoc, InvDoc.id == InvDocItem.doc_id)
                      .where(InvDocItem.asset_id == InvAsset.id, InvDoc.status.not_in(("done", "cancelled"))))
    return (InvAsset.st_cls.in_(M.ST_ACTIVE), InvAsset.cls.in_(M.COMPUTERS),
            InvAsset.ksc_link == "confirmed", InvAsset.ksc_host_id.is_not(None), InvAsset.transit_doc_id.is_(None),
            InvAsset.ksc_source_id.in_(select(KscSource.id).where(KscSource.is_active.is_(True))), ~open_doc)


async def candidate_rows(db, assets):
    versions = {a.id: a.version for a in assets if a.owner_id is None}
    if not versions:
        return {}
    rows = await db.scalars(select(InvOwnerCandidate).join(InvAsset, InvAsset.id == InvOwnerCandidate.asset_id)
                           .where(InvOwnerCandidate.asset_id.in_(versions), InvOwnerCandidate.expires_at > utcnow(),
                                  InvOwnerCandidate.asset_version == InvAsset.version, *eligible()))
    return {r.asset_id: r for r in rows if r.asset_version == versions[r.asset_id] and r.data.get("policy") == POLICY}


async def public_candidates(db, assets, can_use_source):
    rows = await candidate_rows(db, [a for a in assets if a.ksc_source_id and can_use_source(a.ksc_source_id)])
    return {i: {k: row.data[k] for k in PUBLIC_FIELDS} for i, row in rows.items()}


async def find_person(db, key, login, email, *, pending=()):
    terms = [InvPerson.ext_key == key]
    if login:
        terms.append(func.lower(InvPerson.login) == login)
    if email:
        terms.append(func.lower(InvPerson.email) == email)
    rows = [*(await db.scalars(select(InvPerson).where(or_(*terms)).limit(2))).all(), *pending]
    if not rows:
        return None, False
    person = rows[0]
    # Two distinct AD identifiers must never be merged through a reused email address.
    conflict = len(rows) > 1 or not person.active or (
        key.startswith("ad:") and person.source == "ad" and person.ext_key != key)
    return person, conflict


def new_person(data):
    person = InvPerson(name=data["name"][:300], login=data["login"][:256], email=data["email"][:320],
                       dept=data["department"][:300], title=data["title"][:300],
                       source=data["source"], ext_key=data["key"], active=True)
    person.search = C.person_search(person)
    return person


async def apply(db, asset, data, access, by, *, actor_id=None, manual=False, comment=""):
    """Call under an asset row lock. Return the assigned person or leave the card unchanged."""
    await xact_lock(db, "inventory:ad-owner")
    person, conflict = await find_person(db, data["key"], data["login"], data["email"])
    domain_assignment = not manual and data["via"] == DOMAIN_HISTORY
    if conflict or (asset.owner_id is not None and (
        not domain_assignment or asset.resp_id is not None or person is None or asset.owner_id != person.id
    )) or (
        asset.user_id is not None and (person is None or person.id != asset.user_id) and not manual
    ):
        return None
    if person is None:
        person = new_person(data)
        db.add(person)
        await db.flush()
    patch = {}
    if asset.owner_id is None:
        patch["owner_id"] = person.id
    if domain_assignment and asset.resp_id is None:
        patch["resp_id"] = person.id
    changes = await C.apply_changes(db, asset, patch, access, infer_manufacturer=False)
    basis = data["basis"]
    if data["days"]:
        basis += f". Дней наблюдений: {data['days']}, период: {data['span_days']} дн."
    await C.record(db, asset, C.kind_of(changes), changes, by, basis=basis, comment=comment)
    write_audit(db, actor_user_id=actor_id, actor=by, action="inv.asset.owner", target_type="inventory",
                target_id=str(asset.id), source_id=asset.ksc_source_id,
                details={"id": asset.id, "person_id": person.id, "via": data["via"], "fields": list(patch)})
    return person


def session_data(e):
    return {"name": e.full_name, "key": f"ad:{e.guid.casefold()}", "login": e.login.casefold(),
            "email": qualified_address(e.email), "department": e.department, "title": e.title,
            "source": "ad", "via": "ksc_history", "basis": "Наблюдения доменной учётной записи в KSC",
            "days": e.observed_days, "span_days": e.span_days, "automatic": e.automatic}


def bi_data(e):
    email = qualified_address(e.email)
    return {"name": e.name, "key": f"bi:{e.person_id}", "login": email, "email": email,
            "department": e.department, "title": e.title, "source": "bi", "via": "bi_confirmed",
            "basis": "Подтверждённая связь с владельцем из BI", "days": 0, "span_days": 0, "automatic": True}


async def prepare(db, source_id, assets, now):
    reviewed, disputed, rejected = await owner_evidence.workplace_candidates(db, source_id, assets, now)
    unowned = [a for a in assets if a.owner_id is None]
    unowned_ids = {a.id for a in unowned}
    bi, blocked = await owner_bi.candidates(db, source_id, [a.ksc_host_id for a in unowned], now=now)
    result = {i: {**session_data(e), "via": "workplace_review", "basis": "Подтверждённое рабочее место"}
              for i, e in reviewed.items() if i in unowned_ids}
    for a in unowned:
        if a.id in disputed or rejected.get(a.id) or a.ksc_host_id not in bi:
            continue
        data = bi_data(bi[a.ksc_host_id])
        known = result.get(a.id)
        if not known or (not known["automatic"] and data["email"] and data["email"] in (known["email"], known["login"])):
            result[a.id] = data
    fallback = [a for a in assets if not result.get(a.id, {}).get("automatic") and a.id not in disputed
                and a.cls in ("workstation", "laptop")]
    by_id = {a.id: a for a in fallback}
    logons, covered = await owner_evidence.logon_candidates(db, source_id, fallback, now)
    observed = await owner_evidence.session_candidates(
        db, source_id, [a for a in fallback if a.id not in covered and a.owner_id is None], now)
    for i, e in (logons | observed).items():
        if e.guid not in rejected.get(i, ()):
            data = session_data(e)
            if i in logons:
                data.update(via=DOMAIN_HISTORY, basis="Журнал входов Windows (событие 4624)")
            data["automatic"] &= by_id[i].ksc_host_id not in blocked and not rejected.get(i)
            known = result.get(i)
            if not known or (data["key"] == known["key"] and (data["automatic"] or data["days"])):
                result[i] = data
    return result


async def collect(sm, lease, source_id):
    count = assigned = suggested = cursor = 0
    access = C.Access(frozenset({"people"}))
    while True:
        async with sm() as db:
            await xact_lock(db, f"inventory:logons:{source_id}")
            await xact_lock(db, "employee_workplace_decisions")
            await xact_lock(db, "inventory:ad-owner")
            assets = list(await db.scalars(select(InvAsset).where(
                InvAsset.ksc_source_id == source_id, InvAsset.id > cursor, *eligible(),
                or_(InvAsset.owner_id.is_(None),
                    InvAsset.cls.in_(("workstation", "laptop")) & InvAsset.resp_id.is_(None)),
            ).order_by(InvAsset.id).limit(BATCH).with_for_update()))
            if not assets:
                break
            cursor = assets[-1].id
            now = utcnow()
            proposals = await prepare(db, source_id, assets, now)
            current = {row.asset_id: row for row in await db.scalars(
                select(InvOwnerCandidate).where(InvOwnerCandidate.asset_id.in_([a.id for a in assets])))}
            changed = 0
            for asset in assets:
                data = proposals.get(asset.id)
                previous = current.get(asset.id)
                person = await apply(db, asset, data, access, ACTOR) if data and data["automatic"] else None
                if person:
                    changed += 1
                if data and not person and asset.owner_id is None and data["login"] and not (
                    data["via"] == DOMAIN_HISTORY and data["automatic"]
                ):
                    data = {**data, "automatic": False, "policy": POLICY}
                    expires = now + INTERVAL * 4
                    if previous:
                        previous.asset_version, previous.expires_at, previous.data = asset.version, expires, data
                    else:
                        db.add(InvOwnerCandidate(asset_id=asset.id, asset_version=asset.version, expires_at=expires, data=data))
                    suggested += 1
                elif previous:
                    await db.delete(previous)
            if changed:
                await protection.request_refresh(db)
            await lease.fence(db)
            await db.commit()
            assigned += changed
            count += len(assets)
        await lease.stage("Закрепление владельцев", str(count))
        await RES.breathe("закрепление владельцев")
    return {"checked": count, "assigned": assigned, "suggested": suggested}


async def request_after_import(db, source_id):
    """Отметка сохраняется вместе с импортом и переживает перезапуск worker."""
    insert = sqlite_insert if db.get_bind().dialect.name == "sqlite" else pg_insert
    values = {"value": {"id": uuid4().hex}, "updated_at": utcnow()}
    await db.execute(insert(AppSetting).values(group=f"owq:{source_id}", **values)
                     .on_conflict_do_update(index_elements=["group"], set_=values))


async def _work_state(db, source_id):
    row = await db.get(AppSetting, f"own:{source_id}")
    request = await db.get(AppSetting, f"owq:{source_id}")
    marker = request.value["id"] if request else ""
    state = row.value if row else {}
    at = protection.stamp(state.get("at"))
    due = (state.get("policy") != POLICY or state.get("request", "") != marker
           or not at or utcnow() >= at + INTERVAL)
    return due, marker


async def tick(sm, journal):
    async with sm() as db:
        sources = (await db.execute(select(KscSource.id, KscSource.name).where(KscSource.is_active.is_(True)))).all()
    for source_id, name in sources:
        key = f"own:{source_id}"
        try:
            async with sm() as db:
                due, _ = await _work_state(db, source_id)
                if not due:
                    continue
            async with JOBS.run_heavy(KIND, str(source_id), task="закрепление владельцев") as lease:
                if lease is None:
                    continue
                async with sm() as db:
                    due, marker = await _work_state(db, source_id)
                    if not due:
                        continue
                totals = await collect(sm, lease, source_id)
                async with sm() as db:
                    row = await db.get(AppSetting, key)
                    state = {"at": utcnow().isoformat(), "policy": POLICY, "request": marker, **totals}
                    if row:
                        row.value = state
                    else:
                        db.add(AppSetting(group=key, value=state))
                    await lease.fence(db)
                    await db.commit()
                await journal.emit("inventory", KIND, source=name, message=f"Закреплено владельцев: {totals['assigned']}", data=totals)
        except Exception:
            log.exception("Не удалось обработать владельцев инвентаризации для источника %s", source_id)


async def loop(sm, journal):
    while True:
        try:
            await tick(sm, journal)
        except Exception:
            log.exception("Не удалось запустить закрепление владельцев")
        await asyncio.sleep(60)
