"""Журнал входов Windows, наблюдения KSC и решения администратора из рабочих мест."""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select

from app.api import inv_dirs
from app.devices.users import record_verified_observations
from app.inventory import owners
from app.inventory.owner_evidence import session_candidates, sid_digest, workplace_candidates
from app.models import (AdAuditAccount, AdAuditRun, DevicesState, DeviceUser, EmployeeWorkplaceDecision, InvAsset,
                        InvHistory, InvLogonHistory, KscSource, LdapConnection, ZcHost, ZcSource)
from tests.conftest import login
from tests.test_inventory_logon_import import PATH, event, events
from tests.test_inventory_owners import Lease

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
POLL = NOW - timedelta(hours=2)
DOMAIN = "example.local"
DN = "DC=example,DC=local"
FULL_MONTH = [0, 3, 5, 11, 16, 20, 27, 30]


async def directory(db):
    run = AdAuditRun(started_at=NOW - timedelta(days=2), finished_at=NOW - timedelta(days=1), status="ok")
    db.add_all([run, LdapConnection(name="Example directory", host=DOMAIN, base_dn=DN, domain_dns=DOMAIN, netbios="EXAMPLE")])
    await db.flush()
    accounts = [
        AdAuditAccount(run_id=run.id, guid=str(uuid4()), name="Alpha Example", login="alpha", upn=f"alpha@{DOMAIN}",
                       mail=f"staff-alpha@{DOMAIN}", department="Engineering", dn=f"CN=Alpha,{DN}"),
        AdAuditAccount(run_id=run.id, guid=str(uuid4()), name="Bravo Example", login="bravo", dn=f"CN=Bravo,{DN}"),
        AdAuditAccount(run_id=run.id, guid=str(uuid4()), name="Example Admin", login="example-admin", dn=f"CN=Admin,{DN}",
                       privileged=["Domain Admins"]),
    ]
    db.add_all(accounts)
    await db.flush()
    return run, accounts


async def source(db, number=1, *, hostname="pc-example", cls="workstation"):
    sid = uuid4()
    db.add(KscSource(id=sid, name=f"Example source {number}", host=DOMAIN, database="example", username="exampleReader"))
    await db.flush()
    asset = InvAsset(inv_no=f"EXAMPLE-{number}", name=hostname, hostname=hostname, cls=cls, st_cls="use",
                     ksc_source_id=sid, ksc_host_id=21, ksc_link="confirmed")
    state = DevicesState(source_id=sid, first_poll_at=POLL - timedelta(days=50), polled_at=POLL)
    db.add_all([asset, state, ZcSource(source_id=sid, gen=2, built_at=POLL),
                ZcHost(source_id=sid, host_id=21, gen=2, name=hostname, os="Windows 11", active=True)])
    await db.flush()
    return sid, asset, state


def observation(sid, login, days, *, domain="EXAMPLE", kind="user", verified=True, resolved=True):
    stamps = [POLL - timedelta(days=n) for n in days]
    return DeviceUser(source_id=sid, host_id=21, user_key=login, login=login, domain=domain, kind=kind, resolved=resolved,
                      last_seen_at=max(stamps), last_session_at=max(stamps), identity_verified=verified,
                      verified_observations={"stamps": [t.isoformat() for t in stamps]} if verified else None)


def logon(sid, day, login="alpha", domain="EXAMPLE"):
    return {"at": (POLL - timedelta(days=day)).isoformat(), "sid": sid, "domain": domain, "login": login}


async def test_archive_assigns_owner_and_responsible_on_first_pass_without_polling(app, client, monkeypatch):
    await login(client, "admin", "Admin-Passw0rd-123")
    monkeypatch.setattr(owners, "utcnow", lambda: NOW)
    monkeypatch.setattr(inv_dirs, "utcnow", lambda: NOW)
    async with app.state.session_maker() as db:
        _, (alpha, _bravo, admin) = await directory(db)
        sid, asset, state = await source(db)
        asset_id, host = asset.id, asset.hostname
        alpha.sid = "S-1-5-21-1001-1002-1003-1100"
        admin.sid = "S-1-5-21-1001-1002-1003-1101"
        alpha_sid, admin_sid = alpha.sid, admin.sid
        await db.delete(state)
        await db.commit()
    start, end = POLL - timedelta(days=21), POLL + timedelta(minutes=1)
    payload = events(
        *(event(POLL - timedelta(days=day), host=host, user="alpha", sid=alpha_sid) for day in (0, 5, 11, 16, 21)),
        event(POLL - timedelta(days=2), host=host, user="example-admin", sid=admin_sid),
        event(POLL - timedelta(days=1), host=host, user="alpha", sid="S-1-5-21-1004-1005-1006-1100", domain=host),
    )
    upload = await client.post(PATH, params={"source_id": str(sid), "from_at": start.isoformat(),
                                            "to_at": end.isoformat(), "complete": "true"}, content=payload)
    assert upload.status_code == 200 and upload.json()["hosts"] == 1
    assert await owners.collect(app.state.session_maker, Lease(), sid) == {"checked": 1, "assigned": 1, "suggested": 0}
    async with app.state.session_maker() as db:
        asset = await db.get(InvAsset, asset_id)
        assert asset.owner_id and asset.resp_id == asset.owner_id
        record = await db.scalar(select(InvHistory).where(InvHistory.asset_id == asset.id))
        assert record.changes and "4624" in record.basis and "21 дн." in record.basis


async def test_archive_conflicts_and_short_coverage_cannot_be_overridden_by_same_ksc_session(app):
    async with app.state.session_maker() as db:
        run, (alpha, bravo, _admin) = await directory(db)
        sid, asset, _state = await source(db)
        alpha.sid = "S-1-5-21-1001-1002-1003-1100"
        bravo.sid = "S-1-5-21-1001-1002-1003-1102"
        full = [logon(alpha.sid, day) for day in (0, 5, 11, 16, 21)]
        archive = InvLogonHistory(source_id=sid, host_id=21, from_at=POLL - timedelta(days=22),
                                  to_at=POLL + timedelta(minutes=1), observations=full)
        db.add_all([archive, observation(sid, "alpha", FULL_MONTH)])
        await db.flush()

        async def prepared():
            return (await owners.prepare(db, sid, [asset], NOW)).get(asset.id)

        assert (await prepared())["automatic"]
        for competitor in (bravo.sid, "S-1-5-21-1004-1005-1006-1100"):
            archive.observations = [*full, logon(competitor, 16, "bravo")]
            await db.flush()
            proposal = await prepared()
            assert proposal["via"] == owners.DOMAIN_HISTORY and not proposal["automatic"]
        archive.observations = [logon(bravo.sid, 0, "bravo"), full[0]]
        await db.flush()
        assert await prepared() is None
        archive.observations = full
        archive.from_at = POLL - timedelta(days=20)
        await db.flush()
        assert not (await prepared())["automatic"]
        archive.from_at = POLL - timedelta(days=22)
        run.coverage = {"privileged_groups_complete": False}
        await db.flush()
        assert not (await prepared())["automatic"]


async def test_exclusive_month_excludes_transitive_admin_local_service_and_other_ksc_source(app):
    async with app.state.session_maker() as db:
        _, (alpha, *_others) = await directory(db)
        sid, asset, _ = await source(db)
        another, _asset, _ = await source(db, 2)
        db.add_all([observation(sid, "alpha", FULL_MONTH), observation(sid, "example-admin", [0, 10]),
                    observation(sid, "local-example", [0], domain="локальная", verified=False),
                    observation(sid, "svc-example", [0], kind="service"), observation(another, "bravo", FULL_MONTH)])
        await db.flush()
        found = (await session_candidates(db, sid, [asset], NOW))[asset.id]
        assert found.guid == alpha.guid
        assert found.full_name == "Alpha Example" and found.login == f"alpha@{DOMAIN}"
        assert found.department == "Engineering" and found.email == f"staff-alpha@{DOMAIN}"
        assert not found.automatic and found.observed_days == 8 and found.span_days == 30


async def test_ongoing_polled_session_suggests_but_never_assigns(app):
    async with app.state.session_maker() as db:
        _, (alpha, *_others) = await directory(db)
        sid, asset, _ = await source(db)
        best = observation(sid, "alpha", FULL_MONTH)
        second = observation(sid, "bravo", [14])
        db.add_all([best, second])
        await db.flush()

        async def candidate():
            return (await session_candidates(db, sid, [asset], NOW))[asset.id]

        for conflict in (second, observation(sid, "unknown", [4], verified=False, resolved=False),
                         observation(sid, "bravo", [4], domain="", verified=False)):
            db.add(conflict)
            await db.flush()
            result = await candidate()
            assert result.guid == alpha.guid and result.span_days == 30 and not result.automatic
            await db.delete(conflict)
            await db.flush()

        best.verified_observations = observation(sid, "alpha", [0, 5, 10, 15, 20]).verified_observations
        await db.flush()
        assert (await candidate()).span_days == 20 and not (await candidate()).automatic
        older = observation(sid, "bravo", [23])
        db.add(older)
        best.verified_observations = observation(sid, "alpha", [0, 5, 11, 16, 21]).verified_observations
        await db.flush()
        assert (await candidate()).span_days == 21 and not (await candidate()).automatic
        await db.delete(older)
        best.verified_observations = observation(sid, "alpha", [0, 2, 20, 30]).verified_observations
        await db.flush()
        assert not (await candidate()).automatic


async def test_sid_attests_short_domain_login_and_admin_without_upn(app):
    async with app.state.session_maker() as db:
        _, (alpha, _bravo, admin) = await directory(db)
        sid, asset, _ = await source(db)
        alpha.sid = "S-1-5-21-1001-1002-1003-1100"
        admin.sid = "S-1-5-21-1001-1002-1003-1101"
        a = observation(sid, alpha.login, [0, 5, 11, 16, 21], domain="", verified=False)
        b = observation(sid, admin.login, [0], domain="", verified=False)
        a.verified_observations = {"sid_hash": sid_digest(alpha.sid), "sid_stamps": [
            (POLL - timedelta(days=day)).isoformat() for day in (0, 5, 11, 16, 21)]}
        b.verified_observations = {"sid_hash": sid_digest(admin.sid), "sid_stamps": [POLL.isoformat()]}
        local_system = observation(sid, "unknown", [0], domain="", verified=False, resolved=False)
        local_system.verified_observations = {"sid_hash": sid_digest("S-1-5-18")}
        db.add_all([a, b, local_system])
        await db.flush()
        result = (await session_candidates(db, sid, [asset], NOW))[asset.id]
        assert result.guid == alpha.guid and not result.automatic
        a.verified_observations = {**a.verified_observations, "sid_hash": sid_digest("S-1-5-21-1001-1002-1003-1102")}
        await db.flush()
        assert not await session_candidates(db, sid, [asset], NOW)


async def test_unqualified_inactive_and_conflicting_aliases_are_never_suggestions(app):
    async with app.state.session_maker() as db:
        run, (alpha, bravo, _administrator) = await directory(db)
        sid, asset, _ = await source(db)
        active = observation(sid, "alpha", FULL_MONTH, domain="", verified=False)
        inactive = observation(sid, "bravo", FULL_MONTH)
        bravo.enabled = False
        db.add_all([active, inactive])
        await db.flush()
        assert await session_candidates(db, sid, [asset], NOW) == {}
        active.domain = "EXAMPLE"
        active.identity_verified = True
        active.verified_observations = {"upn": alpha.upn}
        db.add(AdAuditAccount(run_id=run.id, guid=str(uuid4()), name="Other Example", login="alpha", dn=f"CN=Other,{DN}"))
        await db.flush()
        assert await session_candidates(db, sid, [asset], NOW) == {}


async def test_local_alias_and_generic_directory_record_are_never_suggestions(app):
    async with app.state.session_maker() as db:
        _, (alpha, bravo, _administrator) = await directory(db)
        sid, asset, _ = await source(db, hostname="pc-example.example.local")
        local = observation(sid, "alpha", FULL_MONTH, domain="PC-EXAMPLE.EXAMPLE.LOCAL")
        local.verified_observations = {**local.verified_observations, "upn": alpha.upn}
        generic = observation(sid, "bravo", FULL_MONTH)
        bravo.name = "Reception"
        db.add_all([local, generic])
        await db.flush()
        assert await session_candidates(db, sid, [asset], NOW) == {}

        # A domain-shaped UPN by itself does not attest a record outside the directory domain.
        local.domain = "EXAMPLE"
        alpha.dn = "CN=Alpha"
        await db.flush()
        assert await session_candidates(db, sid, [asset], NOW) == {}

        alpha.dn = f"CN=Alpha,{DN}"
        await db.flush()
        found = (await session_candidates(db, sid, [asset], NOW))[asset.id]
        assert found.guid == alpha.guid and not found.automatic

        # A genuinely personal account with a short display name can have a personnel profile.
        bravo.department, bravo.title = "Operations", "Coordinator"
        await db.delete(local)
        await db.flush()
        found = (await session_candidates(db, sid, [asset], NOW))[asset.id]
        assert found.guid == bravo.guid and not found.automatic


async def test_completed_ambiguous_poll_blocks_assignment_after_identity_recovers(app):
    async with app.state.session_maker() as db:
        await directory(db)
        sid, asset, _ = await source(db)
        account = observation(sid, "alpha", FULL_MONTH)
        db.add(account)
        uncertain = POLL - timedelta(days=1)
        account.last_session_at = account.last_seen_at = uncertain
        account.identity_verified = False
        await db.flush()
        await record_verified_observations(db, sid, uncertain, None)
        await db.refresh(account)
        assert account.verified_observations["uncertain_at"] == uncertain.isoformat()
        account.last_session_at = account.last_seen_at = POLL
        account.identity_verified = True
        await db.flush()
        result = (await session_candidates(db, sid, [asset], NOW))[asset.id]
        assert result.span_days == 30 and not result.automatic


async def test_workplace_decisions_resolve_current_account_and_report_conflicts(app):
    async with app.state.session_maker() as db:
        _, (alpha, bravo, _admin) = await directory(db)
        sid, asset, _ = await source(db)
        before = EmployeeWorkplaceDecision(person_id=alpha.guid, device_id=f"inv:{asset.id}", decision="rejected", decided_at=POLL)
        after = EmployeeWorkplaceDecision(person_id=alpha.guid, device_id=f"ksc:{sid}:21", decision="confirmed", decided_at=NOW)
        other = EmployeeWorkplaceDecision(person_id=bravo.guid, device_id=f"ksc:{sid}:21", decision="confirmed", decided_at=NOW)
        db.add_all([before, after, other])
        await db.flush()
        assert await workplace_candidates(db, sid, [asset], NOW) == ({}, {asset.id}, {})
        other.decision = "rejected"
        await db.flush()
        found, conflicts, rejected = await workplace_candidates(db, sid, [asset], NOW)
        assert found[asset.id].guid == alpha.guid and not found[asset.id].automatic
        assert not conflicts and rejected == {asset.id: {bravo.guid}}
        after.decision = "assigned"
        await db.flush()
        found, _, _ = await workplace_candidates(db, sid, [asset], NOW)
        assert found[asset.id].automatic
