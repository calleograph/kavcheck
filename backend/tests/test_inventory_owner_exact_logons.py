"""Назначение владельца по точным событиям 4624 без полного архива."""
from datetime import timedelta

from sqlalchemy import select

from app.api import adaudit_ingest
from app.inventory import logon_import, owners
from app.inventory.owner_evidence import logon_candidates
from app.models import InvAsset, InvHistory, InvLogonHistory, ZcHost
from tests.conftest import login
from tests.test_inventory_logon_import import event, events
from tests.test_inventory_owner_evidence import NOW, POLL, directory, source
from tests.test_inventory_owners import Lease

ALPHA = "S-1-5-21-9-8-7-1000"
BRAVO = "S-1-5-21-9-8-7-1001"
ADMIN = "S-1-5-21-9-8-7-1002"
HOST = "pc-example.example.local"
DAYS = (21, 16, 11, 5, 0)


def record(record_id, day, *, sid=ALPHA, logon_type=2, computer=HOST, login_name="alpha", domain="EXAMPLE"):
    return {"record_id": record_id, "computer": computer, "at": POLL - timedelta(days=day),
            "sid": sid, "login": login_name, "domain": domain, "ip": "", "logon_type": logon_type}


async def test_exact_xml_assignment_ignores_network_and_admin_logons(client, app, monkeypatch):
    await login(client, "admin", "Admin-Passw0rd-123")
    monkeypatch.setattr(adaudit_ingest, "utcnow", lambda: NOW)
    monkeypatch.setattr(owners, "utcnow", lambda: NOW)
    async with app.state.session_maker() as db:
        _, (alpha, bravo, admin) = await directory(db)
        alpha.sid, bravo.sid, admin.sid = ALPHA, BRAVO, ADMIN
        source_id, asset, state = await source(db)
        asset_id = asset.id
        host = await db.get(ZcHost, (source_id, asset.ksc_host_id, 2))
        host.data = {"fqdn": HOST}
        await db.delete(state)
        await db.commit()
    entries = [
        *(record(i, day) for i, day in enumerate(DAYS, 1)),
        record(10, 4, sid=BRAVO, logon_type=3, login_name="bravo"),
        record(11, 10, sid=ADMIN, login_name="example-admin"),
        record(12, 9, sid="S-1-5-21-6-5-4-1001", login_name="local", domain="pc-example"),
    ]
    content = events(*(event(row["at"], host=row["computer"], kind=row["logon_type"],
                             user=row["login"], sid=row["sid"], domain=row["domain"]).replace(
        "<Channel>", f"<EventRecordID>{row['record_id']}</EventRecordID><Channel>") for row in entries))
    response = await client.post("/api/v1/adaudit/logons/import", params={"source_id": str(source_id)}, content=content)
    assert response.status_code == 200 and response.json()["added"] == len(entries), response.text
    result = await owners.collect(app.state.session_maker, Lease(), source_id)
    assert (result["assigned"], result["suggested"]) == (1, 0)
    async with app.state.session_maker() as db:
        asset = await db.get(InvAsset, asset_id)
        assert asset.owner_id and asset.resp_id == asset.owner_id
        audit = await db.scalar(select(InvHistory).where(InvHistory.asset_id == asset_id))
        assert "4624" in audit.basis and "21 дн." in audit.basis


async def test_ambiguous_short_name_and_confirmed_conflict_prevent_auto_assignment(app):
    async with app.state.session_maker() as db:
        _, (alpha, bravo, _admin) = await directory(db)
        alpha.sid, bravo.sid = ALPHA, BRAVO
        source_id, asset, _ = await source(db, hostname=HOST)
        host = await db.get(ZcHost, (source_id, asset.ksc_host_id, 2))
        host.data = {"fqdn": HOST}
        db.add(ZcHost(source_id=source_id, host_id=999, gen=2, name="pc-example.other.example.local",
                      data={"fqdn": "pc-example.other.example.local"}, os="Windows 11", active=True))
        await db.flush()
        await logon_import.store_exact(db, source_id, [record(i, day, computer="pc-example") for i, day in enumerate(DAYS, 1)], NOW)
        assert await logon_candidates(db, source_id, [asset], NOW) == ({}, set())
        await logon_import.store_exact(db, source_id, [record(i+10, day) for i, day in enumerate(DAYS, 1)], NOW)
        candidates, covered = await logon_candidates(db, source_id, [asset], NOW)
        assert covered == {asset.id} and candidates[asset.id].automatic and candidates[asset.id].span_days == 21
        await logon_import.store_exact(db, source_id, [record(20, 1, sid=BRAVO, login_name="bravo")], NOW)
        candidates, _ = await logon_candidates(db, source_id, [asset], NOW)
        assert candidates[asset.id].guid == alpha.guid and not candidates[asset.id].automatic


async def test_new_exact_conflict_blocks_automatic_assignment_from_complete_archive(app):
    async with app.state.session_maker() as db:
        _, (alpha, bravo, _admin) = await directory(db)
        alpha.sid, bravo.sid = ALPHA, BRAVO
        source_id, asset, _ = await source(db, hostname=HOST)
        baseline = [record(i, day+1) for i, day in enumerate(DAYS, 1)]
        observations = [{k: row[k] for k in ("sid", "login", "domain")} | {"at": row["at"].isoformat()} for row in baseline]
        db.add(InvLogonHistory(source_id=source_id, host_id=asset.ksc_host_id, from_at=baseline[0]["at"],
                               to_at=baseline[-1]["at"]+timedelta(minutes=1), observations=observations))
        await db.flush()
        candidates, _ = await logon_candidates(db, source_id, [asset], NOW)
        assert candidates[asset.id].automatic
        await logon_import.store_exact(db, source_id, [record(42, 0, sid=BRAVO, login_name="bravo")], NOW)
        candidates, _ = await logon_candidates(db, source_id, [asset], NOW)
        assert candidates[asset.id].guid == alpha.guid and not candidates[asset.id].automatic
