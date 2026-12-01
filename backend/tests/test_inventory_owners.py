"""Проверка прохода инвентаризации и принятия предложения через интерфейс."""
from datetime import timedelta
from uuid import uuid4

from sqlalchemy import select

from app.inventory import owner_bi, owner_evidence, owners
from app.models import InvAsset, InvHistory, InvOwnerCandidate, InvPerson, KscSource, utcnow
from app.services.local_admin import create_local
from tests.conftest import login
from tests.test_inv_owner import API, laptop


class Lease:
    async def fence(self, db):
        assert db.in_transaction()

    async def stage(self, stage, progress):
        assert stage and int(progress) > 0


async def test_worker_owner_and_candidate_workflow(client, app, monkeypatch):
    linked = [await laptop(client, name=f"Тестовый компьютер {i}") for i in range(5)]
    manual, observed, bi, already, disputed = [asset["id"] for asset in linked]
    sid = uuid4()
    now = utcnow()
    async with app.state.session_maker() as db:
        db.add(KscSource(id=sid, name="Тестовый KSC", host="ksc.example.local", database="KAV", username="ro"))
        existing = InvPerson(name="Учётный владелец", email="existing@example.local")
        db.add(existing)
        await db.flush()
        for asset in linked:
            a = await db.get(InvAsset, asset["id"])
            a.ksc_source_id, a.ksc_host_id, a.ksc_link = sid, asset["id"], "confirmed"
            if a.id == already:
                a.owner_id = existing.id
        restricted = await create_local(db, "restricted", "Synthetic-Passw0rd-123", role="security", must_change=False)
        restricted.all_sources = False
        restricted.source_ids = []
        await db.commit()

    def observation(i, automatic=True):
        return owner_evidence.OwnerCandidate(str(uuid4()), f"Сотрудник {i}", f"user{i}@example.local",
                                             "", "", "", 10, 30 if automatic else 17, now, automatic)

    async def reviews(db, source_id, assets, at):
        return {}, {disputed}, {}

    async def sessions(db, source_id, assets, at):
        assert all(a.id != disputed for a in assets)
        return {a.id: observation(a.id, a.id != manual) for a in assets}

    async def bi_links(db, source_id, host_ids, *, now):
        assert source_id == sid and already not in host_ids
        return {bi: owner_bi.BiOwnerEvidence(9, "Владелец BI", "", "")}, set()

    monkeypatch.setattr(owner_evidence, "workplace_candidates", reviews)
    monkeypatch.setattr(owner_evidence, "session_candidates", sessions)
    monkeypatch.setattr(owner_bi, "candidates", bi_links)
    assert await owners.collect(app.state.session_maker, Lease(), sid) == {"checked": 4, "assigned": 2, "suggested": 1}

    page_url = f"{API}/assets?owner_missing=1&st=active&ksc_source_id={sid}"
    page = (await client.get(page_url)).json()
    assert page["total"] == 2
    rows = {r["id"]: r for r in page["items"]}
    assert rows[disputed]["owner_candidate"] is None
    proposal = rows[manual]["owner_candidate"]
    assert proposal == {"name": f"Сотрудник {manual}", "login": f"user{manual}@example.local",
                        "basis": "Наблюдения доменной учётной записи в KSC", "days": 10, "span_days": 17, "automatic": False}
    card_url = f"{API}/assets/{manual}"
    assert (await client.get(card_url)).json()["owner_candidate"] == proposal
    assert (await client.get(f"{API}/by-host?source={sid}&host={manual}")).json()["asset"]["owner_candidate"] == proposal
    report = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {
        "view": "registry", "owner_missing": True, "st": "active", "ksc_source_id": str(sid)}})
    assert report.status_code == 200 and proposal["name"] in report.text and "Период наблюдений" in report.text
    endpoint = f"{card_url}/owner-candidate"
    payload = {"version": rows[manual]["version"], "login": proposal["login"]}
    assert (await client.post(endpoint, json={**payload, "version": payload["version"] + 1})).status_code == 409
    assert (await client.post(endpoint, json={**payload, "login": "other@example.local"})).status_code == 409

    await login(client, "restricted", "Synthetic-Passw0rd-123")
    assert (await client.get(card_url)).json()["owner_candidate"] is None
    assert (await client.post(endpoint, json=payload)).status_code == 403
    await login(client, "admin", "Admin-Passw0rd-123")

    async with app.state.session_maker() as db:
        candidate = await db.get(InvOwnerCandidate, manual)
        candidate.expires_at = now - timedelta(seconds=1)
        await db.commit()
    assert (await client.post(endpoint, json=payload)).status_code == 409
    async with app.state.session_maker() as db:
        candidate = await db.get(InvOwnerCandidate, manual)
        candidate.expires_at = now + timedelta(hours=1)
        await db.commit()
    response = await client.post(endpoint, json=payload)
    assert response.status_code == 200 and response.json()["owner"] == proposal["name"]
    assert (await client.post(endpoint, json=payload)).status_code == 409
    assert (await client.get(page_url)).json()["total"] == 1

    async with app.state.session_maker() as db:
        history = (await db.scalars(select(InvHistory).where(InvHistory.kind == "assign"))).all()
        assert {h.asset_id for h in history} == {observed, bi, manual}
        assert all(h.state["owner"] and h.basis for h in history)
        assert (await db.get(InvAsset, already)).owner_id == existing.id
