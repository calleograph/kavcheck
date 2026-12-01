"""Назначение учётного владельца по действующей записи AD и текущему сеансу KSC."""
import uuid
from datetime import timedelta

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.ad.filters import AdQueryError
from app.api import inv_dirs as I
from app.auth.ldap import LdapConfig
from app.models import DevicesState, DeviceUser, InvAsset, InvPerson, KscSource, utcnow
from app.services.local_admin import create_local
from tests.conftest import login

API = "/api/v1/inv"
CFG = LdapConfig(id="fixture", host="dc.example.local", base_dn="DC=example,DC=local", domain_dns="example.local", netbios="EXAMPLE")
USER_REF = "00000000-0000-4000-8000-000000000001"
OTHER_REF = "00000000-0000-4000-8000-000000000002"


def directory_entry(ref=USER_REF, login_name="owner", *, classes=None, uac=512):
    return {"dn": f"CN={login_name},{CFG.base_dn}", "attributes": {
        "objectGUID": ref, "cn": login_name, "displayName": f"Сотрудник {login_name}",
        "objectClass": classes if classes is not None else ["top", "person", "user"],
        "sAMAccountName": login_name, "userPrincipalName": f"{login_name}@example.local",
        "mail": f"{login_name}@example.local", "userAccountControl": uac,
    }}


@pytest.fixture
def directory(monkeypatch):
    entries = {USER_REF: directory_entry(), OTHER_REF: directory_entry(OTHER_REF, "other")}

    async def lookup(request, db, cfg, key, fn, *, refresh):
        assert refresh
        try:
            return fn(CFG)
        except AdQueryError as exc:
            raise HTTPException(422, detail=str(exc)) from exc

    def by_ref(cfg, ref, attrs):
        assert "objectClass" in attrs
        if ref not in entries:
            raise AdQueryError("Учётная запись не найдена")
        return entries[ref]

    monkeypatch.setattr(I, "read_ad", lookup)
    monkeypatch.setattr(I.AD, "entry_by_ref", by_ref)
    return entries


async def laptop(client, **data):
    await login(client, "admin", "Admin-Passw0rd-123")
    meta = (await client.get(f"{API}/meta")).json()
    type_id = next(r["id"] for r in meta["refs"] if r["kind"] == "type" and r["data"].get("cls") == "laptop")
    response = await client.post(f"{API}/assets", json={"data": {"type_id": type_id, "name": "Тестовый компьютер", **data}})
    assert response.status_code == 201, response.text
    return response.json()


async def test_ad_owner_reuses_person_and_records_confirmed_replacement(client, app, directory):
    a = await laptop(client)
    response = await client.post(f"{API}/people", json={"name": "Сотрудник учёта", "email": "owner@example.local"})
    assert response.status_code == 201, response.text
    person_id = response.json()["id"]
    asset_url = f"{API}/assets/{a['id']}"
    url = f"{asset_url}/owner"

    updated = await client.post(url, json={"ad_ref": USER_REF, "version": a["version"]})
    assert updated.status_code == 200 and updated.json()["owner_id"] == person_id
    version = updated.json()["version"]
    assert version > a["version"]
    repeat = await client.post(url, json={"ad_ref": USER_REF, "version": version})
    assert repeat.status_code == 200 and repeat.json()["version"] == version
    assert (await client.post(url, json={"ad_ref": OTHER_REF, "version": version})).status_code == 409
    assert (await client.post(url, json={"ad_ref": OTHER_REF, "version": a["version"], "replace": True})).status_code == 409
    assert (await client.post(url, json={"ad_ref": OTHER_REF, "replace": True})).status_code == 409
    async with app.state.session_maker() as db:
        assert len((await db.execute(select(InvPerson.id))).scalars().all()) == 1

    changed = await client.post(url, json={"ad_ref": OTHER_REF, "version": version, "replace": True})
    assert changed.status_code == 200 and changed.json()["owner_id"] != person_id
    card = (await client.get(asset_url)).json()
    assert card["owner"] == "Сотрудник other" and card["user_id"] is None
    history = (await client.get(f"{asset_url}/history")).json()["items"]
    assert [row["state"]["owner"] for row in history[:2]] == ["Сотрудник other", "Сотрудник учёта"]
    assert history[0]["basis"] == "Учётная запись выбрана в Active Directory"
    assert [c["f"] for c in history[0]["changes"]] == ["owner_id"]
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.post(url, json={"ad_ref": USER_REF})).status_code == 403


async def test_session_owner_requires_confirmed_link_and_fresh_verified_host_session(client, app, directory, monkeypatch):
    a = await laptop(client)
    sid = uuid.uuid4()
    now = utcnow()
    async with app.state.session_maker() as db:
        db.add(KscSource(id=sid, name="Тестовый KSC", host="ksc.example.local", port=1433, database="KAV", username="ro", password_enc="x"))
        await db.flush()
        asset = await db.get(InvAsset, a["id"])
        asset.ksc_source_id, asset.ksc_host_id, asset.ksc_link = sid, 8, "auto"
        restricted = await create_local(db, "restricted", "Synthetic-Passw0rd-123", role="security", must_change=False)
        restricted.all_sources = False
        restricted.source_ids = []
        db.add(DevicesState(source_id=sid, polled_at=now))
        for hid, account, verified in ((8, "owner", True), (8, "unverified", False), (9, "other", True)):
            db.add(DeviceUser(source_id=sid, host_id=hid, user_key=account, login=account, domain="EXAMPLE",
                              session_now=True, last_session_at=now, identity_verified=verified,
                              verified_observations={"upn": f"{account}@example.local"}))
        await db.commit()

    searches = []

    def search(cfg, base, query, attrs, *, max_n):
        searches.append(query)
        assert base == CFG.base_dn and max_n == 2 and "objectClass" in attrs
        return [directory[USER_REF]], False

    monkeypatch.setattr(I.AD, "run_search", search)
    url = f"{API}/assets/{a['id']}/owner"
    await login(client, "restricted", "Synthetic-Passw0rd-123")
    denied = await client.post(url, json={"ad_ref": USER_REF})
    assert denied.status_code == 403 and denied.json()["detail"] == "Нет доступа к источнику KSC"
    await login(client, "admin", "Admin-Passw0rd-123")

    async def set_session(account="owner"):
        return await client.post(url, json={"session": {"login": account, "domain": "example"}, "version": a["version"]})

    assert (await set_session()).status_code == 409
    async with app.state.session_maker() as db:
        (await db.get(InvAsset, a["id"])).ksc_link = "confirmed"
        (await db.get(DevicesState, sid)).polled_at = now - timedelta(days=3)
        await db.commit()
    assert (await set_session()).status_code == 409
    async with app.state.session_maker() as db:
        (await db.get(DevicesState, sid)).polled_at = now
        await db.commit()
    assert (await set_session("other")).status_code == 409
    assert (await set_session("unverified")).status_code == 409
    assert searches == []

    assigned = await set_session()
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["owner"] == "Сотрудник owner"
    assert len(searches) == 1 and "owner@example.local" in searches[0]
    history = (await client.get(f"{API}/assets/{a['id']}/history")).json()["items"]
    assert history[0]["basis"] == "Текущий доменный сеанс KSC, подтверждённый в AD"


@pytest.mark.parametrize(("classes", "uac", "account"), [
    (["person", "user"], 514, "owner"),
    (["person", "user", "computer"], 512, "owner"),
    (["group"], 512, "owner"),
    (["person", "user"], 512, "machine$"),
])
def test_owner_pick_requires_active_user(monkeypatch, classes, uac, account):
    entry = directory_entry(login_name=account, classes=classes, uac=uac)
    monkeypatch.setattr(I.AD, "entry_by_ref", lambda cfg, ref, attrs: entry)
    with pytest.raises(AdQueryError, match="действующую пользовательскую"):
        I._owner_ad_entry(CFG, I.OwnerBody(ad_ref=USER_REF), "")
