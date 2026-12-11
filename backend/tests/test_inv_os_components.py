"""Локальный снимок доступной карточки и отказ от ложных выводов по неполным данным."""
from uuid import uuid4

from app.inventory.os_components import KINDS
from tests.conftest import login
from tests.test_inventory import API, setup


async def test_import_identity_scope_replacement_and_filters(client, app):
    meta = await setup(client, app)
    card = (await client.post(f"{API}/assets", json={"data": {"type_id": meta["t"]["workstation"], "hostname": "ws-example"}})).json()
    path = f"{API}/assets/{card['id']}/os-components"
    payload = dict(format="kavcheck-windows/1", asset_uid=card["uid"], computer="ws-example", observed_at="2025-01-02T10:00:00Z",
                   sections=dict.fromkeys(KINDS, "partial"), items=[
                       dict(kind="feature", name="Web-Server", state="absent"),
                       dict(kind="service", name="ExampleSvc", state="present", status="Running", start_type="Auto"),
                       dict(kind="file", name="System.Web.dll", state="unknown"),
                       dict(kind="file", name="Example.A.dll", state="present", version="4.8.9"),
                       dict(kind="file", name="Example.B.dll", state="present", version="4.8.100")])
    async def upload(**changes):
        return await client.post(path + "/import", json=payload | changes)
    missing = (await client.get(path, params={"evidence_source": "local"})).json()
    assert missing["items"] == [] and set(missing["sections"].values()) == {"unknown"}
    assert (await client.get(path, params={"q": "a*b*c*d*e*f*g*h*"})).status_code == 422
    assert (await upload(asset_uid=str(uuid4()))).status_code == 422
    assert (await upload(computer="other-example")).status_code == 422
    assert (await upload(items=payload["items"] * 2)).status_code == 422
    assert (await upload(items=[dict(kind="assessment", name="CVE-1", state="present")])).status_code == 422
    assert (await upload(sections=dict.fromkeys(KINDS, "unknown"))).status_code == 422
    assert (await upload()).json() == {"imported": 5, "changed": True}
    assert (await upload()).json() == {"imported": 5, "changed": False}
    ksc = (await client.get(path, params={"evidence_source": "ksc"})).json()
    assert ksc["items"] == [] and ksc["source"] == ""
    assert (await upload(observed_at="2025-01-01T10:00:00Z")).status_code == 409
    assert (await upload(items=[])).status_code == 409
    assert (await client.post(path + "/import", content=b" " * (4 * 1024 * 1024 + 1))).status_code == 413
    result = (await client.get(path, params={"kind": "service", "q": "Example*", "state": "present", "status": "runn", "start_type": "auto"})).json()
    assert result["total"] == 1 and result["items"][0]["name"] == "ExampleSvc"
    versions = (await client.get(path, params={"kind": "file", "state": "present", "sort": "version", "desc": True, "limit": 1})).json()
    assert versions["total"] == 2 and versions["items"][0]["version"] == "4.8.100"
    check = (await client.get(path, params={"kind": "assessment", "state": "absent"})).json()
    assert [r["name"] for r in check["items"]] == ["CVE-2026-105519"]
    assert (await upload(observed_at="2025-01-03T10:00:00Z", items=[])).json()["changed"]
    assert (await client.get(path, params={"kind": "feature"})).json()["total"] == 0
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.get(path)).json()["can_import"] is False
    assert (await upload()).status_code == 403


async def test_component_source_rights_apply_to_import_and_reads(client, app):
    from app.models import InvAsset, KscSource
    from app.services.local_admin import find_local

    await setup(client, app)
    async with app.state.session_maker() as db:
        source = KscSource(name="Филиал", host="branch.example.local", database="KAV", username="reader")
        db.add(source)
        await db.flush()
        asset = InvAsset(inv_no="EXAMPLE-001", ksc_source_id=source.id, ksc_host_id=1, cls="workstation")
        db.add(asset)
        user = await find_local(db, "analyst1")
        user.all_sources, user.source_ids = False, []
        await db.flush()
        aid = asset.id
        await db.commit()
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    path = f"{API}/assets/{aid}/os-components"
    assert (await client.get(path, params={"evidence_source": "ksc"})).status_code == 403
    assert (await client.post(path + "/import", content=b"{}")).status_code == 403
