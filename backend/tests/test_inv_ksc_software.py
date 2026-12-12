"""Действующие регистрации программ KSC отдельно от ролей, служб, KB и локальных снимков."""
from datetime import timedelta
from unittest.mock import AsyncMock

import pytest

from app.inventory import ksc_components as ksc
from app.ksc.guard import check
from app.models import InvAsset, InvKscSoftware, InvKscUpdates, KscSource, utcnow
from app.services.local_admin import find_local
from tests.conftest import login
from tests.test_inventory import API, setup


def registration(cursor, name, version="", host=1):
    return dict(cursor_id=cursor, host_id=host, name=name, version=version)


async def test_registry_keyset_platform_and_duplicate_versions(monkeypatch):
    monkeypatch.setattr(ksc, "PAGE", 2)
    src = AsyncMock()
    src.run.side_effect = [
        [registration(3, "Microsoft .NET Runtime", "8.0.9"), registration(41, "Microsoft .NET Runtime", "8.0.9")],
        [registration(52, "Microsoft .NET Runtime", "8.0.10"), registration(77, "Microsoft IIS Express", host=2)],
        [registration(91, "Microsoft Example")],
    ]
    assert await ksc.read_software(src, [1, 2, 3]) == {
        1: {"Microsoft .NET Runtime": ["8.0.10", "8.0.9"]}, 2: {"Microsoft IIS Express": [""]}, 3: {}}
    assert [call.args[1]["cursor"] for call in src.run.await_args_list] == [-1, 41, 77]
    for call in src.run.await_args_list:
        sql, params = call.args
        check(sql)
        assert "i.bDeleted = 0" in sql and "p.bFakeApp = 0" in sql
        assert "h.nPlatformType = 2" in sql and "p.nPlatformTypeMask & 1" in sql
        assert params["publisher"] == "Microsoft%" and call.kwargs == {"max_rows": 2}


async def test_cached_registrations_independent_of_wus_scope_and_snapshot(client, app):
    meta = await setup(client, app)
    sm = app.state.session_maker
    async with sm() as db:
        source, other = [KscSource(name=name, host=name + ".example.local", database="KAV", username="reader")
                         for name in ("source", "other")]
        db.add_all([source, other])
        await db.flush()
        assets = [InvAsset(inv_no=f"EX-{i}", cls="server", type_id=meta["t"]["server"], ksc_source_id=src.id,
                           ksc_host_id=1, ksc_link="confirmed", hostname="host-example")
                  for i, src in enumerate((source, other))]
        db.add_all(assets)
        db.add(InvKscUpdates(source_id=source.id, host_id=1, read_at=utcnow(), articles={"KB1234567": 5}))
        user = await find_local(db, "analyst1")
        user.all_sources, user.source_ids = False, []
        await db.flush()
        aid, uid, sid = assets[0].id, assets[0].uid, source.id
        await db.commit()
    fake, lease = AsyncMock(), AsyncMock()
    fake.run.return_value = [registration(1, "Microsoft .NET Runtime", "8.0.9"),
                             registration(2, "Microsoft .NET Runtime", "8.0.10"),
                             registration(3, "IIS URL Rewrite Module 2", "7.2")]
    await ksc.collect(sm, source, fake, lease, software=True)
    await ksc.collect(sm, source, fake, lease, software=True)
    assert fake.run.await_count == lease.fence.await_count == 1
    async with sm() as db:
        record = await db.get(InvKscSoftware, (sid, 1))
        record.read_at = yesterday = utcnow() - timedelta(days=1)
        await db.commit()
    fake.run.side_effect = TimeoutError()
    with pytest.raises(TimeoutError):
        await ksc.collect(sm, source, fake, lease, software=True)
    path = f"{API}/assets/{aid}/os-components"
    shown = (await client.get(path, params={"evidence_source": "ksc"})).json()
    assert shown["software_read_at"] == yesterday.isoformat()
    assert shown["sections"]["software"] == "partial" and shown["sections"]["feature"] == "unknown"
    assert all(r["state"] == "unknown" for r in shown["items"] if r["kind"] == "assessment")
    assert any(r["name"] == "KB1234567" for r in shown["items"])
    payload = dict(format="kavcheck-windows/1", asset_uid=str(uid), computer="host-example", observed_at="2025-01-03T10:00:00Z",
                   sections=dict(feature="ok", service="unknown", kb="unknown", os="unknown", file="unknown"),
                   items=[dict(kind="feature", name="Web-Server", state="absent")])
    assert (await client.post(path + "/import", json=payload)).status_code == 200
    assert (await client.get(path)).json()["source"] == "Локальный снимок Windows"
    filters = {"kind": "software", "name": "*NET Runtime", "sort": "version", "desc": True}
    card = (await client.get(path, params=filters | {"limit": 1})).json()
    assert card["total"] == 2 and card["items"][0]["version"] == "8.0.10" and card["observed_at"] == yesterday.isoformat()
    assert (await client.get(path, params=filters | {"evidence_source": "local"})).json()["total"] == 0
    report = {"kind": "quick_inv", "params": {"view": "os_components", "asset_id": aid, "os_component_filters": filters}}
    preview = (await client.post("/api/v1/quick/preview", json=report)).json()
    assert preview["total"] == 2 and [r["version"] for r in preview["items"]] == ["8.0.10", "8.0.9"]
    assert preview["items"][0]["kind"] == "Системное ПО KSC"

    async def fleet(term):
        return (await client.get(f"{API}/assets", params={"installed_component": term})).json()["total"]

    assert await fleet("IIS*") == 1
    assert await fleet("8.0.9") == await fleet("*NET*IIS*") == await fleet("Web-Server") == 0
    registry = {"kind": "quick_inv", "params": {"view": "registry", "installed_component": "IIS*"}}
    assert (await client.post("/api/v1/quick/preview", json=registry)).json()["total"] == 1
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    assert await fleet("IIS*") == 0
    assert (await client.post("/api/v1/quick/preview", json=registry)).json()["total"] == 0
    assert (await client.get(path, params=filters)).status_code == 403
    assert (await client.post("/api/v1/quick/preview", json=report)).status_code in (409, 422)
    await login(client, "admin", "Admin-Passw0rd-123")
    fake.run.side_effect = None
    fake.run.return_value = []
    await ksc.collect(sm, source, fake, lease, software=True)
    assert await fleet("IIS*") == 0
    assert (await client.get(path, params={"kind": "software", "state": "absent"})).json()["total"] == 0
