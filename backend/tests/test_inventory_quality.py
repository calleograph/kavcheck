"""Одна область учёта и единый критерий для сводки, реестра и выгрузки."""
from tests.conftest import login
from tests.test_inventory import API, setup


async def test_quality_drilldowns_are_scoped_and_count_assets_once(client, app):
    s = await setup(client, app)
    for cls, serial, room, resp, cost in [
        ("laptop", "SN-01", "room", True, "0"), ("monitor", "sn-01", "store", False, None),
        ("vm", "", "room", True, None), ("workstation", "", "room", False, None),
        ("server", "", None, False, None),
    ]:
        data = {"type_id": s["t"][cls], "serial": serial, "location_id": s[room]["id"] if room else None,
                "resp_id": s["p1"]["id"] if resp else None, "cost": cost}
        r = await client.post(f"{API}/assets", json={"data": data, "force": True})
        assert r.status_code == 201, r.text
    for restricted in (False, True):
        if restricted:
            await client.put("/api/v1/admin/settings/inventory", json={"grants": [
                {"login": "analyst1", "perms": [], "location_ids": [s["room"]["id"]]}]})
            await login(client, "analyst1", "Analyst-Passw0rd-123")
        data = (await client.get(f"{API}/overview")).json()
        stats = data["stats"]
        assert all(row["complete_pct"] == (100 if row["cls"] in ("vm", "laptop") else 0) for row in data["by_cls"])
        assert stats["complete"] == 2
        assert stats["incomplete"] == (1 if restricted else 3)
        assert stats["duplicate_serial"] == (0 if restricted else 2)
        assert stats["no_serial"] == (1 if restricted else 2)
        assert stats["no_cost"] == stats["active"] - 1
        for key in ("incomplete", "complete", "duplicate_serial", "no_cost", "no_serial"):
            filters = {"quality": key, "st": "active"}
            r = await client.get(f"{API}/assets", params={**filters, "limit": 1})
            assert r.json()["total"] == stats[key]
            result = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "registry", **filters}})
            assert result.json()["total"] == stats[key], result.text
        by_class = await client.get(f"{API}/assets", params={"quality": "duplicate_serial", "cls": "laptop"})
        assert by_class.json()["total"] == (0 if restricted else 1)
    assert (await client.get(f"{API}/assets?quality=bad")).status_code == 422
