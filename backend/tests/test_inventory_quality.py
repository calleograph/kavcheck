"""Одна область учёта и единый критерий для сводки, реестра и выгрузки."""
from app.reports import quick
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


async def test_exact_groups_and_owner_preview_preserve_selection(client, app):
    s = await setup(client, app)
    room, region, user, owner = (s[k]["id"] for k in ("room", "region", "p1", "p2"))
    note = "Проверка " * 70 + "Конец примечания"
    assets = []
    for location, employee, st in [(region, user, "use"), (room, user, "use"), (region, None, "use"), (region, user, "writeoff")]:
        result = await client.post(f"{API}/assets", json={"data": {
            "note": note, "location_id": location, "user_id": employee, "resp_id": owner, "status_id": s["st"][st]}})
        assert result.status_code == 201
        assets.append(result.json())
    filters = {"location": region, "person": user, "role": "user", "st": "active"}
    groups = (await client.get(f"{API}/assets/groups", params={**filters, "by": "location"})).json()["items"]
    assert {g["id"]: g["n"] for g in groups} == {region: 1, room: 1}
    exact = {**filters, "exact_location": region, "exact_resp": owner}
    url = f"{API}/assets/bulk"
    listing = (await client.get(f"{API}/assets", params=exact)).json()
    assert [a["id"] for a in listing["items"]] == [assets[0]["id"]]
    report = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "registry", **exact}})
    assert [row["inv_no"] for row in report.json()["items"]] == [assets[0]["inv_no"]]
    check = await client.post(url, json={"filters": exact, "data": {"note": "Сверено"}, "dry_run": True})
    assert check.json()["found"] == 1
    selected = {"location": region, "owner_missing": True, "st": "use,writeoff"}
    check = await client.post(url, json={"filters": selected, "exclude_ids": [assets[1]["id"]], "owner_candidates": True, "dry_run": True})
    report = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {
        "view": "registry", **selected, "exclude_ids": [assets[1]["id"]], "owner_confirmation": True}})
    assert report.json()["total"] == check.json()["found"] == 2
    assert {r["inv_no"] for r in report.json()["items"]} == {assets[i]["inv_no"] for i in [0, 2]}
    ctx = quick.Ctx(source_name="Инвентаризация", activity_days=0, sm=app.state.session_maker)
    doc = await quick.build("quick_inv", None, {"view": "registry", **exact}, ctx)
    assert doc["tables"][0]["rows"][0]["note"] == note
    geo = await quick.build("quick_inv", None, {"view": "geography", **filters, "exclude_ids": [assets[1]["id"]]}, ctx)
    assert [row["inv_no"] for row in geo["tables"][0]["rows"]] == [assets[0]["inv_no"]]
