"""Одна выборка компонентов для карточки, предпросмотра и полной выгрузки."""
from openpyxl import load_workbook

from app.models import AppSetting
from app.reports import quick, quick_export
from tests.test_inventory import API, setup


async def test_component_report_uses_card_scope_filters_and_full_ordered_selection(client, app, tmp_path):
    meta = await setup(client, app)
    card = (await client.post(f"{API}/assets", json={"data": {"type_id": meta["t"]["server"]}})).json()
    path = f"{API}/assets/{card['id']}/os-components"
    payload = {
        "format": "kavcheck-windows/1", "asset_uid": card["uid"], "computer": "server.example.local",
        "observed_at": "2025-01-03T10:00:00Z",
        "sections": {"feature": "unknown", "service": "ok", "kb": "partial", "os": "partial", "file": "unknown"},
        "items": [{"kind": "service", "name": f"Example{i:03}", "state": "present", "status": "Running" if i % 2 else "Stopped"}
                  for i in range(60)],
    }
    upload = await client.post(path + "/import", json=payload)
    assert upload.status_code == 200, upload.text
    async with app.state.session_maker() as db:
        db.add(AppSetting(group="inv_msrc_catalog", value={"published_at": "2025-02-01T10:00:00Z", "since": "2025-01"}))
        await db.commit()
    filters = {"q": "Example*", "kind": "service", "status": "Running", "sort": "name", "desc": True}
    page = (await client.get(path, params=filters | {"limit": 1})).json()
    params = {"view": "os_components", "asset_id": card["id"], "os_component_filters": filters}
    preview = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": params})
    assert preview.status_code == 200, preview.text
    assert page["msrc_assessed_at"] is None
    assert "Для выбранного источника ещё нет оценки по каталогу." in preview.json()["doc"]["notes"]
    assert preview.json()["total"] == page["total"] == 30
    assert preview.json()["items"][0]["name"] == page["items"][0]["name"] == "Example059"
    job = await client.post("/api/v1/reports", json={"kind": "quick_inv", "params": params})
    assert job.status_code == 201, job.text
    result = await quick.build("quick_inv", None, job.json()["params"], quick.Ctx("", 30, sm=app.state.session_maker))
    assert "Бюллетени с 2025-01." in result["notes"]
    rows = result["tables"][0]["rows"]
    assert [r["name"] for r in rows] == [f"Example{i:03}" for i in range(59, 0, -2)]
    path = tmp_path / "components.xlsx"
    quick_export.write_xlsx(path, result)
    workbook = load_workbook(path, read_only=True)
    try:
        assert [r[1] for r in workbook["Компоненты ОС"].iter_rows(min_row=2, values_only=True)] == [r["name"] for r in rows]
    finally:
        workbook.close()
    assert all(r["state"] == "Присутствует" and r["kind"] == "Службы" for r in rows)


async def test_component_report_rejects_card_from_another_source(client, app):
    from app.models import InvAsset, KscSource
    from app.services.local_admin import find_local
    from tests.conftest import login

    await setup(client, app)
    async with app.state.session_maker() as db:
        source = KscSource(name="Пример", host="ksc.example.local", database="KAV", username="reader")
        db.add(source)
        await db.flush()
        asset = InvAsset(inv_no="EX-01", cls="server", st_cls="use", ksc_source_id=source.id, ksc_host_id=1)
        db.add(asset)
        user = await find_local(db, "analyst1")
        user.all_sources, user.source_ids = False, []
        await db.flush()
        aid, sid = asset.id, str(source.id)
        await db.commit()
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    assert (await client.get(f"{API}/assets/{aid}/os-components")).status_code == 403
    result = await client.post("/api/v1/quick/preview", json={
        "kind": "quick_inv", "params": {"view": "os_components", "asset_id": aid, "_tech_source_ids": [sid]},
    })
    assert result.status_code in (409, 422)
