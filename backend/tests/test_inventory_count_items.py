"""Сверка оборудования на сервере и в отчёте. Данные синтетические."""
from datetime import datetime, timezone

from sqlalchemy import insert

from app.models import InvCount, InvCountItem
from app.reports.quick import Ctx
from app.reports.quick_inv import build_inv
from tests.test_inventory import API, setup


async def test_count_item_scope_sort_and_export_beyond_first_2000(client, app):
    sample = await setup(client, app)
    room, store = sample["room"]["id"], sample["store"]["id"]
    async with app.state.session_maker() as db:
        count = InvCount(no="TEST-001", status="active")
        db.add(count)
        await db.flush()
        cid = count.id
        await db.execute(insert(InvCountItem), [
            {"count_id": cid, "snap": {"inv_no": f"A-{n:04d}", "name": "Monitor", "serial": f"MON-{n:04d}"},
             "state": "pending", "exp_location_id": room} for n in range(2003)])
        db.add_all([InvCountItem(count_id=cid, snap={"inv_no": f"B-{n}", "user": "Example", "name": "Tablet"},
                                 state="moved", exp_location_id=room, found_location_id=store,
                                 found_user_id=sample["p1"]["id"], found_by="Operator", found_at=datetime(2026, 1, 5, tzinfo=timezone.utc),
                                 decision="keep" if n == 1 else "") for n in range(3)])
        db.add(InvCountItem(count_id=cid, state="unknown", expected=False, code="UNREGISTERED", found_location_id=room))
        await db.commit()

    async def items(**kwargs):
        response = await client.get(f"{API}/counts/{cid}/items", params=kwargs)
        assert response.status_code == 200, response.text
        return response.json()

    params = {"room": room, "sort": "serial", "desc": True, "name": "Mon*", "serial": "MON-*"}
    page = await items(**params, limit=1, offset=2002)
    assert page["total"] == 2003 and page["items"][0]["inv_no"] == "A-0000"
    assert (await items(room=room, limit=1))["total"] == 2006
    assert (await items(location=room, limit=1))["total"] == 2007
    assert (await items(diff=True, q="UNREG*"))["total"] == 1
    assert (await items(room=store))["total"] == 0
    assert (await items(q="*", limit=1))["total"] == 2007
    assert (await items(state="pending", diff=True))["total"] == 0
    doc = await build_inv(None, {"view": "count", "count_id": cid, "count_items": params}, Ctx("test", 0, sm=app.state.session_maker))
    rows = doc["tables"][0]["rows"]
    assert doc["selection_total"] == len(rows) == 2003
    assert rows[-1]["inv_no"] == "A-0000" and rows[0]["inv_no"] == "A-2002"
    assert doc["tables"][-1]["rows"][0]["left"] == 2003

    summary = await build_inv(None, {"view": "count", "count_id": cid, "count_items": params, "detail": "summary"},
                              Ctx("test", 0, sm=app.state.session_maker, max_rows=10))
    assert summary["tables"] == [doc["tables"][-1]]

    params = {"found_by": "Oper*", "exp_location": "101", "found_location": "клад",
              "decision": "none", "user_diff": True, "user": "Exam*", "found_from": "2026-01-05", "found_to": "2026-01-05",
              "sort": "number", "desc": True}
    page = await items(diff=True, **params)
    assert [r["inv_no"] for r in page["items"]] == ["B-2", "B-0"]
    for key in ("state", "name", "number", "serial", "found_location", "exp_location", "user", "decision", "found_at"):
        assert (await items(sort=key, limit=1))["total"] == 2007
    params["item_ids"] = [page["items"][-1]["id"]]
    result = await client.post("/api/v1/quick/preview",
                               json={"kind": "quick_inv", "params": {"view": "count_diff", "count_id": cid, "count_items": params}})
    assert result.status_code == 200, result.text
    report = result.json()
    assert report["total"] == 1 and report["items"][0]["inv_no"] == "B-0"
    assert (await items(**params, diff=True))["items"][0]["inv_no"] == "B-0"
