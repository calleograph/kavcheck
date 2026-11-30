"""Один снимок для экрана, полного Excel/CSV и печати. Обезличенный контрольный размер недели."""
import csv
import io
import uuid
from datetime import datetime, timedelta, timezone

from xml.etree import ElementTree
from zipfile import ZipFile

from openpyxl import load_workbook

from app.models import Detection, DetectionScan, ReportJob
from app.reports.runner import Runner
from tests.conftest import login


async def test_detection_report_files_and_access(app, client):
    await login(client, "admin", "Admin-Passw0rd-123")
    src = await client.post("/api/v1/admin/sources", json={"name": "Тест", "host": "ksc.example.local", "database": "example",
                            "username": "reader", "password": "fixture-only"})
    assert src.status_code < 300, src.text
    sid = uuid.UUID(src.json()["id"])
    end = datetime(2026, 11, 30, 7, tzinfo=timezone.utc)
    start = end - timedelta(days=7)
    async with app.state.session_maker() as db:
        db.add(DetectionScan(source_id=sid, revision=1, at=end, from_at=start, until_at=end, last_full=end, source_name="Тест"))
        event = 0
        amounts = [40, 35, 30, 26, 24, 20, 18, 15, 12, 8] + [2] * 6 + [1] * 4
        for host, count in enumerate(amounts, start=1):
            for _ in range(count):
                event += 1
                db.add(Detection(source_id=sid, event_id=event, host_id=host, found_at=start + timedelta(minutes=event), revision=1,
                                 device=f"ПК-{host:02}", group_name="Тест", category="links", data={"object": "=1+1", "type_name": "Тестовый тип",
                                 "threat": "https://example.local/test", "result_event": "GNRL_EV_OBJECT_BLOCKED"}))
        await db.commit()
    args = {"start": start.isoformat(), "end": end.isoformat()}
    select = await client.get("/api/v1/events/detections", params=args, headers={"X-Source-Id": str(sid)})
    assert select.status_code == 200, select.text
    selection = select.json()
    assert (selection["total"], selection["devices"], sum(r["count"] for r in selection["top"])) == (244, 20, 228)
    request = {"kind": "quick_detections", "source_ids": [str(sid)], "params": {**args, "snapshot": selection["snapshot"]}}
    preview = await client.post("/api/v1/quick/preview", json=request)
    assert preview.status_code == 200 and len(preview.json()["items"]) == 10, preview.text
    create = await client.post("/api/v1/reports", json=request)
    assert create.status_code == 201, create.text
    job_id = create.json()["id"]
    runner = Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal)
    async with app.state.session_maker() as db:
        await runner.run_job(await db.get(ReportJob, uuid.UUID(job_id)))
    job = (await client.get(f"/api/v1/reports/{job_id}")).json()
    assert job["status"] == "done", job
    path = f"/api/v1/reports/{job_id}/download/"
    xlsx = (await client.get(path + "xlsx")).content
    with ZipFile(io.BytesIO(xlsx)) as zipped:
        pivot = ElementTree.fromstring(zipped.read("xl/pivotTables/pivotTable1.xml"))
        assert not any(k.endswith("}id") for k in pivot.attrib)
    wb = load_workbook(io.BytesIO(xlsx))
    assert wb["Обзор"]._charts and len(wb["Рейтинг"]["A"]) == 21
    assert wb["Лист4"]["B22"].value == 244 and len(wb["Details"]["A"]) == 245
    assert wb["Лист4"]._pivots[0].dataFields[0].subtotal == "count"
    assert wb["Лист3"]._pivots[0].cache.cacheSource.worksheetSource.sheet == "Details"
    assert not wb["Лист3"]._pivots[0].rowFields
    assert wb["Details"]["F2"].data_type == "s" and wb["Details"]["D2"].hyperlink is None
    assert len(list(csv.reader(io.StringIO((await client.get(path + "csv")).content.decode("utf-8-sig")), delimiter=";"))) == 245
    assert "<svg" in (await client.get(path + "html")).text
    assert (await client.get(path + "pdf")).content.startswith(b"%PDF")
    detail_url = "/api/v1/events/detections/details"
    params = {**args, "snapshot": selection["snapshot"], "group": "Тест", "category": "links"}
    headers = {"X-Source-Id": str(sid)}
    by_pc = await client.post(detail_url, json={**params, "host_id": 1, "offset": 4, "limit": 5}, headers=headers)
    assert by_pc.status_code == 200, by_pc.text
    assert by_pc.json()["total"] == 40
    assert [r["event_id"] for r in by_pc.json()["items"]] == ["36", "35", "34", "33", "32"]
    assert {r["host_id"] for r in by_pc.json()["items"]} == {"1"}
    leaders = await client.post(detail_url, json={**params, "top_only": True, "limit": 200}, headers=headers)
    assert leaders.status_code == 200 and leaders.json()["total"] == 228, leaders.text
    assert leaders.json()["items"][0]["host_id"] == "10"
    conflicting = await client.post(detail_url, json={**params, "top_only": True, "host_id": 1}, headers=headers)
    assert conflicting.status_code == 422
    assert (await client.post(detail_url, json={**params, "snapshot": {}, "host_id": 1}, headers=headers)).status_code == 422

    other = await client.post("/api/v1/admin/sources", json={"name": "Другой тест", "host": "second.example.local",
                             "database": "example", "username": "reader", "password": "fixture-only"})
    assert other.status_code < 300, other.text
    other_sid = uuid.UUID(other.json()["id"])
    async with app.state.session_maker() as db:
        db.add(DetectionScan(source_id=other_sid, revision=1, at=end, from_at=start, until_at=end, last_full=end, source_name="Другой тест"))
        db.add(Detection(source_id=other_sid, event_id=1, host_id=1, found_at=start + timedelta(minutes=1), revision=1,
                         device="ПК-01", group_name="Тест", category="links", data={}))
        await db.commit()
    all_headers = {"X-Source-Id": "all"}
    pinned = await client.post(detail_url, json={**params, "top_only": True, "limit": 1}, headers=all_headers)
    assert pinned.status_code == 200 and pinned.json()["total"] == 228
    both_snapshots = {**params["snapshot"], str(other_sid): 1}
    combined = await client.post(detail_url, json={**params, "snapshot": both_snapshots, "host_id": 1}, headers=all_headers)
    assert combined.status_code == 422
    denied_scope = await client.post(detail_url, json={**params, "snapshot": both_snapshots, "top_only": True}, headers=headers)
    assert denied_scope.status_code == 422
    wrong_category = await client.post(detail_url, json={**params, "category": "malware", "host_id": 1}, headers=headers)
    assert wrong_category.json()["total"] == 0

    scoped = {**request, "params": {**request["params"], "host_id": "1", "ksc_group": "Тест", "category": "links"}}
    scoped_preview = await client.post("/api/v1/quick/preview", json=scoped)
    assert scoped_preview.status_code == 200, scoped_preview.text
    assert scoped_preview.json()["total"] == 40 and len(scoped_preview.json()["items"]) == 20
    create = await client.post("/api/v1/reports", json=scoped)
    assert create.status_code == 201, create.text
    scoped_id = create.json()["id"]
    async with app.state.session_maker() as db:
        await runner.run_job(await db.get(ReportJob, uuid.UUID(scoped_id)))
    scoped_path = f"/api/v1/reports/{scoped_id}/download/"
    workbook = load_workbook(io.BytesIO((await client.get(scoped_path + "xlsx")).content))
    assert workbook["Лист4"]["B3"].value == 40 and workbook["Details"].max_row == 41
    assert {c.value for c in workbook["Details"]["C"][1:]} == {"ПК-01"}
    assert "Путь или адрес" in (await client.get(scoped_path + "html")).text
    assert (await client.get(scoped_path + "pdf")).content.startswith(b"%PDF")

    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.get(path + "xlsx")).status_code == 404
    assert (await client.post("/api/v1/quick/preview", json=request)).status_code == 403



def test_pivot_device_labels_remain_distinct_after_excel_text_cleaning():
    from app.reports.detection_xlsx import _labels

    labels = _labels({("a", 1): "PC\x01", ("b", 2): "pc", ("c", 3): "PC [a/1]", ("c", 4): " pc [a/1] #2 "})
    assert len({v.casefold() for v in labels.values()}) == 4
    assert labels["a", 1] == "PC [a/1] #3"
    assert labels["c", 3] == "PC [a/1]"
