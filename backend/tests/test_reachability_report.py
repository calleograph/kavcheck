import csv
import io
import uuid

from openpyxl import load_workbook

from app.models import PtHost, PtJob, ReportJob, utcnow
from app.reports.runner import Runner
from tests.conftest import login


async def test_reachability_preview_matches_filtered_list_and_full_report(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    job_id = uuid.uuid4()
    async with app.state.session_maker() as db:
        db.add(PtJob(id=job_id, title="Проверка", profile="reachability", status="partial",
                     targets_input="192.0.2.0/24", targets_n=160))
        await db.flush()
        db.add_all(
            PtHost(job_id=job_id, ip=f"192.0.2.{i}", state="down" if i <= 80 else "done",
                   finished_at=utcnow())
            for i in range(1, 161)
        )
        await db.commit()
    path = f"/api/v1/pentest/jobs/{job_id}/hosts"
    filters = {"q": "192.0.2.*", "state": "down"}
    expected = await client.get(path, params={**filters, "limit": 200})
    assert expected.status_code == 200 and expected.json()["total"] == 80
    expected_ips = [row["ip"] for row in expected.json()["items"]]
    request = {"kind": "quick_pentest", "params": {"job_id": str(job_id), **filters}}
    preview = await client.post("/api/v1/quick/preview", json=request)
    assert preview.status_code == 200, preview.text
    sample = preview.json()
    assert sample["total"] == 80 and sample["doc"]["tables"][0]["n"] == 80
    assert [row["ip"] for row in sample["items"]] == expected_ips[:50]
    assert {row["state_ru"] for row in sample["items"]} == {"Нет ответа"}
    assert {metric["key"]: metric["value"] for metric in sample["doc"]["metrics"]} == {"done": 0, "down": 80, "pending": 0, "error": 0}
    grouped = await client.post("/api/v1/quick/preview", json={
        **request, "params": {**request["params"], "group": "state_ru"},
    })
    assert grouped.status_code == 200 and [t["id"] for t in grouped.json()["doc"]["tables"]] == ["hosts"]
    selected = await client.post("/api/v1/quick/preview", json={**request, "params": {
        **request["params"], "ips": ["192.0.2.1", "192.0.2.91"]
    }})
    assert selected.status_code == 200 and [row["ip"] for row in selected.json()["items"]] == ["192.0.2.1"]
    created = await client.post("/api/v1/reports", json=request)
    assert created.status_code == 201, created.text
    report_id = uuid.UUID(created.json()["id"])
    runner = Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal)
    async with app.state.session_maker() as db:
        await runner._execute_quick(await db.get(ReportJob, report_id))
    download = f"/api/v1/reports/{report_id}/download/"
    csv_response = await client.get(download + "csv")
    assert csv_response.status_code == 200, csv_response.text
    table = list(csv.reader(io.StringIO(csv_response.content.decode("utf-8-sig")), delimiter=";"))
    assert table[0] == ["IP-адрес", "Результат ICMP", "Проверено (UTC)", "Пояснение"]
    assert [row[0] for row in table[1:]] == expected_ips
    book = load_workbook(io.BytesIO((await client.get(download + "xlsx")).content), read_only=True)
    assert [row[0] for row in book["Адреса"].values if row and row[0] in expected_ips] == expected_ips
    book.close()
    assert (await client.get(download + "pdf")).content.startswith(b"%PDF-")
    doc = (await client.get(download + "html")).text
    assert "Результат ICMP" in doc and "Нет ответа" in doc and "Открытые порты" not in doc
