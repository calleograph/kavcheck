"""Конструктор отчётов: null в необязательных параметрах, двойная отправка, очередь и повтор при временном сбое источника."""
import uuid

from app.models import ReportJob
from app.reports.runner import Runner, job_dir
from tests.conftest import login

ITEMS = [{"kind": "pattern", "name_like": "Telegram*", "op": "lt", "value": "7.3.3"}]


async def _src(client):
    r = await client.post("/api/v1/admin/sources", json={"name": "kav02", "host": "b.example.local", "database": "KAV", "username": "u", "password": "p"})
    sid = r.json()["id"]
    await client.post("/api/v1/auth/source", json={"source_id": sid})
    return sid


async def test_version_check_without_zone_is_accepted_with_null_zone(client):
    """Регрессия: params.zone = null (зона не выбрана) приводил к «Input should be a valid string»; проверка идёт без ограничения по зоне."""
    await login(client, "admin", "Admin-Passw0rd-123")
    sid = await _src(client)
    r = await client.post("/api/v1/reports", json={"kind": "version_audit", "title": "", "source_ids": [sid], "params": {"items": ITEMS, "zone": None, "group_contains": None, "active_days": None, "online_only": None}})
    assert r.status_code == 201, r.text
    assert (r.json()["params"].get("zone") or "") == ""
    pv = await client.post("/api/v1/audit/preview", json={"params": {"items": ITEMS, "zone": None}, "source_ids": [sid]})
    assert pv.status_code != 422, pv.text


async def test_readable_error_for_wrong_parameters(client):
    await login(client, "admin", "Admin-Passw0rd-123")
    sid = await _src(client)
    r = await client.post("/api/v1/reports", json={"kind": "version_audit", "title": "", "source_ids": [sid], "params": {"items": [{"kind": "pattern", "op": "lt", "value": "1"}]}})
    assert r.status_code == 422 and "Укажите шаблон названия" in r.text and "Input should" not in r.text


async def test_double_submit_does_not_create_a_second_job(client):
    await login(client, "admin", "Admin-Passw0rd-123")
    sid = await _src(client)
    body = {"kind": "version_audit", "title": "", "source_ids": [sid], "params": {"items": ITEMS}}
    a, b = await client.post("/api/v1/reports", json=body), await client.post("/api/v1/reports", json=body)
    assert a.json()["id"] == b.json()["id"]
    other = await client.post("/api/v1/reports", json={**body, "params": {"items": [{**ITEMS[0], "value": "8"}]}})
    assert other.json()["id"] != a.json()["id"]                                          # другие условия — другой отчёт


async def test_viewer_cannot_open_protection_report_with_owner_email(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    sid = uuid.UUID(await _src(client))
    full, legacy, summary = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    name = {"key": "name", "title": "Компьютер"}
    owner = {"key": "owner", "title": "Владелец"}
    async with app.state.session_maker() as db:
        for job_id, detail, columns in ((full, "full", [name, owner]), (legacy, "full", [name]), (summary, "summary", [name, owner])):
            db.add(ReportJob(id=job_id, source_id=sid, source_name="KSC", kind="quick_protection", title="Состояние защиты",
                             params={"detail": detail, "columns": ["name"]}, status="done", summary={"columns_all": columns}))
        await db.commit()
    files = job_dir(app.state.settings, full)
    files.mkdir(parents=True)
    files.joinpath("rows.jsonl").write_text('{"name":"workstation","owner":"owner@example.local"}\n', encoding="utf-8")
    files.joinpath("report.csv").write_text("name;owner\nworkstation;owner@example.local\n", encoding="utf-8")
    path = f"/api/v1/reports/{full}"
    assert "owner@example.local" in (await client.get(f"{path}/rows")).text
    assert (await client.get(f"{path}/download/csv")).status_code == 200

    await login(client, "viewer", "Viewer-Passw0rd-123")
    visible = await client.get("/api/v1/reports", params={"source_only": False})
    assert {j["id"] for j in visible.json()["items"]} == {str(legacy), str(summary)}
    for suffix in ("", "/rows", "/download/csv"):
        assert (await client.get(f"{path}{suffix}")).status_code == 404
    assert (await client.post(f"{path}/mail", json={"formats": ["csv"]})).status_code == 404


async def test_transient_source_failure_is_retried_then_succeeds(client, app, monkeypatch):
    await login(client, "admin", "Admin-Passw0rd-123")
    sid = await _src(client)
    job = (await client.post("/api/v1/reports", json={"kind": "version_audit", "title": "", "source_ids": [sid], "params": {"items": ITEMS}})).json()
    runner = Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal)
    monkeypatch.setattr(Runner, "RETRY_DELAYS", (0, 0))
    calls = []

    async def fake(self, j):
        calls.append(1)
        status, err = ("failed", "Не удалось подключиться: недоступен") if len(calls) < 3 else ("done", None)
        await self._set(j.id, status=status, error=err)

    monkeypatch.setattr(Runner, "_execute", fake)
    async with app.state.session_maker() as db:
        await runner.run_job(await db.get(ReportJob, uuid.UUID(job["id"])))
    assert len(calls) == 3
    assert (await client.get(f"/api/v1/reports/{job['id']}")).json()["status"] == "done"


async def test_permanent_error_is_not_retried(client, app, monkeypatch):
    await login(client, "admin", "Admin-Passw0rd-123")
    sid = await _src(client)
    job = (await client.post("/api/v1/reports", json={"kind": "version_audit", "title": "", "source_ids": [sid], "params": {"items": ITEMS}})).json()
    runner = Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal)
    monkeypatch.setattr(Runner, "RETRY_DELAYS", (0, 0))
    calls = []

    async def fake(self, j):
        calls.append(1)
        await self._set(j.id, status="failed", error="Условие проверки неверно")

    monkeypatch.setattr(Runner, "_execute", fake)
    async with app.state.session_maker() as db:
        await runner.run_job(await db.get(ReportJob, uuid.UUID(job["id"])))
    assert len(calls) == 1


async def test_report_waiting_for_a_slot_is_not_requeued_and_cancel_wins(client, app, monkeypatch):
    """Задание ждёт места у ограничителя (status=running, аренды нет): сторож не возвращает его в очередь; отменённое до запуска не выполняется и не получает «готово»."""
    from app.services.jobs import JOBS  # noqa: PLC0415

    await login(client, "admin", "Admin-Passw0rd-123")
    sid = await _src(client)
    job = (await client.post("/api/v1/reports", json={"kind": "version_audit", "title": "", "source_ids": [sid], "params": {"items": ITEMS}})).json()
    runner = Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal)
    async with app.state.session_maker() as db:
        (await db.get(ReportJob, uuid.UUID(job["id"]))).status = "running"
        await db.commit()
    JOBS.waiting[("report", job["id"])] = {"since": None, "stage": "запуск", "lane": "interactive", "task": "t"}
    try:
        assert await runner.recover_orphans() == 0
    finally:
        JOBS.waiting.pop(("report", job["id"]), None)
    async with app.state.session_maker() as db:
        (await db.get(ReportJob, uuid.UUID(job["id"]))).status = "cancelled"
        await db.commit()
    calls = []

    async def fake(self, j):
        calls.append(1)
        await self._set(j.id, status="done")

    monkeypatch.setattr(Runner, "_execute", fake)
    async with app.state.session_maker() as db:
        await runner.run_job(await db.get(ReportJob, uuid.UUID(job["id"])))
    assert calls == [] and (await client.get(f"/api/v1/reports/{job['id']}")).json()["status"] == "cancelled"
    await runner._set(uuid.UUID(job["id"]), status="done")                                   # итог выполнения не затирает отмену
    assert (await client.get(f"/api/v1/reports/{job['id']}")).json()["status"] == "cancelled"


async def test_saved_report_column_search_and_paging(client, app, monkeypatch):
    from app.reports import rows
    from app.reports.export import write_jsonl

    monkeypatch.setattr(rows, "_SORT_CHUNK", 2)  # в том числе слияние отсортированных порций
    await login(client, "admin", "Admin-Passw0rd-123")
    job_id = uuid.uuid4()
    columns = [{"key": k, "title": k} for k in ("serial", "inv_no", "cost", "app_version")]
    async with app.state.session_maker() as db:
        db.add(ReportJob(id=job_id, source_name="Учёт", kind="quick_inv", title="Тестовый реестр", params={"view": "registry"},
                         status="done", summary={"tables": [{"columns": columns}]}))
        await db.commit()
    folder = job_dir(app.state.settings, job_id)
    folder.mkdir(parents=True)
    file = folder / "rows.jsonl"
    write_jsonl(file, [
        {"serial": "ТСТ-1", "inv_no": "A", "cost": 20, "app_version": "1.10", "note": "Скрытый текст"},
        {"serial": "ТСТ-2", "inv_no": "B", "cost": 5, "app_version": "1.2"},
        {"serial": "C", "inv_no": "ТСТ-3", "cost": 10, "app_version": "2.0"},
    ])
    url = f"/api/v1/reports/{job_id}/rows"

    async def page(**params):
        response = await client.get(url, params=params)
        assert response.status_code == 200, response.text
        return response.json()

    assert (await page(q="тст-*"))["total"] == 3
    assert (await page(q="Скрытый"))["total"] == 0
    assert (await client.get(url, params={"field": "note", "q": "Скрытый"})).status_code == 422
    second = await page(q="тст", field="serial", sort="cost", offset=1, limit=1)
    assert second["total"] == 2 and second["items"][0]["serial"] == "ТСТ-1"
    assert (await page(sort="app_version", limit=1))["items"][0]["serial"] == "ТСТ-2"
    assert (await page(sort="cost", desc=True, limit=1))["items"][0]["cost"] == 20
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.get(url)).status_code == 404
    await login(client, "admin", "Admin-Passw0rd-123")
    write_jsonl(file, [{"serial": "C"}])
    assert (await page(q="тст-*"))["total"] == 0
    file.unlink()
    assert (await client.get(url)).status_code == 410


def test_saved_report_beyond_half_million_reads_only_page(tmp_path, monkeypatch):
    from app.reports import rows

    path = tmp_path / "rows.jsonl"
    with path.open("wb") as stream:
        for _ in range(500):
            stream.write(b'{"n":1}\n' * 1000)
        stream.write(b'{"n":2}\n')
    parsed = []
    loads = rows.json.loads

    def counted(line):
        parsed.append(line)
        return loads(line)

    monkeypatch.setattr(rows.json, "loads", counted)
    result = rows.page(path, offset=500000, limit=1, q="", keys=frozenset({"n"}), source="", program="", sort="", desc=False)
    assert result["total"] == 500001 and result["items"] == [{"n": 2}]
    assert len(parsed) == 1


async def test_history_attention_filters_and_full_export(client, app):
    from datetime import timedelta
    from app.models import utcnow

    await login(client, "admin", "Admin-Passw0rd-123")
    sid = uuid.UUID(await _src(client))
    now = utcnow()
    async with app.state.session_maker() as db:
        for i in range(55):
            db.add(ReportJob(source_id=sid, source_name="KSC", title=f"Report-{i:02}", params={}, status="done",
                             rows=i, kind="hosts", created_by="operator", created_at=now))
        for status, hours, name, kind in [("failed", 1, "=sample", "hosts"), ("failed", 25, "Old", "hosts"),
                                          ("queued", None, "Pending", "hosts"), ("running", None, "Restricted", "quick_admin")]:
            db.add(ReportJob(source_id=sid, source_name="KSC", title=name, params={}, status=status, kind=kind,
                             created_at=now - timedelta(days=2), finished_at=now - timedelta(hours=hours) if hours else None))
        await db.commit()
    url = "/api/v1/reports"
    filters = {"q": "report-*", "author": "oper*", "rows_from": 1, "rows_to": 51, "sort": "rows", "desc": False,
               "created_from": (now - timedelta(hours=1)).isoformat(), "created_to": (now + timedelta(hours=1)).isoformat()}
    data = (await client.get(url, params=filters)).json()
    assert data["has_more"] and len(data["items"]) == 50 and data["items"][0]["rows"] == 1
    end = (await client.get(url, params={**filters, "offset": 50})).json()
    assert not end["has_more"] and [j["rows"] for j in end["items"]] == [51]
    csv_url = url + "/history.csv"
    lines = (await client.get(csv_url, params=filters)).text.splitlines()
    assert len(lines) == 52 and lines[-1].startswith("Report-51;")
    assert (await client.get(csv_url, params={"status": "failed_day"})).text.splitlines()[1].startswith("'=sample;")
    await login(client, "viewer", "Viewer-Passw0rd-123")
    summary = (await client.get(url, params={"attention": True, "source_only": False})).json()["attention"]
    assert summary == {"pending": {"count": 1, "title": "Pending"}, "failed_day": {"count": 1, "title": "=sample"}}
    for status in summary:
        hits = (await client.get(url, params={"status": status, "source_only": False})).json()
        assert [j["title"] for j in hits["items"]] == [summary[status]["title"]]
    assert (await client.get(csv_url)).status_code == 403
