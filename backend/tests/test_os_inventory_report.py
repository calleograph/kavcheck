import csv
import io
from ipaddress import IPv4Address

from openpyxl import load_workbook

from app.models import KscSource, ZcHost, ZcSource, utcnow
from app.reports.runner import Runner
from tests.conftest import login
from tests.test_audit_e2e import _run


async def test_os_reports_share_filters_and_export_all_installations(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    now = utcnow()
    async with app.state.session_maker() as db:
        source = KscSource(name="Example", host="ksc.example.local", database="Example", username="reader")
        db.add(source)
        await db.flush()
        sid = str(source.id)
        db.add(ZcSource(source_id=source.id, gen=1, built_at=now))
        for n in range(1, 25):
            db.add(ZcHost(source_id=source.id, host_id=n, gen=1, name=f"example-{n:02}", os="Microsoft Windows 10",
                          data={"os_version": "10.0 (19045)" if n < 24 else "10.0 (9600)", "platform": "Windows",
                                "group": "Example Lab", "fqdn": f"example-{n:02}.example.local"},
                          ip_num=int(IPv4Address(f"192.0.2.{n}")), last_connected=now, active=True))
        await db.commit()
    headers = {"X-Source-Id": sid}
    runner = Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal)

    async def download(params, fmt):
        created = await client.post("/api/v1/reports", headers=headers, json={"kind": "quick_catalog", "params": params})
        assert created.status_code == 201, created.text
        job_id = created.json()["id"]
        await _run(app, runner, job_id)
        result = await client.get(f"/api/v1/reports/{job_id}/download/{fmt}")
        assert result.status_code == 200, result.text
        return result.content

    releases = {"view": "os", "platform": "windows", "computers_min": 2, "os_sort": "build", "os_desc": False}
    preview = await client.post("/api/v1/quick/preview", headers=headers, json={"kind": "quick_catalog", "params": releases})
    assert preview.status_code == 200 and preview.json()["total"] == 1, preview.text
    release = preview.json()["items"][0]
    assert release["build"] == "19045" and release["computers"] == 23

    book = load_workbook(io.BytesIO(await download(releases, "xlsx")), read_only=True)
    sheet = book["Установки ОС по компьютерам"]
    installed = [row[0] for row in sheet.values if isinstance(row[0], str) and row[0].startswith("example-")]
    book.close()
    assert installed == [f"example-{n:02}" for n in range(1, 24)]

    host_filters = {"release_name": release["name"], "release_version": release["version"], "release_build": release["build"],
                    "release_platform": release["platform"], "host_group": "Example Lab", "ip": "192.0.2.0/24",
                    "connected_from": now.date().isoformat()}
    webpage = await client.get("/api/v1/catalog/os/hosts", headers=headers, params={**host_filters, "sort": "ip", "desc": True})
    assert webpage.status_code == 200 and webpage.json()["total"] == 23, webpage.text
    expected = [item["name"] for item in webpage.json()["items"]]
    report_params = {"view": "os_hosts", **host_filters, "os_sort": "ip", "os_desc": True}
    preview = await client.post("/api/v1/quick/preview", headers=headers,
                                json={"kind": "quick_catalog", "params": report_params})
    assert preview.status_code == 200 and preview.json()["total"] == 23, preview.text
    assert [item["name"] for item in preview.json()["items"]] == expected[:20]
    exported = csv.DictReader(io.StringIO((await download(report_params, "csv")).decode("utf-8-sig")), delimiter=";")
    assert [item["Компьютер"] for item in exported] == expected
