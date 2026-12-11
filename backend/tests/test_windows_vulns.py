from datetime import datetime, timezone

from app.models import InvAsset, InvOsComponent, InvOsSnapshot, KscSource, ZcHost, ZcSource
from tests.conftest import login


async def test_windows_server_selection_keeps_detection_review_and_coverage_separate(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    cve = "CVE-2099-12345"
    async with app.state.session_maker() as db:
        source = KscSource(name="Example", host="ksc.example.local", database="example", username="reader")
        db.add(source)
        await db.flush()
        db.add(ZcSource(source_id=source.id, gen=1, built_at=at))
        db.add(ZcHost(source_id=source.id, gen=1, host_id=9, name="example-ksc", os="Windows Server 2022", data={}))
        for label in ("possible", "review", "missing", "absent"):
            a = InvAsset(name=label, inv_no=label, cls="server", st_cls="use")
            db.add(a)
            await db.flush()
            if label == "missing":
                continue
            db.add(InvOsSnapshot(asset_id=a.id, computer=label, observed_at=at, sections={}, digest="example"))
            await db.flush()
            db.add(InvOsComponent(asset_id=a.id, kind="assessment", name=cve, state="absent" if label == "absent" else "present",
                                   version="", version_rank=0, status=label, start_type="", possible=label == "possible"))
        await db.commit()
    url = "/api/v1/vulnerabilities/windows"
    response = await client.get(url, params={"cve": cve})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["counts"] == {"possible": 1, "review": 1, "no_data": 2}
    assert {r["name"] for r in result["items"]} == {"possible", "review", "missing", "example-ksc"}
    review = (await client.get(url, params={"cve": cve, "state": "no_data", "limit": 1})).json()
    assert review["total"] == 2 and len(review["items"]) == 1
    preview = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {
        "view": "windows_vulns", "windows_vuln_filters": {"cve": cve, "state": "no_data"}}})
    assert preview.status_code == 200, preview.text
    assert preview.json()["total"] == 2
