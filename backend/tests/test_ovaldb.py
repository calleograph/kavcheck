"""Только справочные данные, без KSC и сети."""
import httpx
import pytest
from sqlalchemy import select

from app.models import VdbOvaldbCount, VdbSource, VdbVuln
from app.vdb import ovaldb
from app.vdb.fetch import FetchError
from tests.conftest import login
from tests.test_vdb_sources import init, make_sync, src

BASE = "/api/v1/vdb"
SOURCE = BASE + "/sources/ovaldb"
XML = b"""<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
 xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5">
 <generator><c:timestamp>2025-01-01T10:00:00Z</c:timestamp></generator>
 <definitions>
 <definition id="oval:org.example:def:1" class="vulnerability"><metadata>
 <reference source="CVE" ref_id="CVE-2024-1234"/>
 <reference source="CVE" ref_id="cve-2024-1234"/>
 </metadata></definition>
 <definition id="oval:org.example:def:2" class="patch"><metadata>
 <reference source="CVE" ref_id="CVE-2024-1234"/>
 <reference source="CVE" ref_id="CVE-2024-5555"/>
 </metadata></definition>
 <definition id="oval:org.example:def:3" class="vulnerability" deprecated="true"><metadata>
 <reference source="CVE" ref_id="CVE-2024-12345"/>
 </metadata></definition>
 </definitions></oval_definitions>"""


async def test_manual_upload_card_exact_references_and_failed_refresh(app, client):
    await init(app)
    key = "CVE-2024-1234"
    async with app.state.session_maker() as db:
        db.add_all([VdbVuln(vuln_key=k, title=k, score=5.0) for k in (key, key + "5")])
        await db.commit()
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.post(SOURCE + "/upload", content=XML)).status_code == 403
    await login(client, "admin", "Admin-Passw0rd-123")
    url = BASE + "/vulns/" + key
    assert not (await client.get(url)).json()["ovaldb"]["available"]
    assert (await client.get(BASE + "/vulns?ovaldb_match=no")).json()["total"] == 0
    assert (await client.post(SOURCE + "/sync")).status_code == 422
    sync = make_sync(app, lambda _: pytest.fail("Файловый канал не должен выходить в сеть"))
    assert (await client.post(SOURCE + "/upload", content=XML)).status_code == 202
    assert (await client.post(SOURCE + "/upload", content=XML)).status_code == 409
    assert await sync.run_source("ovaldb", "manual")
    row = await src(app, "ovaldb")
    assert row.records == 2 and row.channel == "file" and not row.enabled
    card = (await client.get(url)).json()
    assert card["score"] == 5 and card["ovaldb"]["count"] == 2
    items = (await client.get(BASE + "/vulns")).json()["items"]
    assert {v["key"]: v["ovaldb"]["matched"] for v in items} == {key: True, key + "5": False}
    for mode, expected in (("yes", key), ("no", key + "5")):
        selected = (await client.get(BASE + "/vulns", params={"ovaldb_match": mode, "limit": 1, "score_min": 4})).json()
        assert selected["total"] == 1 and selected["items"][0]["key"] == expected
    for bad in (XML[:-4], b"<!DOCTYPE oval_definitions>" + XML, XML.replace(b"2025-01", b"2024-01"),
                XML.replace(b"def:2", b"def:1"), XML.replace(b'source="CVE"', b'source="other"')):
        assert (await client.post(SOURCE + "/upload", content=bad)).status_code == 202
        assert not await sync.run_source("ovaldb", "manual")
        status = (await client.get(url)).json()["ovaldb"]
        assert status["last_failed"] and status["count"] == 2 and status["updated_at"] == card["ovaldb"]["updated_at"]
    report = await client.post("/api/v1/quick/preview", json={"kind": "quick_extvulns", "params": {"source_keys": ["ovaldb"]}})
    assert report.status_code == 200 and report.json()["items"][0]["title"].startswith("OVALdb")


async def test_schedule_downloads_snapshot_and_replaces_removed_references(app, client):
    await init(app)
    async with app.state.session_maker() as db:
        for source in await db.scalars(select(VdbSource)):
            source.enabled = False
        await db.commit()
    await login(client, "admin", "Admin-Passw0rd-123")
    assert (await client.put(SOURCE, json={"enabled": True})).status_code == 422
    url = "https://example.local/catalog.xml"
    update = await client.put(SOURCE, json={"enabled": True, "settings": {"url": url}})
    assert update.status_code == 200 and update.json()["requested"]
    replies = [httpx.Response(200, content=XML), httpx.Response(302, headers={"Location": url}),
               httpx.Response(200, content=XML.replace(b"5555", b"6666"))]

    def handler(request):
        assert str(request.url) == url
        return replies.pop(0)

    sync = make_sync(app, handler)
    await sync.tick()
    assert (await src(app, "ovaldb")).channel == "https"
    assert not await sync.run_source("ovaldb")
    assert await sync.run_source("ovaldb")
    async with app.state.session_maker() as db:
        assert set(await db.scalars(select(VdbOvaldbCount.cve))) == {"CVE-2024-1234", "CVE-2024-6666"}
        assert not (await db.scalars(select(VdbVuln))).first()
    assert not replies


@pytest.mark.parametrize("url", ["http://example.local", "https://a@example.local", "https://example.local/?a=b",
                                  "https://example.local/#part", "https://example.local:bad"])
def test_reject_unsafe_feed_url(url):
    with pytest.raises(FetchError):
        ovaldb.check_url(url)
