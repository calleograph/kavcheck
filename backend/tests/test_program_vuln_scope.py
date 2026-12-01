"""Межисточниковые счётчики и идентичность записей реестра."""
from __future__ import annotations

import asyncio
import uuid

from app.ksc.driver import KscError
from app.models import CatalogProduct
from app.reports import quick
from tests.conftest import login

ALL = {"X-Source-Id": "all"}


async def setup_sources(client):
    await login(client, "admin", "Admin-Passw0rd-123")
    ids = []
    for name, host in (("A", "first"), ("A-копия", "first"), ("B", "second")):
        r = await client.post("/api/v1/admin/sources", json={"name": name, "host": f"{host}.example.local", "database": "KAV", "username": "u", "password": "p"})
        assert r.status_code < 300
        ids.append(uuid.UUID(r.json()["id"]))
    return ids


async def test_catalog_and_publishers_count_source_qualified_rows(client, app):
    a, duplicate, b = await setup_sources(client)
    async with app.state.session_maker() as db:
        for sid, n in [(a, 6), (duplicate, 7), (b, 8)]:
            db.add(CatalogProduct(source_id=sid, key="demo", name="Editor", publisher="Studio", publisher_key="studio", hosts_active=n, hosts_all=n))
        await db.commit()
    response = await client.get("/api/v1/catalog", headers=ALL)
    assert response.status_code == 200
    d = response.json()
    assert d["total"] == 2
    assert {r["source_id"]: r["hosts"] for r in d["items"]} == {str(a): 6, str(b): 8}
    publishers = (await client.get("/api/v1/catalog/publishers", headers=ALL)).json()
    assert publishers["total"] == 2
    assert all(r["top"] == ["Editor"] and r["products"] == 1 for r in publishers["items"])


async def test_registry_merge_keeps_order_and_local_ids(client, app, monkeypatch):
    a, _, b = await setup_sources(client)
    from app.api.software import S

    def fake_client(src):
        return src.id

    rows = {a: ["Я", "Alpha", "Ω"], b: ["Z", "Б", "Alpha"]}
    monkeypatch.setattr(app.state.sources, "client", fake_client)

    async def count(sid, **filters):
        await asyncio.sleep(0)
        return len(rows[sid])

    async def items(sid, *, offset, limit, desc, binary, sort, **filters):
        assert binary
        items = sorted(enumerate(rows[sid], 1), key=lambda r: r[1].encode("utf-16-le"), reverse=desc)
        return [{"product_id": pid, "name": name} for pid, name in items[offset:offset+limit]]

    async def installs(sid, ids, days):
        return {pid: {"hosts": 1, "installs": 1} for pid in ids}

    monkeypatch.setattr(S, "registry_count", count)
    monkeypatch.setattr(S, "registry_rows", items)
    monkeypatch.setattr(S, "install_counts", installs)
    first, second = [(await client.get(f"/api/v1/software?limit=3&offset={off}", headers=ALL)).json() for off in (0, 3)]
    result = first["items"] + second["items"]
    assert first["total"] == second["total"] == 6 and len(result) == 6
    assert [r["name"] for r in result] == sorted(rows[a] + rows[b], key=lambda x: x.encode("utf-16-le"))
    assert len({(r["source_id"], r["product_id"]) for r in result}) == 6


async def test_vulnerabilities_scope_totals_failure_and_report_selection(client, app, monkeypatch):
    a, _, b = await setup_sources(client)
    from app.api import vulns
    from app.reports import quick_vuln_scope as scope_reports

    monkeypatch.setattr(app.state.sources, "client", lambda src: src.id)

    async def groups(_request, _src):
        return {}

    async def aggregates(sid, **filters):
        await asyncio.sleep(0)
        return [{"host_id": 1, "name": "alpha" if sid == a else "beta", "critical": int(sid == a), "total": 1}]

    def host_row(row, _groups, now):
        return {**row, "os": "", "os_version": "", "ip": "", "fqdn": "", "group": "", "last_connected": now, "days_since_connection": 0, "activity": "active"}

    monkeypatch.setattr(vulns, "groups_cached", groups)
    monkeypatch.setattr(vulns.V, "hosts_aggregate", aggregates)
    monkeypatch.setattr(vulns.H, "host_row", host_row)
    r = await client.get("/api/v1/vulnerabilities/hosts", headers=ALL)
    assert r.status_code == 200
    assert r.json()["total"] == r.json()["summary"]["hosts"] == 2
    assert {i["source_id"] for i in r.json()["items"]} == {str(a), str(b)}
    filtered = (await client.get("/api/v1/vulnerabilities/hosts?q=alpha", headers=ALL)).json()
    assert filtered["total"] == filtered["summary"]["hosts"] == 1
    assert (await client.get("/api/v1/vulnerabilities/hosts?descr_id=1", headers=ALL)).status_code == 422

    captured = {}

    async def report(sid, p, _ctx):
        ids = p["host_ids"]
        captured[sid] = ids
        rows = [{"host_id": i, "descr_id": 1, "name": f"test-{i}", "severity": "critical", "kla_id": "KLA1", "cve_list": ["CVE-2024-0001"], "online": "в сети"} for i in ids]
        return {"title": "test", "conditions": [], "notes": [], "metrics": [{"key": k, "value": len(ids)} for k in ("hosts", "descr", "online")],
                "severity": {"levels": [{"key": "critical", "value": len(ids)}]}, "tables": [{"id": "rows", "title": "Обнаружения", "columns": [quick.col("name", "Компьютер")], "rows": rows}]}

    monkeypatch.setattr(scope_reports, "build_vulns", report)
    p = {"source_refs": [[str(a), "host_ids", "1"], [str(b), "host_ids", "2"]]}
    preview = await client.post("/api/v1/quick/preview", headers=ALL, json={"kind": "quick_vulns", "params": p})
    assert preview.status_code == 200, preview.text
    data = preview.json()
    assert data["total"] == 2 and captured == {a: [1], b: [2]}
    assert {r["source_id"] for r in data["items"]} == {str(a), str(b)}
    queued = await client.post("/api/v1/reports", headers=ALL, json={"kind": "quick_vulns", "title": "test", "params": p})
    assert queued.status_code == 201 and set(queued.json()["source_ids"]) == {str(a), str(b)}

    async def unavailable(sid, **filters):
        if sid == b:
            raise KscError("connect", "Тестовое подключение недоступно")
        return await aggregates(sid, **filters)

    monkeypatch.setattr(vulns.V, "hosts_aggregate", unavailable)
    partial = (await client.get("/api/v1/vulnerabilities/hosts?refresh=true", headers=ALL)).json()
    assert partial["total"] == 1 and partial["source_errors"][0]["source_id"] == str(b)
