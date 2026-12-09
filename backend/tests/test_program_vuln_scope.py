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
    counts = {a: [3, 10, 1], b: [20, 2, 11]}
    monkeypatch.setattr(app.state.sources, "client", fake_client)

    async def count(sid, **filters):
        await asyncio.sleep(0)
        return len(rows[sid])

    async def items(sid, *, offset, limit, desc, binary, sort, **filters):
        assert binary
        items = sorted(enumerate(rows[sid], 1), key=lambda r: counts[sid][r[0] - 1] if sort == "hosts" else r[1].encode("utf-16-le"), reverse=desc)
        return [{"product_id": pid, "name": name, "sort_value": counts[sid][pid - 1]} for pid, name in items[offset:offset+limit]]

    async def installs(sid, ids, days):
        return {pid: {"hosts": counts[sid][pid - 1], "installs": counts[sid][pid - 1]} for pid in ids}

    monkeypatch.setattr(S, "registry_count", count)
    monkeypatch.setattr(S, "registry_rows", items)
    monkeypatch.setattr(S, "install_counts", installs)
    first, second = [(await client.get(f"/api/v1/software?limit=3&offset={off}", headers=ALL)).json() for off in (0, 3)]
    result = first["items"] + second["items"]
    assert first["total"] == second["total"] == 6 and len(result) == 6
    assert [r["name"] for r in result] == sorted(rows[a] + rows[b], key=lambda x: x.encode("utf-16-le"))
    assert len({(r["source_id"], r["product_id"]) for r in result}) == 6
    smallest = (await client.get("/api/v1/software?limit=2&offset=1&sort=hosts", headers=ALL)).json()
    assert [r["hosts"] for r in smallest["items"]] == [2, 3]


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


async def test_vulnerability_columns_match_report_selection_across_sources(client, app, monkeypatch):
    a, _, b = await setup_sources(client)
    from app.api import vulns

    monkeypatch.setattr(app.state.sources, "client", lambda src: src.id)

    async def descriptions(sid, **_):
        return [
            {"descr_id": 1, "kla_id": "KLA10001", "severity": "critical", "cve": ["CVE-2024-0001"], "products": ["Example Tool"],
             "hosts": 2 if sid == a else 1, "total": 3, "patchable": 0, "last_detected": None},
            {"descr_id": 2, "kla_id": "KLA10002", "severity": "critical", "cve": ["CVE-2024-0002"], "products": ["Example Tool"],
             "hosts": 2, "total": 3, "patchable": 3, "last_detected": None},
        ]

    retained = {}

    async def details(sid, *, descr_ids, **_):
        retained[sid] = descr_ids
        return [{"descr_id": did, "kla_id": "KLA10001", "host_id": 1, "name": "example-host", "severity": 4,
                 "product": "Example Tool", "occurrence_id": did} for did in descr_ids]

    async def groups(_):
        return {}

    async def names(*_):
        return {}

    monkeypatch.setattr(vulns.V, "descr_list", descriptions)
    monkeypatch.setattr(vulns.V, "detail_rows", details)
    monkeypatch.setattr(vulns.V, "names_for", names)
    monkeypatch.setattr(vulns.H, "groups_map", groups)
    columns = {"software": "Example*", "hosts_min": 2, "detections_max": 3, "fix": "unavailable", "severity": "critical"}
    res = await client.get("/api/v1/vulnerabilities/list", params={**columns, "all_hosts": True, "limit": 1}, headers=ALL)
    assert res.status_code == 200 and res.json()["total"] == 1 and res.json()["items"][0]["source_id"] == str(a)
    preview = await client.post("/api/v1/quick/preview", headers=ALL, json={
        "kind": "quick_vulns", "params": {**columns, "describe_selection": True, "include_inactive": True},
    })
    assert preview.status_code == 200, preview.text
    assert retained == {a: [1]} and b not in retained
    assert {r["kla_id"] for r in preview.json()["items"]} == {"KLA10001"}


async def test_vulnerable_host_columns_use_aggregate_before_report_details(client, app, monkeypatch):
    a, _, _ = await setup_sources(client)
    from app.api import vulns
    from datetime import datetime, timezone

    monkeypatch.setattr(app.state.sources, "client", lambda src: src.id)
    at = datetime(2026, 1, 2, tzinfo=timezone.utc)

    async def aggregates(_sid, **_):
        return [
            {"host_id": 1, "name": "example-host", "os_name": "Debian", "os_major": 12, "last_connected": at, "critical": 1, "total": 2, "patchable": 1},
            {"host_id": 2, "name": "example-test", "os_name": "Debian", "os_major": 12, "last_connected": at, "critical": 1, "total": 2, "patchable": 0},
            {"host_id": 3, "name": "example-other", "os_name": "Debian", "os_major": 12, "last_connected": at, "critical": 1, "total": 4, "patchable": 1},
        ]

    async def details(_sid, *, host_ids, cve_like, severity, patchable, **_):
        assert host_ids == [1] and cve_like == "CVE-2024-*"
        assert severity is None and not patchable
        return [{"descr_id": n, "kla_id": f"KLA1000{n}", "host_id": 1, "name": "example-host", "os_name": "Debian",
                 "last_connected": at, "severity": level, "patches_available": fixed, "occurrence_id": n}
                for n, level, fixed in ((1, 4, False), (2, 1, True))]

    async def groups(_):
        return {}

    async def names(*_):
        return {}

    monkeypatch.setattr(vulns.V, "hosts_aggregate", aggregates)
    monkeypatch.setattr(vulns.V, "detail_rows", details)
    monkeypatch.setattr(vulns.V, "names_for", names)
    monkeypatch.setattr(vulns.H, "groups_map", groups)
    columns = {"host_os": "debian 12", "host_patch_min": 1, "host_total_max": 2, "severity": "critical", "patchable": True,
               "host_connected_from": "2026-01-02T00:00:00Z", "host_connected_to": "2026-01-03T00:00:00Z"}
    headers = {"X-Source-Id": str(a)}
    response = await client.get("/api/v1/vulnerabilities/hosts", params={**columns, "all_hosts": True, "limit": 1}, headers=headers)
    assert response.status_code == 200 and response.json()["total"] == 1
    reversed_dates = await client.get("/api/v1/vulnerabilities/hosts",
                                      params={**columns, "host_connected_to": "2026-01-01T00:00:00Z"}, headers=headers)
    assert reversed_dates.status_code == 422
    preview = await client.post("/api/v1/quick/preview", headers=headers, json={
        "kind": "quick_vulns", "params": {**columns, "describe_hosts": True, "include_inactive": True, "cve_like": "CVE-2024-*"},
    })
    assert preview.status_code == 200, preview.text
    assert {r["name"] for r in preview.json()["items"]} == {"example-host"}
    assert preview.json()["total"] == 2


async def test_vulnerable_product_columns_are_shared_by_detail_report(client, app, monkeypatch):
    a, _, _ = await setup_sources(client)
    from app.api import vulns

    monkeypatch.setattr(app.state.sources, "client", lambda src: src.id)

    async def aggregates(_sid, *, cve, **_):
        assert cve == "CVE-2024-*"
        return [
            {"vp_id": 0, "name": "", "hosts": 3, "vulns": 3, "total": 5, "high": 2, "patchable": 1},
            {"vp_id": 20, "name": "Example Browser", "hosts": 2, "vulns": 3, "total": 5, "high": 2, "patchable": 1},
            {"vp_id": 21, "name": "Example Editor", "hosts": 4, "vulns": 4, "total": 6, "high": 2, "patchable": 0},
        ]

    async def details(_sid, *, vp_ids, cve_like, unidentified_product, **_):
        assert not vp_ids and cve_like == "CVE-2024-*" and unidentified_product
        return [{"descr_id": 1, "kla_id": "KLA10001", "host_id": 1, "name": "example-host", "severity": 2, "occurrence_id": 1}]

    async def groups(_):
        return {}

    async def names(*_):
        return {}

    monkeypatch.setattr(vulns.V, "products_aggregate", aggregates)
    monkeypatch.setattr(vulns.V, "detail_rows", details)
    monkeypatch.setattr(vulns.V, "names_for", names)
    monkeypatch.setattr(vulns.H, "groups_map", groups)
    columns = {"product_hosts_min": 3, "product_vulns_max": 3, "product_total_min": 5, "product_patch_min": 1, "severity": "high"}
    headers = {"X-Source-Id": str(a)}
    response = await client.get("/api/v1/vulnerabilities/products", params={**columns, "all_hosts": True, "limit": 1, "cve": "CVE-2024-*"}, headers=headers)
    assert response.status_code == 200 and response.json()["total"] == 1
    assert response.json()["items"][0]["product_id"] is None
    preview = await client.post("/api/v1/quick/preview", headers=headers, json={
        "kind": "quick_vulns", "params": {**columns, "describe_products": True, "include_inactive": True, "cve_like": "CVE-2024-*"},
    })
    assert preview.status_code == 200, preview.text
    assert {r["name"] for r in preview.json()["items"]} == {"example-host"}
