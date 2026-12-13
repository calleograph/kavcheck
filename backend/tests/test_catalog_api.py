"""Каталог, сохранённые проверки и отчёты проверки версий через API (SQLite; данные каталога — без KSC)."""
import uuid

from app.models import CatalogProduct, CatalogState, InvAsset, InvPerson, KscSource, VdbAnalysis, VdbFindingProduct, utcnow
from tests.conftest import login


async def _source(client) -> dict:
    return (await client.post("/api/v1/admin/sources", json={"name": "KSC-A", "host": "a.example.local", "database": "KAV", "username": "u", "password": "p"})).json()


async def _seed_catalog(app, source_id: str) -> None:
    sid = uuid.UUID(source_id)
    async with app.state.session_maker() as db:
        db.add(CatalogState(source_id=sid, status="ready", built_at=utcnow(), activity_days=30))
        for key, name, pub, ha, hall in (("google-chrome", "Google Chrome", "Google", 10, 15), ("7-zip", "7-Zip", "Igor Pavlov", 3, 3), ("old-tool", "Old Tool", "Acme", 0, 2)):
            db.add(CatalogProduct(source_id=sid, key=key, name=name, publisher=pub, publisher_key=pub.lower(), origin="builtin", component=False, platforms=1, names=[[name, hall]],
                                  versions=[{"version": "120.0", "branch": "120", "scheme": "numeric", "platform": 1, "installs": hall, "installs_active": ha, "hosts": hall,
                                             "hosts_active": ha, "product_ids": [1, 2], "raw": ["120.0"], "names": [name]}],
                                  branches=[{"branch": "120", "installs": hall, "installs_active": ha, "hosts": hall, "hosts_active": ha, "versions": ["120.0"]}],
                                  versions_count=1, latest_version="120.0", scheme="numeric", hosts_all=hall, hosts_active=ha, installs_all=hall, installs_active=ha,
                                  search=f"{name} {pub} {key}".lower(), built_at=utcnow()))
        await db.commit()


async def test_catalog_query_and_overrides(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    src = await _source(client)
    await client.post("/api/v1/auth/source", json={"source_id": src["id"]})
    await _seed_catalog(app, src["id"])
    r = (await client.get("/api/v1/catalog")).json()
    assert [i["key"] for i in r["items"]] == ["google-chrome", "7-zip"] and r["items"][0]["hidden_hosts"] == 5 and r["state"]["status"] == "ready"
    r = (await client.get("/api/v1/catalog", params={"all_hosts": True})).json()
    assert {i["key"] for i in r["items"]} == {"google-chrome", "7-zip", "old-tool"}
    assert (await client.get("/api/v1/catalog", params={"q": "chrome"})).json()["total"] == 1
    p = (await client.get("/api/v1/catalog/products/google-chrome")).json()
    assert p["versions"][0]["version"] == "120.0" and p["builtin"]
    assert p["versions"][0]["version_order"] == p["versions"][0]["branch_order"] == 0
    assert (await client.get("/api/v1/catalog/publishers")).json()["items"][0]["publisher"] == "Google"
    sorted_page = await client.get("/api/v1/catalog/publishers", params={"sort": "top", "desc": "false", "limit": 1})
    assert sorted_page.status_code == 200 and sorted_page.json()["items"][0]["publisher"] == "Igor Pavlov"
    preview = await client.post("/api/v1/quick/preview", json={"kind": "quick_catalog", "source_ids": [src["id"]],
        "params": {"view": "publishers", "publisher_sort": "top", "publisher_desc": False}})
    assert preview.status_code == 200 and preview.json()["items"][0]["publisher"] == "Igor Pavlov"
    s = (await client.get("/api/v1/catalog/search", params={"q": "zip"})).json()["items"]
    assert s[0]["key"] == "7-zip"
    o = await client.post("/api/v1/catalog/overrides", json={"kind": "split", "from_key": "google-chrome", "match_names": ["Google Chrome Beta"], "to_name": "Chrome Beta"})
    assert o.status_code == 201 and o.json()["items"][0]["to_key"] == "manual:chrome-beta"
    assert (await client.post("/api/v1/catalog/overrides", json={"kind": "merge", "from_key": "a", "to_key": "a"})).status_code == 422
    assert len((await client.get("/api/v1/catalog/overrides")).json()["items"]) == 1
    assert (await client.post("/api/v1/catalog/rebuild")).json()["requested_at"]


async def test_catalog_column_filters_use_full_snapshot_in_list_and_report(client, app):
    from app.reports.runner import Runner
    from tests.test_audit_e2e import _run

    await login(client, "admin", "Admin-Passw0rd-123")
    sid = (await _source(client))["id"]
    await _seed_catalog(app, sid)
    async with app.state.session_maker() as db:
        source_id = uuid.UUID(sid)
        product = await db.get(CatalogProduct, (source_id, "google-chrome"))
        product.versions = [{**product.versions[0], "version": "121.0", "branch": "121", "hosts_active": 0}, *product.versions]
        product.versions_count = 2
        product.latest_version = "121.0"
        db.add(VdbAnalysis(source_id=source_id, built_at=utcnow(), status="ok"))
        db.add(VdbFindingProduct(source_id=source_id, product_key="google-chrome", vuln_key="CVE-2026-77777", exploited=True, sev_rank=4))
        await db.commit()

    headers = {"X-Source-Id": sid}
    filters = {"product_name": "Chrome", "publisher_name": "Google", "branch_name": "120", "latest": "120.0", "oldest": "120.0",
               "versions_min": 1, "versions_max": 1, "computers_min": 10, "computers_max": 10, "vuln_state": "kev", "vuln_min": 1}
    path = "/api/v1/catalog"
    res = await client.get(path, headers=headers, params={**filters, "limit": 1, "sort": "name"})
    assert res.status_code == 200 and res.json()["total"] == 1, res.text
    assert res.json()["items"][0]["vuln_counts"] == {"total": 1, "kev": 1, "critical": 1, "confirmed": 0}
    assert (await client.get(path, headers=headers, params={"latest": "121.0"})).json()["total"] == 0
    assert (await client.get(path, headers=headers, params={"latest": "121.0", "all_hosts": True})).json()["total"] == 1
    assert (await client.get(path, headers=headers, params={"vuln_state": "none"})).json()["items"][0]["key"] == "7-zip"

    async def report(view, columns):
        body = {"kind": "quick_catalog", "params": {"view": view, **columns}, "source_ids": [sid]}
        response = await client.post("/api/v1/quick/preview", json=body)
        assert response.status_code == 200 and response.json()["total"] == 1, response.text
        return body, response.json()["items"][0]

    body, result = await report("products", filters)
    assert result["key"] == "google-chrome" and result["latest_version"] == "120.0" and result["vulnerabilities"] == 1
    pub_filters = {"vendor_name": "Google", "top_product": "Chrome", "products_min": 1, "products_max": 1, "largest_min": 10}
    res = await client.get(f"{path}/publishers", headers=headers, params={**pub_filters, "limit": 1})
    assert res.status_code == 200 and res.json()["total"] == 1 and res.json()["items"][0]["publisher"] == "Google", res.text
    assert (await report("publishers", pub_filters))[1]["publisher"] == "Google"

    job = await client.post("/api/v1/reports", json=body)
    assert job.status_code == 201, job.text
    job_id = job.json()["id"]
    await _run(app, Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal), job_id)
    csv = await client.get(f"/api/v1/reports/{job_id}/download/csv")
    assert csv.status_code == 200 and "Google Chrome" in csv.text and "7-Zip" not in csv.text


async def test_catalog_hosts_show_owners_outside_the_shared_cache(client, app, monkeypatch):
    await login(client, "admin", "Admin-Passw0rd-123")
    sid = (await _source(client))["id"]
    await _seed_catalog(app, sid)
    async with app.state.session_maker() as db:
        owner = InvPerson(name="Владелец", email="owner@example.local")
        db.add(owner)
        await db.flush()
        db.add(InvAsset(inv_no="T-001", name="WS-001", created_by="test", updated_by="test", owner_id=owner.id,
                        ksc_source_id=uuid.UUID(sid), ksc_host_id=1, ksc_link="confirmed"))
        await db.commit()

    calls = 0

    async def installed(*args, **kwargs):
        nonlocal calls
        calls += 1
        return [{"host_id": hid, "name": name, "app_name": "Google Chrome", "app_version": "120.0", "compared_version": "120.0", "branch": "120"}
                for hid, name in [(1, "WS-001"), (2, "WS-002")]], {"hidden_inactive_hosts": 0, "fetched_at": utcnow()}

    monkeypatch.setattr("app.api.catalog.run_one", installed)
    path = "/api/v1/catalog/products/google-chrome/hosts"
    headers = {"X-Source-Id": sid}
    admin = (await client.get(path, headers=headers, params={"limit": 1})).json()
    assert admin["total"] == 2 and admin["items"][0]["owner"]["email"] == "owner@example.local"

    await login(client, "viewer", "Viewer-Passw0rd-123")
    viewer = (await client.get(path, headers=headers, params={"limit": 1})).json()["items"][0]
    assert viewer["owner"]["name"] == "Владелец" and viewer["owner"]["email"] == ""
    assert "source_id" not in viewer
    page = (await client.get(path, headers=headers, params={"offset": 1, "limit": 1})).json()["items"]
    assert page[0]["host_id"] == 2 and page[0]["owner"] is None and calls == 1


async def test_saved_checks_and_audit_reports(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    src = await _source(client)
    src2 = (await client.post("/api/v1/admin/sources", json={"name": "KSC-B", "host": "b.example.local", "database": "KAV", "username": "u", "password": "p"})).json()
    await client.post("/api/v1/auth/source", json={"source_id": src["id"]})
    params = {"items": [{"product_key": "google-chrome", "product_name": "Google Chrome", "op": "lt", "value": "130", "target_version": "130.0.6723.58"},
                        {"product_key": "7-zip", "op": "lt", "value": "24.07"}]}
    bad = await client.post("/api/v1/reports", json={"kind": "version_audit", "params": {"items": [{"product_key": "x", "op": "lt"}]}})
    assert bad.status_code == 422 and "версию" in bad.text
    r = await client.post("/api/v1/reports", json={"kind": "version_audit", "params": params, "source_ids": [src["id"], src2["id"]]})
    assert r.status_code == 201, r.text
    job = r.json()
    assert job["source_ids"] == [src["id"], src2["id"]] and job["source_name"] == "KSC-A, KSC-B" and job["title"].startswith("Проверка версий: Google Chrome")
    assert job["params"]["active_days"] == 30
    assert any(j["id"] == job["id"] for j in (await client.get("/api/v1/reports")).json()["items"])
    c = await client.post("/api/v1/checks", json={"name": "Браузеры", "params": params, "source_ids": [src["id"], src2["id"]]})
    assert c.status_code == 201
    chk = c.json()
    assert chk["source_names"] == ["KSC-A", "KSC-B"] and chk["params"]["items"][0]["value"] == "130"
    run = await client.post(f"/api/v1/checks/{chk['id']}/run")
    assert run.status_code == 201 and run.json()["kind"] == "version_audit" and run.json()["title"] == "Браузеры"
    lst = (await client.get("/api/v1/checks")).json()["items"]
    assert lst[0]["last_job_id"] == run.json()["id"]
    up = await client.put(f"/api/v1/checks/{chk['id']}", json={"name": "Браузеры и архиваторы", "params": params, "source_ids": [src["id"]]})
    assert up.json()["source_ids"] == [src["id"]]
    assert (await client.delete(f"/api/v1/checks/{chk['id']}")).status_code == 204


async def test_user_source_remembered(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    await _source(client)
    s2 = (await client.post("/api/v1/admin/sources", json={"name": "KSC-B", "host": "b.example.local", "database": "KAV", "username": "u", "password": "p"})).json()
    await client.post("/api/v1/auth/source", json={"source_id": s2["id"]})
    await client.post("/api/v1/auth/logout")
    client.headers.pop("X-CSRF-Token", None)
    me = await login(client, "admin", "Admin-Passw0rd-123")
    assert me["current_source_id"] == s2["id"]           # следующий вход открывает последний выбранный источник
    _ = KscSource


async def test_failed_refresh_of_ready_catalog_waits_before_retry(app):
    """Обновление уже построенного каталога не удалось (KSC недоступен): повтор — через RETRY_FAILED, а не каждые 30 с (журнал не засоряется); запрос пользователя — сразу."""
    from datetime import timedelta

    from app.services import catalog as CS

    sch = CS.CatalogScheduler(app.state.session_maker, app.state.settings, app.state.settings_svc, None)
    async with app.state.session_maker() as db:
        src = KscSource(name="KSC-R", host="ksc.example.local", database="KAV", username="u", password_enc="x")
        db.add(src)
        await db.commit()
        now = utcnow()
        db.add(CatalogState(source_id=src.id, status="ready", built_at=now - timedelta(days=3), started_at=now - timedelta(seconds=30),
                            error="Последнее обновление не удалось: SQL Server недоступен", activity_days=30))
        await db.commit()
        _ov, rev = await CS.load_overrides(db)
        st = await db.get(CatalogState, src.id)
        st.overrides_rev = rev
        await db.commit()
        assert await sch.due(db, src, 30, rev) is None                                # каталог старше MAX_AGE, но попытка была только что
        st.started_at = now - CS.RETRY_FAILED - timedelta(minutes=1)
        await db.commit()
        assert await sch.due(db, src, 30, rev) == "плановое обновление"
        st.started_at, st.requested_at = now, now + timedelta(seconds=1)
        await db.commit()
        assert await sch.due(db, src, 30, rev) == "запрошено пользователем"


async def test_catalog_device_selection_and_report_use_exact_catalog_version(client, app, monkeypatch):
    from app.api.schemas import AuditItem
    from app.services.catalog import resolve_items

    await login(client, "admin", "Admin-Passw0rd-123")
    sid = (await _source(client))["id"]
    await _seed_catalog(app, sid)
    async with app.state.session_maker() as db:
        product = await db.get(CatalogProduct, (uuid.UUID(sid), "google-chrome"))
        product.versions = [*product.versions, {**product.versions[0], "version": "", "product_ids": [3]}]
        await db.commit()

    captured = []

    async def installed(request, db, src, items, **kwargs):
        captured.extend(items[0]["product_ids"])
        return [], {"hidden_inactive_hosts": 0, "fetched_at": utcnow()}

    monkeypatch.setattr("app.api.catalog.run_one", installed)
    path = "/api/v1/catalog/products/google-chrome/hosts"
    headers = {"X-Source-Id": sid}
    for filter_, version, ids in (({"missing_version": True}, "", [3]), ({"version": "120.0"}, "120.0", [1, 2])):
        captured.clear()
        hosts = await client.get(path, headers=headers, params=filter_)
        assert hosts.status_code == 200 and captured == ids
        item = AuditItem(product_key="google-chrome", op="any", catalog_version=version)
        async with app.state.session_maker() as db:
            result, _ = await resolve_items(db, uuid.UUID(sid), [item.model_dump()])
        assert result[0]["product_ids"] == ids
