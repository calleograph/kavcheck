"""Отчёты по таблицам администрирования: те же условия, что у таблиц страниц (журнал событий — уровень, компонент, текст), все представления строятся, доступ — только администратору."""
from datetime import timedelta
from uuid import uuid4

from app.models import AuditLog, EventLog, User, utcnow
from tests.conftest import login


def prev(client, **p):
    return client.post("/api/v1/quick/preview", json={"kind": "quick_admin", "params": p, "source_ids": []})


async def test_admin_journal_column_selection_matches_reports_and_csv(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    old = utcnow() - timedelta(days=3)
    async with app.state.session_maker() as db:
        db.add_all([
            EventLog(at=old, level="warn", category="system", event="sample_event", request_id="sample-rid-01", duration_ms=0, source="Fixture"),
            EventLog(at=old, level="error", category="system", event="sample_error", duration_ms=10, source="Fixture"),
            AuditLog(at=old, actor="fixture-user", action="sample.event", target_type="example", target_id="sample-a", request_id="sample-rid-01",
                     result="denied", details={"stage": "verification"}, duration_ms=15, ip="192.0.2.10"),
            AuditLog(actor="fixture-user", action="sample.event", target_type="example", target_id="sample-b",
                     result="denied", details={"stage": "verification"}, duration_ms=15, ip="192.0.2.10"),
        ])
        await db.commit()
    for view in ("journal", "audit"):
        page = await client.get(f"/api/v1/admin/{view}", params={"q": "sample-rid-01", "range": "all"})
        assert [x["request_id"] for x in page.json()["items"]] == ["sample-rid-01"]
        report = await prev(client, view=view, q="sample-rid-01", range="all")
        assert [x["request_id"] for x in report.json()["items"]] == ["sample-rid-01"]
    event = {"source_q": "Fixture", "ms_min": 0, "ms_max": 0}
    page = await client.get("/api/v1/admin/journal", params={"range": "all", "level": "warn_only", **event, "limit": 1})
    assert page.status_code == 200 and page.json()["total"] == 1
    bounds = {"since": (old - timedelta(hours=1)).isoformat(), "until": (old + timedelta(hours=1)).isoformat()}
    csv = await client.get("/api/v1/admin/journal/export.csv", params={**bounds, **event})
    assert "sample-rid-01" in csv.text
    assert "sample_event" in csv.text and "sample_error" not in csv.text
    report = await prev(client, view="journal", range="all", level="warn_only", journal_columns=event)
    assert report.status_code == 200 and [x["event"] for x in report.json()["items"]] == ["sample_event"]
    order = {"source_q": "Fixture", "table_sort": "duration_ms", "table_desc": False}
    page = await client.get("/api/v1/admin/journal", params={"range": "all", **order, "limit": 1})
    assert page.json()["total"] == 2 and page.json()["items"][0]["event"] == "sample_event"
    report = await prev(client, view="journal", range="all", journal_columns=order)
    assert [row["duration_ms"] for row in report.json()["items"]] == [0, 10]
    action = {"actor_q": "fixture-user", "details_q": "verification", "result": "denied", "ms_min": 15, "ip": "192.0.2.10"}
    page = await client.get("/api/v1/admin/audit", params={**bounds, **action})
    assert page.status_code == 200 and [x["target_id"] for x in page.json()["items"]] == ["sample-a"]
    report = await prev(client, view="audit", **bounds, audit_columns=action)
    assert report.status_code == 200 and [x["target"] for x in report.json()["items"]] == ["example sample-a"]


async def test_user_columns_match_list_and_prepared_report_with_date_bounds(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    now, src = utcnow(), str(uuid4())
    async with app.state.session_maker() as db:
        db.add_all([
            User(display_name="Fixture reader", username="fixture-reader", email="reader@example.local",
                 role="viewer", auth_source="ldap", all_sources=False, source_ids=[src], totp_enabled=True,
                 last_login_at=now, must_change_password=True),
            User(display_name="Fixture other", username="fixture-other", email="other@example.local",
                 role="viewer", all_sources=False, source_ids=[], totp_enabled=True, last_login_at=now),
            User(display_name="Fixture admin", username="fixture-admin", email="admin@example.local",
                 role="admin", auth_source="ldap", all_sources=False, source_ids=[src], totp_enabled=True, last_login_at=now),
        ])
        await db.commit()
    filters = {"email_q": "@example.local", "auth_kind": "ldap", "source_scope": src, "totp": "on", "account_state": "active",
               "login_from": (now - timedelta(hours=1)).isoformat(), "login_to": (now + timedelta(hours=1)).isoformat()}
    page = await client.get("/api/v1/admin/users", params={"role": "non_admin", **filters})
    assert page.status_code == 200 and [x["username"] for x in page.json()["items"]] == ["fixture-reader"]
    params = {"view": "users", "role": "non_admin", "user_columns": filters}
    report = await prev(client, **params)
    assert report.status_code == 200 and [x["login"] for x in report.json()["items"]] == ["fixture-reader"]
    job = await client.post("/api/v1/reports", json={"kind": "quick_admin", "params": params})
    assert job.status_code == 201, job.text
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.get("/api/v1/admin/users", params={"role": "non_admin", **filters})).status_code == 403


async def test_component_report_uses_visible_snapshot_filters(client, monkeypatch):
    from app.services import components

    await login(client, "admin", "Admin-Passw0rd-123")
    base = {"group": "Пример", "purpose": "Fixture component", "status": "update", "status_ru": "Доступно обновление",
            "latest": "3.2", "decision": {}, "why": ""}

    async def table(*args, **kwargs):
        return {"reviewed_for": "0.0.0", "items": [
            {**base, "title": "Fixture A", "running": True, "installed": "3.1.1"},
            {**base, "title": "Fixture B", "running": True, "installed": "2.0.1"},
            {**base, "title": "Fixture C", "running": False, "installed": "3.1.1"},
        ]}

    monkeypatch.setattr(components, "table", table)
    report = await prev(client, view="components", q="component", status="update",
                        component_columns={"group": "Пример", "running": "yes", "installed": "3.1*", "latest": "3.2"})
    assert report.status_code == 200 and [x["title"] for x in report.json()["items"]] == ["Fixture A"]


async def test_admin_reports_follow_page_filters_and_are_admin_only(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    async with app.state.session_maker() as db:
        now = utcnow()
        db.add_all([EventLog(at=now, level="error", category="catalog", event="catalog_failed", source="KSC-A", message="Каталог не построен: SQL Server недоступен"),
                    EventLog(at=now, level="info", category="catalog", event="catalog_built", source="KSC-A", message="Каталог построен"),
                    EventLog(at=now, level="warn", category="system", event="log_warn", message="Чтение лицензий не удалось")])
        await db.commit()
    page = (await client.get("/api/v1/admin/journal", params={"level": "error", "category": "catalog"})).json()
    r = await prev(client, view="journal", level="error", category="catalog", range="24h")
    assert r.status_code == 200, r.text
    doc = r.json()
    assert doc["total"] == page["total"] == 1 and doc["items"][0]["event"] == "catalog_failed"       # отчёт = выборка страницы, не весь журнал
    assert any(c["label"] == "Уровень" for c in doc["doc"]["conditions"])
    warn = (await prev(client, view="journal", level="warn")).json()
    assert {i["event"] for i in warn["items"]} == {"catalog_failed", "log_warn"}
    csv = (await client.get("/api/v1/admin/journal/export.csv", params={"level": "error", "category": "catalog"})).text
    assert "catalog_failed" in csv and "catalog_built" not in csv                                     # и выгрузка CSV на странице — с теми же условиями
    for view in ("licenses", "audit", "users", "components"):
        got = await prev(client, view=view)
        assert got.status_code == 200, (view, got.text)
        assert got.json()["doc"]["tables"], view
    users = (await prev(client, view="users", q="viewer")).json()
    assert [i["login"] for i in users["items"]] == ["viewer"] and "password" not in str(users).lower()
    assert (await prev(client, view="bi_imports")).status_code == 422                                 # без источника — понятная ошибка
    job = await client.post("/api/v1/reports", json={"kind": "quick_admin", "title": "Журнал событий", "params": {"view": "journal", "level": "error"}, "source_ids": []})
    assert job.status_code == 201, job.text
    await client.post("/api/v1/auth/logout")
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await prev(client, view="journal")).status_code == 403
    assert (await client.get(f"/api/v1/reports/{job.json()['id']}")).status_code in (403, 404)


async def test_admin_accounts_and_catalog_rules_are_reported_separately(client):
    await login(client, "admin", "Admin-Passw0rd-123")
    group = "CN=KAV-Admins,OU=Groups,DC=example,DC=local"
    for kind, principal, role in (("group", group, "admin"), ("user", "reader@example.local", "viewer")):
        response = await client.post("/api/v1/admin/ldap/rules", json={"kind": kind, "group_dn": principal, "role": role})
        assert response.status_code == 201, response.text

    users = await prev(client, view="users", role="admin")
    assert users.status_code == 200, users.text
    assert [row["login"] for row in users.json()["items"]] == ["admin"]
    users = await prev(client, view="users", role="non_admin", q="viewer")
    assert users.status_code == 200, users.text
    assert [row["login"] for row in users.json()["items"]] == ["viewer"]
    rules = await prev(client, view="access_rules")
    assert rules.status_code == 200, rules.text
    assert {row["principal"] for row in rules.json()["items"]} == {group, "reader@example.local"}
    admins = await prev(client, view="access_rules", role="admin")
    assert admins.status_code == 200, admins.text
    assert [(row["principal"], row["sources"]) for row in admins.json()["items"]] == [(group, "все")]
    standard = await prev(client, view="access_rules", role="non_admin")
    assert standard.status_code == 200, standard.text
    assert [row["principal"] for row in standard.json()["items"]] == ["reader@example.local"]

    accounts = (await client.get("/api/v1/admin/users")).json()["items"]
    admin = next(u for u in accounts if u["username"] == "admin")
    viewer = next(u for u in accounts if u["username"] == "viewer")
    assert (await client.patch(f"/api/v1/admin/users/{admin['id']}", json={"role": "viewer"})).status_code == 409
    promoted = await client.patch(f"/api/v1/admin/users/{viewer['id']}", json={"role": "admin"})
    assert promoted.status_code == 200, promoted.text
    assert promoted.json() == {**viewer, "role": "admin"}


async def test_ksc_users_report_has_full_host_lists_and_hides_bi_for_viewer(client, app):
    import uuid

    from app.models import DeviceUser, KscSource, ZcHost, ZcSource
    from app.reports import quick
    from app.reports.quick_devices import build_devices

    async with app.state.session_maker() as db:
        src = KscSource(name="KSC-U", host="ksc.example.local", database="KAV", username="u", password_enc="x")
        db.add(src)
        await db.flush()
        db.add(ZcSource(source_id=src.id, gen=1, status="ready"))
        for i in range(5):
            db.add(ZcHost(source_id=src.id, gen=1, host_id=i, name=f"ws-{i}", os="Windows 11"))
            db.add(DeviceUser(source_id=src.id, host_id=i, user_key="i.ivanov", login="i.ivanov", domain="EXAMPLE", kind="user", resolved=True, first_seen_at=utcnow(), last_seen_at=utcnow()))
        await db.commit()
        sid = src.id
    ctx = quick.Ctx(source_name="KSC-U", activity_days=30, sm=app.state.session_maker, source_id=sid, source_ids=[sid])
    doc = await build_devices(None, {"view": "users", "pd": False}, ctx)
    (row,) = doc["tables"][0]["rows"]
    assert row["hosts"] == 5 and len(row["host_names"].split("; ")) == 5                         # на странице — три и «+N», в отчёте — все
    assert "bi" not in {c["key"] for c in doc["tables"][0]["columns"]}
    _ = uuid


async def test_job_lists_of_pentest_and_hunt_report_with_page_filters(client, app):
    from app.models import PtJob

    await login(client, "admin", "Admin-Passw0rd-123")
    async with app.state.session_maker() as db:
        db.add_all([PtJob(title="Сеть офиса", status="done", findings_n=3, options={}, rejected=[], sev={}),
                    PtJob(title="Склад", status="partial", error="2 хоста не ответили до тайм-аута", options={}, rejected=[], sev={}),
                    PtJob(title="CVE-2024-6387", status="done", profile="hunt", options={}, rejected=[], sev={})])
        await db.commit()
    pt = (await client.post("/api/v1/quick/preview", json={"kind": "quick_pentest", "params": {"view": "jobs", "status": "partial"}, "source_ids": []})).json()
    assert [i["title"] for i in pt["items"]] == ["Склад"] and "тайм-аута" in pt["items"][0]["error"]           # причина частичного завершения — в отчёте
    hunt = (await client.post("/api/v1/quick/preview", json={"kind": "quick_hunt", "params": {"view": "jobs"}, "source_ids": []})).json()
    assert [i["title"] for i in hunt["items"]] == ["CVE-2024-6387"]                                          # история CVE Hunt — только задания целевого поиска


async def test_source_card_shows_failed_background_read(client, app):
    """«Проверен» в карточке источника — только ручная проверка; ошибка ночного чтения данных видна там же, вместе со временем последних данных."""
    from app.models import KscSource, ZcSource

    await login(client, "admin", "Admin-Passw0rd-123")
    async with app.state.session_maker() as db:
        src = KscSource(name="KSC-S", host="ksc.example.local", database="KAV", username="u", password_enc="x", last_check_ok=True)
        db.add(src)
        await db.flush()
        db.add(ZcSource(source_id=src.id, gen=2, status="ready", built_at=utcnow(), finished_at=utcnow(), error="Вход на SQL Server отклонён: проверьте имя пользователя и пароль"))
        await db.commit()
    (item,) = [i for i in (await client.get("/api/v1/admin/sources")).json()["items"] if i["name"] == "KSC-S"]
    assert item["last_check_ok"] is True and item["sync"]["status"] == "ready" and "отклонён" in item["sync"]["error"]


async def test_journal_csv_escapes_formulas_from_failed_login_name(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    async with app.state.session_maker() as db:
        db.add(EventLog(at=utcnow(), level="warn", category="auth", event="login_failed", user='=HYPERLINK("http://192.0.2.1")', message="=1+1"))
        await db.commit()
    csv = (await client.get("/api/v1/admin/journal/export.csv", params={"category": "auth"})).text
    assert "\"'=HYPERLINK(" in csv and ";'=1+1;" in csv
