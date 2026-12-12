"""Журнал не выдаёт наблюдения за подтверждённые входы."""
from app.models import (AdAuditAccount, AdAuditFinding, AdAuditRun, AdLogonObservation, AdLogonPollState,
                        DeviceSession, DeviceUser, InvLogonEvent, InvLogonHistory,
                        KscSource, LdapConnection, User, ZcHost, ZcSource)
from app.reports.runner import Runner
from sqlalchemy import select
from tests.ad_fake import DOM_SID
from tests.conftest import login
from tests.test_adaudit import NOW, _users, ago
from tests.test_audit_e2e import _run


async def test_history_merges_precisions_with_scope_before_pagination_and_report(client, app):
    await _users(client)
    sid = f"{DOM_SID}-811"
    async with app.state.session_maker() as db:
        source = KscSource(name="Primary", host="ksc.example.local", database="Inventory", username="reader")
        hidden = KscSource(name="Other", host="ksc2.example.local", database="Inventory", username="reader")
        connection = LdapConnection(name="Example", host="dc.example.local", base_dn="DC=example,DC=local",
                                    domain_dns="example.local", netbios="EXAMPLE")
        db.add_all([source, hidden, connection])
        await db.flush()
        source_id, hidden_id = source.id, hidden.id
        db.add_all([ZcSource(source_id=source_id, gen=1),
                    ZcHost(source_id=source_id, gen=1, host_id=10, name="Lab-Host", data={"fqdn": "lab-host.example.local"})])
        db.add(DeviceUser(source_id=source_id, host_id=10, user_key="example-user", login="example.user", domain="EXAMPLE"))
        db.add(DeviceSession(source_id=source_id, host_id=10, user_key="example-user", start_after=ago(3),
                            started_at=ago(2), last_active_at=ago(2)))
        for key, src, at, login_name, account_sid in (
            ("windows-primary", source_id, ago(1), "example.user", sid),
            ("windows-inactive", source_id, ago(1), "inactive.user", f"{DOM_SID}-812"),
            ("windows-other", hidden_id, ago(1), "other.user", ""),
        ):
            db.add(InvLogonEvent(id=key, source_id=src, computer="lab-host.example.local", at=at, received_at=NOW,
                                 login=login_name, sid=account_sid, domain="EXAMPLE", ip="192.0.2.10", logon_type=10, record_id=100))
        db.add(InvLogonHistory(source_id=source_id, host_id=10, from_at=ago(10), to_at=NOW,
                               observations=[{"at": t.isoformat(), "login": "example.user", "domain": "example", "sid": sid}
                                             for t in (ago(1), ago(5))]))
        db.add(AdLogonPollState(connection_id=connection.id, domain="example.local", last_attempt_at=NOW,
                                last_success_at=NOW, coverage={"dcs": ["dc.example.local"], "ok": ["dc.example.local"]}))
        db.add(AdLogonObservation(connection_id=connection.id, guid="example-guid", at=ago(3), source="dc", dc="dc.example.local",
                                  domain="example.local", sid=sid, login="example.user", name="Example Person", ou="Office/Subunit"))
        user = (await db.scalars(select(User).where(User.username == "sec1"))).one()
        user.all_sources = False
        user.source_ids = [str(source_id)]
        await db.commit()
    assert await login(client, "sec1", "Sec-Passw0rd-1234")
    url = "/api/v1/adaudit/logons"
    headers = {"X-Source-Id": "all"}
    assert (await client.get(url, headers=headers)).json()["total"] == 5   # журнал доступен сразу, до первого аудита
    selected = {"account_guid": "example-guid"}
    assert (await client.get(url, headers=headers, params=selected)).json()["total"] == 0
    async with app.state.session_maker() as db:
        run = AdAuditRun(started_at=NOW, status="ok", domain="Example (DC=example,DC=local)")
        db.add(run)
        await db.flush()
        for guid in ("example-guid", "snapshot-guid"):
            db.add(AdAuditFinding(run_id=run.id, guid=guid, key=guid + ":pne", code="pne", severity="high", login=guid))
        db.add_all([AdAuditAccount(run_id=run.id, guid="example-guid", sid=sid, login="example.user",
                                   upn="example.user@example.local", name="Example Person", ou="Office/Subunit",
                                   last_logon=ago(3), last_logon_src="dc"),
                    AdAuditAccount(run_id=run.id, guid="inactive-guid", sid=f"{DOM_SID}-812", login="inactive.user", enabled=False),
                    AdAuditAccount(run_id=run.id, guid="snapshot-guid", login="snapshot.user", name="Snapshot Person",
                                   last_logon=ago(8), last_logon_src="llt")])
        await db.commit()

    response = await client.get(url, headers=headers)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["total"] == 5 and len({r["id"] for r in data["items"]}) == 5
    fallback = data["items"].pop()
    assert (fallback["kind"], fallback["source"], fallback["domain"], fallback["computer"]) == (
        "ad_llt", "Снимок аудита AD", "example.local", "")
    assert [r["precision"] for r in data["items"]] == ["event", "interval", "attribute", "compacted"]
    assert {r["name"] for r in data["items"]} == {"Example Person"}
    assert data["items"][1]["since"] == ago(3).isoformat() and data["items"][2]["computer"] == ""
    assert data["coverage"]["windows"]["exact"] and data["coverage"]["windows"]["compacted"]
    assert data["coverage"]["ad"][0]["dcs"] == ["dc.example.local"]
    assert (await client.get(url, headers={"X-Source-Id": str(hidden_id)})).status_code == 403
    assert (await client.get(url, headers=headers, params={"exclude_ou": ["Office"]})).json()["total"] == 1

    page = await client.get(url, headers=headers, params={**selected, "offset": 1, "limit": 1})
    assert page.json()["total"] == 4 and [r["guid"] for r in page.json()["items"]] == ["example-guid"]
    for invalid in ({"account_guid": "example"}, {"account_guid": "inactive-guid"}, {**selected, "exclude_ou": ["Office"]}):
        assert (await client.get(url, headers=headers, params=invalid)).json()["total"] == 0
    for view, expected in (("logons", 4), ("findings", 1)):
        body = {"kind": "quick_adaudit", "params": {"view": view, **selected}}
        preview = await client.post("/api/v1/quick/preview", headers=headers, json=body)
        assert preview.status_code == 200 and preview.json()["total"] == expected, preview.text
        assert "snapshot-guid" not in preview.text
        body["params"]["exclude_ou"] = ["Office"]
        omitted = await client.post("/api/v1/quick/preview", headers=headers, json=body)
        assert omitted.json()["total"] == 0

    params = {**selected, "history_from": ago(3).isoformat(), "history_to": NOW.isoformat(), "history_name": "Example",
              "history_computer": "*lab-host*", "history_domain": "EXAMPLE"}
    p = await client.get(url, params={**params, "offset": 1, "limit": 1}, headers=headers)
    assert p.json()["total"] == 2 and p.json()["items"][0]["kind"] == "ksc"
    p = await client.get(url, params={**params, "sort": "at", "desc": False, "limit": 1}, headers=headers)
    assert p.json()["total"] == 2 and p.json()["items"][0]["kind"] == "ksc"
    report = {"kind": "quick_adaudit", "params": {"view": "logons", "audit_sort": "at", "audit_desc": False, **params}}
    preview = await client.post("/api/v1/quick/preview", headers=headers, json=report)
    assert preview.status_code == 200, preview.text
    assert preview.json()["total"] == 2
    assert [x["kind"] for x in preview.json()["items"]] == ["ksc", "windows"]
    job = await client.post("/api/v1/reports", headers=headers, json=report)
    assert job.status_code == 201 and job.json()["source_ids"] == [str(source_id)], job.text
    job_id = job.json()["id"]
    await _run(app, Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal), job_id)
    csv = await client.get(f"/api/v1/reports/{job_id}/download/csv")
    assert csv.status_code == 200 and "Example Person" in csv.text and "Сеансы KSC" in csv.text and "other.user" not in csv.text
    async with app.state.session_maker() as db:
        user = (await db.scalars(select(User).where(User.username == "sec1"))).one()
        user.source_ids = []
        await db.commit()
    await login(client, "sec1", "Sec-Passw0rd-1234")
    assert (await client.get(f"/api/v1/reports/{job_id}/download/csv")).status_code == 404
    ad_only = await client.get(url, headers=headers)
    assert [row["kind"] for row in ad_only.json()["items"]] == ["ad_dc", "ad_llt"]
    await login(client, "an1", "Sec-Passw0rd-1234")
    assert (await client.get(url, headers=headers)).status_code == 403
    assert (await client.post("/api/v1/quick/preview", headers=headers, json=report)).status_code == 403
