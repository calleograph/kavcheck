"""Давность пароля основной записи Kerberos в снимке аудита."""
from dataclasses import replace
from datetime import date, timedelta

from app.ad import filters as F
from app.adaudit import krbtgt as KR
from app.adaudit import service as AS
from app.models import AdAuditAccount, AdAuditDecision, AdAuditRun
from app.reports.quick import Ctx
from app.reports.quick_adaudit import build_adaudit
from tests.ad_fake import BASE, DOM_SID, entry, user
from tests.conftest import login
from tests.test_adaudit import CFG, NOW, _run, _users, ago, dirfake, ft  # noqa: F401


async def test_root_krbtgt_health_survives_ou_and_active_filters(client, app, monkeypatch, dirfake):
    await _users(client)
    endpoint = "/api/v1/adaudit/krbtgt"
    assert (await client.get(endpoint)).json() == {"krbtgt": None, "run_id": None, "run_at": None, "domain": ""}
    root = entry(BASE, objectClass=["top", "domainDNS"], objectSid=F.sid_bytes(DOM_SID))
    account = user("krbtgt", "krbtgt", "", uac=514, pwdLastSet=ft(ago(181)), objectSid=F.sid_bytes(f"{DOM_SID}-502"))
    account["dn"] = f"CN=krbtgt,CN=Users,{BASE}"
    rodc = user("krbtgt_9999", "krbtgt_9999", "", uac=514, pwdLastSet=ft(ago(1)), objectSid=F.sid_bytes(f"{DOM_SID}-6502"))
    wrong_domain = user("Example other Kerberos", "krbtgt-other", "", uac=514, pwdLastSet=ft(ago(2)),
                        objectSid=F.sid_bytes("S-1-5-21-555-666-777-502"))
    for row in (root, account, rodc, wrong_domain):
        dirfake.e[row["dn"].lower()] = row
    monkeypatch.setattr(AS, "utcnow", lambda: NOW)
    monkeypatch.setattr("tests.test_adaudit.CFG", replace(CFG, base_dn=f"OU=Users,{BASE}"))
    run = await _run(app, monkeypatch)
    assert run.status == "ok", run.message
    health = {"password_set_at": ago(181).isoformat(), "age_days": 181, "threshold_days": 180, "status": "overdue"}
    assert run.coverage["krbtgt_password_set_at"] == health["password_set_at"]
    assert (await client.get(endpoint)).json() == {"krbtgt": health, "run_id": str(run.id), "run_at": NOW.isoformat(), "domain": run.domain}
    state = (await client.get("/api/v1/adaudit/state", params={"exclude_ou": "Users"})).json()
    assert state["krbtgt"] == health
    assert any(row["code"] == KR.CODE and row["severity"] == "critical" and row["open"] == 1 for row in state["by_code"])
    assert (await client.get("/api/v1/adaudit/accounts", params={"q": "krbtgt", "include_inactive": True})).json()["total"] == 2

    findings_url = "/api/v1/adaudit/findings"
    p = {"run": str(run.id), "exclude_ou": "Users", "decision": "unresolved", "code": KR.CODE, "limit": 1}
    found = (await client.get(findings_url, params=p)).json()
    assert found["total"] == 1 and found["items"][0]["guid"] == ""
    assert found["items"][0]["severity"] == "critical" and "181" in found["items"][0]["basis"]
    assert (await client.get(findings_url, params={**p, "offset": 1})).json()["items"] == []
    for option in ({"ou": "Users"}, {"severity": "high"}, {"decision": "exception"}, {"finding_basis": "absent"},
                   {"q": "example"}, {"status": "review"}, {"carried": True}):
        assert (await client.get(findings_url, params={**p, **option})).json()["total"] == 0

    # Page size one exercises the offset adjustment for rows after the domain violation.
    all_rows = (await client.get(findings_url)).json()
    assert all_rows["items"][0]["code"] == KR.CODE and all_rows["total"] > 1
    assert (await client.get(findings_url, params={"q": "*", "ou": "***"})).json() == all_rows
    page2 = (await client.get(findings_url, params={"offset": 1, "limit": 1})).json()
    assert page2["total"] == all_rows["total"] and page2["items"][0]["key"] == all_rows["items"][1]["key"]
    ordered = sorted(row["login"].casefold() for row in all_rows["items"])
    index = ordered.index("krbtgt")
    sorted_page = (await client.get(findings_url, params={"sort": "login", "desc": False, "offset": index, "limit": 1})).json()
    assert sorted_page["total"] == all_rows["total"] and sorted_page["items"][0]["code"] == KR.CODE
    row = page2["items"][0]
    async with app.state.session_maker() as db:
        db.add(AdAuditDecision(key=row["key"], guid=row["guid"], code=row["code"], state="exception", due=date.today() - timedelta(days=1)))
        await db.commit()
    unresolved = (await client.get(findings_url, params={"decision": "unresolved"})).json()
    scoped = (await client.get("/api/v1/adaudit/state")).json()
    assert scoped["exceptions"] == 0 and scoped["open"] == unresolved["total"]

    preview = await client.post("/api/v1/quick/preview", json={"kind": "quick_adaudit", "params": {
        "view": "krbtgt", "run": str(run.id), "include_inactive": False, "ou": "demonstration-only"}})
    assert preview.status_code == 200 and preview.json()["items"][0]["age_days"] == 181
    ctx = Ctx("Аудит домена", 30, sm=app.state.session_maker)
    report = await build_adaudit(None, {"view": "summary", "run": str(run.id)}, ctx)
    tables = {t["id"]: t["rows"] for t in report["tables"]}
    assert tables["top"][0]["code"] == KR.CODE and tables["top"][0]["basis"] == found["items"][0]["basis"]
    assert any(row["title"] == KR.TITLE and row["n"] == 1 for row in tables["codes"])
    report = await build_adaudit(None, {"view": "findings", "run": str(run.id), "code": KR.CODE, "exclude_ou": ["Users"]}, ctx)
    assert [row["code"] for row in report["tables"][0]["rows"]] == [KR.CODE]
    report = await build_adaudit(None, {"view": "findings", "run": str(run.id), "audit_sort": "login"}, ctx)
    assert [row["login"].casefold() for row in report["tables"][0]["rows"]] == ordered

    await login(client, "an1", "Sec-Passw0rd-1234")
    assert (await client.get(endpoint)).status_code == 403


async def test_legacy_accounts_and_threshold_use_date_of_the_audit(app):
    async with app.state.session_maker() as db:
        run = AdAuditRun(started_at=NOW - timedelta(minutes=1), finished_at=NOW, status="ok")
        db.add(run)
        await db.flush()
        db.add(AdAuditAccount(run_id=run.id, guid="rodc-example", sid=f"{DOM_SID}-1502", login="krbtgt_12345", pwd_last_set=ago(191)))
        await db.flush()
        assert (await KR.snapshot(db, run))["status"] == "unknown"
        main = AdAuditAccount(run_id=run.id, guid="primary-example", sid=f"{DOM_SID}-502", login="krbtgt", enabled=False, pwd_last_set=ago(180))
        db.add(main)
        await db.flush()
        assert (await KR.snapshot(db, run))["status"] == "ok"
        main.pwd_last_set = ago(181)
        await db.flush()
        assert (await KR.snapshot(db, run))["status"] == "overdue"
        run.coverage = {"krbtgt_password_set_at": None}
        assert (await KR.snapshot(db, run))["status"] == "unknown"
