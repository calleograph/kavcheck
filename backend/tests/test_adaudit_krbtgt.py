"""Давность пароля основной записи Kerberos в снимке аудита."""
from dataclasses import replace
from datetime import timedelta

from app.ad import filters as F
from app.adaudit import krbtgt as KR
from app.adaudit import service as AS
from app.models import AdAuditAccount, AdAuditRun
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
    assert (await client.get("/api/v1/adaudit/state")).json()["krbtgt"] == health
    assert (await client.get("/api/v1/adaudit/accounts", params={"q": "krbtgt", "include_inactive": True})).json()["total"] == 2

    preview = await client.post("/api/v1/quick/preview", json={"kind": "quick_adaudit", "params": {
        "view": "krbtgt", "run": str(run.id), "include_inactive": False, "ou": "demonstration-only"}})
    assert preview.status_code == 200 and preview.json()["items"][0]["age_days"] == 181
    ctx = Ctx("Аудит домена", 30, sm=app.state.session_maker)
    report = await build_adaudit(None, {"view": "summary", "run": str(run.id)}, ctx)
    assert any(t["id"] == "krbtgt" and t["rows"][0]["password_set_at"] == health["password_set_at"] for t in report["tables"])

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
