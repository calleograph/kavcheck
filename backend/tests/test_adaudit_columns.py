"""Фильтры столбцов действуют до постраничной выдачи и совпадают в отчёте."""
from app.adaudit import diff
from app.models import AdAuditAccount, AdAuditFinding, AdAuditRun, AdPwdEvent
from app.reports.runner import Runner
from tests.ad_fake import DOM_SID
from tests.test_adaudit import NOW, _users, ago
from tests.test_audit_e2e import _run


async def test_column_filters_on_saved_audit(client, app):
    await _users(client)
    async with app.state.session_maker() as db:
        previous = AdAuditRun(started_at=ago(15), status="ok")
        current = AdAuditRun(started_at=NOW, status="ok")
        db.add_all([previous, current])
        await db.flush()
        for i in range(1, 5):
            guid, sid = f"user.{i}", f"{DOM_SID}-{700 + i}"
            db.add(AdAuditAccount(run_id=previous.id, guid=guid, login=guid, ou="Previous",
                                  privileged=["Operators"] if i in (2, 4) else [], enabled=True, pwd_age=2 if i == 4 else None))
            db.add(AdAuditAccount(run_id=current.id, guid=guid, sid=sid, login=guid, name=f"Example Person {i}",
                                  ou=f"Unit {i}", category="user" if i != 4 else "admin", enabled=i != 4,
                                  pwd_last_set=ago(30 + i), last_logon=ago(i), created=ago(60 + i), findings_n=i,
                                  protected=i == 2, privileged=["Operators"] if i != 4 else [], pwd_age=30 + i))
            db.add(AdAuditFinding(run_id=current.id, key=f"{guid}:reset", guid=guid, login=guid, code="reset",
                                  title="Password reset", basis=f"Example basis {i}", category="user", severity="high",
                                  sev_rank=3, status="violation", first_seen=ago(i), runs_n=i))
            db.add(AdPwdEvent(dc=f"dc{i}.example.local", record_id=i, at=ago(i), target=guid, target_sid=sid,
                              kind="reset", by="operator", by_domain="EXAMPLE", success=i != 2))
        await db.commit()
        run = str(current.id)
        assert not (await diff.changes(db, current, limit=1, kind="moved",
                                      cols=diff.ChangeColumns(change_after="Unit 3")))["truncated"]

    async def get(path, **params):
        response = await client.get(f"/api/v1/adaudit/{path}", params={"run": run, **params})
        assert response.status_code == 200, response.text
        return response.json()

    async def preview(view, **params):
        response = await client.post("/api/v1/quick/preview", json={"kind": "quick_adaudit", "params": {"view": view, "run": run, **params}})
        assert response.status_code == 200, response.text
        return response.json()["items"]

    params = {"pwd_from": ago(33).isoformat(), "pwd_to": ago(31).isoformat(), "logon_from": ago(3).isoformat(),
              "logon_to": ago(1).isoformat(), "created_from": ago(63).isoformat(), "created_to": ago(61).isoformat(),
              "findings_min": 2, "findings_max": 3, "account_state": "enabled"}
    for invalid in ("2024-01-01", "2024-01-01T10:00:00"):
        assert (await client.get("/api/v1/adaudit/accounts", params={"run": run, "pwd_from": invalid})).status_code == 422
    accounts = await get("accounts", limit=1, **params)
    assert accounts["total"] == 2 and len(accounts["items"]) == 1
    assert {r["login"] for r in await preview("accounts", **params)} == {"user.2", "user.3"}
    assert (await get("accounts", limit=1, offset=1, sort="findings", desc=True, **params))["items"][0]["login"] == "user.2"
    assert [r["login"] for r in await preview("accounts", audit_sort="findings", audit_desc=True, **params)] == ["user.3", "user.2"]
    assert (await get("accounts", account_state="disabled"))["total"] == 0
    assert (await get("accounts", include_inactive=True, account_state="disabled"))["total"] == 1

    finding_params = {"finding_basis": "*basis *", "found_from": ago(3).isoformat(), "found_to": ago(1).isoformat(),
                      "runs_min": 2, "runs_max": 3}
    assert (await get("findings", limit=1, **finding_params))["total"] == 2
    assert {r["login"] for r in await preview("findings", **finding_params)} == {"user.2", "user.3"}
    assert (await get("findings", limit=1, sort="first_seen", desc=False, **finding_params))["items"][0]["login"] == "user.3"
    assert [r["login"] for r in await preview("findings", audit_sort="first_seen", **finding_params)] == ["user.3", "user.2"]

    event_params = {"event_account": "Example Person 2", "event_actor": "EXAMPLE\\operator", "event_dc": "dc2.*",
                    "event_success": "false", "event_from": ago(2).isoformat(), "event_to": ago(1).isoformat()}
    events = await get("events", **event_params)
    assert events["total"] == 1 and not events["items"][0]["success"]
    assert {e["target"] for e in await preview("events", **event_params)} == {"user.2"}
    assert (await get("events", sort="target", desc=True, limit=1))["items"][0]["target"] == "user.3"
    assert [e["target"] for e in await preview("events", audit_sort="target", audit_desc=True)] == ["user.3", "user.2", "user.1"]

    group_params = {"group_name": "Operators", "member_protected": "yes", "member_change": "same",
                    "member_query": "Example Person", "member_category": "user", "pwd_age_min": 32, "pwd_age_max": 32}
    groups = await get("groups", **group_params)
    assert [[m["login"] for m in g["members"]] for g in groups["items"]] == [["user.2"]]
    assert {m["login"] for m in await preview("groups", **group_params)} == {"user.2"}
    sorted_group = (await get("groups", include_inactive=True, sort="pwd_age"))["items"][0]
    assert sorted_group["order"] == ["user.4", "user.1", "user.2", "user.3"]
    assert [m["login"] for m in await preview("groups", include_inactive=True, audit_sort="pwd_age")] == sorted_group["order"]

    change_params = {"change_kind": "moved", "change_before": "Previous", "change_after": "Unit 3", "change_category": "user"}
    changes = await get("changes", **change_params)
    assert changes["counts"] == {"moved": 1}
    assert {m["login"] for m in await preview("changes", **change_params)} == {"user.3"}
    changed = (await get("changes", change_kind="moved", sort="after", desc=True))["items"]
    assert [m["after"] for m in changed] == ["Unit 3", "Unit 2", "Unit 1"]
    assert [m["after"] for m in await preview("changes", change_kind="moved", audit_sort="after", audit_desc=True)] == [m["after"] for m in changed]

    job = await client.post("/api/v1/reports", json={"kind": "quick_adaudit", "params": {"view": "accounts", "run": run, **params}})
    assert job.status_code == 201
    job_id = job.json()["id"]
    await _run(app, Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal), job_id)
    csv = await client.get(f"/api/v1/reports/{job_id}/download/csv")
    assert csv.status_code == 200
    assert "user.2" in csv.text and "user.3" in csv.text
    assert "user.1" not in csv.text and "user.4" not in csv.text
