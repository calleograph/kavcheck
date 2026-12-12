"""Сводка, выборка и отчёты должны считать одни и те же замечания, включая смешанную важность одного правила."""
from datetime import date, timedelta

from app.adaudit.checks import SEV_RANK
from app.models import AdAuditAccount, AdAuditDecision, AdAuditFinding, AdAuditRun
from app.reports.quick import Ctx
from app.reports.quick_adaudit import build_adaudit
from tests.ad_fake import DOM_SID
from tests.test_adaudit import NOW, _users, ago


async def test_workload_drilldown_and_reports(client, app):
    await _users(client)
    group = f"sid:{DOM_SID}-701"
    examples = [
        # Логин, важность, число проверок подряд, решение, срок.
        ("working", "high", 2, "in_progress", None),
        ("again", "high", 2, "fixed", None),
        ("pending", "medium", 1, "fixed", None),
        ("new", "medium", 1, None, None),
        ("expired", "low", 1, "exception", date.today() - timedelta(days=1)),
        ("allowed", "critical", 2, "exception", date.today()),
        ("service", "critical", 1, None, None),
        ("archive", "critical", 1, None, None),
        ("disabled", "critical", 1, None, None),
    ]
    async with app.state.session_maker() as db:
        prev, current = [AdAuditRun(started_at=at, status="ok", coverage={"group_membership": "complete",
                           "krbtgt_password_set_at": ago(200).isoformat()}) for at in (ago(7), NOW)]
        db.add_all([prev, current, AdAuditRun(started_at=ago(9), status="failed")])
        await db.flush()
        for login, severity, runs, decision, due in examples:
            key = f"{login}:pwd_age"
            for run in (prev, current) if runs > 1 else (current,):
                db.add(AdAuditAccount(run_id=run.id, guid=login, login=login, name=login, enabled=login != "disabled",
                                      ou="Archive/IT" if login == "archive" else "Office", group_keys=[group] if login == "service" else []))
                db.add(AdAuditFinding(run_id=run.id, key=key, guid=login, login=login, code="pwd_age", title="Старый пароль",
                                      severity=severity, sev_rank=SEV_RANK[severity], runs_n=runs if run == current else 1,
                                      first_seen=prev.started_at if runs > 1 else current.started_at))
            if decision:
                db.add(AdAuditDecision(key=key, guid=login, code="pwd_age", state=decision, due=due,
                                       at=NOW + timedelta(hours=1) if login == "pending" else ago(1)))
        await db.commit()
        scope = {"run": str(current.id), "exclude_group": [group], "exclude_ou": ["Archive"]}
        first = {"run": str(prev.id)}

    async def get(path, params):
        response = await client.get(f"/api/v1/adaudit/{path}", params=params)
        assert response.status_code == 200, response.text
        return response.json()

    state = await get("state", scope)
    w = state["workload"]
    # Согласованное исключение имеет максимальную важность в своём виде. Единственное нерешённое критическое — KRBTGT.
    assert w == {"severity": {"critical": 1, "high": 2, "medium": 2, "low": 1}, "open": 3, "in_progress": 1,
                 "fixed": 2, "exception": 1, "carried": 2, "fresh": 3, "reopened": 1}
    age = next(row for row in state["by_code"] if row["code"] == "pwd_age")
    assert age["levels"] == {"high": 2, "medium": 2, "low": 1} and age["severity"] == "high"
    assert state["open"] == 6 and state["exceptions"] == 1 and state["carried"] == 3
    assert (await get("state", {**scope, "include_inactive": True}))["workload"]["severity"]["critical"] == 2
    assert (await get("state", first))["workload"]["fresh"] is None

    for filters, expected in [
        ({"severity": "critical"}, {"krbtgt"}),
        ({"severity": "high"}, {"again", "working"}),
        ({"severity": "high_or_critical"}, {"krbtgt", "again", "working"}),
        ({"decision": "open"}, {"krbtgt", "new", "expired"}),
        ({"decision": "in_progress"}, {"working"}),
        ({"decision": "exception"}, {"allowed"}),
        ({"decision": "fixed"}, {"again", "pending"}),
        ({"reopened": True}, {"again"}),
        ({"reopened": True, **first}, set()),
        ({"fresh": True}, {"new", "expired", "pending"}),
        ({"fresh": True, "severity": "medium"}, {"new", "pending"}),
        ({"carried": True}, {"working", "again"}),
        ({"fresh": True, "carried": True}, set()),
        ({"fresh": True, **first}, set()),
    ]:
        params = {**scope, "decision": "unresolved", **filters}
        page = await get("findings", params)
        assert page["total"] == len(expected) and {r["login"] for r in page["items"]} == expected
        response = await client.post("/api/v1/quick/preview", json={"kind": "quick_adaudit", "params": {"view": "findings", **params}})
        assert response.status_code == 200, response.text
        assert {r["login"] for r in response.json()["items"]} == expected

    ctx = Ctx("Аудит", 30, sm=app.state.session_maker)
    for view in ("summary", "audit"):
        doc = await build_adaudit(None, {"view": view, **scope}, ctx)
        table = next(t for t in doc["tables"] if t["id"] == "workload")
        assert [row["n"] for row in table["rows"]] == [1, 2, 2, 1, 3, 1, 2, 1, 3, 2, 1]
