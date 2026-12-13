"""Исключения участников групп и подразделений: каталог, API, сводка и отчёты."""
from app.ad import filters as F
from app.adaudit import group_scope as G
from app.models import AdAuditAccount, AdAuditFinding, AdAuditRun, AdPwdEvent
from app.reports.runner import Runner
from tests.ad_fake import BASE, DOM_SID, Dir, entry
from tests.test_adaudit import NOW, _users, ago
from tests.test_audit_e2e import _run


def test_group_graph_includes_nested_and_primary_without_merging_equal_names():
    first = f"CN=Служебные,OU=First,{BASE}"
    second = f"CN=Служебные,OU=Second,{BASE}"
    nested = f"CN=Nested,OU=First,{BASE}"
    entries = [
        entry(first, cn="Служебные", objectSid=F.sid_bytes(f"{DOM_SID}-701"), memberOf=[nested]),
        entry(second, cn="Служебные", objectSid=F.sid_bytes(f"{DOM_SID}-702")),
        entry(nested, cn="Nested", objectSid=F.sid_bytes(f"{DOM_SID}-703"), memberOf=[first]),
    ]
    accounts = [
        {"sid": f"{DOM_SID}-800", "group_dns": [nested.casefold(), second.casefold()]},
        {"sid": f"{DOM_SID}-801", "primary_group_id": 702},
        {"sid": f"{DOM_SID}-802", "group_dns": [f"cn=unknown,{BASE}".casefold()]},
    ]
    groups, partial = G.catalog([Dir(entries).render(e, ["*"]) for e in entries], accounts)
    assert partial
    sid_keys = [f"sid:{DOM_SID}-{rid}" for rid in (701, 702, 703)]
    assert accounts[0]["group_keys"] == sid_keys
    assert accounts[1]["group_keys"] == [sid_keys[1]]
    assert groups[sid_keys[0]]["name"] == groups[sid_keys[1]]["name"]
    assert groups[sid_keys[0]]["dn"] != groups[sid_keys[1]]["dn"]
    assert accounts[2]["group_keys"][0].startswith("dn:")


async def test_group_and_ou_exclusions_apply_in_all_audit_views_and_reports(client, app):
    await _users(client)
    base = "/api/v1/adaudit"
    first, second, unrelated = [f"sid:{DOM_SID}-{rid}" for rid in (701, 702, 703)]
    names = [(first, "Служебные", f"CN=Служебные,OU=First,{BASE}"), (second, "Системные", f"CN=Системные,OU=First,{BASE}"),
             (unrelated, "Служебные", f"CN=Служебные,OU=Second,{BASE}")]
    group_catalog = {key: {"key": key, "name": label, "dn": dn} for key, label, dn in names}
    memberships = {
        "first.user": ([first, unrelated], True),
        "second.user": ([second], True),
        "kept.user": ([unrelated], True),
        "off.user": ([unrelated], False),
    }
    ous = {"first.user": "Office/Service", "second.user": "Office/Service/IT",
           "kept.user": "Office/Service Desk", "off.user": "Archive%_"}
    async with app.state.session_maker() as db:
        prev, current = [AdAuditRun(started_at=at, status="ok", coverage={"group_membership": "complete"}, group_catalog=group_catalog)
                         for at in (ago(7), NOW)]
        legacy = AdAuditRun(started_at=ago(14), status="ok")
        db.add_all([legacy, prev, current])
        await db.flush()
        for i, (login, (groups, enabled)) in enumerate(memberships.items()):
            sid = f"{DOM_SID}-{800+i}"
            for run in (legacy, prev, current):
                db.add(AdAuditAccount(run_id=run.id, guid=login, sid=sid, login=login, name=login, enabled=enabled,
                                      ou=ous[login] if run == current else "Previous", privileged=["Domain Admins"],
                                      group_keys=None if run == legacy else groups, groups=["Служебные"] if first in groups else []))
                if run != prev or login != "kept.user":
                    db.add(AdAuditFinding(run_id=run.id, key=f"{login}:pwd_age", guid=login, login=login, code="pwd_age",
                                          title="Старый пароль", category="user", severity="high", sev_rank=3, status="violation", first_seen=run.started_at))
            db.add(AdPwdEvent(dc="dc1.example.local", record_id=i+1, at=ago(1), target=login,
                              target_sid=sid if login != "second.user" else "", kind="reset", success=True))
        await db.commit()
        current_id, legacy_id = str(current.id), str(legacy.id)

    async def get(path, **params):
        response = await client.get(f"{base}/{path}", params=params)
        assert response.status_code == 200, response.text
        return response.json()

    async def report(view, **params):
        response = await client.post("/api/v1/quick/preview", json={"kind": "quick_adaudit", "params": {"view": view, **params}})
        assert response.status_code == 200, response.text
        return response.json()

    options = await get("group-options", run=current_id, q="Служебные", limit=1, key=second)
    assert options["membership"] == "complete" and options["total"] == 2 and len(options["items"]) == 1
    assert options["selected"] == [group_catalog[second]]
    scope = {"run": current_id, "exclude_group": [first, second]}
    for include, expected in ((False, {"kept.user"}), (True, {"kept.user", "off.user"})):
        p = {**scope, "include_inactive": include}
        for view in ("accounts", "findings", "changes"):
            assert {r["login"] for r in (await get(view, **p))["items"]} == expected
            doc = await report(view, **p)
            assert {r["login"] for r in doc["items"]} == expected
        assert {r["login"] for r in (await get("groups", **p))["items"][0]["members"]} == expected
        assert {r["target"] for r in (await get("events", **p))["items"]} == expected
        assert {r["target"] for r in (await report("events", **p))["items"]} == expected
        viewed = (await get("state", **p))["viewed"]
        assert viewed["stats"]["accounts"] == len(expected) and viewed["stats"]["findings"] == len(expected)
        assert "group_catalog" not in viewed["coverage"]
        assert sum(o["accounts"] for o in (await get("ous", **p))["items"]) == len(expected)
        summary = (await report("summary", **p))["doc"]
        assert next(m["value"] for m in summary["metrics"] if m["key"] == "accounts") == len(expected)
        assert any("Служебные" in c["text"] and "Системные" in c["text"] for c in summary["conditions"])
    assert (await client.get(f"{base}/accounts/first.user", params=scope)).status_code == 404
    assert (await get("accounts", run=current_id))["total"] == 3

    exact = {"run": current_id, "ou": "Office/Service", "ou_exact": True}
    rows = (await get("ous", run=current_id))["items"]
    ou_row = next(row for row in rows if row["ou"] == exact["ou"])
    for path, opts, report_opts, count in (
        ("findings", {"decision": "unresolved", "severity": "high_or_critical"}, {}, ou_row["high"]),
        ("accounts", {"view": "with_unresolved"}, {"account_view": "with_unresolved"}, ou_row["with_findings"]),
    ):
        requested = await get(path, **exact, **opts)
        assert requested["total"] == count == 1
        assert requested["items"][0]["login"] == "first.user"
        exported = await report(path, **exact, **(report_opts if path == "accounts" else opts))
        assert [item["login"] for item in exported["items"]] == ["first.user"]

    old_key = "name:Служебные"
    old = await get("group-options", run=legacy_id, key=first)
    assert old["membership"] == "legacy" and old["items"][0]["key"] == old_key and old["selected"][0]["missing"]
    assert {r["login"] for r in (await get("accounts", run=legacy_id, exclude_group=old_key))["items"]} == {"second.user", "kept.user"}
    assert (await get("accounts", run=legacy_id, exclude_group=first))["total"] == 3
    assert (await client.get(f"{base}/accounts", params={"exclude_group": [first] * 17})).status_code == 422

    ou_scope = {"run": current_id, "include_inactive": True, "exclude_ou": ["office/service", "Archive%_"]}
    for view in ("accounts", "findings", "changes"):
        page = await get(view, **ou_scope)
        assert [r["login"] for r in page["items"]] == ["kept.user"]
        assert [r["login"] for r in (await report(view, **ou_scope))["items"]] == ["kept.user"]
    assert (await get("accounts", **ou_scope, ou="Office*"))["total"] == 1
    kept = {"run": current_id, "exclude_group": [first], "exclude_ou": ["Office/Service/IT"]}
    assert (await get("accounts", **kept))["total"] == 1
    assert (await get("accounts", run=current_id, include_inactive=True, exclude_ou="Archive%"))["total"] == 4
    assert (await client.get(f"{base}/accounts/second.user", params=ou_scope)).status_code == 404
    assert (await client.get(f"{base}/accounts", params={"exclude_ou": ["Office"] * 17})).status_code == 422
    assert (await client.get(f"{base}/accounts", params={"exclude_ou": " "})).status_code == 422
    assert [r["ou"] for r in (await get("ous", **ou_scope))["items"]] == ["Office/Service Desk"]
    assert [r["target"] for r in (await get("events", **ou_scope))["items"]] == ["kept.user"]
    assert [r["target"] for r in (await report("events", **ou_scope))["items"]] == ["kept.user"]
    assert [r["login"] for r in (await get("groups", **ou_scope))["items"][0]["members"]] == ["kept.user"]
    moved = {**ou_scope, "exclude_ou": [*ou_scope["exclude_ou"], "Previous"], "member_change": "same"}
    assert [r["login"] for r in (await get("groups", **moved))["items"][0]["members"]] == ["kept.user"]
    assert [r["login"] for r in (await report("groups", **moved))["items"]] == ["kept.user"]
    stats = (await get("state", **ou_scope))["viewed"]["stats"]
    assert stats["accounts"] == stats["findings"] == 1
    summary = (await report("summary", **ou_scope))["doc"]
    assert next(m["value"] for m in summary["metrics"] if m["key"] == "accounts") == 1
    assert {"label": "Исключая OU", "text": "office/service, Archive%_"} in summary["conditions"]

    for filters in (scope, ou_scope):
        job = await client.post("/api/v1/reports", json={"kind": "quick_adaudit", "params": {"view": "findings", **filters}})
        assert job.status_code == 201
        job_id = job.json()["id"]
        await _run(app, Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal), job_id)
        csv = await client.get(f"/api/v1/reports/{job_id}/download/csv")
        assert csv.status_code == 200 and "kept.user" in csv.text
        assert all(f"{name}.user" not in csv.text for name in ("first", "second", "off"))
