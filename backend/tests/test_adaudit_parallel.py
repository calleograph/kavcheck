from datetime import timedelta

from sqlalchemy import select

from app.models import AdAuditAccount, AdAuditRun, DevicesState, DeviceUser, KscSource, User, ZcHost, ZcSource, utcnow
from app.reports.runner import Runner
from tests.conftest import login
from tests.test_adaudit import _users
from tests.test_audit_e2e import _run


async def test_parallel_sessions_distinguish_hosts_and_daily_polls_and_obey_access(client, app):
    await _users(client)
    now = utcnow().replace(microsecond=0)
    poll = now - timedelta(minutes=1)
    replica_poll = poll - timedelta(minutes=5)
    yesterday = poll - timedelta(days=1)
    older = poll - timedelta(days=2)
    async with app.state.session_maker() as db:
        primary, replica, stale = [KscSource(name=n, host=f"{n}.example.local", database="Inventory", username="reader")
                                   for n in ("primary", "replica", "stale")]
        run = AdAuditRun(started_at=now, status="ok", domain="Example (DC=example,DC=local)")
        db.add_all([primary, replica, stale, run])
        await db.flush()
        db.add(AdAuditAccount(run_id=run.id, guid="test-user-guid", login="sample", upn="sample@example.local",
                              dn="CN=Sample,OU=Test,DC=example,DC=local", name="Sample Person", ou="Test"))
        for src, when in ((primary, poll), (replica, replica_poll), (stale, poll - timedelta(hours=5))):
            db.add_all([DevicesState(source_id=src.id, polled_at=when), ZcSource(source_id=src.id, gen=1)])
        for src, index, host, stamps in (
            (primary, 1, "lab-one", [older, yesterday, poll]), (primary, 2, "lab-two", [older, yesterday, poll]),
            (primary, 3, "lab-three", [older + timedelta(hours=1), yesterday, poll]),
            (replica, 4, "lab-one", [yesterday, replica_poll]), (stale, 5, "old-host", [older + timedelta(minutes=15)]),
        ):
            db.add(ZcHost(source_id=src.id, gen=1, host_id=index, name=host, data={"fqdn": host + ".example.local"}))
            db.add(DeviceUser(source_id=src.id, host_id=index, login="sample", domain="example.local", user_key="sample",
                              verified_observations={"stamps": [t.isoformat() for t in stamps]}, identity_verified=True,
                              session_now=True, last_session_at={primary.id: poll, replica.id: replica_poll, stale.id: older}[src.id]))
        db.add(DeviceUser(source_id=primary.id, host_id=6, login="sample", domain="локальная", user_key="sample",
                          identity_verified=True, session_now=True, last_session_at=poll))
        user = (await db.scalars(select(User).where(User.username == "sec1"))).one()
        user.all_sources = False
        user.source_ids = [str(primary.id), str(replica.id), str(stale.id)]
        ids = user.source_ids
        await db.commit()
    assert await login(client, "sec1", "Sec-Passw0rd-1234")
    url = "/api/v1/adaudit/parallel-sessions"
    headers = {"X-Source-Id": "all"}
    params = {"q": "Person", "parallel_days_min": 2, "parallel_hosts": "*three*"}
    response = await client.get(url, params=params, headers=headers)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["total"] == 1
    row = data["items"][0]
    assert (row["hosts_n"], row["days"], row["guid"]) == (3, 2, "test-user-guid")
    assert len(data["coverage"]) == 3 and sum(src["fresh"] for src in data["coverage"]) == 2
    assert (await client.get(url, params={"parallel_more": 3}, headers=headers)).json()["total"] == 0
    assert (await client.get(url, params={"exclude_ou": ["Test"]}, headers=headers)).json()["total"] == 0
    assert (await client.get(url, headers={"X-Source-Id": ids[1]})).json()["total"] == 0
    for selected in ({"account_guid": "test-user"}, {"account_guid": "test-user-guid", "exclude_ou": ["Test"]}):
        assert (await client.get(url, params=selected, headers=headers)).json()["total"] == 0
        filtered = {"kind": "quick_adaudit", "params": {"view": "parallel", **selected}}
        assert (await client.post("/api/v1/quick/preview", headers=headers, json=filtered)).json()["total"] == 0
    params["account_guid"] = "test-user-guid"
    assert (await client.get(url, params=params, headers=headers)).json()["total"] == 1
    body = {"kind": "quick_adaudit", "params": {"view": "parallel", "history_kind": "ad_dc", **params}}
    preview = await client.post("/api/v1/quick/preview", headers=headers, json=body)
    assert preview.status_code == 200, preview.text
    assert preview.json()["total"] == 1
    job = await client.post("/api/v1/reports", headers=headers, json=body)
    assert job.status_code == 201 and set(job.json()["source_ids"]) == set(ids), job.text
    job_id = job.json()["id"]
    await _run(app, Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal), job_id)
    csv = await client.get(f"/api/v1/reports/{job_id}/download/csv")
    assert csv.status_code == 200 and "lab-three" in csv.text and "old-host" not in csv.text
    again = await client.post(f"/api/v1/reports/{job_id}/rerun", headers={"X-Source-Id": ids[1]})
    assert again.status_code == 201 and set(again.json()["source_ids"]) == set(ids)
    async with app.state.session_maker() as db:
        state = (await db.scalars(select(AdAuditRun))).one()
        await db.delete(state)
        user = (await db.scalars(select(User).where(User.username == "sec1"))).one()
        user.source_ids = [ids[1]]
        await db.commit()
    assert await login(client, "sec1", "Sec-Passw0rd-1234")
    assert (await client.get(url, headers=headers)).json()["total"] == 0
    scoped = await client.get(url, params={"parallel_more": 0}, headers=headers)
    assert scoped.json()["items"][0]["hosts_n"] == 1
    scoped = await client.get(url, params={"parallel_more": 0, "account_guid": "test-user-guid"}, headers=headers)
    assert scoped.json()["total"] == 0
    assert (await client.get(f"/api/v1/reports/{job_id}/download/csv")).status_code == 404
    assert (await client.post(f"/api/v1/reports/{job_id}/rerun")).status_code == 404
    await login(client, "an1", "Sec-Passw0rd-1234")
    assert (await client.get(url, headers=headers)).status_code == 403
