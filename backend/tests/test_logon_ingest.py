from datetime import timedelta
from uuid import UUID

from sqlalchemy import select

from app.adaudit.logon_poll import prune
from app.models import AppSetting, InvLogonEvent, utcnow
from tests.conftest import login


def event(at, record=77):
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID>
<TimeCreated SystemTime="{at.isoformat()}"/><EventRecordID>{record}</EventRecordID>
<Channel>Security</Channel><Computer>Demo-PC.example.local</Computer></System>
<EventData><Data Name="LogonType">10</Data><Data Name="TargetUserName">example-user</Data>
<Data Name="TargetDomainName">EXAMPLE</Data><Data Name="TargetUserSid">S-1-5-21-1-2-3-1000</Data>
<Data Name="IpAddress">192.0.2.90</Data></EventData></Event>"""


async def test_ingest_admin_and_collector_have_separate_permissions_and_deduplicate(client, app):
    from pydantic import SecretStr

    collect = "/api/v1/adaudit/logons/collect"
    upload = "/api/v1/adaudit/logons/import"
    at = utcnow() - timedelta(minutes=5)
    body = event(at)
    assert (await client.post(collect, content=body)).status_code == 404
    assert (await client.post(upload, content=body)).status_code in (401, 403)

    await login(client, "admin", "Admin-Passw0rd-123")
    made = await client.post("/api/v1/admin/sources", json={"name": "Example", "host": "192.0.2.16",
                             "database": "KAVTEST", "username": "example", "password": "example"})
    assert made.status_code == 201, made.text
    source = made.json()["id"]
    app.state.settings.logon_ingest_source = source
    key = "test-only-" * 5
    app.state.settings.logon_ingest_token = SecretStr(key)
    headers = {"X-Kav-Logon-Key": key}
    assert (await client.post(collect, content=body)).status_code == 401
    result = await client.post(collect, headers=headers, content=body)
    assert result.status_code == 200 and result.json() == {"events": 1, "added": 1}, result.text
    async with app.state.session_maker() as db:
        requested = (await db.get(AppSetting, f"owq:{source}")).value
    assert (await client.post(upload, params={"source_id": source}, content=body)).json() == {"events": 1, "added": 0}
    async with app.state.session_maker() as db:
        assert (await db.get(AppSetting, f"owq:{source}")).value == requested
    assert (await client.post(collect, headers=headers, content=event(at, 0))).status_code == 422
    assert (await client.post(collect, headers=headers, content="<!DOCTYPE Events><Events/>")).status_code == 422
    assert (await client.post(collect, headers=headers, content=event(at - timedelta(days=91), 78))).json() == {"events": 1, "added": 0}
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.post(upload, params={"source_id": source}, content=body)).status_code == 403
    async with app.state.session_maker() as db:
        row = (await db.scalars(select(InvLogonEvent))).one()
        assert (row.source_id, row.record_id, row.computer, row.logon_type, row.ip, row.at) == (
            UUID(source), 77, "demo-pc.example.local", 10, "192.0.2.90", at,
        )
        row.at = at - timedelta(days=91)
        await db.commit()
    await prune(app.state.session_maker)
    async with app.state.session_maker() as db:
        assert (await db.scalars(select(InvLogonEvent.id))).all() == []
