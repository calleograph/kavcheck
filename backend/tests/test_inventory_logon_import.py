"""Импорт обезличенных XML-событий 4624 для автоматического назначения владельцев."""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from app.inventory import logon_import as I
from app.models import InvLogonHistory, KscSource, ZcHost, ZcSource

from tests.conftest import login

AT = datetime(2026, 1, 21, 12, tzinfo=timezone.utc)
START = AT - timedelta(days=22)
END = AT + timedelta(days=1)
PATH = "/api/v1/inv/logons/import"
NS = "http://schemas.microsoft.com/win/2004/08/events/event"
HOST = "pc-example.example.local"


def event(at=AT, *, host=HOST, kind=2, user="ExampleUser", sid="S-1-5-21-1001-1002-1003-1100", domain="EXAMPLE", channel="Security"):
    return f"""<Event xmlns="{NS}">
      <System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID>
      <TimeCreated SystemTime="{at.isoformat()}"/><Channel>{channel}</Channel><Computer>{host}</Computer></System>
      <EventData><Data Name="LogonType">{kind}</Data><Data Name="TargetUserSid">{sid}</Data>
      <Data Name="SubjectUserSid">S-1-5-18</Data><Data Name="TargetDomainName">{domain}</Data>
      <Data Name="TargetUserName">{user}</Data></EventData>
    </Event>"""


def events(*entries):
    return ("<Events>" + "".join(entries) + "</Events>").encode()


def test_windows_logon_types_namespaces_and_target_identity():
    payload = events(event(), event(kind=10), event(kind=11), event(kind=12), event(kind=3), event(kind=7))
    records, count = I.parse(payload.decode().encode("utf-16"), START, END)
    assert count == 4
    assert I.compact(records[HOST], START, END) == [
        {"at": AT.isoformat(), "sid": "S-1-5-21-1001-1002-1003-1100", "domain": "example", "login": "exampleuser"}
    ]
    assert I.parse(event(kind=3).encode(), START, END) == ({HOST: []}, 0)


@pytest.mark.parametrize("payload", [
    events(event(END)),
    events(event(START - timedelta(seconds=1))),
    events(event(channel="Application")),
    events(event(host="192.0.2.1")),
    b'<!DOCTYPE Events [<!ENTITY hi "hi">]><Events>&hi;</Events>',
    b"<Events>broken",
])
def test_bad_event_or_xml_fails_whole_import(payload):
    with pytest.raises(I.InvalidLogons):
        I.parse(payload, START, END)


async def test_import_authorization_mapping_merge_and_bounds(app, client):
    source, other = uuid4(), uuid4()
    async with app.state.session_maker() as db:
        db.add_all([
            KscSource(id=source, name="Example current", host="example.local", database="example", username="reader"),
            KscSource(id=other, name="Example other", host="example.local", database="example", username="reader"),
        ])
        await db.flush()
        db.add_all([
            ZcSource(source_id=source, gen=2), ZcSource(source_id=other, gen=2),
            ZcHost(source_id=source, gen=1, host_id=9, name=HOST),
            ZcHost(source_id=source, gen=2, host_id=1, name="pc-example", data={"fqdn": HOST}),
            ZcHost(source_id=source, gen=2, host_id=2, name="pc-example.other.example.local"),
            ZcHost(source_id=other, gen=2, host_id=4, name=HOST),
        ])
        await db.commit()

    params = {"source_id": str(source), "from_at": START.isoformat(), "to_at": END.isoformat(), "complete": "true"}
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.post(PATH, params=params, content=event().encode())).status_code == 403
    await login(client, "admin", "Admin-Passw0rd-123")
    assert (await client.post(PATH, params={**params, "complete": "false"}, content=event().encode())).status_code == 422
    assert (await client.post(PATH, params={**params, "from_at": START.date().isoformat()}, content=event().encode())).status_code == 422
    oversized = b" " * (I.MAX_BYTES + 1)
    assert (await client.post(PATH, params=params, content=oversized)).status_code == 413

    payload = events(event(START), event(), event(host="PC-EXAMPLE"), event(host="pc-example.third.example.local"))
    r = await client.post(PATH, params=params, content=payload)
    assert r.status_code == 200, r.text
    assert r.json() == {"hosts": 1, "events": 4, "unmatched": 2, "skipped": 0}
    next_end = END + timedelta(days=1)
    r = await client.post(PATH, params={**params, "from_at": END.isoformat(), "to_at": next_end.isoformat()},
                          content=event(END, user="ExampleSecond").encode())
    assert r.status_code == 200, r.text
    older = START - timedelta(days=10)
    r = await client.post(PATH, params={**params, "from_at": older.isoformat(), "to_at": (older + timedelta(days=1)).isoformat()},
                          content=event(older, user="ExampleOld").encode())
    assert r.json() == {"hosts": 0, "events": 1, "unmatched": 0, "skipped": 1}

    async with app.state.session_maker() as db:
        saved = await db.get(InvLogonHistory, (source, 1))
        assert saved and (saved.from_at, saved.to_at) == (START, next_end)
        assert [row["login"] for row in saved.observations] == ["examplesecond", "exampleuser", "exampleuser"]
        for key in [(source, 2), (source, 9), (other, 4)]:
            assert await db.get(InvLogonHistory, key) is None
