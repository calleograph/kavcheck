"""Устройства и пользователи: классификация учётных записей, накопление наблюдений (честные «сейчас», «последний», «7 суток»), единый поиск с масками и CIDR, права и «Все источники»."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.devices import users as U
from app.models import DeviceUser, DevicesState, KscSource, ZcHost, ZcHostZone, ZcSource
from app.netsearch import parse
from app.search import MaskError
from tests.conftest import login

MASKS = ["svc*", "*_svc", "krbtgt"]


class FakeUsers:
    """Отвечает на USERS_VISITED порциями по nId (как SQL Server: TOP (n) … WHERE nId > after)."""
    def __init__(self, rows: list[dict]):
        self.rows = sorted(rows, key=lambda r: r["row_id"])
        self.queries = []

    async def run(self, sql, params=None, *, max_rows=0):
        self.queries.append(sql)
        return [r for r in self.rows if r["row_id"] > int(params["after"])][: int(params["n"])]


def vrow(i, host, login, actual, upn="", sid="0xA1", user_id=1):
    return {"row_id": i, "host_id": host, "user_id": user_id if login else None, "actual": actual, "sid_hash": sid, "login": login, "upn": upn, "display_name": "", "local_host": None}


def test_accounts_are_classified_and_unresolved_ones_are_not_invented():
    c = lambda n, d="": U.classify(n, d, MASKS)  # noqa: E731
    assert c("ivanov") == "user" and c("SYSTEM") == "system" and c("DWM-1") == "system" and c("WS-001$") == "system" and c("root") == "system"
    assert c("svc_backup") == "service" and c("backup_svc") == "service" and c("KRBTGT") == "service" and c("petrova", "example.local") == "user"
    assert U.split_login("EXAMPLE\\ivanov", "") == ("ivanov", "example") and U.split_login("ivanov", "ivanov@example.local") == ("ivanov", "example.local")
    assert U.user_key("Ivanov", "0x01") == ("ivanov", True) and U.user_key("", "0xB7")[1] is False and U.user_key("", "0xB7")[0].startswith("h:")


def test_unified_search_parses_ip_cidr_ranges_masks_and_rejects_garbage():
    t = parse("ivanov, 192.0.2.0/30  192.0.2.10-20 192.0.* srv-*")
    assert [x.is_net for x in t] == [False, True, True, True, False] and (t[1].lo, t[1].hi) == (3221225984, 3221225987) and t[2].hi - t[2].lo == 10 and t[3].hi - t[3].lo == 65535
    assert parse("") == [] and parse("   ") == [] and parse("*") == [] and parse("srv-* *") == []
    for bad in ("10.1.2.300", "10.0.0.0/33", "10.1.2.9-10.1.2.1", " ".join(f"h{i}" for i in range(21))):
        with pytest.raises(MaskError):
            parse(bad)


async def _src(app, name="KSC-A"):
    sid = uuid.uuid4()
    async with app.state.session_maker() as db:
        db.add(KscSource(id=sid, name=name, host=f"{name.lower()}.example.local", port=1433, database="KAV", username="u", password_enc="x", is_active=True))
        await db.commit()
        return await db.get(KscSource, sid)


async def test_poll_accumulates_observations_and_never_invents_dates(app):
    sm = app.state.session_maker
    src = await _src(app)
    # первый опрос: ivanov в истории (дата входа неизвестна), petrova вошла сейчас, служебная и системная записи, запись без логина
    first = FakeUsers([vrow(1, 6, "petrova", True, "petrova@example.local", "0xA2", 2), vrow(2, 6, "ivanov", False, "ivanov@example.local", "0xA1", 1), vrow(3, 6, "DWM-1", True, "", "0xA4", 4),
                       vrow(4, 1, "svc_backup", True, "", "0xA3", 3), vrow(5, 3, "", False, "", "0xB7")])
    r1 = await U.poll_source(sm, first, src, MASKS)
    assert r1["initial"] and r1["rows"] == 5
    async with sm() as db:
        us = {(u.host_id, u.user_key): u for u in (await db.execute(select(DeviceUser))).scalars()}
        st = await db.get(DevicesState, src.id)
    assert us[(6, "petrova")].session_now and us[(6, "petrova")].last_session_at is not None and us[(6, "petrova")].kind == "user"
    assert us[(6, "ivanov")].initial and us[(6, "ivanov")].last_session_at is None and not us[(6, "ivanov")].session_now         # история без даты: даты не выдумываются
    assert us[(6, "dwm-1")].kind == "system" and us[(1, "svc_backup")].kind == "service"
    unresolved = next(u for k, u in us.items() if k[0] == 3)
    assert not unresolved.resolved and unresolved.login == "" and st.first_poll_at and st.polled_at
    # второй опрос: petrova вышла (осталась в истории), ivanov вошёл, появился новый пользователь sidorov (в истории)
    second = FakeUsers([vrow(1, 6, "petrova", False, "", "0xA2", 2), vrow(2, 6, "ivanov", True, "", "0xA1", 1), vrow(6, 6, "sidorov", False, "", "0xA5", 5)])
    r2 = await U.poll_source(sm, second, src, MASKS)
    assert not r2["initial"]
    async with sm() as db:
        us = {(u.host_id, u.user_key): u for u in (await db.execute(select(DeviceUser))).scalars()}
    assert not us[(6, "petrova")].session_now and us[(6, "petrova")].last_session_at is not None                  # «последний замеченный» сохраняется после выхода
    assert us[(6, "ivanov")].session_now and us[(6, "ivanov")].last_session_at is not None
    assert not us[(6, "sidorov")].initial and us[(6, "sidorov")].last_session_at is None                           # новый в истории: входил между опросами, но не «сейчас»
    assert not us[(1, "svc_backup")].session_now                                                                    # хост 1 больше не отдаёт запись — сеанс не считается идущим
    r3 = await U.poll_source(sm, second, src, MASKS)
    assert r3["rows"] == 3 and r3["written"] == 1                                                                   # ничего не изменилось: переписывается только вошедший сейчас, а не все строки
    assert second.queries and all("hst_user_visited" in s for s in second.queries)
    from app.ksc import guard

    for s in second.queries:
        guard.check(s)


async def test_session_identity_requires_unambiguous_actual_domain(app, monkeypatch):
    src = await _src(app)
    sm = app.state.session_maker
    monkeypatch.setattr(U, "PAGE", 1)
    first = FakeUsers([vrow(1, 1, "alex", False, "alex@other.example.local"),
                       vrow(2, 1, "alex", True, "alex@example.local"),
                       vrow(3, 1, "alex", False, "alex@other.example.local")])
    await U.poll_source(sm, first, src, MASKS)
    async with sm() as db:
        row = await db.get(DeviceUser, (src.id, 1, "alex"))
        assert row.identity_verified and row.domain == "example.local" and row.session_now

    conflict = FakeUsers([vrow(1, 1, "alex", True, "alex@example.local"), vrow(2, 1, "alex", True, "alex@other.example.local")])
    await U.poll_source(sm, conflict, src, MASKS)
    async with sm() as db:
        row = await db.get(DeviceUser, (src.id, 1, "alex"))
        assert row.session_now and not row.identity_verified


async def test_only_completed_polls_record_verified_days(app, monkeypatch):
    from app.employee_protection.sources import devices

    src = await _src(app)
    sm = app.state.session_maker
    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    now = iter(start + timedelta(days=day) for day in (0, 1, 7, 14, 21))
    monkeypatch.setattr(U, "utcnow", lambda: next(now))
    monkeypatch.setattr(U, "PAGE", 1)
    row = vrow(1, 1, "alex", True, "alex@example.local")
    users = FakeUsers([row])

    class InterruptedPoll(FakeUsers):
        async def run(self, sql, params=None, *, max_rows=0):
            if params["after"]:
                raise RuntimeError("Опрос прерван")
            return await super().run(sql, params, max_rows=max_rows)

    await U.poll_source(sm, users, src, MASKS)
    with pytest.raises(RuntimeError):
        await U.poll_source(sm, InterruptedPoll([row]), src, MASKS)
    async with sm() as db:
        people = [{"id": "alex", "_logins": ["alex@example.local"], "_emails": []}]
        links = [pairs async for _, pairs in devices(db, [src.id], people, start + timedelta(days=1))]
        assert links[0]["alex"]["observed_days"] == 1
        assert links[0]["alex"]["current_session"] is False
    await U.poll_source(sm, users, src, MASKS)
    await U.poll_source(sm, users, src, MASKS)
    async with sm() as db:
        account = await db.get(DeviceUser, (src.id, 1, "alex"))
        assert account.verified_observations["stamps"] == [(start + timedelta(days=day)).isoformat() for day in (0, 7, 14)]

    await U.poll_source(sm, FakeUsers([vrow(1, 1, "alex", True, "alex@other.example.local")]), src, MASKS)
    async with sm() as db:
        account = await db.get(DeviceUser, (src.id, 1, "alex"))
        assert account.verified_observations["stamps"] == [(start + timedelta(days=21)).isoformat()]


async def test_sid_observations_use_completed_polls_for_unqualified_and_unresolved_users(app, monkeypatch):
    sm = app.state.session_maker
    src = await _src(app)
    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    hours = (0, 3, 24, 48, 72)
    times = iter(start + timedelta(hours=h) for h in hours)
    monkeypatch.setattr(U, "utcnow", lambda: next(times))
    monkeypatch.setattr(U, "PAGE", 6)
    sid_hash = "0x" + "AB" * 16
    unknown_sid = "0x" + "CD" * 16
    rows = [vrow(1, 1, "alex", True, sid=sid_hash), vrow(2, 1, "", True, sid=unknown_sid),
            {**vrow(3, 1, "local-example", True, sid="EF" * 16), "local_host": 1},
            vrow(4, 1, "svc_example", True, sid="A1" * 16),
            vrow(5, 1, "SYSTEM", True, sid="A2" * 16), vrow(6, 1, "past-example", False, sid="A3" * 16)]

    class InterruptedPoll(FakeUsers):
        async def run(self, sql, params=None, *, max_rows=0):
            if params["after"]:
                raise RuntimeError("Опрос прерван")
            return await super().run(sql, params, max_rows=max_rows)

    await U.poll_source(sm, FakeUsers(rows), src, MASKS)
    await U.poll_source(sm, FakeUsers(rows), src, MASKS)
    with pytest.raises(RuntimeError, match="Опрос прерван"):
        await U.poll_source(sm, InterruptedPoll(rows), src, MASKS)
    # KSC начал возвращать UPN для той же записи. Дни, подтверждённые SID, сохраняются.
    rows[0]["upn"] = "alex@example.local"
    await U.poll_source(sm, FakeUsers(rows), src, MASKS)
    rows[0]["sid_hash"] = "C9" * 16
    async with sm() as db:
        accounts = {u.login: u for u in await db.scalars(select(DeviceUser))}
        expected = [start.isoformat(), (start + timedelta(days=2)).isoformat()]
        assert accounts["alex"].verified_observations["sid_hash"] == "ab" * 16
        assert accounts["alex"].verified_observations["sid_stamps"] == expected
        assert accounts["alex"].identity_verified
        unknown = accounts[""]
        assert not unknown.identity_verified and not unknown.resolved
        assert unknown.verified_observations == {"sid_hash": "cd" * 16, "sid_stamps": expected}
        assert not any((accounts[login].verified_observations or {}).get("sid_hash")
                       for login in ("local-example", "svc_example", "SYSTEM", "past-example"))
    await U.poll_source(sm, FakeUsers(rows), src, MASKS)
    async with sm() as db:
        alex = await db.get(DeviceUser, (src.id, 1, "alex"))
        start_new = (start + timedelta(days=3)).isoformat()
        assert alex.verified_observations["sid_hash"] == "c9" * 16
        assert alex.verified_observations["sid_stamps"] == alex.verified_observations["stamps"] == [start_new]


@pytest.mark.parametrize("page", [1, 10])
async def test_conflicting_sids_for_one_short_login_clear_history(app, monkeypatch, page):
    sm = app.state.session_maker
    src = await _src(app)
    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    times = iter(start + timedelta(days=d) for d in range(3))
    monkeypatch.setattr(U, "utcnow", lambda: next(times))
    monkeypatch.setattr(U, "PAGE", page)
    alex = vrow(1, 1, "alex", True, sid="0x" + "AB" * 16)
    other = vrow(2, 1, "alex", True, sid="0x" + "CD" * 16)
    await U.poll_source(sm, FakeUsers([alex]), src, MASKS)
    async with sm() as db:
        account = await db.get(DeviceUser, (src.id, 1, "alex"))
        assert not account.identity_verified
        assert account.verified_observations == {"sid_hash": "ab" * 16, "sid_stamps": [start.isoformat()]}
    await U.poll_source(sm, FakeUsers([alex, other]), src, MASKS)
    async with sm() as db:
        account = await db.get(DeviceUser, (src.id, 1, "alex"))
        assert not account.identity_verified
        assert account.verified_observations == {"uncertain_at": (start + timedelta(days=1)).isoformat()}
    await U.poll_source(sm, FakeUsers([alex]), src, MASKS)
    async with sm() as db:
        account = await db.get(DeviceUser, (src.id, 1, "alex"))
        assert account.verified_observations["sid_stamps"] == [(start + timedelta(days=2)).isoformat()]


async def _zone_data(app, src, hosts):
    async with app.state.session_maker() as db:
        db.add(ZcSource(source_id=src.id, gen=1, status="ready"))
        for hid, name, ip, os_, active, zone in hosts:
            db.add(ZcHost(source_id=src.id, host_id=hid, gen=1, name=name, search=f"{name} {name}.example.local 192.0.2.{ip}".lower(), ip_num=3221225984 + ip, os=os_, active=active,
                          last_connected=datetime.now(timezone.utc) - timedelta(hours=ip), data={"ip": f"192.0.2.{ip}", "group": "Серверы", "zones": [zone]}))
            db.add(ZcHostZone(source_id=src.id, host_id=hid, gen=1, zone_id=zone))
        await db.commit()


async def test_devices_api_search_users_zone_and_all_sources(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    sm = app.state.session_maker
    a, b = await _src(app, "KSC-A"), await _src(app, "KSC-B")
    await _zone_data(app, a, [(6, "ws-001", 101, "Windows 11", True, "z1"), (7, "ws-002", 102, "Windows 10", True, "z2"), (8, "old-pc", 103, "Windows 7", False, "z1")])
    await _zone_data(app, b, [(6, "b-ws-001", 201 - 100 + 100, "Windows 11", True, "z1")])
    await U.poll_source(sm, FakeUsers([vrow(1, 6, "petrova", True, "", "0xA2", 2), vrow(2, 6, "ivanov", False, "", "0xA1", 1), vrow(3, 7, "svc_x", True, "", "0xA3", 3), vrow(4, 6, "DWM-1", True, "", "0xA4", 4)]), a, MASKS)
    h = {"X-Source-Id": str(a.id)}
    r = (await client.get("/api/v1/devices", headers=h)).json()
    assert r["total"] == 2 and [i["name"] for i in r["items"]] == ["ws-001", "ws-002"]                              # неактивный old-pc скрыт, как и в других разделах
    ws1 = r["items"][0]
    assert [u["login"] for u in ws1["current"]] == ["petrova"] and ws1["last_user"]["login"] == "petrova" and [u["login"] for u in ws1["week"]] == ["petrova"]
    assert [u["login"] for u in ws1["history"]] == ["ivanov"] and ws1["history"][0]["last_session_at"] is None and "DWM-1" not in str(ws1)       # системная скрыта, история без дат
    shown = (await client.get("/api/v1/devices", params={"show_service": True}, headers=h)).json()["items"][0]["current"]
    assert {u["kind"] for u in shown} == {"user", "system"}                                                                         # по запросу показываются и системные записи

    async def names(**p):
        return [i["name"] for i in (await client.get("/api/v1/devices", params=p, headers=h)).json()["items"]]

    assert await names(q="192.0.2.100/31") == ["ws-001"] and await names(q="192.0.2.102/31") == ["ws-002"] and await names(q="192.0.2.96/29") == ["ws-001", "ws-002"]     # CIDR — диапазон чисел
    assert await names(q="192.0.2.101-102") == ["ws-001", "ws-002"] and await names(q="192.0.*") == ["ws-001", "ws-002"] and await names(q="192.1.*") == []
    assert await names(q="192.0.2.102 192.0.2.101") == ["ws-001", "ws-002"]                                                      # несколько адресов — подходит любой
    assert await names(q="petr*") == ["ws-001"]                                                                                      # поиск по логину
    assert await names(q="ws-00*") == ["ws-001", "ws-002"] and await names(q="*-001") == ["ws-001"]
    assert (await client.get("/api/v1/devices", params={"zone": "z2"}, headers=h)).json()["total"] == 1
    assert (await client.get("/api/v1/devices", params={"q": "10.0.0.0/99"}, headers=h)).status_code == 422
    allr = (await client.get("/api/v1/devices", headers={"X-Source-Id": "all"})).json()
    assert allr["total"] == 3 and {i["source"] for i in allr["items"]} == {"KSC-A", "KSC-B"} and allr["not_ready"] == []
    card = (await client.get(f"/api/v1/devices/{a.id}/6", headers=h)).json()
    assert card["name"] == "ws-001" and card["hidden_service"] == 1 and card["limits"]
    st = (await client.get("/api/v1/devices/status", headers=h)).json()
    assert st["items"][0]["polled_at"] and st["items"][0]["supported"]
    assert (await client.post("/api/v1/devices/poll", headers=h)).status_code == 202
    await client.post("/api/v1/auth/logout")
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.post("/api/v1/devices/poll", headers=h)).status_code == 403


async def test_devices_show_zone_names_not_ids(client, app):
    """В подготовленных данных хранятся идентификаторы зон: список, карточка и отчёт показывают названия."""
    import uuid as _uuid  # noqa: PLC0415

    from app.models import Zone  # noqa: PLC0415

    await login(client, "admin", "Admin-Passw0rd-123")
    a = await _src(app, "KSC-Z")
    zid = _uuid.uuid4()
    async with app.state.session_maker() as db:
        db.add(Zone(id=zid, name="Серверная инфраструктура"))
        await db.commit()
    await _zone_data(app, a, [(6, "srv-1", 101, "Linux", True, str(zid))])
    h = {"X-Source-Id": str(a.id)}
    assert (await client.get("/api/v1/devices", headers=h)).json()["items"][0]["zones"] == ["Серверная инфраструктура"]
    assert (await client.get(f"/api/v1/devices/{a.id}/6", headers=h)).json()["zones"] == ["Серверная инфраструктура"]


async def test_devices_report_follows_page_filters_with_full_user_lists(client, app):
    """«Сформировать отчёт» на странице устройств: условия страницы (поиск, зона, пользователь, EOL) и полные списки пользователей без сокращений; краткий вариант — показатели и сводная таблица."""
    await login(client, "admin", "Admin-Passw0rd-123")
    sm = app.state.session_maker
    a = await _src(app, "KSC-A")
    await _zone_data(app, a, [(6, "ws-001", 101, "Windows 11", True, "z1"), (7, "ws-002", 102, "Windows 10", True, "z2"), (8, "old-pc", 103, "Windows 7", False, "z1")])
    users = [vrow(1, 6, "petrova", True, "", "0xA2", 2)] + [vrow(10 + i, 6, f"user{i:02d}", False, "", f"0xC{i:02d}", 10 + i) for i in range(12)]
    await U.poll_source(sm, FakeUsers(users), a, MASKS)
    h = {"X-Source-Id": str(a.id)}

    async def preview(params):
        r = await client.post("/api/v1/quick/preview", json={"kind": "quick_devices", "params": params, "source_ids": [str(a.id)]}, headers=h)
        assert r.status_code == 200, r.text
        return r.json()

    full = await preview({})
    assert full["total"] == 2 and [r["name"] for r in full["items"]] == ["ws-001", "ws-002"] and {c["key"] for c in full["doc"]["columns_all"]} >= {"users_now", "users_before", "eol"}
    ws1 = full["items"][0]
    assert ws1["users_now"] == "petrova" and ws1["users_before"].count(";") == 11                      # входившие ранее — все 12, а не «три и +9»
    assert (await preview({"include_inactive": True}))["total"] == 3 and (await preview({"zone": "z2"}))["total"] == 1
    assert [r["name"] for r in (await preview({"user": "user03"}))["items"]] == ["ws-001"] and (await preview({"q": "192.0.2.102/32"}))["total"] == 1
    async with sm() as db:
        device = await db.get(ZcHost, (a.id, 6, 1))
        device.data = {**device.data, "group": "Example office"}
        await db.commit()
    columns = {"ip": "192.0.2.100/30", "group": "office", "week_min": 1, "week_max": 1, "critical_max": 0}
    listing = await client.get("/api/v1/devices", params={**columns, "limit": 1}, headers=h)
    assert listing.status_code == 200 and listing.json()["total"] == 1, listing.text
    assert [r["host_id"] for r in listing.json()["items"]] == [r["host_id"] for r in (await preview({**{k: v for k, v in columns.items() if k != "group"}, "ksc_group": columns["group"]}))["items"]] == [6]
    assert (await client.get("/api/v1/devices", params={"connected_from": "2026-02-31"}, headers=h)).status_code == 422
    short = await preview({"detail": "summary"})
    assert [t["id"] for t in short["doc"]["tables"]] == ["by_os", "summary"] and short["doc"]["tables"][0]["n"] == 2
    cols = await preview({"columns": ["name", "users_now"]})
    assert [c["key"] for c in cols["columns"]] == ["name", "users_now"]
    job = await client.post("/api/v1/reports", json={"kind": "quick_devices", "title": "Устройства", "params": {"zone": "z1"}, "source_ids": [str(a.id)]})
    assert job.status_code == 201, job.text


async def test_sessions_are_bounded_by_polls(app):
    """Сеанс: вход между прошлым и текущим опросом, выход — когда пользователь пропал из списка вошедших; бывший в списке до начала наблюдений — начало неизвестно."""
    from app.devices import users as U  # noqa: PLC0415
    from app.devices.read import sessions  # noqa: PLC0415
    from app.models import DeviceSession, DeviceUser, KscSource  # noqa: PLC0415

    t = [datetime(2026, 11, 1, h, tzinfo=timezone.utc) for h in (8, 9, 10, 11)]
    async with app.state.session_maker() as db:
        k = KscSource(name="S", host="sql.example.local", database="KAV", username="ro")
        db.add(k)
        await db.flush()
        for key in ("a.user", "b.user"):
            db.add(DeviceUser(source_id=k.id, host_id=1, user_key=key, login=key, domain="example", kind="user", resolved=True, first_seen_at=t[0], last_seen_at=t[0], last_session_at=t[0]))
        await U.track_sessions(db, k.id, {(1, "a.user")}, set(), t[0], None, first=True, retention_days=90)
        await U.track_sessions(db, k.id, {(1, "a.user"), (1, "b.user")}, {(1, "a.user")}, t[1], t[0], first=False, retention_days=90)
        await U.track_sessions(db, k.id, {(1, "b.user")}, {(1, "a.user"), (1, "b.user")}, t[2], t[1], first=False, retention_days=90)
        await db.commit()
        s = {x.user_key: x for x in (await db.execute(select(DeviceSession))).scalars()}
        assert s["a.user"].start_after is None and s["a.user"].ended_at == t[2] and s["a.user"].last_active_at == t[1]
        assert s["b.user"].start_after == t[0] and s["b.user"].started_at == t[1] and s["b.user"].ended_at is None
        out = await sessions(db, k.id, 1)
        assert [(x["login"], x["open"]) for x in out["sessions"]] == [("b.user", True), ("a.user", False)]


async def test_all_hosts_pages_devices_and_reports_use_distinct_sources(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    a, b = await _src(app, "KSC-A"), await _src(app, "KSC-B")
    c, stale, empty = await _src(app, "KSC-C"), await _src(app, "KSC-D"), await _src(app, "KSC-E")
    duplicate = await _src(app, "KSC-Z")
    await _zone_data(app, a, [(1, "same", 11, "Windows 11", True, "z1"), (2, "obsolete", 201, "Linux", False, "none")])
    await _zone_data(app, b, [(1, "same", 12, "Windows 11", True, "z1")])
    await _zone_data(app, stale, [(1, "stale", 13, "Windows 10", True, "none")])
    await _zone_data(app, duplicate, [(9, "duplicate", 99, "Windows 10", True, "z1")])
    await _zone_data(app, empty, [])
    async with app.state.session_maker() as db:
        (await db.get(ZcSource, stale.id)).status = "failed"
        (await db.get(KscSource, duplicate.id)).host = a.host
        await db.commit()
    h = {"X-Source-Id": "all"}
    query = {"group": "*ервер*", "os": "*", "days": 7, "limit": 1}
    pages = []
    for offset in range(3):
        r = (await client.get("/api/v1/hosts", params={**query, "offset": offset}, headers=h)).json()
        assert r["total"] == 3 and r["hidden"] == 1 and r["not_ready"] == [c.name] and r["stale_sources"] == [stale.name], r
        pages.extend((x["source_id"], x["host_id"]) for x in r["items"])
    assert set(pages) == {(str(a.id), 1), (str(b.id), 1), (str(stale.id), 1)}
    devices = [((await client.get("/api/v1/devices", params={"limit": 1, "os": "*", "offset": i}, headers=h)).json()) for i in range(3)]
    assert all(r["total"] == 3 and r["not_ready"] == [c.name] for r in devices)
    assert [(r["items"][0]["source_id"], r["items"][0]["host_id"]) for r in devices] == pages
    by_source = await client.get("/api/v1/devices", params={"sort": "source", "desc": True, "limit": 1}, headers=h)
    assert by_source.json()["items"][0]["source"] == stale.name
    devices_report = await client.post("/api/v1/quick/preview", json={"kind": "quick_devices", "source_ids": [str(s.id) for s in (a, b, stale)],
                                                                   "params": {"table_sort": "source", "table_desc": True}}, headers=h)
    assert devices_report.status_code == 200 and [row["source"] for row in devices_report.json()["items"]] == [stale.name, b.name, a.name], devices_report.text
    request = {"kind": "quick_hosts", "params": {"prepared": True, "group_contains": "*ервер*", "active_days": 7}}
    report = await client.post("/api/v1/quick/preview", json=request, headers=h)
    assert report.status_code == 200 and report.json()["total"] == 3, report.text
    report = await client.post("/api/v1/quick/preview", json={**request, "params": {"prepared": True, "host_refs": [{"source_id": str(b.id), "host_id": 1}]}}, headers=h)
    assert report.status_code == 200 and report.json()["total"] == 1 and report.json()["items"][0]["source"] == b.name, report.text
    cols = {"ip": "192.0.2.12", "online_state": "unknown", "connected_to": datetime.now(timezone.utc).date().isoformat()}
    selected = await client.get("/api/v1/hosts", params={**cols, "limit": 1}, headers=h)
    assert selected.status_code == 200 and selected.json()["total"] == 1, selected.text
    filtered = await client.post("/api/v1/quick/preview", json={**request, "params": {"prepared": True, **cols}}, headers=h)
    assert filtered.status_code == 200 and filtered.json()["total"] == 1, filtered.text
    assert selected.json()["items"][0]["source"] == filtered.json()["items"][0]["source"] == b.name
    job = await client.post("/api/v1/reports", json=request, headers=h)
    assert job.status_code == 201 and set(job.json()["source_ids"]) == {str(a.id), str(b.id), str(c.id), str(stale.id), str(empty.id)}, job.text



async def test_ksc_users_filter_aggregates_and_bi_before_pagination(client, app):
    from app.models import BiPerson, BiSource

    await login(client, "admin", "Admin-Passw0rd-123")
    source = await _src(app)
    await _zone_data(app, source, [(1, "desk-1", 1, "Windows 11", True, "z1"), (2, "desk-2", 2, "Windows 11", True, "z1")])
    sm = app.state.session_maker
    rows = [vrow(1, 1, "sample_user", True, sid="x1"), vrow(2, 2, "sample_user", True, sid="x1"), vrow(3, 1, "samplexuser", True, sid="x2", user_id=2)]
    await U.poll_source(sm, FakeUsers(rows), source, MASKS)
    async with sm() as db:
        bi = BiSource(name="Example directory")
        db.add(bi)
        await db.flush()
        now = datetime.now(timezone.utc)
        for key, email, name in (("x", "samplexuser@example.local", "Another person"), ("y", "sample_user@example.local", "Example Person")):
            db.add(BiPerson(source_id=bi.id, pkey=key, full_name=name, email=email, first_seen_at=now, last_seen_at=now))
        await db.commit()
    headers = {"X-Source-Id": str(source.id)}
    params = {"host_q": "desk-2", "hosts_min": 2, "person_q": "example person", "in_session": True}
    listing = await client.get("/api/v1/bi/ksc-users", params={**params, "limit": 1}, headers=headers)
    assert listing.status_code == 200 and listing.json()["total"] == 1, listing.text
    result = listing.json()["items"][0]
    assert result["login"] == "sample_user" and result["hosts"] == 2 and result["bi_person"]["name"] == "Example Person"
    preview = await client.post("/api/v1/quick/preview", headers=headers, json={"kind": "quick_devices", "params": {"view": "users", **params}})
    assert preview.status_code == 200 and preview.json()["total"] == 1, preview.text
    assert preview.json()["items"][0]["login"] == result["login"]
    for sort, desc, names in [("hosts", True, ["sample_user", "samplexuser"]), ("bi", False, ["samplexuser", "sample_user"])]:
        order = []
        for offset in range(2):
            listing = await client.get("/api/v1/bi/ksc-users", params={"sort": sort, "desc": desc, "limit": 1, "offset": offset}, headers=headers)
            assert listing.status_code == 200 and listing.json()["total"] == 2, listing.text
            order.append(listing.json()["items"][0]["login"])
        assert order == names
        preview = await client.post("/api/v1/quick/preview", headers=headers, json={"kind": "quick_devices", "params": {"view": "users", "table_sort": sort, "table_desc": desc}})
        assert preview.status_code == 200 and [row["login"] for row in preview.json()["items"]] == names, preview.text

async def test_ksc_user_devices_match_exact_account_in_list_and_report(client, app):
    from app.models import DeviceUser

    await login(client, "admin", "Admin-Passw0rd-123")
    source = await _src(app)
    await _zone_data(app, source, [(1, "desk-1", 1, "Windows 11", True, "z1"),
                                   (2, "desk-2", 6, "Windows 11", False, "z1"),
                                   (3, "desk-3", 1, "Linux", True, "z1")])
    now = datetime.now(timezone.utc)
    async with app.state.session_maker() as db:
        db.add_all(DeviceUser(source_id=source.id, host_id=hid, user_key=key, login="sample.user", domain=domain, last_seen_at=now)
                   for hid, key, domain in ((1, "a-1", "one.example"), (1, "a-2", "ONE.EXAMPLE"),
                                            (2, "a-1", "one.example"), (2, "b-1", "two.example"), (3, "a-1", "one.example")))
        await db.commit()
    headers = {"X-Source-Id": str(source.id)}
    data = (await client.get("/api/v1/bi/ksc-users", headers=headers)).json()
    assert {u["domain"]: u["hosts"] for u in data["items"]} == {"one.example": 2, "two.example": 1}
    query = {"login": "sample.user", "domain": "one.example", "q": "desk-2"}
    page = await client.get("/api/v1/bi/ksc-user-hosts", params=query, headers=headers)
    assert page.status_code == 200 and [x["host_id"] for x in page.json()["items"]] == [2], page.text
    report = await client.post("/api/v1/quick/preview", headers=headers, json={"kind": "quick_devices", "params": {
        "ksc_login": query["login"], "ksc_domain": query["domain"], "ksc_q": query["q"], "include_inactive": True,
    }})
    assert report.status_code == 200 and [x["host_id"] for x in report.json()["items"]] == [2], report.text
    card = await client.post("/api/v1/quick/preview", headers=headers, json={"kind": "quick_devices", "params": {"host_id": 1, "include_inactive": True}})
    assert card.status_code == 200 and [x["host_id"] for x in card.json()["items"]] == [1], card.text
