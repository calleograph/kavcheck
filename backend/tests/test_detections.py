from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.detections import read as R, service as S
from app.detections.classify import classify
from app.ksc import queries
from sqlalchemy import update

from app.models import KscSource, User
from tests.conftest import login

END = datetime(2026, 11, 30, 7, tzinfo=timezone.utc)
START = END - timedelta(days=7)


def test_bounds_and_types():
    assert R.period_bounds("week", END) == (START, END)
    assert R.period_bounds("week", END - timedelta(seconds=1))[1] == START
    assert R.period_bounds("rolling_week", END, until=END - timedelta(days=30)) == (START, END)
    assert R.period_bounds("month", END, until=END - timedelta(minutes=5))[1] == END - timedelta(minutes=5)
    assert R.period_bounds("ten_years", END)[0].year == END.year - 10
    assert R.period_bounds("month", datetime(2024, 3, 31, tzinfo=timezone.utc))[0].day == 29
    assert [classify(t, "") for t in ("Вредоносная ссылка", "70", "Вредоносные утилиты", "троянское приложение", "другое приложение", "Рекламная программа", "65", "99")] == [
        "links", "links", "tools", "malware", "ads", "ads", "other", "other"]
    assert classify("62", "HEUR:HackTool.Example") == "tools"
    assert classify("0", "not-a-virus:AdWare.Example") == "ads"


class Ksc:
    def __init__(self, rows):
        self.rows = rows

    async def run(self, sql, p, *, max_rows):
        assert sql == queries.DETECTIONS_PAGE and max_rows == p["limit"]
        def key(r):
            return r["found_at"], r["event_id"], r["host_id"]
        return sorted((r for r in self.rows if p["start"] <= r["found_at"] < p["end"] and
                       (p["first"] or key(r) > (p["cursor"], p["event"], p["host"]))), key=key)[:max_rows]


def event(n, h, found, kind="61", **extra):
    return {"event_id": n, "host_id": h, "found_at": found.replace(tzinfo=None), "type_id": kind, "device": "fixture-pc",
            "threat": "Trojan.Example", "group_name": "office", **extra}


@pytest.mark.asyncio
async def test_pages_snapshots_rights_and_late_result(app, client, monkeypatch):
    monkeypatch.setattr(S, "PAGE", 2)
    lease = SimpleNamespace(fence=AsyncMock(), stage=AsyncMock())
    async with app.state.session_maker() as db:
        a, b = [KscSource(name=n, host="example.local", database="example", username="fixture") for n in ("one", "two")]
        db.add_all([a, b])
        await db.commit()
        rows = [event(1, 7, START, group_name="Личные"), event(2, 7, START, "71", object_name="https://example.local/.codex/sessions/fixture"),
                event(3, 8, START, object_name=r"C:\Apps\powershell.exe"), event(4, 8, END)]
        await S.collect(db, a, Ksc(rows), END, lease)
        await S.collect(db, b, Ksc([event(1, 7, START, "66", object_name=r"C:\Apps\.codex\sessions\sample")]), END, lease)
        ids = [a.id, b.id]
        result = await R.summary(db, ids, START, END)
        assert result["total"] == 4 and result["devices"] == 3 and result["complete"]
        assert sum(r["count"] for r in result["top"]) == 4
        assert await R.summary(db, ids, START, END, snapshot=result["snapshot"]) == result
        hosts = [(a.id, 7), (a.id, 8), (b.id, 7)]
        facts = {(r["source_id"], r["host_id"]): r for r in await R.evidence(db, ids, START, END, hosts=hosts, personal_groups=["ЛИЧНЫЕ"])}
        assert facts[str(a.id), 7]["personal"] and not facts[str(a.id), 7]["threat"]
        assert facts[str(a.id), 7]["has_links"] and not facts[str(a.id), 7]["codex"] and not facts[str(a.id), 8]["codex"]
        assert facts[str(b.id), 7]["codex"] and facts[str(b.id), 7]["has_ads"]
        aggregates = [r async for r in R.object_counts(db, ids, START, END, snapshot=result["snapshot"])]
        assert len(aggregates) == 3 and sum(r["count"] for r in aggregates) == 4
        rows[0].update(action="Cured", result_id=42, result_event="GNRL_EV_OBJECT_CURED", device="renamed-pc", group_name="office")
        rows.append(event(5, 7, START))
        await S.collect(db, a, Ksc(rows), END + timedelta(hours=1), lease)
        newer = await R.summary(db, ids, START, END)
        assert newer["total"] == 5
        history = [r async for r in R.details(db, ids, START, END, snapshot=result["snapshot"], hosts=[(a.id, 7)])]
        assert len(history) == 2 and all(not r["result_event"] for r in history)
        current = [r async for r in R.details(db, [a.id], START, END, group="Личные")]
        assert len(current) == 1 and current[0]["result_event"] == "GNRL_EV_OBJECT_CURED" and current[0]["device"] == "fixture-pc"
        order = {"snapshot": newer["snapshot"], "detection_sort": "action", "detection_desc": True}
        detail_page = await R.detail_page(db, ids, START, END, category="", group="", offset=1, limit=1, **order)
        exported = [row async for row in R.details(db, ids, START, END, **order)]
        assert exported[0]["action"] == "Cured"
        assert detail_page["total"] == len(exported) and detail_page["items"] == exported[1:2]
        empty = await R.summary(db, [a.id], START - timedelta(days=10), START - timedelta(days=8))
        assert empty["complete"] and empty["total"] == 0
        wrong = await R.summary(db, ids, START, END + timedelta(minutes=30))
        assert not wrong["complete"] and not wrong["coverage"][1]["complete"]
        with pytest.raises(ValueError):
            await R.summary(db, [a.id], START, END, snapshot=result["snapshot"])
        before = await R.summary(db, [a.id], START, END)
        failing = Ksc(rows)
        orig = failing.run
        async def incomplete(sql, p, **kw):
            if not p["first"]:
                raise RuntimeError("fixture")
            return await orig(sql, p, **kw)
        failing.run = incomplete
        with pytest.raises(RuntimeError):
            await S.collect(db, a, failing, END + timedelta(hours=2), lease)
        await db.rollback()
        assert await R.summary(db, [ids[0]], START, END) == before
    async with app.state.session_maker() as db:
        await db.execute(update(User).where(User.username == "viewer").values(all_sources=False, source_ids=[str(ids[1])]))
        await db.commit()
    await login(client, "viewer", "Viewer-Passw0rd-123")
    res = await client.get("/api/v1/events/detections", params={"start": START.isoformat(), "end": END.isoformat()}, headers={"X-Source-Id": str(ids[0])})
    assert res.status_code == 403
    await login(client, "admin", "Admin-Passw0rd-123")
    res = await client.get("/api/v1/events/detections", params={"start": START.isoformat(), "end": END.isoformat()}, headers={"X-Source-Id": "all"})
    assert res.status_code == 200 and res.json()["total"] == 5
    period = {"start": START.isoformat(), "end": END.isoformat()}
    summary = await client.get("/api/v1/events/detections", params={**period, "device_q": "fixture-pc", "count_min": 2}, headers={"X-Source-Id": "all"})
    assert summary.status_code == 200 and summary.json()["total"] == 3 and summary.json()["devices"] == 1, summary.text
    data = summary.json()
    filters = {**period, "snapshot": data["snapshot"], "top_only": True, "count_min": 2, "detection_q": "*Trojan*", "action_q": "cured"}
    detail = await client.post("/api/v1/events/detections/details", json={**filters, "limit": 1}, headers={"X-Source-Id": "all"})
    assert detail.status_code == 200 and 0 < detail.json()["total"] < data["total"], detail.text
    preview = await client.post("/api/v1/quick/preview", json={"kind": "quick_detections", "params": filters}, headers={"X-Source-Id": "all"})
    assert preview.status_code == 200 and preview.json()["total"] == detail.json()["total"], preview.text



@pytest.mark.asyncio
async def test_failed_source_retains_data_and_hides_driver_details(app, monkeypatch):
    from contextlib import asynccontextmanager
    from app.ksc.driver import KscError

    @asynccontextmanager
    async def leased(*args, **kwargs):
        yield SimpleNamespace(fence=AsyncMock(), stage=AsyncMock())

    monkeypatch.setattr(S.JOBS, "run_heavy", leased)
    async with app.state.session_maker() as db:
        src = KscSource(name="example", host="example.local", database="example", username="fixture")
        db.add(src)
        await db.commit()
        sid = src.id
        await S.collect(db, src, Ksc([event(1, 7, START)]), END, SimpleNamespace(fence=AsyncMock(), stage=AsyncMock()))
    fake = SimpleNamespace(client=lambda _: SimpleNamespace(run=AsyncMock(side_effect=KscError("connect", "private-marker"))))
    monkeypatch.setattr(S, "utcnow", lambda: END + timedelta(minutes=20))
    with pytest.raises(RuntimeError, match="Не удалось подключиться"):
        await S._poll(app.state.session_maker, fake, src, SimpleNamespace(emit=AsyncMock()))
    async with app.state.session_maker() as db:
        state = await R.summary(db, [sid], START, END)
        assert state["total"] == 1 and not state["complete"]
        assert "private-marker" not in str(state)
        past = await R.summary(db, [sid], START, END, snapshot={str(sid): 1})
        assert past["complete"] and past["total"] == 1


@pytest.mark.asyncio
async def test_monthly_pass_refreshes_old_result_without_changing_prior_revision(app):
    lease = SimpleNamespace(fence=AsyncMock(), stage=AsyncMock())
    async with app.state.session_maker() as db:
        src = KscSource(name="historical", host="example.local", database="example", username="fixture")
        db.add(src)
        await db.commit()
        found = START - timedelta(days=40)
        raw = event(1, 7, found, group_name="original")
        ksc = Ksc([raw])
        await S.collect(db, src, ksc, END, lease)
        ids = [src.id]
        original = await R.summary(db, ids, found, START)
        raw.update(result_event="GNRL_EV_OBJECT_BLOCKED", result_id=55, device=None, group_name=None)
        await S.collect(db, src, ksc, END + timedelta(days=1), lease)
        await S.collect(db, src, ksc, END + timedelta(days=31), lease)
        actual = [r async for r in R.details(db, ids, found, START)]
        saved = [r async for r in R.details(db, ids, found, START, snapshot=original["snapshot"])]
        assert len(actual) == len(saved) == 1
        assert actual[0]["device"] == "fixture-pc" and actual[0]["group"] == "original"
        assert actual[0]["result_id"] == 55 and saved[0]["result_id"] is None
