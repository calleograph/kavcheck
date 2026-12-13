"""Отдельный список устройств сохраняет отбор журнала и отчёта."""
from datetime import datetime, timezone

from app.api.schemas import QuickEvents
from app.ksc import events, queries
from app.ksc.guard import check
from tests.conftest import login


async def test_event_hosts_count_distinct_devices_and_preserve_scope(client, app, monkeypatch):
    await login(client, "admin", "Admin-Passw0rd-123")
    source = (await client.post("/api/v1/admin/sources", json={"name": "KSC", "host": "ksc.example.local", "database": "KAV", "username": "demo", "password": "demo"})).json()
    query = {"group": "detections", "days": 30, "threat": "Example.Test", "computer": "test*", "sort": "name", "desc": True}

    class Ksc:
        async def run(self, sql, params, *, max_rows):
            check(sql)
            assert "GROUP BY e.nHostId" in sql and "AND e.nHostId IS NOT NULL" in sql
            assert "ORDER BY h.wstrDisplayName DESC" in sql
            assert params["threat"] == "Example.Test" and params["computer"] == "test%" and params["hours"] == 720
            assert EVENTS_FILTER in sql and queries.EV_THREAT_NAME in sql
            assert params["limit"] == max_rows == 1
            return [{"host_id": 7, "name": "test-pc", "ip_int": 3221225991, "os": "Windows", "group_id": None,
                     "last_connected": datetime(2026, 1, 3, tzinfo=timezone.utc), "status_bits": 0, "events": 3, "total": 2}]

    EVENTS_FILTER = "e.strEventType IN ('GNRL_EV_VIRUS_FOUND', 'GNRL_EV_SUSPICIOUS_OBJECT_FOUND')"
    monkeypatch.setattr(app.state.sources, "client", lambda src: Ksc())
    response = await client.get("/api/v1/events/hosts", params={**query, "limit": 1}, headers={"X-Source-Id": source["id"]})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["total"] == 2 and data["items"][0]["events"] == 3 and data["items"][0]["ip"] == "192.0.2.7"

    report = QuickEvents.model_validate({**query, "linked_only": True}).model_dump()
    where, params = events.where(days=report["days"], types=events.GROUP_TYPES[report["group"]], host_id=None,
                                 qtext="", threat=report["threat"], columns=report)
    assert "e.nHostId IS NOT NULL" in where and EVENTS_FILTER in where
    assert params == {"hours": 720, "threat": "Example.Test", "computer": "test%"}
