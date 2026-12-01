"""Расписание и канал штатного помощника: в тестах используются только файлы обмена и вымышленные выпуски."""
import json
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.models import JobLease
from app.services.autoupdate import BY, info, tick
from app.services.updates import Channel
from tests.conftest import login

MIDNIGHT = datetime(2026, 11, 30, 21, tzinfo=timezone.utc)


def write(channel, filename, data):
    (channel.dir / filename).write_text(json.dumps(data), encoding="utf-8")


def helper(channel, **status):
    write(channel, "status.json", {"ts": time.time(), "state": "idle", "updater_api": 3, **status})


def take(channel):
    path = channel.request_dir / "request.txt"
    data = dict(line.split("=", 1) for line in path.read_text().splitlines())
    path.unlink()
    return data


def release(channel, now, **overrides):
    write(channel, "remote.json", {"ok": True, "checked_at": int(now.timestamp()),
                                   "current_version": "0.51.0", "latest_tag": "v0.52.0", "source": "origin",
                                   "published_at": "2026-11-30T00:00:00Z", **overrides})


async def test_schedule_default_and_admin_only(client):
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.get("/api/v1/admin/updates")).status_code == 403
    assert (await client.put("/api/v1/admin/settings/autoupdate", json={"enabled": False})).status_code == 403
    await login(client, "admin", "Admin-Passw0rd-123")
    url = "/api/v1/admin/settings/autoupdate"
    current = (await client.get("/api/v1/admin/updates")).json()["autoupdate"]
    assert current["enabled"] and current["time"] == "00:00" and current["timezone"] == "Europe/Moscow"
    assert (await client.put(url, json={"time": "24:00"})).status_code == 422
    assert (await client.put(url, json={"timezone": "Example/Missing"})).status_code == 422
    assert (await client.put(url, json={"enabled": False, "time": "02:30", "timezone": "UTC"})).status_code == 200
    updated = (await client.get("/api/v1/admin/updates")).json()["autoupdate"]
    assert not updated["enabled"] and updated["time"] == "02:30" and updated["next_at"] is None


async def test_only_one_nightly_update_waits_for_reports_and_matches_exact_tag(app, tmp_path):
    svc, sm, channel = app.state.settings_svc, app.state.session_maker, Channel(str(tmp_path))
    helper(channel)
    await tick(sm, svc, channel, MIDNIGHT - timedelta(seconds=1))
    assert not channel.status()["request_pending"]
    await tick(sm, svc, channel, MIDNIGHT)
    check = take(channel)
    assert check["action"] == "check" and check["by"] == BY

    release(channel, MIDNIGHT - timedelta(minutes=5))
    await tick(sm, svc, channel, MIDNIGHT + timedelta(seconds=30))
    assert not channel.status()["request_pending"]
    release(channel, MIDNIGHT + timedelta(seconds=30))
    await tick(sm, svc, channel, MIDNIGHT + timedelta(minutes=1))
    async with sm() as db:
        db.add(JobLease(kind="report", scope="fixture", run_id=uuid.uuid4(), owner="fixture",
                        started_at=MIDNIGHT, heartbeat_at=MIDNIGHT, lease_until=MIDNIGHT + timedelta(minutes=3)))
        await db.commit()
    await tick(sm, svc, channel, MIDNIGHT + timedelta(minutes=2))
    assert not channel.status()["request_pending"]

    await tick(sm, svc, channel, MIDNIGHT + timedelta(minutes=4))
    issued = take(channel)
    assert issued["action"] == "update" and issued["target"] == "v0.52.0" and issued["by"] == BY
    # Перезапуск помощника очистил текущую операцию. Итог остаётся в истории на хосте.
    at = MIDNIGHT + timedelta(minutes=5)
    (channel.dir / "history.ndjson").write_text(json.dumps({"action": "update", "by": BY, "result": "ok",
                                                           "to_version": "0.52.0", "at": int(at.timestamp())}) + "\n")
    await tick(sm, svc, channel, at)
    await tick(sm, svc, channel, at + timedelta(minutes=1))
    assert not channel.status()["request_pending"]
    async with sm() as db:
        state = await info(db, svc, at)
    assert state["next_at"] == "2026-12-02T00:00:00+03:00"
    assert state["phase"] is None and state["last"]["result"] == "updated"


@pytest.mark.parametrize(("extra", "result"), [
    ({"latest_tag": "v0.50.0"}, "current"),
    ({"published_at": ""}, "deferred"),
    ({"latest_tag": "v0.53.0-rc.1"}, "failed"),
    ({"ok": False}, "failed"),
])
async def test_unverified_or_older_version_is_never_queued(app, tmp_path, extra, result):
    svc, sm, channel = app.state.settings_svc, app.state.session_maker, Channel(str(tmp_path))
    helper(channel)
    await tick(sm, svc, channel, MIDNIGHT)
    assert take(channel)["action"] == "check"
    release(channel, MIDNIGHT, **extra)
    await tick(sm, svc, channel, MIDNIGHT + timedelta(minutes=1))
    await tick(sm, svc, channel, MIDNIGHT + timedelta(minutes=2))
    async with sm() as db:
        state = await info(db, svc, MIDNIGHT + timedelta(minutes=2))
    assert not channel.status()["request_pending"] and state["last"]["result"] == result


async def test_night_update_allows_configured_mirror_and_respects_disabled_schedule(app, tmp_path):
    svc, sm, channel = app.state.settings_svc, app.state.session_maker, Channel(str(tmp_path))
    helper(channel)
    await tick(sm, svc, channel, MIDNIGHT)
    assert take(channel)["action"] == "check"
    release(channel, MIDNIGHT, published_at="", source="mirror")
    await tick(sm, svc, channel, MIDNIGHT + timedelta(minutes=1))
    async with sm() as db:
        state = await info(db, svc, MIDNIGHT)
        assert state["phase"] == "waiting_update"
        await svc.update(db, "autoupdate", {"enabled": False}, actor="fixture")
        await db.commit()
    await tick(sm, svc, channel, MIDNIGHT + timedelta(minutes=2))
    async with sm() as db:
        state = await info(db, svc, MIDNIGHT)
    assert not channel.status()["request_pending"]
    assert state["last"]["result"] == "skipped" and state["phase"] is None


async def test_manual_upgrade_while_waiting_prevents_downgrade(app, tmp_path):
    svc, sm, channel = app.state.settings_svc, app.state.session_maker, Channel(str(tmp_path))
    helper(channel)
    await tick(sm, svc, channel, MIDNIGHT, version="0.51.0")
    assert take(channel)["action"] == "check"
    release(channel, MIDNIGHT)
    await tick(sm, svc, channel, MIDNIGHT + timedelta(minutes=1), version="0.51.0")
    at = MIDNIGHT + timedelta(minutes=2)
    await tick(sm, svc, channel, at, version="0.53.0")
    async with sm() as db:
        state = await info(db, svc, at)
    assert not channel.status()["request_pending"]
    assert state["last"]["result"] == "current" and state["phase"] is None
