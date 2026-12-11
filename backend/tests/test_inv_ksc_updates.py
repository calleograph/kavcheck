"""Ограниченный сбор KB из KSC, повторная попытка и отбор по всему парку."""
from datetime import timedelta
from unittest.mock import AsyncMock

import pytest

from app.inventory import ksc_components
from app.models import InvAsset, InvKscUpdates, KscSource, utcnow
from tests.conftest import login


def update(cursor, host, kb, state):
    return dict(cursor_id=cursor, host_id=host, kb=kb, state=state)


async def test_keyset_continues_across_duplicate_kbs_and_empty_hosts(monkeypatch):
    monkeypatch.setattr(ksc_components, "PAGE", 2)
    src = AsyncMock()
    src.run.side_effect = [
        [update(8, 1, "1234567", 7), update(11, 2, "KB2345678", 5)],
        [update(23, 1, "kb1234567", 5), update(31, 1, "", 5)],
        [update(37, 1, "not a KB", 5)],
    ]
    assert await ksc_components.read_updates(src, [1, 2, 3]) == {
        1: {"KB1234567": 7}, 2: {"KB2345678": 5}, 3: {}}
    assert [call.args[1] for call in src.run.await_args_list] == [
        {"cursor": -1, "n": 2}, {"cursor": 11, "n": 2}, {"cursor": 31, "n": 2}]
    assert all(call.kwargs == {"max_rows": 2} for call in src.run.await_args_list)


async def test_collection_cache_failure_retains_last_timestamp_and_fleet_filter(app, client):
    await login(client, "admin", "Admin-Passw0rd-123")
    sm = app.state.session_maker
    async with sm() as db:
        source = KscSource(name="Пример", host="ksc.example.local", database="KAV", username="reader")
        db.add(source)
        await db.flush()
        for i in [1, 2]:
            db.add(InvAsset(inv_no=f"EXAMPLE-{i}", ksc_source_id=source.id, ksc_host_id=i, ksc_link="confirmed"))
        await db.commit()
    fake, lease = AsyncMock(), AsyncMock()
    fake.run.return_value = [update(1, 1, "1234567", 7)]
    await ksc_components.collect(sm, source, fake, lease)
    await ksc_components.collect(sm, source, fake, lease)
    assert fake.run.await_count == lease.fence.await_count == 1

    async with sm() as db:
        first = await db.get(InvKscUpdates, (source.id, 1))
        first.read_at = yesterday = utcnow() - timedelta(days=1)
        await db.commit()
    fake.run.side_effect = TimeoutError("Тестовый тайм-аут")
    with pytest.raises(TimeoutError):
        await ksc_components.collect(sm, source, fake, lease)
    async with sm() as db:
        first = await db.get(InvKscUpdates, (source.id, 1))
        assert first.articles == {"KB1234567": 7}
        assert first.read_at == yesterday
        assert (await db.get(InvKscUpdates, (source.id, 2))).articles == {}
    query = await client.get("/api/v1/inv/assets", params={"installed_component": "kb1234567"})
    assert query.status_code == 200, query.text
    result = query.json()
    assert result["total"] == 1 and result["items"][0]["inv_no"] == "EXAMPLE-1"
    card_id = result["items"][0]["id"]
    shown = (await client.get(f"/api/v1/inv/assets/{card_id}/os-components", params={"evidence_source": "ksc"})).json()
    assert shown["source"] == "Kaspersky Security Center" and shown["observed_at"] == yesterday.isoformat()
