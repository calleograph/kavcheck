"""После сбоя снимаются только свои аренды и сохраняется ограниченная история."""
from datetime import timedelta

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models import JobLease, JobRun, utcnow
from app.services.jobs import KEEP_RUNS, Jobs


@pytest.fixture
async def sessions():
    engine = create_async_engine("sqlite+aiosqlite://")
    try:
        async with engine.begin() as conn:
            for model in (JobLease, JobRun):
                await conn.run_sync(model.__table__.create)
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()


async def test_recover_own_treats_hostname_literally(sessions):
    old, other, new = (Jobs().configure(sessions) for _ in range(3))
    old.owner, other.owner, new.owner = "worker_a/1/old", "worker-a/1/other", "worker_a/1/new"
    await old.acquire("catalog", "old")
    await other.acquire("catalog", "other")
    await new.acquire("catalog", "new")
    assert await new.recover_own() == 1
    assert set(await new.live("catalog")) == {"other", "new"}


async def test_reap_limits_history_per_scope(sessions):
    jobs = Jobs().configure(sessions)
    for _ in range(KEEP_RUNS):
        async with jobs.run("report", "a"):
            pass
    await jobs.acquire("report", "a")
    async with sessions.begin() as db:
        await db.execute(update(JobLease).values(lease_until=utcnow() - timedelta(hours=1)))
    assert await jobs.reap() == 1
    runs = await jobs.runs("report", "a", KEEP_RUNS + 1)
    assert len(runs) == KEEP_RUNS
    assert runs[0].status == "interrupted"
