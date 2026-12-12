import asyncio
import time

from app.services.cache import TtlCache


async def test_stale_value_is_served_at_once_and_refreshed_in_background():
    c = TtlCache()
    calls = []

    async def make():
        calls.append(1)
        await asyncio.sleep(0.05)
        return len(calls)

    v, at = await c.get(("k",), 0.05, make, swr=5)
    assert v == 1
    await asyncio.sleep(0.08)                                      # срок истёк, но «устаревшее допустимо»
    t = time.monotonic()
    v2, at2 = await c.get(("k",), 0.05, make, swr=5)
    assert v2 == 1 and at2 == at and time.monotonic() - t < 0.04    # прежний результат — без ожидания обновления
    await asyncio.sleep(0.15)
    v3, at3 = await c.get(("k",), 5, make, swr=5)
    assert v3 == 2 and at3 > at and len(calls) == 2                 # обновлён в фоне, ровно один раз
    for _ in range(3):
        await c.get(("k",), 0.0001, make, swr=5)
    await asyncio.sleep(0.2)
    assert len(calls) <= 4


async def test_without_swr_expired_value_is_recomputed():
    c = TtlCache()
    n = {"i": 0}

    async def make():
        n["i"] += 1
        return n["i"]

    assert (await c.get(("a",), 0.01, make))[0] == 1
    await asyncio.sleep(0.02)
    assert (await c.get(("a",), 0.01, make))[0] == 2               # без swr — прежнее поведение: ждёт пересчёта


async def test_background_failure_keeps_old_value_for_the_user():
    c = TtlCache()
    n = {"i": 0}

    async def make():
        n["i"] += 1
        if n["i"] == 2:
            raise RuntimeError("KSC недоступен")
        return n["i"]

    await c.get(("b",), 0.01, make, swr=5)
    await asyncio.sleep(0.02)
    assert (await c.get(("b",), 0.01, make, swr=5))[0] == 1       # обновление в фоне упало — пользователь продолжает видеть прежние данные, а не ошибку
    await asyncio.sleep(0.05)
    assert (await c.get(("b",), 0.01, make, swr=5))[0] == 1


async def test_cleanup_keeps_the_lock_of_a_running_computation_and_refresh_waiters_share_it():
    c = TtlCache()
    calls = []

    async def slow():
        calls.append("a")
        await asyncio.sleep(0.1)
        return len(calls)

    async def fast():
        return 0

    await c.get(("a",), 0.01, slow)
    await asyncio.sleep(0.02)
    first = asyncio.create_task(c.get(("a",), 0.01, slow))         # пересчёт «a» идёт
    await asyncio.sleep(0.01)
    await c.get(("b",), 5, fast)                                    # очистка истёкших записей не снимает замок идущего расчёта
    await asyncio.gather(first, c.get(("a",), 0.01, slow))
    assert len(calls) == 2                                          # второй запрос дождался первого расчёта, а не запустил свой
    calls.clear()
    await asyncio.gather(*(c.get(("a",), 5, slow, refresh=True) for _ in range(3)))
    assert len(calls) == 1                                          # ждавшие за замком при refresh получили свежий расчёт


async def test_failed_or_invalidated_lookups_do_not_accumulate_locks():
    c = TtlCache(max_items=2)

    async def lookup():
        raise TimeoutError

    async def ok():
        return 42

    for i in range(20):
        try:
            await c.get(("failed", i), 5, lookup)
        except TimeoutError:
            pass
        await c.get(("ok", i), 5, ok)
    assert len(c._data) <= 2
    c.drop(("ok",))
    assert not c._locks
