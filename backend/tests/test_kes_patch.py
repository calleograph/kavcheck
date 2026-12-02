from datetime import timedelta
from uuid import uuid4

import pytest

from app.ksc import guard, queries
from app.models import AppSetting, KscSource, utcnow
from app.overview import kes_patch


@pytest.mark.parametrize(("row", "expected"), [
    ({"par4": "Установлены приложения, совместное использование которых с Kaspersky невозможно."}, "possible"),
    ({"description": "Incompatible application: Microsoft Defender Antivirus."}, "confirmed"),
    ({"par3": "Incompatible software", "par2": "Microsoft Defender Firewall"}, "possible"),
    ({"par3": "Несовместимое приложение", "par2": "Брандмауэр Защитника Windows"}, "possible"),
    ({"par3": "Microsoft Defender Antivirus is already disabled"}, None),
    ({"description": "Fatal error during installation. Return code 1603."}, None),
])
def test_patch_classification(row, expected):
    guard.check(queries.KES_PATCH_PAGE)
    assert kes_patch.classify(row) == expected


async def test_collect_counts_hosts_and_preserves_failure_snapshot(app, monkeypatch):
    now = utcnow()
    first, second = uuid4(), uuid4()
    sm = app.state.session_maker
    source_rows = [KscSource(id=sid, name=f"Fixture KSC {i}", host="ksc.example.local", database="EXAMPLE", username="test")
                   for i, sid in enumerate((first, second))]
    async with sm() as db:
        db.add_all(source_rows)
        await db.commit()
    monkeypatch.setattr(kes_patch, "PAGE", 2)

    class Client:
        async def run(self, sql, params, *, max_rows):
            assert sql == queries.KES_PATCH_PAGE
            assert params["limit"] == max_rows == 2
            cursor = params["event"]
            if cursor >= 4:
                return []
            rows = [
                (1, 21, "Incompatible software"),
                (2, 21, "Incompatible application Windows Defender Antivirus"),
                (3, 22, "Incompatible applications"),
                (4, 23, "Fatal error 1603"),
            ]
            return [{"event_id": i, "at": (now - timedelta(hours=5-i)).replace(tzinfo=None), "host_id": h,
                     "name": f"TEST-{h}", "ip_int": int.from_bytes(bytes((192, 0, 2, h)), "big") - 2**32,
                     "description": text + " fixture@example.local", "os": "Windows Server"}
                    for i, h, text in rows[cursor:cursor + max_rows]]

    class Lease:
        async def stage(self, stage, progress):
            pass

    class BrokenClient(Client):
        async def run(self, sql, params, *, max_rows):
            if params["event"]:
                raise RuntimeError("Временная ошибка источника")
            return await super().run(sql, params, max_rows=max_rows)

    async with sm() as db:
        await kes_patch.collect(db, first, Client(), Lease(), now)
        db.add(AppSetting(group=kes_patch.state_key(first), updated_at=now,
                          value={"ready_at": now.isoformat(), "error": "Временная ошибка чтения"}))
        await db.commit()
        with pytest.raises(RuntimeError):
            await kes_patch.collect(db, first, BrokenClient(), Lease(), now, now - timedelta(days=1))
        await db.rollback()
        assert await kes_patch.summary(db, [first, second], 30) == {"confirmed": 1, "possible": 1, "incomplete": True}
        page = await kes_patch.page(db, source_rows, 30, limit=1)
        assert page["total"] == 2 and len(page["items"]) == 1 and len(page["errors"]) == 2
        item = page["items"][0]
        assert item["patch_issue"]["classification"] == "confirmed" and item["ip"] == "192.0.2.21"
        assert "fixture@example.local" not in str(item)
        filtered = await kes_patch.page(db, source_rows, 30, q="192.0.2.22")
        assert filtered["total"] == 1 and filtered["items"][0]["patch_issue"]["classification"] == "possible"
        assert await kes_patch.summary(db, [second], 30) is None
