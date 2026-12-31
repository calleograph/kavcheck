"""Сверка OVALdb в отчёте не меняет статус применимости и не обращается к KSC."""
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock

from app.models import VdbOvaldbCount, VdbSource, VdbVuln
from app.reports import quick_ext
from app.reports.quick import Ctx
from app.vdb import store


async def test_catalog_report_ovaldb_batch_and_states(app, monkeypatch):
    sm = app.state.session_maker
    ctx = Ctx("Тест", 30, source_id=uuid.uuid4(), sm=sm)
    first, second, other = "CVE-2025-1234", "CVE-2025-12345", "BDU:2025-12345"
    async with sm() as db:
        await store.ensure_sources(db)
        source = await db.get(VdbSource, "ovaldb")
        source.enabled, source.status = False, "error"
        source.last_ok_at = datetime(2026, 1, 2, tzinfo=timezone.utc)
        source.records = 1
        db.add(VdbOvaldbCount(cve=first, definitions=2))
        db.add_all([VdbVuln(vuln_key=k, score=4.5, sev_rank=2) for k in (first, second, other)])
        await db.commit()
    sources = await quick_ext.build_extvulns(None, {"source_keys": ["ovaldb"]}, ctx)
    assert sources["tables"][0]["rows"][0]["status"] == "Ошибка"
    lookup = AsyncMock(wraps=quick_ext.ovaldb.lookup)
    monkeypatch.setattr(quick_ext.ovaldb, "lookup", lookup)
    doc = await quick_ext.build_extvulns(None, {"search_filters": {}}, ctx)
    lookup.assert_awaited_once()
    assert set(lookup.await_args.args[1]) == {first, second, other}
    tables = {t["id"]: t for t in doc["tables"]}
    for key in ("catalog", "rows", "vulns"):
        assert "ovaldb" in [c["key"] for c in tables[key]["columns"]]
    rows = {r["key"]: r for r in tables["catalog"]["rows"]}
    assert rows[first]["ovaldb"] == "Определений: 2 (ошибка обновления)"
    assert rows[second]["ovaldb"] == "Совпадений нет (ошибка обновления)"
    assert rows[other]["ovaldb"] == "Нет номера CVE"
    for mode, expected in (("yes", first), ("no", second)):
        filtered = await quick_ext.build_extvulns(None, {"search_filters": {"ovaldb_match": mode}}, ctx)
        table = next(t for t in filtered["tables"] if t["id"] == "catalog")
        assert [r["key"] for r in table["rows"]] == [expected]
        assert any(c["label"] == "Сверка с OVALdb" for c in filtered["conditions"])
    lookup.reset_mock()
    assert all(r["status"] == "Не найдено" and r["score"] == 4.5 for r in rows.values())
    assert any("02.01.2026" in note and "не подтверждает" in note for note in doc["notes"])

    async with sm() as db:
        source = await db.get(VdbSource, "ovaldb")
        source.last_ok_at, source.status = None, "never"
        await db.commit()
    vulns = [{"vuln_key": first}]
    detections = [{"vuln_key": first, "status": "potential"} for _ in range(10)]
    await quick_ext._add_ovaldb(ctx, [], vulns, detections, [])
    assert lookup.await_count == 1 and lookup.await_args.args[1] == [first]
    assert vulns[0]["ovaldb"] == "База не загружена"
    assert all(r["ovaldb"] == "База не загружена" and r["status"] == "potential" for r in detections)
