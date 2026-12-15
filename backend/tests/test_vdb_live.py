"""Проверка инфраструктуры по внешним базам на синтетическом KSC (KAVTEST): сопоставление с каталогом, компьютеры из реестра ПО, отчёт XLSX/HTML, совпадение просмотра и отчёта.
Данные уязвимостей — искусственные записи (CVE-2099-*) в локальной базе. Без KSC_TEST_HOST пропускается."""
import uuid

import pytest
from sqlalchemy import update
from openpyxl import load_workbook

from app.models import utcnow
from app.reports.runner import job_dir
from app.vdb import store
from app.vdb.normalize import Aff, Rec
from tests.test_audit_e2e import _run, _setup
from tests.test_ksc_live import HOST

pytestmark = pytest.mark.skipif(not HOST, reason="нет синтетической базы KSC (KSC_TEST_HOST)")
# Contoso Agent: 8.4.14 — компьютеры 1, 5 (без связи), 9 (кластер); 8.4.15 — 2, 3; 8.9 — 7; 8.10 — 6, 8. Google Chrome: 124.0.6367.60 — компьютер 6; 120.0.6099.130 — 7 и 8 (8 без связи).


async def seed(app):
    now = utcnow()
    async with app.state.session_maker() as db:
        await store.ensure_sources(db)
        nvd = [Rec(source="nvd", ext_id="CVE-2099-1", vuln_key="CVE-2099-1", severity="critical", score=9.8, title="Chrome: выполнение кода", published=now, modified=now,
                   affected=[Aff(vendor="google", product="chrome", v_end="121")]),
               Rec(source="nvd", ext_id="CVE-2099-2", vuln_key="CVE-2099-2", severity="high", score=8.0, title="Contoso Agent: повышение привилегий", published=now, modified=now, fix_available=True,
                   affected=[Aff(vendor="contoso", product="agent", v_end="8.4.15")]),
               Rec(source="nvd", ext_id="CVE-2099-3", vuln_key="CVE-2099-3", severity="high", score=7.5, title="Другой продукт с похожим названием", published=now, modified=now,
                   affected=[Aff(vendor="contoso", product="agent_manager", versions_all=True)])]
        await store.save_batch(db, 1, nvd)
        await store.save_batch(db, 1, [Rec(source="kev", ext_id="CVE-2099-2", vuln_key="CVE-2099-2", exploited=True, published=now, modified=now, affected=[Aff(vendor="Contoso", product="Agent", versions_all=True)])])
        await store.refresh_vulns(db, {"CVE-2099-1", "CVE-2099-2", "CVE-2099-3"})
        await db.commit()


async def preview(client, params):
    r = await client.post("/api/v1/quick/preview", json={"kind": "quick_extvulns", "params": params})
    assert r.status_code == 200, r.text
    return r.json()


def metric(p, key):
    return next(m["value"] for m in p["doc"]["metrics"] if m["key"] == key)


async def test_infrastructure_check_hosts_statuses_and_no_false_positive(client, app):
    sid, runner = await _setup(client, app)
    await seed(app)
    p = await preview(client, {"vuln_keys": ["CVE-2099-1", "CVE-2099-2", "CVE-2099-3"]})
    hosts = {r["host_id"]: r for r in p["items"]}
    by_vuln = {}
    for r in p["items"]:
        by_vuln.setdefault(r["vuln_key"], set()).add(r["host_id"])
    assert by_vuln["CVE-2099-1"] == {7} and by_vuln["CVE-2099-2"] == {1} and "CVE-2099-3" not in by_vuln          # Chrome 124 не затронут, 5 и 8 — без связи, 9 — кластер, похожее название не совпало
    assert metric(p, "hosts") == 2 and metric(p, "vulns") == 2 and metric(p, "installs") == 2 and metric(p, "kev") == 1
    r1 = next(r for r in p["items"] if r["vuln_key"] == "CVE-2099-1")
    assert r1["status"] == "confirmed" and r1["kev"] == "" and r1["installed_version"].startswith("120.") and r1["severity_ru"] == "Критическая"
    r2 = next(r for r in p["items"] if r["vuln_key"] == "CVE-2099-2")
    assert r2["kev"] == "да" and r2["status"] == "confirmed" and r2["installed_version"] == "8.4.14"                  # KEV не расширяет версии, границы — от NVD
    assert p["items"][0]["vuln_key"] == "CVE-2099-2"                                                                      # эксплуатируемая — первой
    assert any("НЕ подтверждены" in n for n in p["doc"]["notes"]) and any("кластеров" in n for n in p["doc"]["notes"])
    allc = await preview(client, {"vuln_keys": ["CVE-2099-1"], "include_inactive": True})
    assert {r["host_id"] for r in allc["items"]} == {7, 8}
    allh = await preview(client, {"vuln_keys": ["CVE-2099-2"], "include_inactive": True})
    assert {r["host_id"] for r in allh["items"]} == {1, 5}                                                                # устройство без связи — только если включены все
    miss = await preview(client, {"vuln_keys": ["CVE-2099-2", "CVE-9999-0"]})
    assert any("CVE-9999-0" in n for n in miss["doc"]["notes"])


async def test_by_product_selection_and_filters(client, app):
    sid, runner = await _setup(client, app)
    await seed(app)
    p = await preview(client, {"product_keys": ["contoso-agent"]})
    assert {r["vuln_key"] for r in p["items"]} == {"CVE-2099-2"} and metric(p, "hosts") == 1                              # все известные уязвимости продукта
    assert (await preview(client, {"product_keys": ["google-chrome"], "min_severity": "critical"}))["total"] == 1
    assert (await preview(client, {"product_keys": ["google-chrome"], "exploited_only": True}))["total"] == 0
    assert (await preview(client, {"vuln_keys": ["CVE-2099-2"], "statuses": ["fixed"]}))["total"] == 0
    bad = await client.post("/api/v1/quick/preview", json={"kind": "quick_extvulns", "params": {}})
    assert bad.status_code == 422


async def test_report_files_match_preview(client, app):
    sid, runner = await _setup(client, app)
    await seed(app)
    params = {"vuln_keys": ["CVE-2099-1", "CVE-2099-2"]}
    pv = await preview(client, params)
    job = (await client.post("/api/v1/reports", json={"kind": "quick_extvulns", "title": "", "params": params, "source_ids": [sid]})).json()
    await _run(app, runner, job["id"])
    done = (await client.get(f"/api/v1/reports/{job['id']}")).json()
    assert done["status"] == "done" and done["rows"] == pv["total"] and [m["value"] for m in done["summary"]["metrics"]] == [m["value"] for m in pv["doc"]["metrics"]]
    d = job_dir(app.state.settings, uuid.UUID(job["id"]))
    wb = load_workbook(d / "report.xlsx", read_only=True)
    assert wb.sheetnames == ["Сводка", "Компьютеры", "Уязвимости", "Программы", "Обнаружения", "Параметры отчёта"]
    rows = list(wb["Обнаружения"].iter_rows(values_only=True))
    assert rows[0][:7] == ("Опасность", "Уязвимость", "Идентификаторы", "Название", "В каталоге CISA KEV", "Результат сопоставления", "Чем найдено")
    assert len(rows) - 1 == pv["total"] and {r[5] for r in rows[1:]} == {"Подтверждено источником"}
    html = (d / "report.html").read_text(encoding="utf-8")
    assert "НЕ подтверждены" in html and "Подтверждено источником" in html and "CVE-2099-2" in html and "<script" not in html


async def test_several_vulns_by_network_zone_and_computer(client, app):
    from tests.zc import settle

    sid, runner = await _setup(client, app)
    await seed(app)
    both = {"vuln_keys": ["CVE-2099-1", "CVE-2099-2", "CVE-2099-3", "CVE-9999-1"]}
    full = await preview(client, both)
    ips = {r["host_id"]: r["ip"] for r in full["items"]}
    assert set(ips) == {1, 7}
    checked = {c["id"]: (c["hosts"], c["known"]) for c in full["doc"]["checked"]}                # каждая запрошенная уязвимость названа, даже без затронутых компьютеров
    assert checked == {"CVE-2099-1": (1, True), "CVE-2099-2": (1, True), "CVE-2099-3": (0, True), "CVE-9999-1": (0, False)} and full["doc"]["area"] == []

    one = await preview(client, {**both, "nets": [ips[7]]})
    assert {r["host_id"] for r in one["items"]} == {7} and metric(one, "hosts") == 1
    empty = await preview(client, {**both, "nets": ["203.0.113.0/24"]})
    assert empty["total"] == 0 and empty["doc"]["area"] == [{"kind": "Подсеть", "area": "203.0.113.0/24", "hosts": 0, "vulns": 0}]
    union = await preview(client, {**both, "nets": [ips[7]], "host_ids": [1]})                     # части области складываются
    assert {r["host_id"] for r in union["items"]} == {1, 7} and [a["hosts"] for a in union["doc"]["area"]] == [1, 1]
    old = await preview(client, {"vuln_keys": ["CVE-2099-2"], "host_ids": [5]})                    # давно не на связи, но выбран поимённо
    assert {r["host_id"] for r in old["items"]} == {5}

    name = next(r["name"] for r in full["items"] if r["host_id"] == 1)
    z = await client.post("/api/v1/admin/zones", json={"name": "Отдел А", "rules": [{"kind": "name", "value": name}]})
    assert z.status_code == 201, z.text
    await settle(app)
    params = {**both, "zones": [z.json()["id"]], "nets": ["203.0.113.0/24"]}
    zoned = await preview(client, params)
    assert {r["host_id"] for r in zoned["items"]} == {1} and [(a["area"], a["hosts"]) for a in zoned["doc"]["area"]] == [("203.0.113.0/24", 0), ("Отдел А", 1)]
    job = (await client.post("/api/v1/reports", json={"kind": "quick_extvulns", "title": "", "params": params, "source_ids": [sid]})).json()
    await _run(app, runner, job["id"])
    done = (await client.get(f"/api/v1/reports/{job['id']}")).json()
    assert done["status"] == "done", done
    assert done["rows"] == zoned["total"] and [m["value"] for m in done["summary"]["metrics"]] == [m["value"] for m in zoned["doc"]["metrics"]]
    d = job_dir(app.state.settings, uuid.UUID(job["id"]))
    wb = load_workbook(d / "report.xlsx", read_only=True)
    vulns = [r for r in wb["Уязвимости"].iter_rows(values_only=True)][1:]
    assert {r[0] for r in vulns} == set(both["vuln_keys"])
    html = (d / "report.html").read_text(encoding="utf-8")
    assert "Отдел А" in html and "203.0.113.0/24" in html and "Нет в локальной базе" in html


async def test_one_answer_from_kaspersky_external_bases_and_windows_snapshots(client, app):
    """Номер из Kaspersky, номер из внешней базы и компонент Windows — в одном отчёте, с указанием, чем найдено."""
    from app.models import InvAsset, InvOsComponent, InvOsSnapshot
    from tests.zc import settle

    sid, runner = await _setup(client, app)
    await seed(app)
    now = utcnow()
    async with app.state.session_maker() as db:
        await store.save_batch(db, 1, [
            Rec(source="nvd", ext_id="CVE-2024-0001", vuln_key="CVE-2024-0001", severity="critical", score=9.1, title="Chrome: учебная", published=now, modified=now,
                affected=[Aff(vendor="google", product="chrome", v_end="121")]),
            Rec(source="nvd", ext_id="CVE-2099-0007", vuln_key="CVE-2099-0007", severity="high", score=8, title="NET: учебная", published=now, modified=now,
                affected=[Aff(vendor="microsoft", product=".net_framework", exact="4.8")])])
        await store.refresh_vulns(db, {"CVE-2024-0001", "CVE-2099-0007"})
        asset = InvAsset(inv_no="KV-77", name="pc-example", cls="workstation", st_cls="use", hostname="pc-example", ksc_source_id=uuid.UUID(sid), ksc_host_id=2)
        db.add(asset)
        await db.flush()
        db.add(InvOsSnapshot(asset_id=asset.id, computer="pc-example", observed_at=now, sections={}, digest="example", msrc_assessed_at=now))
        await db.flush()
        db.add(InvOsComponent(asset_id=asset.id, kind="assessment", name="CVE-2099-0007", state="present", version="10.0.19045.1", version_rank=0, possible=True, status="Возможная подверженность.", start_type=""))
        await db.commit()
    params = {"vuln_keys": ["CVE-2024-0001", "CVE-2024-0903", "CVE-2099-0007"]}
    p = await preview(client, params)
    got = {c["id"]: c for c in p["doc"]["checked"]}
    chrome = got["CVE-2024-0001"]
    assert (chrome["hosts"], chrome["by_ksc"], chrome["by_ext"], chrome["by_win"]) == (3, 3, 1, 0)           # Kaspersky: 1, 6, 7; внешняя база — только Chrome ниже 121 на 7
    both = next(r for r in p["items"] if r["vuln_key"] == "CVE-2024-0001" and r["host_id"] == 7)
    assert both["found_by"] == "Внешние базы, Kaspersky" and both["status_ru"] == "Обнаружено Kaspersky" and "KLA10001, в записи CVE: 2" in both["basis"]
    assert sum(r["host_id"] == 7 and r["vuln_key"] == "CVE-2024-0001" for r in p["items"]) == 1               # одна установка — одна строка
    only_ksc = got["CVE-2024-0903"]
    assert only_ksc["known"] is False and only_ksc["hosts"] == only_ksc["by_ksc"] == 2                       # нет во внешней базе, но Kaspersky нашёл
    net = got["CVE-2099-0007"]
    assert (net["hosts"], net["by_win"]) == (1, 1) and net["note"].startswith("Компонент Windows")
    assert metric(p, "hosts") == len({r["host_id"] for r in p["items"]}) == 4

    assert (await preview(client, {"vuln_keys": ["CVE-2024-0903"]}))["doc"]["conditions"][0]["text"] == "уязвимости: CVE-2024-0903"      # номер известен только Kaspersky

    near = await preview(client, {**params, "host_ids": [2]})
    assert {(r["host_id"], r["vuln_key"]) for r in near["items"]} == {(2, "CVE-2024-0903"), (2, "CVE-2099-0007")}
    severe = await preview(client, {**params, "min_severity": "critical"})
    assert {r["vuln_key"] for r in severe["items"]} == {"CVE-2024-0001"}
    job = (await client.post("/api/v1/reports", json={"kind": "quick_extvulns", "title": "", "params": params, "source_ids": [sid]})).json()
    await _run(app, runner, job["id"])
    done = (await client.get(f"/api/v1/reports/{job['id']}")).json()
    await settle(app)
    async with app.state.session_maker() as db:                                                              # снимок есть, но вывод — за человеком: «не найдено» писать нельзя
        await db.execute(update(InvAsset).values(ksc_host_id=6))
        await db.execute(update(InvOsComponent).values(possible=False, state="unknown", status="Проверить вручную."))
        await db.commit()
    manual = (await preview(client, {"vuln_keys": ["CVE-2099-0007"], "host_ids": [6]}))["doc"]["checked"][0]
    assert manual["hosts"] == 0 and manual["status_ru"] == "Компонент Windows: данных для ответа мало" and "проверить вручную по снимку: 1" in manual["note"], manual
    assert done["params"].get("_windows") is True, done["params"]
    assert done["status"] == "done" and done["rows"] == p["total"], done


def test_report_with_windows_snapshots_is_hidden_without_inventory_access():
    from types import SimpleNamespace as NS

    from app.api.reports import can_see
    from app.inventory.core import Access

    sid = uuid.uuid4()
    su = NS(id=uuid.uuid4(), is_admin=False, is_zone=False, is_analyst=True, is_security=False, role="analyst", all_sources=True, source_ids=None, can_use_source=lambda _s: True)
    job = NS(kind="quick_extvulns", user_id=uuid.uuid4(), params={"_windows": True}, source_id=sid, source_ids=[str(sid)], summary={})
    assert not can_see(su, job) and not can_see(su, job, inventory=Access(frozenset()))
    assert not can_see(su, job, inventory=Access(frozenset({"view"}), ("/1/",)))            # видит только своё местоположение
    assert can_see(su, job, inventory=Access(frozenset({"view"})))
    job.params = {"_windows": False}
    assert can_see(su, job)


async def test_cve_in_several_kaspersky_records_keeps_every_computer(client, app):
    from app.ksc import vulns as V

    sid, _runner = await _setup(client, app)

    class Src:
        async def run(self, sql, params, max_rows):
            return [{"name": "CVE-2024-0001", "descr_id": 5001}, {"name": "cve-2024-0001", "descr_id": 5002}]

    assert await V.resolve_cves(Src(), ["CVE-2024-0001", "CVE-2024-9999"]) == {"CVE-2024-0001": [5001, 5002], "CVE-2024-9999": []}
    for text, total in (("CVE-2024-0001", 1), ("2024-0001", 1), ("CVE-2024-000", 1), ("CVE-2024-00010", 0)):
        r = (await client.get("/api/v1/vulnerabilities/list", params={"q": text})).json()
        assert r["total"] == total, text
