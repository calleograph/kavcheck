"""Правила раздела «Состояние защиты» и разбор событий безопасности (без базы KSC)."""
from datetime import datetime, timedelta, timezone

from app.ksc import events, protection

NOW = datetime(2026, 10, 24, 12, 0, tzinfo=timezone.utc)


def rec(**kw):
    base = {"av": {"code": "KES", "product": "Kaspersky Endpoint Security for Windows", "build": "12.6.0.438", "state": 3, "state_label": "запущен",
                   "bases": NOW - timedelta(hours=5), "has_rtp": True}, "rtp_state": 4, "mask": 0, "uncured": 0, "last_full_scan": NOW - timedelta(days=2),
            "online": True, "last_connected": NOW - timedelta(minutes=5)}
    return {**base, **kw}


def test_problems():
    p = lambda r: protection.problems(r, NOW, bases_days=3, scan_days=30)   # noqa: E731
    assert p(rec()) == []
    assert p(rec(av=None, last_full_scan=None)) == ["no_av"]                  # без антивируса не проверяем базы и проверку
    assert p(rec(rtp_state=9)) == ["rtp_off"] and p(rec(mask=4)) == ["rtp_off"]
    assert p(rec(av={**rec()["av"], "state": 0, "bases": NOW - timedelta(days=4)})) == ["rtp_off", "bases_old"]
    assert p(rec(av={**rec()["av"], "bases": None})) == ["bases_old"]
    conflict = rec(mask=2, rtp_label="выполняется", problems=["rtp_off"])
    assert protection.rtp_display(conflict, p(conflict)) == "не работает по статусу KSC"
    assert not protection.pick([conflict], columns={"rtp_text": "выполняется"})
    assert p(rec(mask=512 | 2048 | 1024, last_full_scan=None)) == ["infected", "license", "scan_old", "reboot"]   # порядок — по важности
    assert protection.problems(rec(av={**rec()["av"], "bases": NOW - timedelta(days=4)}), NOW, bases_days=7, scan_days=30) == []


def test_offline_shutdown_state_is_not_a_failure():
    """Связь и защита независимы: выключенный компьютер последним отчётом «остановлена» не получает «Защита не работает»."""
    p = lambda r: protection.problems(r, NOW, bases_days=3, scan_days=30)   # noqa: E731
    av = rec()["av"]
    for soft in ({"rtp_state": 1}, {"av": {**av, "state": 7}}, {"av": {**av, "state": 0}}, {"mask": 4}, {"mask": 2}):
        assert p(rec(**soft)) == ["rtp_off"]                                                  # на связи — остановка настоящая
        assert p(rec(online=False, **soft)) == []                                             # не на связи — похоже на выключение
        assert protection.state_unknown(rec(online=False, **soft), NOW) and not protection.state_unknown(rec(**soft), NOW)
    for hard in ({"rtp_state": 9}, {"rtp_state": 2}, {"av": {**av, "state": 6}}, {"av": {**av, "state": 4}}):
        assert p(rec(online=False, **hard)) == ["rtp_off"]                                    # сбой и приостановка сохраняются без связи
        assert not protection.state_unknown(rec(online=False, **hard), NOW)
    assert p(rec(online=False, av={**av, "bases": NOW - timedelta(days=4)})) == ["bases_old"]  # базы — по дате, связь не важна


def test_connected_uses_ksc_flag_then_last_connection():
    assert protection.connected(rec(online=True), NOW) and not protection.connected(rec(online=False, last_connected=NOW), NOW)   # флаг важнее времени подключения
    assert protection.connected(rec(online=None, last_connected=NOW - timedelta(minutes=10)), NOW)
    assert not protection.connected(rec(online=None, last_connected=NOW - timedelta(hours=3)), NOW)
    assert not protection.connected(rec(online=None, last_connected=None), NOW)


def test_no_av_needs_a_report_from_the_agent():
    p = lambda r: protection.problems(r, NOW, bases_days=3, scan_days=30)   # noqa: E731
    assert p(rec(av=None, last_connected=None, last_full_scan=None)) == []                    # Агент не отчитывался: нет данных
    assert p(rec(av=None, last_connected=None, mask=32, last_full_scan=None)) == ["no_av"]    # KSC прямо сообщает отсутствие
    card = protection.host_protection({"host_id": 1}, [], None, NOW)
    assert card["state_unknown"] and card["problems"] == []
    assert not protection.host_protection({"host_id": 1}, [], {"mask": 32}, NOW)["state_unknown"]


def test_versions_newest_first():
    recs = [rec(av={**rec()["av"], "build": b}, agent_build="15.1.0.20748") for b in ("12.4.0.467", "12.10.0.1001", "12.4.0.467")]
    v = protection.versions(recs)
    assert v[0]["latest"] == "12.10.0.1001" and v[0]["versions"] == [{"build": "12.10.0.1001", "hosts": 1}, {"build": "12.4.0.467", "hosts": 2}]
    assert v[-1]["code"] == "1103" and v[-1]["hosts"] == 3


def test_pick_combines_table_columns_before_paging():
    base = rec(online=False, rtp_label="выполняется", agent_build="", problems=[], host_id=1)
    rows = [base, {**base, "host_id": 2, "online": True},
            {**base, "host_id": 3, "last_full_scan": NOW - timedelta(days=3)},
            {**base, "host_id": 4, "av": None}]
    columns = {"online_state": "offline", "product_text": "Endpoint Security", "rtp_text": "выполняется",
               "scan_from": "2026-10-22T00:00:00+00:00", "scan_to": "2026-10-23T00:00:00+00:00"}
    assert protection.pick(rows, columns=columns) == [base]


def test_incident_status_reason_filters_computers_and_reports():
    import pytest
    from pydantic import ValidationError

    from app.api.schemas import ProtectionColumns, QuickProtection

    rows = [rec(mask=131072 | 32768, online=True), rec(mask=131072, online=False), rec(mask=32768)]
    for model in (ProtectionColumns, QuickProtection):
        selection = model(status_reason="131072", online_state="online").model_dump()
        assert protection.pick(rows, columns=selection) == rows[:1]
        with pytest.raises(ValidationError):
            model(status_reason="3")
    assert protection.status_reasons(rows[0]["mask"]) == ["шифрование не соответствует требованиям", "есть необработанный инцидент"]


async def test_reason_drilldown_and_report_share_filtered_snapshot(client, app, monkeypatch):
    from unittest.mock import AsyncMock

    from tests.test_overview import _setup, host

    rows = [{**host(i, 1, mask=mask), "rtp_label": "", "ksc_status": "предупреждение", "group": group}
            for i, mask, group in [(1, 131072 | 32768, "Lab"), (2, 131072, "Lab"), (3, 32768, "Lab"), (4, 131072, "Other")]]
    await _setup(client, app, monkeypatch, recs=rows)
    monkeypatch.setattr("app.api.quick._cached_protection", AsyncMock(return_value=rows))
    args = {"status_reason": "131072", "group": "Lab", "sort": "name"}
    result = await client.get("/api/v1/protection", params={**args, "offset": 1, "limit": 1, "desc": "false"})
    assert result.status_code == 200, result.text
    page = result.json()
    assert page["total"] == 2 and [row["host_id"] for row in page["items"]] == [2]
    assert page["items"][0]["status_reasons"] == ["есть необработанный инцидент"]
    assert {row["bit"]: row["hosts"] for row in page["summary"]["reasons"]} == {131072: 2, 32768: 2}
    response = await client.post("/api/v1/quick/preview", json={"kind": "quick_protection", "params": {
        "status_reason": "131072", "group_contains": "Lab", "protection_sort": "name", "protection_desc": False}})
    assert response.status_code == 200, response.text
    report = response.json()
    assert [row["host_id"] for row in report["items"]] == [1, 2]
    assert {"label": "Причина статуса KSC", "text": "есть необработанный инцидент"} in report["doc"]["conditions"]


def test_event_row_and_where():
    a = events.event_row({"event_id": 1, "type": "GNRL_EV_ATTACK_DETECTED", "par1": "Scan.Generic.PortScan.TCP", "par2": "TCP", "par3": "3325256824", "par4": "22"})
    assert (a["type"], a["threat"], a["attacker"], a["port"]) == ("attack", "Scan.Generic.PortScan.TCP", "198.51.100.120", "22")
    d = events.event_row({"event_id": 2, "type": "GNRL_EV_VIRUS_FOUND", "par2": r"C:\x.exe", "par5": "EICAR-Test-File", "par7": r"EXAMPLE\user", "par8": "61"})
    assert (d["type_title"], d["object"], d["threat_kind"]) == ("Обнаружена угроза", r"C:\x.exe", "троянская программа")
    w, p = events.where(days=7, types=["bogus'; DROP"], host_id=5, qtext="x", threat="")
    assert "DROP" not in w and "GNRL_EV_VIRUS_FOUND" in w and p == {"hours": 168, "host": 5, "q": "%x%"}   # неизвестный тип — все типы, строки только параметрами


def test_online_flag_from_ksc_visibility():
    """«В сети» — только по флагу KSC «видимо» (бит 0 nStatus); нет значения — «нет данных», а не вывод из времени подключения."""
    from datetime import datetime, timedelta, timezone

    from app.ksc.hosts import host_row, online
    assert online(None) is None and online(0) is False and online(4) is False and online(5) is True and online(13) is True
    now = datetime.now(timezone.utc)
    recent = {"host_id": 1, "name": "ws-1", "last_connected": now - timedelta(minutes=5)}
    assert host_row({**recent, "status_bits": None}, None, now)["online"] is None        # подключался недавно, но статуса нет — «нет данных»
    assert host_row({**recent, "status_bits": 4}, None, now)["online"] is False


async def test_unknown_protection_and_hardware_scope_match_report(client, app, monkeypatch):
    from unittest.mock import AsyncMock

    from tests.test_overview import _setup, host

    now = datetime.now(timezone.utc)
    rows = [{**host(i, 1, platform="Linux"), **rec(), "agent_build": "", "rtp_label": "", "ksc_status": "OK",
             "av": {**rec()["av"], "bases": now}, "last_full_scan": now} for i in range(1, 6)]
    rows[1].update(online=False, rtp_state=1)
    rows[2].update(av=None, online=None, last_connected=None, days_since_connection=None)
    ram = {"key": "hw_ram", "level": "warning"}
    rows[3]["hw"] = {"problems": [{"key": "hw_cpu", "level": "critical"}, ram]}
    rows[4]["hw"] = {"problems": [ram]}
    await _setup(client, app, monkeypatch, recs=rows)
    monkeypatch.setattr("app.api.quick._cached_protection", AsyncMock(return_value=rows))
    for problem, level, ids in (("ok", "", [1]), ("unknown", "", [2, 3]), ("hw", "critical", [4]), ("hw", "warning", [5])):
        args = {"problem": problem, "hw_level": level}
        page = (await client.get("/api/v1/protection", params={**args, "all_hosts": True})).json()
        assert [h["host_id"] for h in page["items"]] == ids
        summary = page["summary"]
        assert summary["ok"] == 1 and summary["state_unknown"] == 2
        assert summary["hw"]["critical"] == summary["hw"]["warning"] == 1
        response = await client.post("/api/v1/quick/preview", json={"kind": "quick_protection", "params": {**args, "include_inactive": True}})
        assert response.status_code == 200, response.text
        items = response.json()["items"]
        assert [h["host_id"] for h in items] == ids
        metrics = {m["key"]: m["value"] for m in response.json()["doc"]["metrics"]}
        assert metrics["protected"] == ("0%" if problem == "unknown" else "100%")
        if problem == "unknown":
            assert all("неизвестно" in h["problems"] for h in items)
            assert items[1]["av"] == "нет сведений"
    selected = await client.post("/api/v1/quick/preview", json={"kind": "quick_protection", "params": {"host_ids": [5], "detail": "summary"}})
    counts = {p["problem"]: p["hosts"] for p in selected.json()["items"]}
    assert counts["Недостаточно ядер CPU"] == 0 and counts["Недостаточно ОЗУ"] == 1
