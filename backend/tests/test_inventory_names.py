"""Правила имён компьютеров: префикс или маска → тип и местоположение карточки."""
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.models import InvAsset, InvDoc, InvDocItem, InvHistory, InvLocation, InvRef, KscSource, ZcHost, ZcSource
from app.search import MaskError, name_rx
from tests.conftest import login

API = "/api/v1/inv"


def test_name_rule_masks():
    def hit(mask, name):
        return name_rx(mask).fullmatch(name.lower()) is not None

    assert hit("WS-", "WS-0001") and hit("ws-*", "WS-ANY") and not hit("WS-", "AWS-1")
    assert hit("WS-#", "ws-02") and hit("WS-###", "WS-0001") and not hit("WS-#", "WS-SQL1") and not hit("WS-#", "WS-1A")
    assert hit("*-SQL-*", "MSK-SQL-01") and not hit("A.B", "axb1")                         # точка — обычный знак
    for wrong in ("", "*", "#", "-", "WS 1", "*a*b*c*"):
        with pytest.raises(MaskError):
            name_rx(wrong)


async def test_name_rules_for_new_and_existing_cards(client, app):
    await login(client, "admin", "Admin-Passw0rd-123")
    await client.get(f"{API}/meta")                                                        # встроенные справочники
    sid, now = uuid.uuid4(), datetime.now(timezone.utc)
    async with app.state.session_maker() as db:
        t = {r.data["cls"]: r.id for r in (await db.scalars(select(InvRef).where(InvRef.kind == "type"))).all()}
        region = InvRef(kind="type", name="Рабочая станция региона", data={"cls": "workstation"})
        city, other = InvLocation(name="Город А", kind="city", path="Город А"), InvLocation(name="Город Б", kind="city", path="Город Б")
        db.add_all([region, city, other, KscSource(id=sid, name="KSC-тест", host="ksc.example.local", database="KAV", username="ro"),
                    ZcSource(source_id=sid, gen=1, status="ready", built_at=now)])
        await db.flush()
        for hid, name, os_ in ((1, "WS-001.example.local", "Windows Server 2022"), (2, "AAA-WS-02", "Windows 11"), (3, "AAA-SQL-01", "Windows 11"), (4, "free-1", "Windows Server 2022")):
            db.add(ZcHost(source_id=sid, host_id=hid, gen=1, name=name, search=name, os=os_, last_connected=now, active=True, data={}))
        cards = {n: InvAsset(inv_no=n, hostname=h, cls=c, type_id=t[c], st_cls=st, location_id=loc) for n, h, c, st, loc in (
            ("T-1", "ws-101", "server", "use", None), ("T-2", "ws-102", "laptop", "use", None), ("T-3", "aaa-sql-9", "vm", "use", other.id),
            ("T-4", "ws-104", "server", "writeoff", None), ("T-5", "ws-105", "server", "use", None), ("T-6", "bbb-01", "workstation", "use", None), ("T-7", "bbb-02", "workstation", "use", None))}
        db.add_all(cards.values())
        doc = InvDoc(no="TEST-MOVE", kind="move", status="draft", doc_date=now.date())
        db.add(doc)
        await db.flush()
        db.add(InvDocItem(doc_id=doc.id, asset_id=cards["T-5"].id))
        await db.commit()
        rid, cid = region.id, city.id
    rules = [{"mask": "AAA-", "location_id": cid}, {"mask": "WS-#", "type_id": t["workstation"]}, {"mask": "AAA-WS-*", "type_id": rid}, {"mask": "*-SQL-*", "type_id": t["server"]}]

    async def put(value):
        return await client.put("/api/v1/admin/settings/inventory", json={"name_rules": value})

    for wrong in ([{"mask": " ", "type_id": 1}], [{"mask": "WS-"}], [{"mask": "*", "type_id": 1}], [rules[1], {**rules[1], "mask": "ws-#"}]):
        assert (await put(wrong)).status_code == 422, wrong
    assert (await put([{"mask": "WS-"}])).json()["detail"] == "Правило «WS-»: выберите тип или местоположение"
    plan = (await client.post(f"{API}/name-rules", json={"rules": rules})).json()                    # предпросмотр до сохранения ничего не пишет
    assert (plan["checked"], plan["total"], plan["busy"], plan["unmatched"]) == (6, 1, 1, 2)
    assert [(i["inv_no"], i["type_new"], i["location_new"]) for i in plan["items"]] == [("T-1", "Рабочая станция", "")]
    assert plan["ksc_checked"] == 4 and [r["ksc"] for r in plan["rules"]] == [2, 1, 1, 1] and plan["ksc_kinds"] == {
        "server": {"rule": 2, "os": 2}, "workstation": {"rule": 2, "os": 2}, "mobile": {"rule": 0, "os": 0}, "other": {"rule": 0, "os": 0}}           # компьютеры KSC: по этим же правилам делит «Обзор»
    assert [r["matched"] for r in plan["rules"]] == [1, 3, 0, 1] and plan["prefixes"] == [{"prefix": "BBB-", "n": 2}]
    assert (await client.post(f"{API}/name-rules", json={"rules": rules, "dry_run": False})).status_code == 422
    assert (await put(rules)).status_code == 200

    made = (await client.post(f"{API}/ksc/import", json={"source_id": str(sid), "host_ids": [1, 2, 3, 4]})).json()
    assert made["created"] == 4
    async with app.state.session_maker() as db:
        got = {a.hostname: (a.type_id, a.cls, a.location_id) for a in (await db.scalars(select(InvAsset).where(InvAsset.ksc_source_id == sid))).all()}
    assert got == {"ws-001": (t["workstation"], "workstation", None), "aaa-ws-02": (rid, "workstation", cid),     # тип и город — из разных правил
                   "aaa-sql-01": (t["server"], "server", cid), "free-1": (t["server"], "server", None)}               # без правила — по ОС

    done = (await client.post(f"{API}/name-rules", json={"dry_run": False})).json()
    assert done == {"changed": 1, "error_count": 0, "errors": []}
    async with app.state.session_maker() as db:
        a = {x.inv_no: x for x in (await db.scalars(select(InvAsset).where(InvAsset.inv_no.like("T-%")))).all()}
        assert {n: x.cls for n, x in a.items()} == {"T-1": "workstation", "T-2": "laptop", "T-3": "vm", "T-4": "server", "T-5": "server", "T-6": "workstation", "T-7": "workstation"}
        assert a["T-3"].location_id != cid                                                               # заполненное место не меняется
        h = (await db.scalars(select(InvHistory).where(InvHistory.asset_id == a["T-1"].id))).one()
        assert h.basis == "Правило имени: WS-#" and h.changes[0]["f"] == "type_id"
        (await db.get(InvRef, rid)).active = False
        await db.commit()
    again = (await client.post(f"{API}/name-rules", json={})).json()
    assert again["total"] == 0 and "тип скрыт" in again["rules"][2]["problem"]
    report = await client.post("/api/v1/quick/preview", json={"kind": "quick_admin", "params": {"view": "inv_name_rules"}, "source_ids": []})
    assert report.status_code == 200 and report.json()["total"] == 4, report.text

    from app.inventory import importer

    async with app.state.session_maker() as db:
        from app.inventory import core as C
        from app.services.settings import INV_PERMS

        cfg = await app.state.settings_svc.get(db, "inventory")
        res = await importer.run(db, ["Имя", "Тип"], [["WS-301", ""], ["WS-302", "Монитор"]], {"Имя": "hostname", "Тип": "type"}, mode="create", create_refs=False,
                                 acc=C.Access(frozenset(INV_PERMS)), cfg=cfg, by="тест", dry_run=False)
        assert res["created"] == 2, res
        assert dict((await db.execute(select(InvAsset.hostname, InvAsset.cls).where(InvAsset.hostname.in_(("ws-301", "ws-302"))))).all()) == {"ws-301": "workstation", "ws-302": "monitor"}


async def test_name_rules_are_for_administrators(client, app):
    from app.services import local_admin as la

    async with app.state.session_maker() as db:
        await la.create_local(db, "analyst1", "Analyst-Passw0rd-123", role="analyst", must_change=False)
        await db.commit()
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    assert (await client.post(f"{API}/name-rules", json={"rules": []})).status_code == 403


async def test_name_rules_split_overview_and_protection(client, app, monkeypatch):
    """Правило имени точнее названия ОС в «Обзоре» и «Состоянии защиты»: числа, списки и отчёты; новые правила действуют без ожидания кэша."""
    await login(client, "admin", "Admin-Passw0rd-123")
    await client.get(f"{API}/meta")
    src = (await client.post("/api/v1/admin/sources", json={"name": "KSC-A", "host": "ksc.example.local", "database": "KAV", "username": "u", "password": "p"})).json()
    await client.post("/api/v1/auth/source", json={"source_id": src["id"]})
    now = datetime.now(timezone.utc)
    raw = [{"host_id": i, "name": name, "os_name": os_, "last_connected": now, "last_visible": now, "status_bits": 1}
           for i, (name, os_) in enumerate((("WS-001.example.local", "Windows Server 2022"), ("SRV-01", "Windows 10"), ("free-1", "Windows Server 2022"), ("free-2", "Windows 11")), 1)]

    async def run(_self, sql, *_a, **_k):
        return [dict(r) for r in raw] if "bIsSlaveServer" in sql else []

    monkeypatch.setattr("app.ksc.driver.SourceClient.run", run)

    async def totals():
        t = (await client.get("/api/v1/overview")).json()["totals"]
        return t["servers"], t["workstations"], t["other_os"]

    before = await totals()
    async with app.state.session_maker() as db:
        t = {r.data["cls"]: r.id for r in (await db.scalars(select(InvRef).where(InvRef.kind == "type"))).all()}
    rules = [{"mask": "WS-#", "type_id": t["laptop"]}, {"mask": "SRV-", "type_id": t["vm"]}]
    assert (await client.put("/api/v1/admin/settings/inventory", json={"name_rules": rules})).status_code == 200
    assert sum(before) == 4 and before[0] == 2 and await totals() == (2, 2, 0)
    hosts = (await client.get("/api/v1/overview/hosts", params={"metric": "servers"})).json()["items"]
    assert [(h["name"], h["kind_rule"]) for h in hosts] == [("free-1", ""), ("SRV-01", "SRV-")]
    page = (await client.get("/api/v1/protection", params={"device_kind": "server", "sort": "name", "desc": False})).json()
    assert [(h["name"], h["kind"], h.get("kind_rule")) for h in page["items"]] == [("free-1", "server", None), ("SRV-01", "server", "SRV-")]
    assert page["summary"]["hosts"] == 2 and page["summary"]["kinds"] == {"server": 2, "workstation": 2, "mobile": 0, "other": 0}     # сводка — по выбранному типу, счётчики типов — по всей области
    preview = (await client.post("/api/v1/quick/preview", json={"kind": "quick_protection", "params": {"device_kind": "workstation"}})).json()
    assert {(r["name"], r["kind"]) for r in preview["items"]} == {("WS-001.example.local", "рабочая станция"), ("free-2", "рабочая станция")}
    assert {"label": "Тип компьютера", "text": "рабочая станция"} in preview["doc"]["conditions"]
