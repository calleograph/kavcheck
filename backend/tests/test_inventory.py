"""Раздел «Инвентаризация»: карточки и история (с состоянием на дату), права и область учёта, документы с применением на своём этапе, связь с KSC без дублей,
лицензии с зашифрованным ключом, печатные формы и этикетки. Все данные — вымышленные (example.local)."""
from __future__ import annotations

import io
import uuid
import zipfile
from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy import insert, select

from app.inventory import owners
from app.models import InvAsset, InvHistory, InvOwnerCandidate, InvPerson, KscSource, ReportJob, ZcHost, ZcSource, Zone, utcnow
from app.services import local_admin as la
from tests.conftest import login

API = "/api/v1/inv"


async def setup(client, app):
    async with app.state.session_maker() as db:
        await la.create_local(db, "analyst1", "Analyst-Passw0rd-123", role="analyst", must_change=False)
        await db.commit()
    await login(client, "admin", "Admin-Passw0rd-123")
    meta = (await client.get(f"{API}/meta")).json()
    t = {r["data"].get("cls"): r["id"] for r in meta["refs"] if r["kind"] == "type"}
    st = {r["data"].get("cls"): r["id"] for r in meta["refs"] if r["kind"] == "status"}
    region = (await client.post(f"{API}/locations", json={"kind": "region", "name": "Центральный регион"})).json()
    office = (await client.post(f"{API}/locations", json={"kind": "building", "name": "Офис 1", "parent_id": region["id"]})).json()
    room = (await client.post(f"{API}/locations", json={"kind": "room", "name": "Кабинет 101", "parent_id": office["id"]})).json()
    store = (await client.post(f"{API}/locations", json={"kind": "storage", "name": "Склад ИТ", "parent_id": office["id"]})).json()
    p1 = (await client.post(f"{API}/people", json={"name": "Сотрудник Первый", "email": "user1@example.local", "dept": "Отдел учёта"})).json()
    p2 = (await client.post(f"{API}/people", json={"name": "Сотрудник Второй", "email": "user2@example.local"})).json()
    return {"t": t, "st": st, "region": region, "room": room, "store": store, "p1": p1, "p2": p2}


async def test_card_lifecycle_history_as_of_and_props(client, app):
    s = await setup(client, app)
    assert s["room"]["path"] == "Центральный регион / Офис 1 / Кабинет 101"
    prop = (await client.post(f"{API}/props", json={"name": "Класс энергопотребления", "type": "select", "options": ["A", "B"], "required": True, "type_ids": [s["t"]["laptop"]]})).json()
    r = await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["laptop"], "name": "Ноутбук бухгалтера", "serial": "SN-001", "location_id": s["store"]["id"], "cost": "85 400,50"}})
    assert r.status_code == 422 and f"props.{prop['code']}" in r.json()["detail"]["errors"]       # обязательное свойство
    r = await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["laptop"], "name": "Ноутбук бухгалтера", "serial": "SN-001", "location_id": s["store"]["id"], "cost": "85 400,50",
                                                          "props": {prop["code"]: "A"}}})
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["inv_no"] == "ИТ-000001" and a["cls"] == "laptop" and a["st_cls"] == "stock" and a["cost"] == 8540050 and a["props_text"][prop["code"]] == "A"
    dup = await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["monitor"], "serial": "sn-001"}})
    assert dup.status_code == 409 and dup.json()["detail"]["duplicate"] == a["id"]                 # тот же серийный номер — нужно подтверждение
    upd = await client.put(f"{API}/assets/{a['id']}", json={"data": {"user_id": s["p1"]["id"], "location_id": s["room"]["id"]}, "version": a["version"], "comment": "рабочее место"})
    assert upd.status_code == 200 and upd.json()["user"] == "Сотрудник Первый"
    stale = await client.put(f"{API}/assets/{a['id']}", json={"data": {"name": "x"}, "version": a["version"]})
    assert stale.status_code == 409                                                                  # одновременная правка не перетирает чужие изменения
    h = (await client.get(f"{API}/assets/{a['id']}/history")).json()["items"]
    assert [x["kind"] for x in h] == ["update", "create"] and h[0]["state"]["user"] == "Сотрудник Первый"
    assert {c["f"] for c in h[0]["changes"]} == {"user_id", "location_id"}
    today = date.today().isoformat()
    asof = (await client.get(f"{API}/assets/{a['id']}/asof", params={"on": today})).json()
    assert asof["state"]["location"].endswith("Кабинет 101")
    assert (await client.get(f"{API}/assets/{a['id']}/asof", params={"on": "2000-01-01"})).json()["exists"] is False
    found = (await client.get(f"{API}/assets", params={"q": "бухгалтер первый"})).json()
    assert found["total"] == 1                                                                       # поиск по словам: наименование и пользователь
    assert (await client.get(f"{API}/assets", params={f"p.{prop['code']}": "A"})).json()["total"] == 1
    grp = (await client.get(f"{API}/assets/groups", params={"by": "location"})).json()["items"]
    assert grp[0]["name"].endswith("Кабинет 101") and grp[0]["cost"] == 8540050
    assert (await client.get(f"{API}/lookup", params={"code": f"http://testserver/inventory/a/{a['uid']}"})).json()["id"] == a["id"]
    assert (await client.get(f"{API}/lookup", params={"code": "ИТ-000001"})).json()["id"] == a["id"]
    locs = {x["id"]: x for x in (await client.get(f"{API}/locations")).json()["items"]}
    assert locs[s["region"]["id"]]["total"] == 1 and locs[s["room"]["id"]]["n"] == 1


async def test_inventory_ownership_reaches_history_and_reports(client, app):
    refs = await setup(client, app)
    card = (await client.post(f"{API}/assets", json={"data": {"type_id": refs["t"]["laptop"]}})).json()
    assert card["ownership"] is None
    url = f"{API}/assets/{card['id']}"
    invalid = await client.put(url, json={"data": {"ownership": []}, "version": card["version"]})
    assert invalid.status_code == 422 and "ownership" in invalid.json()["detail"]["errors"]
    changed = await client.put(url, json={"data": {"ownership": "personal"}, "version": card["version"]})
    assert changed.status_code == 200 and changed.json()["ownership_ru"] == "Личное"
    history = (await client.get(f"{url}/history")).json()["items"]
    assert history[0]["state"]["ownership"] == "Личное"
    assert history[0]["changes"][0] == {"f": "ownership", "label": "Тип собственности", "old": "По данным учёта и BI", "new": "Личное"}
    report = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "card", "asset_id": card["id"]}})
    assert report.status_code == 200
    assert {"k": "Тип собственности", "v": "Личное"} in report.json()["items"]
    assert (await client.get("/api/v1/admin/audit", params={"q": "inv.asset.update"})).json()["items"]
    assert (await client.put(url, json={"data": {"ownership": None}, "version": card["version"]})).status_code == 409
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.put(url, json={"data": {"ownership": None}})).status_code == 403
    await login(client, "admin", "Admin-Passw0rd-123")
    reset = await client.put(url, json={"data": {"ownership": None}, "version": changed.json()["version"]})
    assert reset.status_code == 200 and reset.json()["ownership"] is None


def test_employee_device_ownership_uses_only_supported_evidence():
    from app.employee_protection.sources import device_row

    asset = InvAsset(id=1, cls="laptop", acc_no="FIXTURE-01", ownership="personal")
    manual = device_row("inv:1", name="Тестовый ноутбук", asset=asset, personal=[False, True])
    assert (manual["ownership"], manual["ownership_basis"], manual["ownership_asset_id"]) == ("personal", "inventory", 1)
    asset.ownership = None
    for evidence, owner, basis in (([True], "personal", "bi"), ([False, True], "unknown", "conflict"), ([], "corporate", "accounting")):
        row = device_row("inv:1", name="Тестовый ноутбук", asset=asset, personal=evidence)
        assert (row["ownership"], row["ownership_basis"]) == (owner, basis)
    suggested = device_row("ksc:test:1", name="Тестовый компьютер", asset_id=1)
    assert suggested["asset_id"] == 1 and suggested["ownership"] == "unknown" and suggested["ownership_asset_id"] is None


async def test_permissions_and_location_scope(client, app):
    s = await setup(client, app)
    other = (await client.post(f"{API}/locations", json={"kind": "region", "name": "Северный регион"})).json()
    a1 = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["monitor"], "location_id": s["room"]["id"]}})).json()
    a2 = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["monitor"], "location_id": other["id"]}})).json()
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "perms": [], "location_ids": [s["region"]["id"]]}]})
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.get(f"{API}/assets")).json()["total"] == 2
    assert (await client.put(f"{API}/assets/{a1['id']}", json={"data": {"name": "x"}})).status_code == 403          # просмотр без изменения
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    lst = (await client.get(f"{API}/assets")).json()
    assert [x["id"] for x in lst["items"]] == [a1["id"]]                                                          # чужой регион не виден
    assert (await client.get(f"{API}/assets/{a2['id']}")).status_code == 404
    r = await client.put(f"{API}/assets/{a1['id']}", json={"data": {"location_id": other["id"]}})
    assert r.status_code == 422 and "области учёта" in str(r.json())                                               # вынести за пределы области нельзя
    assert (await client.post(f"{API}/locations", json={"kind": "room", "name": "Новый", "parent_id": s["room"]["id"]})).status_code == 403   # справочники — администратору


async def test_documents_apply_on_their_stage_and_print(client, app):
    s = await setup(client, app)
    ids = [(await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["workstation"], "name": f"ПК {i}", "serial": f"WS-{i}", "location_id": s["store"]["id"]}})).json()["id"] for i in range(2)]
    doc = (await client.post(f"{API}/docs", json={"kind": "issue", "to_person_id": s["p1"]["id"], "to_location_id": s["room"]["id"], "basis": "Приказ № 1",
                                                   "items": [{"asset_id": i, "condition": "исправно"} for i in ids]})).json()
    assert doc["no"] == f"ВД-{date.today().year}-00001" and doc["status"] == "draft" and len(doc["items"]) == 2
    assert (await client.get(f"{API}/assets/{ids[0]}")).json()["user_id"] is None                            # черновик карточки не меняет
    r = await client.post(f"{API}/docs/{doc['id']}/status", json={"to": "done"})
    assert r.status_code == 200 and r.json()["changed"] == 2
    a = (await client.get(f"{API}/assets/{ids[0]}")).json()
    assert a["user"] == "Сотрудник Первый" and a["st_cls"] == "use" and a["location"].endswith("Кабинет 101")
    hist = (await client.get(f"{API}/assets/{ids[0]}/history")).json()["items"][0]
    assert hist["doc_no"] == doc["no"] and hist["basis"] == "Приказ № 1"
    assert (await client.post(f"{API}/docs/{doc['id']}/status", json={"to": "draft"})).status_code == 409      # проведённый не возвращается в черновик
    form = (await client.get(f"{API}/docs/{doc['id']}/print")).json()
    assert form["title"] == "Акт выдачи оборудования сотруднику" and [r["serial"] for r in form["rows"]] == ["WS-0", "WS-1"] and form["signatures"][1][1] == "Сотрудник Первый"
    html = (await client.get(f"{API}/docs/{doc['id']}/print", params={"fmt": "html"})).text
    assert "Акт выдачи оборудования сотруднику" in html and "WS-0" in html and "Сотрудник Первый" in html and "ksc" not in html.lower()
    pdf = await client.get(f"{API}/docs/{doc['id']}/print", params={"fmt": "pdf"})
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    docx = await client.get(f"{API}/docs/{doc['id']}/print", params={"fmt": "docx"})
    z = zipfile.ZipFile(io.BytesIO(docx.content))
    assert "Сотрудник Первый" in z.read("word/document.xml").decode()
    xlsx = await client.get(f"{API}/docs/{doc['id']}/print", params={"fmt": "xlsx"})
    from openpyxl import load_workbook

    ws = load_workbook(io.BytesIO(xlsx.content)).active
    assert xlsx.status_code == 200 and any("Сотрудник Первый" in str(c.value or "") for row in ws.iter_rows() for c in row)
    # перемещение: «в пути» после отправки, новое место — только после приёма
    mv = (await client.post(f"{API}/docs", json={"kind": "move", "to_location_id": s["store"]["id"], "role": "", "items": [{"asset_id": ids[1]}]})).json()
    for st in ("prepared", "sent"):
        assert (await client.post(f"{API}/docs/{mv['id']}/status", json={"to": st})).status_code == 200
    a = (await client.get(f"{API}/assets/{ids[1]}")).json()
    assert a["in_transit"] and a["location"].endswith("Кабинет 101")
    busy = await client.post(f"{API}/docs", json={"kind": "return", "items": [{"asset_id": ids[1]}]})
    assert busy.status_code == 409                                                                              # единица «в пути» не попадает в другой документ
    await client.post(f"{API}/docs/{mv['id']}/status", json={"to": "accepted"})
    a = (await client.get(f"{API}/assets/{ids[1]}")).json()
    assert not a["in_transit"] and a["location"].endswith("Склад ИТ")
    # ремонт: «В ремонте» при отправке, прежний статус — при возврате
    rp = (await client.post(f"{API}/docs", json={"kind": "repair", "data": {"fault": "не включается", "vendor": "Сервис (пример)"}, "items": [{"asset_id": ids[0]}]})).json()
    await client.post(f"{API}/docs/{rp['id']}/status", json={"to": "sent"})
    assert (await client.get(f"{API}/assets/{ids[0]}")).json()["st_cls"] == "repair"
    await client.post(f"{API}/docs/{rp['id']}/status", json={"to": "done", "data": {"result": "заменён блок питания", "cost": "1500"}})
    assert (await client.get(f"{API}/assets/{ids[0]}")).json()["st_cls"] == "use"
    # возврат снимает пользователя
    rt = (await client.post(f"{API}/docs", json={"kind": "return", "from_person_id": s["p1"]["id"], "to_location_id": s["store"]["id"], "items": [{"asset_id": ids[0]}]})).json()
    await client.post(f"{API}/docs/{rt['id']}/status", json={"to": "done"})
    a = (await client.get(f"{API}/assets/{ids[0]}")).json()
    assert a["user_id"] is None and a["st_cls"] == "stock"
    person = (await client.get(f"{API}/people/{s['p1']['id']}")).json()
    assert {h["action"] for h in person["history"]} >= {"закреплено"}
    lab = await client.get(f"{API}/labels", params={"ids": ",".join(map(str, ids))})
    assert lab.status_code == 200 and lab.content[:4] == b"%PDF"
    zpl = await client.get(f"{API}/labels", params={"ids": str(ids[0]), "fmt": "zpl"})
    assert "^XA" in zpl.text and "/inventory/a/" in zpl.text


async def test_ksc_import_without_duplicates_and_link_sync(client, app):
    s = await setup(client, app)
    sid = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with app.state.session_maker() as db:
        db.add(KscSource(id=sid, name="KSC-тест", host="ksc.example.local", port=1433, database="KAV", username="ro", password_enc="x"))
        db.add(ZcSource(source_id=sid, gen=1, status="ready", built_at=now))
        for hid, name, os_ in ((1, "pc-001", "Windows 11 Pro"), (2, "srv-app01.example.local", "Windows Server 2022"), (3, "pc-legacy", "Windows 10")):
            db.add(ZcHost(source_id=sid, host_id=hid, gen=1, name=name, search=name, os=os_, last_connected=now, active=True, data={"ip": "192.0.2.10"}))
        await db.commit()
    lst = (await client.get(f"{API}/ksc/hosts", params={"source": str(sid)})).json()
    assert lst["total"] == 3
    r = (await client.post(f"{API}/ksc/import", json={"source_id": str(sid), "host_ids": [1, 2]})).json()
    assert r["created"] == 2
    again = (await client.post(f"{API}/ksc/import", json={"source_id": str(sid), "host_ids": [1, 2]})).json()
    assert again["created"] == 0 and again["skipped"] == 2                                                   # повторный импорт не создаёт дублей
    srv = (await client.get(f"{API}/assets", params={"cls": "server"})).json()["items"]
    assert len(srv) == 1 and srv[0]["hostname"] == "srv-app01" and srv[0]["ksc_link"] == "confirmed"
    bh = (await client.get(f"{API}/by-host", params={"source": str(sid), "host": 1})).json()
    assert bh["asset"]["hostname"] == "pc-001"
    manual = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["workstation"], "hostname": "PC-LEGACY"}})).json()
    assert (await client.get(f"{API}/by-host", params={"source": str(sid), "host": 3})).json()["candidates"][0]["id"] == manual["id"]
    from app.inventory.service import sync_links

    async with app.state.session_maker() as db:
        st = await sync_links(db)
        await db.commit()
    assert st["auto"] == 1                                                                                   # единственное совпадение имени — предполагаемая связь
    async with app.state.session_maker() as db:
        await db.execute(ZcHost.__table__.delete().where(ZcHost.host_id == 1))
        await db.commit()
        st = await sync_links(db)
        await db.commit()
        lost = (await db.execute(InvAsset.__table__.select().where(InvAsset.ksc_host_id == 1))).first()
    assert st["lost"] == 1 and lost.ksc_link == "lost"                                                       # карточка остаётся, связь — утрачена
    conflict = await client.put(f"{API}/assets/{manual['id']}/ksc", json={"source_id": str(sid), "host_id": 2})
    assert conflict.status_code == 409
    sid2 = uuid.uuid4()                                                    # второй источник: выбор нескольких источников и фильтр «на связи за N суток»
    async with app.state.session_maker() as db:
        db.add(KscSource(id=sid2, name="KSC-второй", host="ksc2.example.local", port=1433, database="KAV", username="ro", password_enc="x"))
        db.add(ZcSource(source_id=sid2, gen=1, status="ready", built_at=now))
        db.add(ZcHost(source_id=sid2, host_id=1, gen=1, name="pc-b01", search="pc-b01", os="Windows 11 Pro", last_connected=now, active=True, data={}))
        db.add(ZcHost(source_id=sid2, host_id=2, gen=1, name="pc-b-old", search="pc-b-old", os="Windows 10", last_connected=now - timedelta(days=90), active=False, data={}))
        await db.commit()
    both = (await client.get(f"{API}/ksc/hosts", params={"source": f"{sid},{sid2}", "days": 30})).json()
    assert {h["name"] for h in both["items"]} == {"pc-b01"} and both["hidden_old"] == 1 and both["items"][0]["source"] == "KSC-второй"
    r = (await client.post(f"{API}/ksc/import", json={"hosts": [{"source_id": h["source_id"], "host_id": h["host_id"]} for h in both["items"]]})).json()
    assert r["created"] == 1 and (await client.get(f"{API}/ksc/hosts", params={"source": f"{sid},{sid2}", "days": 30})).json()["total"] == 0


async def test_licenses_keep_key_reference_not_key(client, app):
    s = await setup(client, app)
    a = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["workstation"]}})).json()
    ref = "https://vault.example.local/records/office-2026"
    assert (await client.post(f"{API}/licenses", json={"name": "Офисный пакет (пример)", "key": "AAAAA-BBBBB-CCCCC"})).status_code == 422     # ключи здесь не хранятся
    r = await client.post(f"{API}/licenses", json={"name": "Офисный пакет (пример)", "qty": 1, "valid_until": "2000-01-01", "key_ref": ref, "match": ["Офисный пакет*"]})
    lid = r.json()["id"]
    await client.post(f"{API}/licenses/{lid}/assign", json={"asset_ids": [a["id"]], "person_ids": [s["p1"]["id"]]})
    card = (await client.get(f"{API}/licenses/{lid}")).json()
    assert card["assigned"] == 2 and "срок действия истёк" in card["issues"] and any("назначено больше" in i for i in card["issues"])
    assert card["key_ref"] == ref and not card["key_set"]
    async with app.state.session_maker() as db:                       # ключ прежней версии: виден по праву keys с записью в журнал, удаляется пустым значением
        from app.models import InvLicense

        lc = await db.get(InvLicense, lid)
        lc.key_enc = app.state.settings_svc.encrypt("OLD-KEY", f"inv.lic.{lid}")
        await db.commit()
    assert (await client.get(f"{API}/licenses/{lid}/key")).json()["key"] == "OLD-KEY"
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    assert (await client.get(f"{API}/licenses/{lid}/key")).status_code == 403
    await login(client, "admin", "Admin-Passw0rd-123")
    log = (await client.get("/api/v1/admin/audit", params={"q": "inv.license.key_view"})).json()
    assert any(i["action"] == "inv.license.key_view" for i in log.get("items", log if isinstance(log, list) else []))
    body = {k: card[k] for k in ("name", "qty", "match")} | {"key_ref": ref, "key": ""}
    assert (await client.put(f"{API}/licenses/{lid}", json=body)).status_code == 200
    assert not (await client.get(f"{API}/licenses/{lid}")).json()["key_set"]


async def test_reports_build_with_tabs_and_respect_scope(client, app):
    s = await setup(client, app)
    other = (await client.post(f"{API}/locations", json={"kind": "region", "name": "Северный регион"})).json()
    a1 = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["laptop"], "name": "Ноутбук А", "serial": "DUP-1", "location_id": s["room"]["id"], "cost": "1000", "user_id": s["p1"]["id"]}})).json()
    await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["laptop"], "name": "Ноутбук Б", "serial": "DUP-1", "location_id": other["id"]}, "force": True})
    for view in ("registry", "computers", "card", "by_person", "by_resp", "by_location", "stock", "repair", "warranty", "writtenoff", "cost", "owner_history", "moves", "licenses",
                 "license_usage", "components", "docs", "duplicates", "hardware", "software"):
        r = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": view, "asset_id": a1["id"]}})
        assert r.status_code == 200, (view, r.text)
    reg = (await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "registry"}})).json()
    assert reg["doc"]["title"] == "Реестр ИТ-оборудования" and reg["total"] == 2
    dup = (await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "duplicates"}})).json()
    assert dup["total"] == 2
    from app.reports.quick import Ctx, build

    doc = await build("quick_inv", None, {"view": "registry"}, Ctx(source_name="", activity_days=30, sm=app.state.session_maker))
    assert [t["id"] for t in doc["tabs"]] == ["rows", "by_type", "by_loc", "by_st"] and len(doc["tables"][0]["rows"]) == 2
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "perms": [], "location_ids": [s["region"]["id"]]}]})
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    r = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "registry", "scope_ids": []}})
    assert r.json()["total"] == 1                                                              # область учёта не обходится параметром клиента
    job = await client.post("/api/v1/reports", json={"kind": "quick_inv", "title": "Реестр", "params": {"view": "registry"}})
    assert job.status_code == 201 and job.json()["params"]["scope_ids"] == [s["region"]["id"]]


async def test_overview_report_matches_scoped_inventory(client, app):
    s = await setup(client, app)
    for location, kind in ((s["room"], "issue"), (s["store"], "return")):
        asset = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["laptop"], "location_id": location["id"]}})).json()
        assert (await client.post(f"{API}/docs", json={"kind": kind, "items": [{"asset_id": asset["id"]}]})).status_code == 201
        assert (await client.post(f"{API}/counts", json={"location_id": location["id"]})).status_code == 201
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "perms": [], "location_ids": [s["room"]["id"]]}]})
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    overview = (await client.get(f"{API}/overview")).json()
    assert overview["stats"]["total"] == overview["counts_open"] == 1
    assert overview["stats"]["computers"] == overview["stats"]["ksc_unlinked"] == 1
    assert overview["stats"]["ksc_linked"] == overview["stats"]["no_location"] == 0
    assert [(d["kind"], d["n"]) for d in overview["docs_open"]] == [("issue", 1)]
    report = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "overview", "scope_ids": []}})
    assert report.status_code == 200, report.text
    result = report.json()
    values = {r["name"]: r["value"] for r in result["items"]}
    assert values["Всего карточек"] == values["Незавершённые инвентаризации"] == 1
    assert [t["id"] for t in result["doc"]["tables"]] == ["rows", "by_cls", "by_st", "docs_open", "recent"]



async def test_rerun_of_inventory_report_applies_current_scope(client, app):
    from app.reports.runner import Runner
    from tests.test_audit_e2e import _run

    s = await setup(client, app)
    await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["laptop"], "name": "Ноутбук вне области"}})
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    job = (await client.post("/api/v1/reports", json={"kind": "quick_inv", "title": "Реестр", "params": {"view": "registry"}})).json()
    assert job["params"]["scope_ids"] == []                                                   # пока ограничений нет — весь учёт
    path = f"/api/v1/reports/{job['id']}"
    runner = Runner(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal)
    await _run(app, runner, job["id"])
    assert "Ноутбук вне области" in (await client.get(path + "/download/csv")).text
    await login(client, "admin", "Admin-Passw0rd-123")
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "perms": [], "location_ids": [s["region"]["id"]]}]})
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    assert (await client.get("/api/v1/reports")).json()["items"] == []
    for suffix in ("", "/rows", "/download/csv"):
        assert (await client.get(path + suffix)).status_code == 404
    assert (await client.post(path + "/mail", json={"formats": ["csv"]})).status_code == 404
    again = await client.post(path + "/rerun")
    assert again.status_code == 201 and again.json()["params"]["scope_ids"] == [s["region"]["id"]]      # повтор не расширяет область прежними параметрами
    await _run(app, runner, again.json()["id"])
    data = await client.get(f"/api/v1/reports/{again.json()['id']}/download/csv")
    assert data.status_code == 200 and "Ноутбук вне области" not in data.text


async def test_inventory_report_respects_property_filters_and_unmarked_assets(client, app):
    s = await setup(client, app)
    prop = await client.post(f"{API}/props", json={"name": "Проверка", "type": "select", "options": ["A", "B"]})
    code = prop.json()["code"]
    assets = []
    for name, value in (("Первый", "A"), ("Второй", "A"), ("Третий", "B")):
        created = await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["laptop"], "name": name, "props": {code: value}}})
        assert created.status_code == 201, created.text
        a = created.json()
        assigned = await client.put(f"{API}/assets/{a['id']}", json={"data": {"user_id": s["p1"]["id"]}, "version": a["version"]})
        assert assigned.status_code == 200, assigned.text
        assets.append(a)

    async def report(view, exclude_ids):
        response = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": view, "props": {code: "A"}, "exclude_ids": exclude_ids}})
        assert response.status_code == 200, response.text
        return response.json()

    excluded = [assets[0]["id"]]
    for view in ("registry", "owner_history"):
        assert {item["inv_no"] for item in (await report(view, excluded))["items"]} == {assets[1]["inv_no"]}
        assert (await report(view, [*excluded, assets[1]["id"]]))["total"] == 0


async def test_import_csv_preview_check_and_upsert(client, app):
    s = await setup(client, app)
    csv_text = ("Инв. номер;Наименование;Серийный номер;Тип;Производитель;Модель;Местоположение;Пользователь;Стоимость;Гарантия до\n"
                "ИТ-100001;Ноутбук отдела;SN-A1;Ноутбук;Вендор (пример);Модель X1;Центральный регион / Офис 1 / Кабинет 202;user1@example.local;54 000,00;31.12.2027\n"
                "ИТ-100002;Монитор;SN-A2;Монитор;Вендор (пример);Модель M2;Центральный регион / Офис 1 / Кабинет 202;Новый Сотрудник;12000;\n"
                "ИТ-100001;Повтор;SN-A3;Монитор;;;;;;\n"
                "ИТ-100003;Неизвестный тип;SN-A4;Холодильник;;;;;;\n").encode("utf-8")
    pv = (await client.post(f"{API}/import/preview", content=csv_text, headers={"X-File-Name": "import.csv", "Content-Type": "application/octet-stream"})).json()
    assert pv["total"] == 4 and pv["mapping"]["Инв. номер"] == "inv_no" and pv["mapping"]["Местоположение"] == "location" and pv["mapping"]["Гарантия до"] == "warranty_until"
    from urllib.parse import quote
    import json as _j

    hdrs = {"X-File-Name": "import.csv", "X-Mapping": quote(_j.dumps(pv["mapping"])), "Content-Type": "application/octet-stream"}
    chk = (await client.post(f"{API}/import/run", params={"dry_run": True}, content=csv_text, headers=hdrs)).json()
    assert chk["created"] == 2 and chk["skipped"] == 2 and {e["row"] for e in chk["errors"]} == {4, 5}
    assert (await client.get(f"{API}/assets")).json()["total"] == 0                                            # проверка ничего не записывает
    run = (await client.post(f"{API}/import/run", params={"dry_run": False}, content=csv_text, headers=hdrs)).json()
    assert run["created"] == 2 and run["created_refs"]["locations"] == 1 and run["created_refs"]["people"] == 1
    a = (await client.get(f"{API}/assets", params={"q": "SN-A1"})).json()["items"][0]
    assert a["user"] == "Сотрудник Первый" and a["location"].endswith("Кабинет 202") and a["cost"] == 5400000 and a["warranty_until"] == "2027-12-31" and a["model"] == "Модель X1"
    again = (await client.post(f"{API}/import/run", params={"dry_run": False}, content=csv_text, headers=hdrs)).json()
    assert again["created"] == 0 and again["unchanged"] == 2                                                   # повторный импорт не создаёт дублей


async def test_import_template_example_imports_cleanly(client, app):
    await setup(client, app)
    from urllib.parse import quote
    import json as _j

    empty = await client.get(f"{API}/import/template", params={"fmt": "xlsx"})
    assert empty.status_code == 200 and empty.content[:2] == b"PK"
    csv_text = (await client.get(f"{API}/import/template", params={"fmt": "csv", "example": True})).content
    assert csv_text.startswith("\ufeff".encode())
    pv = (await client.post(f"{API}/import/preview", content=csv_text, headers={"X-File-Name": "t.csv", "Content-Type": "application/octet-stream"})).json()
    assert pv["total"] == 3 and set(pv["mapping"].values()) >= {"serial", "type", "location", "user", "cost", "warranty_until"}
    hdrs = {"X-File-Name": "t.csv", "X-Mapping": quote(_j.dumps(pv["mapping"])), "Content-Type": "application/octet-stream"}
    chk = (await client.post(f"{API}/import/run", params={"dry_run": True}, content=csv_text, headers=hdrs)).json()
    assert chk["created"] == 3 and not chk["errors"], chk


def test_inventory_enum_values_fit_postgres_column_lengths():
    """SQLite длину строк не проверяет: значения словарей раздела должны помещаться в столбцы PostgreSQL."""
    from app import models as m
    from app.inventory import model as M

    cases = [(m.InvAsset.cls, M.CLS_RU), (m.InvAsset.st_cls, M.ST_RU), (m.InvAsset.rel, M.REL_RU), (m.InvAsset.ksc_link, ("confirmed", "auto", "lost")), (m.InvLocation.kind, M.LOC_RU),
             (m.InvRef.kind, M.REF_RU), (m.InvDoc.kind, M.DOC_RU), (m.InvDoc.status, M.DOC_STATUS_RU), (m.InvHistory.kind, M.HIST_RU), (m.InvLicense.metric, M.METRIC_RU),
             (m.InvPerson.source, ("manual", "bi", "hier", "ad")), (m.InvFile.owner, ("asset", "doc", "license")), (m.InvProp.type, M.PROP_TYPES)]
    for col, values in cases:
        assert col.type.length >= max(len(v) for v in values), (col, values)


async def test_count_scan_offline_close_and_decisions(client, app):
    s = await setup(client, app)
    room2 = (await client.post(f"{API}/locations", json={"kind": "room", "name": "Кабинет 102", "parent_id": s["region"]["id"]})).json()
    mk = lambda i, loc, **kw: client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["monitor"], "serial": f"CNT-{i}", "location_id": loc, **kw}})
    a = [(await mk(i, s["room"]["id"])).json() for i in range(3)]
    other = (await mk(9, room2["id"])).json()
    skip = (await mk(8, s["room"]["id"], no_count=True)).json()
    c = (await client.post(f"{API}/counts", json={"location_id": s["room"]["id"]})).json()
    assert c["status"] == "active" and c["stats"]["expected"] == 3                       # «не подлежит инвентаризации» не ожидается
    scan = lambda code, loc=s["room"]["id"], **kw: client.post(f"{API}/counts/{c['id']}/scan", json={"code": code, "location_id": loc, **kw})
    assert (await scan(a[0]["inv_no"])).json()["result"] == "found"
    assert (await scan("CNT-1", loc=room2["id"])).json()["result"] == "moved"           # по серийному номеру, но в другом помещении
    assert (await scan(f"http://testserver/inventory/a/{other['uid']}")).json()["result"] == "extra"
    assert (await scan("НЕТ-ТАКОГО")).json()["result"] == "unknown"
    assert (await scan(a[0]["inv_no"])).json()["result"] == "again"
    sync = (await client.post(f"{API}/counts/{c['id']}/sync", json={"scans": [{"code": skip["inv_no"], "location_id": s["room"]["id"], "user_id": s["p2"]["id"]}]})).json()
    assert sync["results"][0]["result"] == "extra"                                          # отметка из автономного режима
    assert (await client.get(f"{API}/assets/{a[1]['id']}")).json()["location"].endswith("Кабинет 101")    # сканирование учёт не меняет
    st = (await client.get(f"{API}/counts/{c['id']}")).json()["stats"]
    assert st["by_state"]["pending"] == 1 and st["user_diff"] == 1
    closed = (await client.post(f"{API}/counts/{c['id']}/close")).json()
    assert closed["status"] == "closed" and closed["stats"]["by_state"]["missing"] == 1
    diff = (await client.get(f"{API}/counts/{c['id']}/items", params={"diff": True})).json()["items"]
    by = {d["state"]: d for d in diff}
    assert set(by) == {"moved", "extra", "unknown", "missing"}
    r = await client.post(f"{API}/counts/{c['id']}/decide", json={"item_ids": [by["moved"]["id"]], "decision": "apply"})
    assert r.json()["changed"] == 1
    moved = (await client.get(f"{API}/assets/{a[1]['id']}")).json()
    assert moved["location"].endswith("Кабинет 102")
    h = (await client.get(f"{API}/assets/{a[1]['id']}/history")).json()["items"][0]
    assert h["kind"] == "count" and c["no"] in h["basis"]
    assert (await client.post(f"{API}/counts/{c['id']}/decide", json={"item_ids": [by["unknown"]["id"]], "decision": "apply"})).status_code == 422
    assert (await client.post(f"{API}/counts/{c['id']}/decide", json={"item_ids": [by["missing"]["id"]], "decision": "lost"})).json()["changed"] == 1
    assert (await client.get(f"{API}/assets/{by['missing']['asset_id']}")).json()["st_cls"] == "lost"
    rep = (await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "count_diff", "count_id": c["id"]}})).json()
    assert rep["total"] == 5
    off = (await client.get(f"{API}/counts/{c['id']}/offline")).json()
    assert len(off["items"]) == 5 and any(l["id"] == s["room"]["id"] for l in off["locations"]) is True


async def test_receipt_creates_cards_stock_and_digest(client, app):
    s = await setup(client, app)
    lines = [{"type_id": s["t"]["laptop"], "name": "Ноутбук (поставка)", "qty": 3, "cost": "50 000", "warranty_until": "2030-01-31", "serials": ["RC-1", "RC-2"]},
             {"type_id": s["t"]["monitor"], "qty": 2}]
    d = (await client.post(f"{API}/docs", json={"kind": "receipt", "to_location_id": s["store"]["id"], "basis": "Счёт № 7 (пример)", "data": {"lines": lines}})).json()
    assert d["no"].startswith("ПС-") and d["items_n"] == 0
    form = (await client.get(f"{API}/docs/{d['id']}/print")).json()
    assert len(form["rows"]) == 2                                                              # до приёмки — строки заказа
    assert (await client.post(f"{API}/docs/{d['id']}/status", json={"to": "sent"})).status_code == 200
    r = (await client.post(f"{API}/docs/{d['id']}/status", json={"to": "done"})).json()
    assert r["status"] == "done"
    got = (await client.get(f"{API}/assets", params={"location": s["store"]["id"]})).json()["items"]
    assert len(got) == 5 and {a["serial"] for a in got} >= {"RC-1", "RC-2"} and all(a["st_cls"] == "stock" for a in got)
    lap = next(a for a in got if a["serial"] == "RC-1")
    assert lap["cost"] == 5000000 and lap["warranty_until"] == "2030-01-31" and lap["purchase_doc"].startswith("Счёт")
    doc = (await client.get(f"{API}/docs/{d['id']}")).json()
    assert len(doc["items"]) == 5
    stock = (await client.get(f"{API}/stock")).json()
    assert stock["by_st"]["stock"] == 5 and stock["receipts"][0]["created"] == 5
    big = await client.post(f"{API}/docs", json={"kind": "receipt", "to_location_id": s["store"]["id"], "data": {"lines": [{"type_id": s["t"]["monitor"], "qty": 501}]}})
    assert big.status_code == 422
    # комплектующее: установка и снятие — событие «Состав»
    comp = (await client.post(f"{API}/assets", json={"data": {"type_id": next(r["id"] for r in (await client.get(f"{API}/meta")).json()["refs"] if r["kind"] == "type" and r["data"]["cls"] == "component"), "name": "Модуль памяти"}})).json()
    up = await client.put(f"{API}/assets/{comp['id']}", json={"data": {"parent_id": lap["id"]}, "version": comp["version"]})
    assert up.json()["rel"] == "part"
    assert (await client.get(f"{API}/assets/{comp['id']}/history")).json()["items"][0]["kind"] == "part"
    from app.inventory.service import digest
    from app.services.settings import InventorySettings

    async with app.state.session_maker() as db:
        secs = await digest(db, InventorySettings(warranty_days=730))
    assert not secs or all(sec["rows"] for sec in secs)
    pv = (await client.get(f"{API}/notify/preview")).json()
    assert isinstance(pv["sections"], list)


def _count_sql(app):
    """Счётчик SQL-операторов движка приложения (для проверки отсутствия N+1)."""
    from sqlalchemy import event

    n = [0]

    def hook(*_a, **_kw):
        n[0] += 1

    event.listen(app.state.engine.sync_engine, "before_cursor_execute", hook)
    return n, lambda: event.remove(app.state.engine.sync_engine, "before_cursor_execute", hook)


async def test_bulk_edit_is_batched_and_rolls_back_invalid_card(client, app):
    s = await setup(client, app)
    ids = [(await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["monitor"], "location_id": s["room"]["id"], "user_id": s["p1"]["id"]}})).json()["id"] for _ in range(50)]
    n, stop = _count_sql(app)
    r = await client.post(f"{API}/assets/bulk", json={"ids": ids, "data": {"status_id": s["st"]["use"], "location_id": s["store"]["id"], "resp_id": s["p2"]["id"]}})
    stop()
    assert r.json()["changed"] == 50 and n[0] < 200, n[0]                     # пакет — не десятки запросов на карточку
    print(f"bulk 50 cards: {n[0]} SQL statements")
    lap = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["laptop"], "location_id": s["room"]["id"]}})).json()
    await client.post(f"{API}/props", json={"name": "Класс (пример)", "type": "text", "required": True, "type_ids": [s["t"]["laptop"]]})
    r = (await client.post(f"{API}/assets/bulk", json={"ids": [ids[0], lap["id"]], "data": {"status_id": s["st"]["repair"], "props": {}}})).json()
    assert r["changed"] == 1 and [e["id"] for e in r["errors"]] == [lap["id"]]
    after = (await client.get(f"{API}/assets/{lap['id']}")).json()
    assert after["st_cls"] == "stock" and after["version"] == lap["version"]                               # карточка с ошибкой не изменена частично
    assert [h["kind"] for h in (await client.get(f"{API}/assets/{lap['id']}/history")).json()["items"]] == ["create"]
    assert (await client.get(f"{API}/assets/{ids[0]}")).json()["st_cls"] == "repair"


async def test_bulk_filtered_preview_and_empty_attributes_for_1600_assets(client, app):
    s = await setup(client, app)
    prop = (await client.post(f"{API}/props", json={"name": "Режим учёта", "type": "text"})).json()["code"]
    async with app.state.session_maker() as db:
        zone = Zone(name="Зона проверки")
        db.add(zone)
        await db.flush()
        zone_id = str(zone.id)
        await db.execute(insert(InvAsset), [
            {"inv_no": f"TEST-{i:04d}", "name": "Тестовое оборудование", "search": "тестовое оборудование",
             "location_id": s["room"]["id"] if i != 1602 else s["store"]["id"], "purpose": "Ручной ввод" if i == 0 else "",
             "tags": ["Свой тег"] if i == 0 else [], "props": {prop: "Вручную"} if i == 0 else {}}
            for i in range(1603)
        ])
        by_number = dict((await db.execute(select(InvAsset.inv_no, InvAsset.id))).all())
        await db.commit()
    path = f"{API}/assets/bulk"
    body = {"filters": {"q": "тестовое", "location": s["room"]["id"]}, "exclude_ids": [by_number["TEST-1601"]], "only_empty": True,
            "data": {"purpose": "Учёт", "zone_id": zone_id, "tags": [" Метка ", "метка", "Партия"], "props": {prop: "Пакет"}}}
    assert (await client.post(path, json=body)).status_code == 422
    assert (await client.post(path, json={**body, "filters": {"locaton": s["room"]["id"]}, "dry_run": True})).status_code == 422
    plan = (await client.post(path, json={**body, "dry_run": True})).json()
    assert plan["found"] == 1601 and plan["would_change"] == 1601 and not plan["errors"]
    assert {f["key"] for f in plan["fields"]} == {"purpose", "zone_id", "tags", f"props.{prop}"}
    first = by_number["TEST-0000"]
    card = (await client.get(f"{API}/assets/{first}")).json()
    assert card["zone_id"] is None and card["purpose"] == "Ручной ввод"
    assert (await client.put(f"{API}/assets/{first}", json={"data": {"note": "Параллельное изменение"}})).status_code == 200
    assert (await client.post(path, json={**body, "preview_token": plan["preview_token"]})).status_code == 409
    plan = (await client.post(path, json={**body, "dry_run": True})).json()
    assert (await client.get(f"{API}/assets", params={"zone_id": zone_id})).json()["total"] == 0
    result = (await client.post(path, json={**body, "preview_token": plan["preview_token"]})).json()
    assert result["found"] == result["changed"] == 1601 and result["error_count"] == 0
    first_card = (await client.get(f"{API}/assets/{first}")).json()
    assert first_card["purpose"] == "Ручной ввод" and first_card["note"] == "Параллельное изменение"
    assert first_card["zone_id"] == zone_id and first_card["zone"] == "Зона проверки" and first_card["tags"] == ["Свой тег"]
    assert first_card["props"] == {prop: "Вручную"}
    selected = (await client.get(f"{API}/assets", params={"q": "партия", "zone_id": zone_id, "limit": 1})).json()
    assert selected["total"] == 1600 and selected["items"][0]["tags"] == ["Метка", "Партия"]
    assert selected["items"][0]["props"] == {prop: "Пакет"}
    async with app.state.session_maker() as db:
        rows = (await db.scalars(select(InvHistory).where(InvHistory.title.startswith("Массовое изменение")))).all()
        assert len(rows) == 1601 and {h.state["zone_id"] for h in rows} == {zone_id}
        for i in (1601, 1602):
            assert (await db.get(InvAsset, by_number[f"TEST-{i}"])).zone_id is None


async def test_bulk_filter_respects_scope_and_edit_permissions(client, app):
    s = await setup(client, app)
    inside = (await client.post(f"{API}/assets", json={"data": {"location_id": s["room"]["id"]}})).json()
    outside = (await client.post(f"{API}/assets", json={"data": {"location_id": s["store"]["id"]}})).json()
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "perms": [], "location_ids": [s["room"]["id"]]}]})
    body = {"filters": {}, "data": {"location_id": s["store"]["id"]}, "dry_run": True}
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.post(f"{API}/assets/bulk", json=body)).status_code == 403
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    plan = (await client.post(f"{API}/assets/bulk", json=body)).json()
    assert plan["found"] == 1 and plan["would_change"] == 0 and plan["error_count"] == 1
    assert [e["id"] for e in plan["errors"]] == [inside["id"]]
    explicit = (await client.post(f"{API}/assets/bulk", json={"ids": [inside["id"], outside["id"]], "data": {"tags": ["Тест"]}})).json()
    assert explicit["found"] == explicit["changed"] == explicit["missing"] == 1
    invalid = (await client.post(f"{API}/assets/bulk", json={"ids": [inside["id"]], "data": {"cost": -1, "purpose": "Тест"}})).json()
    assert invalid["changed"] == 0 and invalid["error_count"] == 1
    card = (await client.get(f"{API}/assets/{inside['id']}")).json()
    assert card["cost"] is None and card["purpose"] == ""


async def test_owner_queue_count_report_and_scoped_bulk_confirmation(client, app):
    s = await setup(client, app)
    async with app.state.session_maker() as db:
        first = KscSource(name="Источник А", host="first.example.local", database="KAV", username="reader")
        second = KscSource(name="Источник Б", host="second.example.local", database="KAV", username="reader")
        db.add_all([first, second])
        await db.flush()
        analyst = await la.find_local(db, "analyst1")
        analyst.all_sources, analyst.source_ids = False, [str(first.id)]
        p1, p2 = s["p1"]["id"], s["p2"]["id"]
        rows = [
            InvAsset(inv_no="FIXTURE-1", ksc_source_id=first.id, ksc_host_id=1, st_cls="use", user_id=p1),
            InvAsset(inv_no="FIXTURE-2", ksc_source_id=first.id, ksc_host_id=2, st_cls="use"),
            InvAsset(inv_no="FIXTURE-3", ksc_source_id=second.id, ksc_host_id=1, st_cls="use", user_id=p2),
            InvAsset(inv_no="FIXTURE-4", ksc_source_id=first.id, ksc_host_id=3, st_cls="use", user_id=p1, owner_id=p2),
            InvAsset(inv_no="FIXTURE-5", ksc_source_id=first.id, ksc_host_id=4, st_cls="writeoff", user_id=p1),
        ]
        db.add_all(rows)
        await db.flush()
        eligible, no_user, inaccessible, assigned, retired = [row.id for row in rows]
        first_id, second_id = str(first.id), str(second.id)
        await db.commit()
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "perms": ["people"]}]})
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    filters = {"owner_missing": True, "st": "active", "ksc_source_id": first_id}
    for source in ({}, {"ksc_source_id": first_id}, {"ksc_source_id": second_id}):
        counts = (await client.get(f"{API}/attention", params=source)).json()
        for key, fields in [("owner_missing", {"owner_missing": True}), ("incomplete", {"quality": "incomplete"})]:
            params = {**source, "st": "active", **fields}
            total = (await client.get(f"{API}/assets", params=params)).json()["total"]
            assert counts[key] == total
            if source.get("ksc_source_id") == first_id:
                report = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "registry", **params}})
                assert report.json()["total"] == total
        if source.get("ksc_source_id") == second_id:
            assert counts == {"owner_missing": 0, "incomplete": 0}
    listing = (await client.get(f"{API}/assets", params=filters)).json()
    assert listing["total"] == 2 and [row["id"] for row in listing["items"]] == [eligible, no_user]
    assert (await client.get(f"{API}/assets", params={**filters, "ksc_source_id": second_id})).json()["total"] == 0
    preview = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {
        **filters, "ksc_source_id": None, "owner_source_ids": [first_id, second_id]}})
    assert preview.status_code == 200 and preview.json()["total"] == 2
    chosen = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {
        **filters, "ids": [eligible, inaccessible, assigned]}})
    assert chosen.status_code == 200 and [row["inv_no"] for row in chosen.json()["items"]] == ["FIXTURE-1"]
    bulk = {"ids": [eligible, no_user, inaccessible, assigned, retired], "owner_from_user": True}
    assert (await client.post(f"{API}/assets/bulk", json=bulk)).status_code == 422
    plan = (await client.post(f"{API}/assets/bulk", json={**bulk, "dry_run": True})).json()
    assert plan["found"] == 2 and plan["would_change"] == 1
    assert plan["owner_sample"] == [{"id": eligible, "inv_no": "FIXTURE-1", "owner": s["p1"]["name"]}]
    assert (await client.get(f"{API}/assets/{eligible}")).json()["owner_id"] is None
    result = (await client.post(f"{API}/assets/bulk", json={**bulk, "preview_token": plan["preview_token"]})).json()
    assert result["changed"] == 1
    async with app.state.session_maker() as db:
        assert [(await db.get(InvAsset, aid)).owner_id for aid in (eligible, no_user, inaccessible, assigned, retired)] == [p1, None, None, p2, None]
        change = await db.scalar(select(InvHistory).where(InvHistory.asset_id == eligible))
        assert change.basis == "Пользователь в учётной карточке"


async def test_bulk_owner_candidates_preview_and_confirm_only_accessible_current_cards(client, app):
    s = await setup(client, app)
    room, store = s["room"]["id"], s["store"]["id"]
    person = s["p1"]["id"]
    data = {"key": f"ad:{uuid.uuid4()}", "login": "suggested@example.local", "email": "suggested@example.local",
            "name": "Тестовый кандидат", "department": "", "title": "", "via": "ksc_history", "source": "ad",
            "basis": "Наблюдения KSC", "automatic": False, "span_days": 10, "days": 3, "policy": owners.POLICY}
    async with app.state.session_maker() as db:
        first = KscSource(name="Тестовый источник A", host="first.example.local", database="KAV", username="reader")
        second = KscSource(name="Тестовый источник B", host="second.example.local", database="KAV", username="reader")
        db.add_all([first, second])
        await db.flush()
        analyst = await la.find_local(db, "analyst1")
        analyst.all_sources, analyst.source_ids = False, [str(first.id)]
        assets = [InvAsset(inv_no=f"SYNTH-{i}", ksc_source_id=second.id if i == 5 else first.id, ksc_host_id=i,
                           cls="laptop", ksc_link="confirmed", st_cls="use", location_id=store if i == 6 else room,
                           user_id=person if i == 3 else None) for i in range(1, 8)]
        db.add_all(assets)
        await db.flush()
        ids = [asset.id for asset in assets]
        for i in [0, 1, 2, 4, 5, 6]:
            db.add(InvOwnerCandidate(asset_id=ids[i], asset_version=assets[i].version,
                                     expires_at=utcnow() + timedelta(hours=1), data=data.copy()))
        await db.commit()
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "perms": ["people"], "location_ids": [room]}]})
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    url = f"{API}/assets/bulk"
    report = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {
        "view": "registry", "no_owner": True, "st": "use", "exclude_ids": [ids[-1]]}})
    reported = {r["inv_no"]: r.get("candidate") for r in report.json()["items"]}
    assert reported["SYNTH-1"] == data["name"] and reported["SYNTH-2"] == data["name"]
    assert not reported.get("SYNTH-5") and "SYNTH-6" not in reported and "SYNTH-7" not in reported
    body = {"filters": {"ids": ids}, "exclude_ids": [ids[-1]], "owner_candidates": True, "comment": "Проверено в очереди"}
    assert (await client.post(url, json=body)).status_code == 422
    preview = await client.post(url, json={**body, "dry_run": True})
    assert preview.status_code == 200, preview.text
    plan = preview.json()
    assert plan["found"] == 4 and plan["would_change"] == 3 and not plan["error_count"]
    assert [(r["id"], r["owner"], r["basis"]) for r in plan["owner_sample"]] == [
        (ids[0], data["name"], data["basis"]), (ids[1], data["name"], data["basis"]),
        (ids[2], s["p1"]["name"], "Пользователь в учётной карточке"),
    ]
    async with app.state.session_maker() as db:
        assert await db.scalar(select(InvPerson).where(InvPerson.ext_key == data["key"])) is None
        row = await db.get(InvOwnerCandidate, ids[1])
        row.expires_at = utcnow() - timedelta(seconds=1)
        await db.commit()
    assert (await client.post(url, json={**body, "preview_token": plan["preview_token"]})).status_code == 409
    async with app.state.session_maker() as db:
        assert await db.scalar(select(InvPerson).where(InvPerson.ext_key == data["key"])) is None
        assert (await db.get(InvAsset, ids[0])).owner_id is None and (await db.get(InvAsset, ids[2])).owner_id is None
        row = await db.get(InvOwnerCandidate, ids[1])
        row.expires_at = utcnow() + timedelta(hours=1)
        await db.commit()
    result = await client.post(url, json={**body, "preview_token": plan["preview_token"]})
    assert result.status_code == 200 and result.json()["changed"] == 3, result.text
    async with app.state.session_maker() as db:
        selected = (await db.scalars(select(InvPerson.id).where(InvPerson.ext_key == data["key"]))).one()
        saved = [(await db.get(InvAsset, aid)) for aid in ids]
        assert [row.owner_id for row in saved] == [selected, selected, person, None, None, None, None]
        assert all(row.resp_id is None for row in saved)
        histories = (await db.scalars(select(InvHistory).where(InvHistory.asset_id.in_(ids)))).all()
        assert {row.asset_id for row in histories} == set(ids[:3])
        assert all(row.comment == body["comment"] for row in histories)


async def test_document_stage_rechecks_transit_and_writeoff(client, app):
    s = await setup(client, app)
    x = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["monitor"], "location_id": s["room"]["id"]}})).json()["id"]
    mv = [(await client.post(f"{API}/docs", json={"kind": "move", "to_location_id": s["store"]["id"], "items": [{"asset_id": x}]})).json()["id"] for _ in range(2)]
    for d in mv:
        assert (await client.post(f"{API}/docs/{d}/status", json={"to": "prepared"})).status_code == 200
    assert (await client.post(f"{API}/docs/{mv[0]}/status", json={"to": "sent"})).status_code == 200
    assert (await client.post(f"{API}/docs/{mv[1]}/status", json={"to": "sent"})).status_code == 409      # уже «в пути» по первому перемещению
    assert (await client.post(f"{API}/docs/{mv[0]}/status", json={"to": "accepted"})).status_code == 200
    a = (await client.get(f"{API}/assets/{x}")).json()
    assert not a["in_transit"] and a["location"].endswith("Склад ИТ")
    iss = (await client.post(f"{API}/docs", json={"kind": "issue", "to_person_id": s["p1"]["id"], "items": [{"asset_id": x}]})).json()["id"]
    wo = (await client.post(f"{API}/docs", json={"kind": "writeoff", "items": [{"asset_id": x}]})).json()["id"]
    assert (await client.post(f"{API}/docs/{wo}/status", json={"to": "done"})).status_code == 200
    assert (await client.post(f"{API}/docs/{iss}/status", json={"to": "done"})).status_code == 409         # списанное не выдаётся по старому черновику
    assert (await client.get(f"{API}/assets/{x}")).json()["st_cls"] == "writeoff"


async def test_import_failed_row_does_not_poison_created_refs(client, app):
    await setup(client, app)
    from urllib.parse import quote
    import json as _j

    csv_text = ("Инв. номер;Наименование;Производитель;Гарантия до\n"
                "ИТ-200001;Первый;Новый вендор (пример);не дата\n"
                "ИТ-200002;Второй;Новый вендор (пример);31.12.2030\n").encode("utf-8")
    mapping = {"Инв. номер": "inv_no", "Наименование": "name", "Производитель": "manufacturer", "Гарантия до": "warranty_until"}
    hdrs = {"X-File-Name": "i.csv", "X-Mapping": quote(_j.dumps(mapping)), "Content-Type": "application/octet-stream"}
    run = (await client.post(f"{API}/import/run", params={"dry_run": False}, content=csv_text, headers=hdrs)).json()
    assert run["created"] == 1 and [e["row"] for e in run["errors"]] == [2] and run["created_refs"]["refs"] == 1, run
    assert (await client.get(f"{API}/assets", params={"q": "ИТ-200002"})).json()["items"][0]["manufacturer"] == "Новый вендор (пример)"


async def test_location_scope_covers_docs_files_counts_and_licenses(client, app):
    s = await setup(client, app)
    other = (await client.post(f"{API}/locations", json={"kind": "region", "name": "Северный регион"})).json()
    a1 = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["monitor"], "name": "Монитор свой", "location_id": s["room"]["id"]}})).json()
    a2 = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["monitor"], "name": "Монитор чужой", "location_id": other["id"],
                                                          "parent_id": a1["id"], "rel": "part"}})).json()
    own = (await client.post(f"{API}/docs", json={"kind": "work", "items": [{"asset_id": a1["id"]}]})).json()
    d_in = own["id"]
    d_out = (await client.post(f"{API}/docs", json={"kind": "work", "items": [{"asset_id": a2["id"]}]})).json()["id"]
    d_mix = (await client.post(f"{API}/docs", json={"kind": "work", "items": [{"asset_id": a1["id"]}, {"asset_id": a2["id"]}]})).json()["id"]
    fid = (await client.post(f"{API}/files", params={"owner": "doc", "oid": d_out}, content=b"x", headers={"X-File-Name": "a.txt"})).json()["id"]
    c_in = (await client.post(f"{API}/counts", json={"location_id": s["room"]["id"], "start": False})).json()
    c_out = (await client.post(f"{API}/counts", json={"location_id": other["id"], "start": False})).json()["id"]
    lid = (await client.post(f"{API}/licenses", json={"name": "Программа (пример)"})).json()["id"]
    await client.post(f"{API}/licenses/{lid}/assign", json={"asset_ids": [a2["id"]]})
    from sqlalchemy import select
    from app.models import InvLicAssign

    async with app.state.session_maker() as db:
        asg = (await db.execute(select(InvLicAssign.id).where(InvLicAssign.asset_id == a2["id"]))).scalar_one()
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "perms": [], "location_ids": [s["region"]["id"]]}]})
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    assert [d["id"] for d in (await client.get(f"{API}/docs")).json()["items"]] == [d_in]
    assert (await client.get(f"{API}/docs", params={"q": "чужой"})).json()["total"] == 0
    for path in (f"/docs/{d_out}", f"/docs/{d_mix}", f"/docs/{d_out}/print", f"/files/{fid}", f"/counts/{c_out}"):
        assert (await client.get(API + path)).status_code == 404, path
    assert (await client.get(f"{API}/docs/{d_in}")).status_code == 200
    assert [c["id"] for c in (await client.get(f"{API}/counts")).json()["items"]] == [c_in["id"]]
    card = (await client.get(f"{API}/assets/{a1['id']}")).json()
    assert [d["id"] for d in card["docs"]] == [d_in] and not card["children"]

    async def preview(view, **params):
        return await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": view, **params}})

    assert [d["no"] for d in (await preview("docs", doc_kind="work", doc_open_only=True, status="draft", q="свой")).json()["items"]] == [own["no"]]
    assert (await preview("docs", status="done")).json()["total"] == 0
    assert (await preview("docs")).json()["total"] == 1
    tables = {r["id"]: r["n"] for r in (await preview("card", asset_id=a1["id"])).json()["doc"]["tables"]}
    assert tables["docs"] == 1 and tables["parts"] == 0
    assert (await preview("count", count_id=c_out)).status_code == 409
    assert (await preview("count_diff", count_id=c_out)).status_code == 409
    assert c_in["no"] in (await preview("count")).json()["doc"]["subtitle"]

    report = (await client.post("/api/v1/reports", json={"kind": "quick_inv", "params": {"view": "docs"}})).json()
    assert (await client.get(f"/api/v1/reports/{report['id']}")).status_code == 200
    async with app.state.session_maker() as db:
        job = await db.get(ReportJob, uuid.UUID(report["id"]))
        job.params = {k: v for k, v in job.params.items() if k != "_document_scope_checked"}
        await db.commit()
    assert report["id"] not in {r["id"] for r in (await client.get("/api/v1/reports")).json()["items"]}
    assert (await client.get(f"/api/v1/reports/{report['id']}/download/xlsx")).status_code == 404
    assert (await client.post(f"{API}/licenses/{lid}/assign", json={"asset_ids": [a1["id"], a2["id"]]})).json()["added"] == 1
    assert (await client.delete(f"{API}/licenses/{lid}/assign/{asg}")).status_code == 404
    await login(client, "admin", "Admin-Passw0rd-123")
    assert (await client.get(f"/api/v1/reports/{report['id']}")).status_code == 200


async def test_license_reports_use_the_visible_search_and_state(client):
    await login(client, "admin", "Admin-Passw0rd-123")
    today = date.today()
    for name, vendor, until, active in (
        ("Первая", "Example", today - timedelta(days=3), True),
        ("Вторая", "Example", today, True),
        ("Третья", "Another", today - timedelta(days=1), True),
        ("Архивная", "Example", today - timedelta(days=1), False),
        ("Бессрочная", "Example", None, True),
    ):
        res = await client.post(f"{API}/licenses", json={"name": name, "vendor": vendor, "valid_until": until.isoformat() if until else None, "active": active})
        assert res.status_code == 201, res.text
    for state in ("expired", "soon", "issues", "inactive"):
        result = await client.get(f"{API}/licenses", params={"state": state, "q": "Example"})
        expected = [r["name"] for r in result.json()["items"]]
        assert expected
        for view in ("licenses", "license_usage"):
            report = await client.post("/api/v1/quick/preview", json={
                "kind": "quick_inv", "params": {"view": view, "q": "Example", "license_state": state}})
            assert report.status_code == 200, report.text
            assert [r["name"] for r in report.json()["items"]] == expected


async def test_column_filters_count_before_paging_and_match_inventory_reports(client, app):
    s = await setup(client, app)
    sample_day = "2026-03-01"
    number_field = {"name": "Показатель", "type": "text", "in_list": True}
    prop = (await client.post(f"{API}/props", json=number_field)).json()
    prop_number = prop["code"]
    legacy = await client.post(f"{API}/assets", json={"data": {
        "type_id": s["t"]["laptop"], "name": "Ранее учтённое устройство", "props": {prop_number: "не проверено"},
    }})
    assert legacy.status_code == 201, legacy.text
    changed = await client.put(f"{API}/props/{prop['id']}", json={**number_field, "type": "number"})
    assert changed.status_code == 200, changed.text
    prop_options = (await client.post(f"{API}/props", json={"name": "Параметры", "type": "multiselect", "options": ["A", "A1"], "in_list": True})).json()["code"]
    asset = (await client.post(f"{API}/assets", json={"data": {
        "type_id": s["t"]["laptop"], "name": "Устройство Пример", "acc_no": "EXAMPLE-001", "serial": "S-001",
        "warranty_until": sample_day, "location_id": s["room"]["id"], "user_id": s["p1"]["id"], "props": {prop_number: 1.5, prop_options: ["A1"]},
    }})).json()
    props_url = {f"p.{prop_number}": "1.5", f"p.{prop_options}": "A1"}
    for sort in (f"p.{prop_number}", "location", "user"):
        page = await client.get(f"{API}/assets", params={"sort": sort, "limit": 1})
        assert page.status_code == 200 and page.json()["items"][0]["id"] == asset["id"], page.text
        report = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "registry", "asset_sort": sort}})
        assert report.status_code == 200 and report.json()["items"][0]["inv_no"] == asset["inv_no"], report.text
    assert (await client.get(f"{API}/assets", params=props_url)).json()["total"] == 1
    assert (await client.get(f"{API}/assets", params={f"p.{prop_options}": "A"})).json()["total"] == 0
    doc = (await client.post(f"{API}/docs", json={"kind": "work", "date": sample_day, "resp_id": s["p1"]["id"],
                                                  "to_location_id": s["room"]["id"], "items": [{"asset_id": asset["id"]}]})).json()
    count = (await client.post(f"{API}/counts", json={"location_id": s["room"]["id"]})).json()
    lic = (await client.post(f"{API}/licenses", json={"name": "Пример лицензии", "qty": 2, "valid_until": sample_day})).json()
    await client.post(f"{API}/licenses/{lic['id']}/assign", json={"asset_ids": [asset["id"]]})
    for path, view, field, expected, filters, report_filters in (
        ("assets", "registry", "inv_no", asset["inv_no"], {"inv_no_q": "EXAMPLE-*", "asset_name_q": "стройство",
          "serial_q": "S-001", "warranty_from": sample_day, "warranty_to": sample_day}, None),
        ("docs", "docs", "no", doc["no"], {"doc_party": "101", "date_from": sample_day, "date_to": sample_day, "doc_items_min": 1}, None),
        ("counts", "count_registry", "no", count["no"], {"scope_q": "101", "expected_min": 1, "expected_max": 1}, "count_columns"),
        ("people", "people", "name", s["p1"]["name"], {"dept": "учёта", "linked_role": "user", "linked_min": 1}, "people_columns"),
        ("licenses", "license_usage", "name", "Пример лицензии", {"qty_min": 2, "qty_max": 2, "assigned_min": 1, "valid_from": sample_day}, "license_columns"),
    ):
        sort = {"assets": "location", "docs": "party", "counts": "location", "people": "linked", "licenses": "issues"}[path]
        page = await client.get(f"{API}/{path}", params={**filters, "limit": 1, "sort": sort})
        assert page.status_code == 200, page.text
        assert page.json()["total"] == 1
        assert [row[field] for row in page.json()["items"]] == [expected]
        beyond = await client.get(f"{API}/{path}", params={**filters, "limit": 1, "offset": 1})
        assert (beyond.json()["total"], beyond.json()["items"]) == (1, [])
        params = {report_filters: filters} if report_filters else filters
        report = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": view, "registry_sort": sort, **params}})
        assert report.status_code == 200, report.text
        assert [row[field] for row in report.json()["items"]] == [expected]


async def test_print_xlsx_escapes_formulas(client, app):
    s = await setup(client, app)
    a = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["monitor"], "name": "=HYPERLINK(\"http://example.local\")"}})).json()
    d = (await client.post(f"{API}/docs", json={"kind": "work", "items": [{"asset_id": a["id"]}]})).json()["id"]
    from openpyxl import load_workbook

    ws = load_workbook(io.BytesIO((await client.get(f"{API}/docs/{d}/print", params={"fmt": "xlsx"})).content)).active
    vals = [str(c.value) for row in ws.iter_rows() for c in row if c.value]
    assert any(v.startswith("'=HYPERLINK") for v in vals) and not any(v.startswith("=HYPERLINK") for v in vals)   # имя карточки не становится формулой


async def test_infra_sync_error_of_one_source_does_not_stop_others(client, app, monkeypatch):
    await login(client, "admin", "Admin-Passw0rd-123")
    ids = [(await client.post(f"{API}/infra/sources", json={"kind": "proxmox", "name": nm, "url": f"https://{h}.example.local", "username": "reader@pve!kav", "secret": "y"})).json()["id"]
           for nm, h in (("Сбойный (пример)", "pve1"), ("Рабочий (пример)", "pve2"))]
    from app.infra import connectors as K
    from app.infra import sync as IS
    from app.inventory.service import InvService

    async def fetch(src, secret, transport=None):
        return []
    real = IS.sync_source

    async def sync_source(db, row, objects):
        if row.name.startswith("Сбойный"):
            raise RuntimeError("сбой сопоставления")
        return await real(db, row, objects)
    monkeypatch.setattr(K, "fetch", fetch)
    monkeypatch.setattr(IS, "sync_source", sync_source)
    await InvService(app.state.session_maker, app.state.settings_svc, None, None).infra_tick(force=True)
    srcs = {x["id"]: x for x in (await client.get(f"{API}/infra/sources")).json()["items"]}
    assert "RuntimeError" in srcs[ids[0]]["last_error"] and srcs[ids[0]]["last_try_at"]
    assert srcs[ids[1]]["last_error"] == "" and srcs[ids[1]]["last_ok_at"]


def test_read_table_rejects_non_csv_with_message():
    from app.inventory import importer as IM
    with pytest.raises(IM.ImportError_, match="не похож на таблицу"):
        IM.read_table(b"\0" * 200_000, "x.csv")              # «поле» больше предела csv — понятная ошибка вместо 500


async def test_technical_inventory_reports_read_only_authorized_ksc(client, app):
    from app.reports.quick import Ctx
    from app.reports.quick_inv import build_inv

    await setup(client, app)
    async with app.state.session_maker() as db:
        sources = [KscSource(name=n, host=f"{n}.example.local", database="KAV", username="reader") for n in ("first", "second")]
        db.add_all(sources)
        await db.flush()
        for src in sources:
            db.add(InvAsset(inv_no=src.name, cls="workstation", st_cls="use", ksc_source_id=src.id, ksc_host_id=1))
        allowed, denied = (str(src.id) for src in sources)
        analyst = await la.find_local(db, "analyst1")
        analyst.all_sources, analyst.source_ids = False, [allowed]
        await db.commit()
    await login(client, "analyst1", "Analyst-Passw0rd-123")

    class Fixture:
        async def run(self, *args, **kwargs):
            return [{"host_id": 1, "name": "Пример"}]

    seen = []
    def source_client(src):
        seen.append(str(src.id))
        return Fixture()

    for view in ("hardware", "software"):
        result = await client.post("/api/v1/reports", json={"kind": "quick_inv", "params": {"view": view, "owner_source_ids": [denied]}})
        assert result.status_code == 201, result.text
        job = result.json()
        assert job["params"]["_tech_source_ids"] == [allowed]
        report = await build_inv(None, job["params"], Ctx("", 30, sm=app.state.session_maker, client_for=source_client))
        assert [r["source"] for r in report["tables"][0]["rows"]] == ["first"]
        path = f"/api/v1/reports/{job['id']}"
        assert (await client.get(path)).status_code == 200
        async with app.state.session_maker() as db:
            legacy = await db.get(ReportJob, uuid.UUID(job["id"]))
            legacy.params = {k: v for k, v in legacy.params.items() if k != "_tech_source_ids"}
            await db.commit()
        assert (await client.get(path + "/download/xlsx")).status_code == 404
    assert seen == [allowed, allowed]


async def test_inventory_tech_uses_linux_package_release(client, app, monkeypatch):
    from app.ksc import queries

    await login(client, "admin", "Admin-Passw0rd-123")
    async with app.state.session_maker() as db:
        source = KscSource(name="Пример", host="ksc.example.local", database="KAV", username="reader")
        db.add(source)
        await db.flush()
        asset = InvAsset(inv_no="EXAMPLE-001", cls="server", ksc_source_id=source.id, ksc_host_id=7)
        db.add(asset)
        await db.flush()
        aid = asset.id
        await db.commit()

    class Fixture:
        async def run(self, sql, *args, **kwargs):
            if sql == queries.HOST_ONE:
                return [{"host_id": 7, "name": "example", "os_name": "Linux"}]
            if sql == queries.SOFTWARE_ON_HOST:
                return [{"name": "base-files", "version": "12ubuntu4.7"}]
            return []

    monkeypatch.setattr(app.state.sources, "client", lambda src: Fixture())
    result = await client.get(f"{API}/assets/{aid}/tech")
    assert result.status_code == 200 and result.json()["host"]["os"] == "Ubuntu 22.04"


async def test_count_scope_includes_scan_sync_and_existing_rows(client, app):
    s = await setup(client, app)
    room, store = s["room"]["id"], s["store"]["id"]
    assets = [(await client.post(f"{API}/assets", json={"data": {
        "type_id": s["t"]["monitor"], "location_id": loc, "serial": f"COUNT-{loc}"}})).json() for loc in (room, store)]
    own, other = assets
    count, mixed = [(await client.post(f"{API}/counts", json={"location_id": room})).json() for _ in range(2)]
    base = f"{API}/counts/{count['id']}"
    foreign = f"{API}/counts/{mixed['id']}"
    row = (await client.post(f"{foreign}/scan", json={"code": other["inv_no"], "location_id": room})).json()["item"]
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "location_ids": [room]}]})
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    for code in (other["inv_no"], other["serial"], f"/inventory/a/{other['uid']}"):
        assert (await client.post(f"{base}/scan", json={"code": code, "location_id": room})).status_code == 404
    assert (await client.post(f"{base}/scan", json={"code": own["serial"], "location_id": store})).status_code == 403
    scans = [{"code": a["inv_no"], "location_id": room} for a in assets]
    sync = (await client.post(f"{base}/sync", json={"scans": scans})).json()
    assert [r["result"] for r in sync["results"]] == ["found", "error"]
    assert (await client.get(f"{base}/items")).json()["total"] == 1
    assert (await client.get(f"{API}/overview")).json()["counts_open"] == 1
    assert (await client.get(f"{API}/counts")).json()["total"] == 1
    assert [item["asset_id"] for item in (await client.get(f"{base}/offline")).json()["items"]] == [own["id"]]
    for path in ("", "/items", "/offline"):
        assert (await client.get(foreign + path)).status_code == 404
    assert (await client.post(f"{foreign}/decide", json={"item_ids": [row["id"]], "decision": "apply"})).status_code == 404
    for view in ("count", "count_diff"):
        r = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": view, "count_id": mixed["id"]}})
        assert r.status_code == 409
    await login(client, "admin", "Admin-Passw0rd-123")
    assert (await client.get(f"{API}/assets/{other['id']}")).json()["location_id"] == store
    assert (await client.get(f"{foreign}/items")).json()["total"] == 2


async def test_location_scope_matches_stock_people_history_and_location_totals(client, app):
    s = await setup(client, app)
    room, store = s["room"]["id"], s["store"]["id"]
    assets, docs = [], []
    for loc in (room, store, None):
        assets.append((await client.post(f"{API}/assets", json={"data": {
            "type_id": s["t"]["monitor"], "location_id": loc, "user_id": s["p1"]["id"]}})).json())
        if loc:
            docs.append((await client.post(f"{API}/docs", json={"kind": "receipt", "to_location_id": loc})).json())
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "perms": ["refs"], "location_ids": [room]}]})
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    locs = (await client.get(f"{API}/locations")).json()
    assert locs["unplaced"] == 0
    assert all(loc["total"] == 1 and loc["by_cls"] == {"monitor": 1} for loc in locs["items"])
    assert (await client.delete(f"{API}/locations/{store}")).status_code == 403
    assert (await client.put(f"{API}/locations/{room}", json={"parent_id": store, "name": "Кабинет"})).status_code == 403
    assert (await client.get(f"{API}/notify/preview")).status_code == 403
    assert (await client.get(f"{API}/a/{assets[1]['uid']}")).status_code == 404
    assert (await client.get(f"{API}/a/{assets[0]['uid']}")).json()["id"] == assets[0]["id"]
    assert [doc["id"] for doc in (await client.get(f"{API}/stock")).json()["receipts"]] == [docs[0]["id"]]
    person = (await client.get(f"{API}/people/{s['p1']['id']}")).json()
    assert [r["asset_id"] for r in person["history"]] == [assets[0]["id"]]


async def test_inventory_scoped_creation_import_and_status_changes(client, app):
    from urllib.parse import quote
    import json

    s = await setup(client, app)
    room, store = s["room"], s["store"]
    other = (await client.post(f"{API}/assets", json={"data": {
        "type_id": s["t"]["monitor"], "location_id": store["id"], "serial": "SAMPLE-01"}})).json()
    asset = (await client.post(f"{API}/assets", json={"data": {
        "type_id": s["t"]["monitor"], "location_id": room["id"], "parent_id": other["id"]}})).json()
    await client.put("/api/v1/admin/settings/inventory", json={"grants": [{"login": "analyst1", "location_ids": [room["id"]]}]})
    await login(client, "analyst1", "Analyst-Passw0rd-123")
    card = f"{API}/assets/{asset['id']}"
    assert (await client.get(card)).json()["parent_id"] is None
    data = {"type_id": s["t"]["monitor"], "location_id": room["id"], "serial": "SAMPLE-01"}
    dup = await client.post(f"{API}/assets", json={"data": data})
    assert dup.status_code == 409 and dup.json()["detail"]["duplicate"] is True and other["inv_no"] not in dup.text
    assert (await client.post(f"{API}/assets", json={"data": data, "force": True})).status_code == 201
    for status in ("lost", "writeoff"):
        change = {"data": {"status_id": s["st"][status]}}
        assert (await client.put(card, json=change)).status_code == 422
        assert (await client.post(f"{API}/assets/bulk", json={"ids": [asset["id"]], **change})).status_code == 403
    assert (await client.get(card)).json()["st_cls"] == "stock"
    hdrs = {"X-File-Name": "import.csv", "X-Mapping": quote(json.dumps({"number": "inv_no", "location": "location", "status": "status"}))}
    rows = f"number;location;status\nDEMO-1;;\nDEMO-2;;\nDEMO-3;{room['path']};Списано\nDEMO-4;{room['path']};\n".encode()
    for dry_run in (True, False):
        result = (await client.post(f"{API}/import/run", params={"dry_run": dry_run}, content=rows, headers=hdrs)).json()
        assert result["skipped"] == 3 and result["created"] == 1
        assert "списания" in result["errors"][2]["error"]
    await login(client, "admin", "Admin-Passw0rd-123")
    assert (await client.get(f"{API}/assets", params={"q": "DEMO"})).json()["total"] == 1


async def test_count_stale_offline_scan_preserves_latest_location(client, app):
    s = await setup(client, app)
    room = s["room"]["id"]
    asset = (await client.post(f"{API}/assets", json={"data": {"type_id": s["t"]["monitor"], "location_id": room}})).json()
    count = (await client.post(f"{API}/counts", json={"location_id": room})).json()
    base = f"{API}/counts/{count['id']}"
    mark = {"code": asset["inv_no"], "location_id": room}
    assert (await client.post(f"{base}/scan", json={**mark, "at": "2025-01-01T10:00:00"})).status_code == 422
    assert (await client.post(f"{base}/scan", json=mark)).status_code == 200
    stale = {**mark, "at": "2025-01-01T10:00:00Z", "location_id": s["store"]["id"]}
    sync = (await client.post(f"{base}/sync", json={"scans": [stale, mark]})).json()
    assert [r["result"] for r in sync["results"]] == ["error", "again"]
    assert (await client.get(f"{base}/items")).json()["items"][0]["found_location_id"] == room
    assert (await client.get(f"{API}/lookup", params={"code": "/inventory/a/" + "-" * 36})).status_code == 404


async def test_count_list_loads_locations_and_people_together(client, app):
    from app.models import InvCount

    s = await setup(client, app)
    async with app.state.session_maker() as db:
        db.add_all(InvCount(no=f"TEST-{i}", location_id=s["room"]["id"], resp_id=s["p1"]["id"]) for i in range(40))
        await db.commit()
    queries, stop = _count_sql(app)
    try:
        page = (await client.get(f"{API}/counts")).json()
    finally:
        stop()
    assert page["total"] == 40 and queries[0] < 20
    assert all(r["location"] == s["room"]["path"] and r["resp"] == s["p1"]["name"] for r in page["items"])


async def test_auto_number_skips_manual_suffixes_and_grows_when_full(app):
    from app.inventory import core as C
    from app.services.settings import InventorySettings

    cfg = InventorySettings(inv_prefix="TEST_%", inv_digits=3)
    async with app.state.session_maker() as db:
        db.add_all(InvAsset(inv_no=f"TEST_%Z{i:02d}") for i in range(20))
        db.add_all(InvAsset(inv_no=n) for n in ("TEST_%012", "TEST_%1001", "TEST-A999"))
        await db.flush()
        assert await C.next_inv_no(db, cfg) == "TEST_%013"
        db.add(InvAsset(inv_no="TEST_%998"))
        await db.flush()
        assert await C.next_inv_no(db, cfg) == "TEST_%999"
        assert await C.next_inv_nos(db, cfg, 3) == ["TEST_%1002", "TEST_%1003", "TEST_%1004"]
        db.add_all(InvAsset(inv_no=n) for n in ("TEST_%999", "TEST_%1000"))
        await db.flush()
        assert await C.next_inv_no(db, cfg) == "TEST_%1002"
