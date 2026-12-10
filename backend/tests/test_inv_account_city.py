"""Учётный город уже сохранённых карточек и единый отбор карты и отчёта."""
from uuid import uuid4

from app.inventory import cities
from app.models import InvAsset, InvAssetCity, InvGeo, InvLocation, KscSource, Zone, ZonePin, utcnow
from app.reports import quick, quick_export
from tests.test_inv_geography import GEO
from tests.test_inventory import setup


class Lease:
    async def fence(self, db):
        assert db.in_transaction()

    async def stage(self, stage, progress):
        assert stage and int(progress) > 0


async def test_existing_assets_get_city_without_ksc_network_coordinates(client, app, monkeypatch, tmp_path):
    cfg = await setup(client, app)
    source = uuid4()
    now = utcnow()
    async with app.state.session_maker() as db:
        db.add(KscSource(id=source, name="Пример", host="ksc.example.local", database="EXAMPLE", username="example"))
        city = InvLocation(kind="city", name="Учётный город", path="Учётный город", data={"lat": 11.5, "lon": -17.5})
        zone = Zone(name="Пример зоны", city="Париж, FR")
        title_zone = Zone(name="Филиал (Краснодар)")
        db.add_all([city, zone, title_zone])
        await db.flush()
        office = InvLocation(kind="building", name="Офис", ids_path=f"/{city.id}/")
        db.add(office)
        await db.flush()
        common = {"cls": "workstation", "type_id": cfg["t"]["workstation"], "user_id": cfg["p1"]["id"]}
        place = InvAsset(inv_no="EXAMPLE-001", location_id=office.id, zone_id=zone.id, resp_id=cfg["p1"]["id"],
                         ksc_source_id=source, ksc_host_id=16, ksc_link="confirmed", **common)
        pinned = InvAsset(inv_no="EXAMPLE-002", ksc_source_id=source, ksc_host_id=15, ksc_link="confirmed", **common)
        from_ad = InvAsset(inv_no="EXAMPLE-003", **common)
        from_title = InvAsset(inv_no="EXAMPLE-004", zone_id=title_zone.id, **common)
        only_location = InvAsset(inv_no="EXAMPLE-005", location_id=office.id, **common)
        mo = InvAsset(inv_no="EXAMPLE-006", user_id=cfg["p2"]["id"], cls="workstation", type_id=cfg["t"]["workstation"])
        db.add_all([place, pinned, from_ad, from_title, only_location, mo])
        await db.flush()
        aid = pinned.id
        db.add(ZonePin(source_id=source, host_id=15, zone_id=zone.id))
        db.add(InvGeo(asset_id=aid, source_id=source, host_id=15, checked_at=now, observed_at=now,
                      evidence={"addresses": [{"kind": "connection", "ip": "192.0.2.22"}]},
                      result={"status": "unknown", "reason": "private"}))
        db.add(InvGeo(asset_id=place.id, source_id=source, host_id=16, checked_at=now, observed_at=now, evidence={},
                      result={"status": "site", "city": "Сетевая площадка", "lat": 23, "lon": 12}))
        db.add(InvAssetCity(asset_id=mo.id, asset_version=mo.version, city="МО", origin="ad",
                            country="France", lat=48.96, lon=2.88, geonames=True))
        await db.commit()

    async def ad_lookup(db, people):
        return {cfg["p1"]["id"]: {"city": "Берлин", "country_code": "DE", "region": ""},
                cfg["p2"]["id"]: {"city": "МО", "country_code": "", "region": ""}}

    monkeypatch.setattr(cities, "cities_for_owners", ad_lookup)
    assert await cities.collect(app.state.session_maker, Lease()) == 6
    page = (await client.get(GEO)).json()
    assert page["with_coordinates"] == page["with_account_coordinates"] == 5
    assert page["with_account_city"] == 6
    assert page["geonames_attribution"]
    assert {row["account_city"]["source"] for row in page["items"]} == {"location", "zone", "ad"}
    assert page["items"][0]["account_city"]["city"] == "Париж"
    assert page["items"][0]["city"] == "Сетевая площадка"
    assert page["items"][1]["account_city"]["city"] == "Париж"
    assert page["items"][1]["reason"] == "private"
    assert page["items"][2]["account_city"]["city"] == "Берлин"
    assert page["items"][3]["account_city"]["city"] == "Краснодар"
    assert page["items"][4]["account_city"]["city"] == "Учётный город"
    assert page["items"][5]["account_city"]["city"] == "Московская область"
    assert page["items"][5]["account_city"]["lat"] is None
    point = next(row for row in page["groups"] if row["city"] == "Париж")
    assert point["point_basis"] == "account" and point["lat"] is not None and point["n"] == 2
    filters = {"point_basis": "account", "city": "Париж", "account_city_source": "zone"}
    assert (await client.get(GEO, params=filters)).json()["total"] == 2
    assert (await client.get(f"{GEO}/assets/{aid}")).json()["account_city"]["city"] == "Париж"
    ctx = quick.Ctx(source_name="Инвентаризация", activity_days=0, sm=app.state.session_maker)
    doc = await quick.build("quick_inv", None, {"view": "geography", "geography": filters}, ctx)
    row = doc["tables"][0]["rows"][0]
    assert row["account_city"] == "Париж" and row["city"] == "Сетевая площадка"
    assert cities.POINT_CREDIT in doc["notes"] and '<a href="https://www.geonames.org/">GeoNames</a>' in quick_export.render_html(doc)
    path = tmp_path / "geography.csv"
    quick_export.write_csv_main(path, doc)
    assert "GeoNames" in path.read_text(encoding="utf-8-sig")
    denied = await quick.build("quick_inv", None, {"view": "geography", "geography": filters, "geo_source_ids": []}, ctx)
    assert [r["inv_no"] for r in denied["tables"][0]["rows"]] == ["EXAMPLE-001"]

    registry = "/api/v1/inv/assets"
    account_filter = {"city_q": "ариж", "resp_q": "ервый"}
    listed = (await client.get(registry, params=account_filter)).json()
    assert listed["total"] == 1 and listed["items"][0]["account_city"] == "Париж"
    report = await client.post("/api/v1/quick/preview", json={"kind": "quick_inv", "params": {"view": "registry", **account_filter}})
    assert report.status_code == 200 and report.json()["items"][0]["account_city"] == "Париж"
    assert report.json()["items"][0]["resp"] == "Сотрудник Первый"


def test_gazetteer_requires_ambiguity_to_be_resolved():
    assert not cities.lookup("Springfield", "US")
    assert cities.lookup("Париж", "FR")["lat"] > 48
    assert not cities.lookup("Париж", "ZZ")
    assert not cities.lookup("МО", "FR")


def test_moscow_aliases_share_one_place_without_overriding_foreign_cities():
    for name, country in [("Москва", ""), ("г.Москва-офис (очно)", ""), ("МСК", ""),
                          ("г Москва", ""), ("Moscow", "RU"), ("Москва, RU", "")]:
        result = cities.named(name, "zone", "Исходное значение", country=country)
        assert (result["city"], result["country"], result["region"]) == ("Москва", "Россия", "Москва")
        assert 55 < result["lat"] < 56 and 37 < result["lon"] < 38
    foreign = cities.named("Moscow", "location", country="US")
    assert foreign["country"] == "US" and foreign["lon"] < 0
    assert cities.named("Москва", "location", region="Idaho")["lon"] < 0
    assert cities.named("Московский", "location")["city"] == "Московский"
    assert cities.named("Московская область", "ad")["lat"] is None
    precise = cities.named("МСК", "location", coord=(55.8, 37.7))
    assert precise["lat"] == 55.8 and not precise["geonames"]


async def test_moscow_legacy_cards_group_filter_and_report_together(client, app):
    cfg = await setup(client, app)
    async with app.state.session_maker() as db:
        for index, label in enumerate(["Москва", "г.Москва-офис (очно)", "Москва, RU"]):
            zone = Zone(name=f"Пример зоны {index}", city=label)
            db.add(zone)
            await db.flush()
            asset = InvAsset(inv_no=f"EXAMPLE-{index}", zone_id=zone.id, cls="workstation", type_id=cfg["t"]["workstation"])
            db.add(asset)
            await db.flush()
            db.add(InvAssetCity(asset_id=asset.id, asset_version=asset.version, city=label, origin="zone"))
        await db.commit()
    assert await cities.collect(app.state.session_maker, Lease()) == 3
    page = (await client.get(GEO, params={"country": "Россия", "region": "Москва", "city": "Москва"})).json()
    assert page["total"] == 3 and len(page["groups"]) == 1 and page["groups"][0]["n"] == 3
    assert all(row["account_city"]["city"] == "Москва" for row in page["items"])
    card = (await client.get(f"{GEO}/assets/{page['items'][0]['id']}")).json()
    assert card["account_city"]["city"] == "Москва"
    ctx = quick.Ctx(source_name="Инвентаризация", activity_days=0, sm=app.state.session_maker)
    doc = await quick.build("quick_inv", None, {"view": "geography", "geography": {"city": "Москва"}}, ctx)
    assert [r["account_city"] for r in doc["tables"][0]["rows"]] == ["Москва"] * 3
