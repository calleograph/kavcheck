"""Учётный город уже сохранённых карточек и единый отбор карты и отчёта."""
from uuid import uuid4

from app.inventory import cities
from app.models import InvAsset, InvGeo, InvLocation, KscSource, Zone, ZonePin, utcnow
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
        place = InvAsset(inv_no="EXAMPLE-001", location_id=office.id, zone_id=zone.id, **common)
        pinned = InvAsset(inv_no="EXAMPLE-002", ksc_source_id=source, ksc_host_id=15, ksc_link="confirmed", **common)
        from_ad = InvAsset(inv_no="EXAMPLE-003", **common)
        from_title = InvAsset(inv_no="EXAMPLE-004", zone_id=title_zone.id, **common)
        db.add_all([place, pinned, from_ad, from_title])
        await db.flush()
        aid = pinned.id
        db.add(ZonePin(source_id=source, host_id=15, zone_id=zone.id))
        db.add(InvGeo(asset_id=aid, source_id=source, host_id=15, checked_at=now, observed_at=now,
                      evidence={"addresses": [{"kind": "connection", "ip": "192.0.2.22"}]},
                      result={"status": "unknown", "reason": "private"}))
        await db.commit()

    async def ad_lookup(db, people):
        return {cfg["p1"]["id"]: {"city": "Берлин", "country_code": "DE", "region": ""}}

    monkeypatch.setattr(cities, "cities_for_owners", ad_lookup)
    assert await cities.collect(app.state.session_maker, Lease()) == 4
    page = (await client.get(GEO)).json()
    assert page["with_coordinates"] == page["with_account_coordinates"] == page["with_account_city"] == 4
    assert page["geonames_attribution"]
    assert {row["account_city"]["source"] for row in page["items"]} == {"location", "zone", "ad"}
    assert page["items"][0]["account_city"]["city"] == "Учётный город"
    assert page["items"][1]["account_city"]["city"] == "Париж"
    assert page["items"][1]["reason"] == "private"
    assert page["items"][2]["account_city"]["city"] == "Берлин"
    assert page["items"][3]["account_city"]["city"] == "Краснодар"
    point = next(row for row in page["groups"] if row["city"] == "Париж")
    assert point["point_basis"] == "account" and point["lat"] is not None
    filters = {"point_basis": "account", "city": "Париж", "account_city_source": "zone"}
    assert (await client.get(GEO, params=filters)).json()["total"] == 1
    assert (await client.get(f"{GEO}/assets/{aid}")).json()["account_city"]["city"] == "Париж"
    ctx = quick.Ctx(source_name="Инвентаризация", activity_days=0, sm=app.state.session_maker)
    doc = await quick.build("quick_inv", None, {"view": "geography", "geography": filters}, ctx)
    row = doc["tables"][0]["rows"][0]
    assert row["account_city"] == "Париж" and row["city"] is None
    assert cities.POINT_CREDIT in doc["notes"] and '<a href="https://www.geonames.org/">GeoNames</a>' in quick_export.render_html(doc)
    path = tmp_path / "geography.csv"
    quick_export.write_csv_main(path, doc)
    assert "GeoNames" in path.read_text(encoding="utf-8-sig")
    denied = await quick.build("quick_inv", None, {"view": "geography", "geography": filters, "geo_source_ids": []}, ctx)
    assert denied["tables"][0]["rows"] == []


def test_gazetteer_requires_ambiguity_to_be_resolved():
    assert not cities.lookup("Springfield", "US")
    assert cities.lookup("Париж", "FR")["lat"] > 48
    assert not cities.lookup("Париж", "ZZ")
