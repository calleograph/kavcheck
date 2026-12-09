"""Разрешение учётного города по существующим площадкам, зонам и AD."""
from __future__ import annotations

import asyncio
import gzip
import json
import logging
import re
from collections import defaultdict
from functools import lru_cache
from math import isfinite
from pathlib import Path
from unicodedata import normalize
from uuid import UUID

from sqlalchemy import and_, or_, select, tuple_

from ..adaudit.city import cities_for_owners
from ..models import InvAsset, InvAssetCity, InvLocation, InvPerson, InvRef, Zone, ZonePin, utcnow
from ..services.jobs import JOBS
from ..services.resources import RES
from . import geography as G

BATCH = 200
POINT_CREDIT = "GeoNames — https://www.geonames.org/ · CC BY 4.0 — https://creativecommons.org/licenses/by/4.0/"
ORIGINS = {"location": "Учётная площадка", "zone": "Зона ответственности", "ad": "Город сотрудника в AD",
           "rule": "Правило принадлежности или филиал"}
FIELDS = ("city", "country", "region", "origin", "basis", "lat", "lon", "geonames", "source_id", "asset_version")
log = logging.getLogger(__name__)


def city_key(value: str) -> str:
    value = normalize("NFKC", value).strip().casefold().replace("ё", "е")
    return " ".join(re.sub(r"^(?:г\.|город\s+)", "", value).split())


@lru_cache(maxsize=1)
def gazetteer():
    with gzip.open(Path(__file__).with_name("data") / "geonames-cities.json.gz", "rt", encoding="utf-8") as file:
        countries, regions, cities = json.load(file)
    index = defaultdict(set)
    for names, lat, lon, cc, admin in cities:
        for name in names:
            if key := city_key(name):
                index[key].add((lat, lon, cc, admin))
    country_keys = {city_key(value): cc for cc, value in countries.items()}
    country_keys.update({"россия": "RU", "российская федерация": "RU", "рф": "RU"})
    return index, countries, regions, country_keys


def lookup(name: str, country: str = "", region: str = "") -> dict:
    key = city_key(name)
    if key in ("мо", "московская область") or (len(key) <= 2 and not country):
        return {}
    index, countries, regions, country_keys = gazetteer()
    points = index.get(key, ())
    iso = country.upper() if country.upper() in countries else country_keys.get(city_key(country))
    if country:
        points = [p for p in points if p[2] == iso]
    if region and len(points) > 1:
        points = [p for p in points if city_key(region) in {city_key(v) for v in regions.get(f"{p[2]}.{p[3]}", [])}]
    places = {(lat, lon, cc, admin) for lat, lon, cc, admin in points}
    if len(places) != 1:
        return {}
    lat, lon, cc, admin = next(iter(places))
    return {"lat": lat, "lon": lon, "country": country or countries.get(cc, ""),
            "region": region or regions.get(f"{cc}.{admin}", [""])[0], "geonames": True}


def named(name, origin, basis="", *, country="", region="", coord=None, source_id=None):
    if not name or not (name := " ".join(name.split())):
        return None
    if not country and "," in name:
        label, _, suffix = name.rpartition(",")
        _, known_countries, _, country_keys = gazetteer()
        if label.strip() and (suffix.strip().upper() in known_countries or city_key(suffix) in country_keys):
            name, country = label.strip(), suffix.strip()
    if city_key(name) == "мо" or (city_key(name) == "mo" and country.upper() in ("RU", "RUSSIA", "РОССИЯ")):
        name, country = "Московская область", "Россия"
        region = ""
    data = {"city": name[:200], "lat": None, "lon": None, "region": region[:200], "country": country[:200],
            "origin": origin, "basis": basis[:300], "geonames": False, "source_id": source_id}
    if coord is None:
        data.update(lookup(name, country, region))
    else:
        data["lat"], data["lon"] = coord
    return data


def coordinates(location):
    lat, lon = (location.data or {}).get("lat"), (location.data or {}).get("lon")
    if all(type(v) in (float, int) and isfinite(v) for v in (lat, lon)) and -90 <= lat <= 90 and -180 <= lon <= 180:
        return lat, lon
    return None


def from_location(location_id, locations, origin, basis="", source_id=None):
    loc = locations.get(location_id)
    if loc is None or not loc.active:
        return None
    lineage = [locations.get(int(k)) for k in loc.ids_path.split("/") if k.isdecimal()]
    if loc not in lineage:
        lineage.append(loc)
    places = {x.kind: x for x in lineage if x is not None and x.active}
    city = places.get("city")
    if city is None:
        return None
    point = coordinates(loc) or coordinates(city)
    return named(city.name, origin, basis or city.path or city.name, coord=point, source_id=source_id,
                 country=places["country"].name if "country" in places else "",
                 region=places["region"].name if "region" in places else "")


def inferred_name(value, origin, basis, source_id=None, *, country=""):
    # Название целиком или город в скобках/через явный разделитель. По подстроке города не угадываем.
    candidates = [named(part.strip(), origin, basis, source_id=source_id, country=country)
                  for part in [value, *re.split(r"\s+[—–/-]\s+|[()/,]", value)]]
    matches = {(item["lat"], item["lon"]): item for item in reversed(candidates) if item and item["geonames"]}
    return next(iter(matches.values())) if len(matches) == 1 else None


async def prepare(db, assets, now):
    by_id = {a.id: a for a in assets}
    prepared = {}
    locations = {row.id: row for row in await db.scalars(select(InvLocation))}
    countries = {row.name for row in locations.values() if row.active and row.kind == "country"}
    default_country = next(iter(countries)) if len(countries) == 1 else ""
    hosts = {(a.ksc_source_id, a.ksc_host_id): a.id for a in assets
             if a.ksc_link == "confirmed" and a.ksc_source_id and a.ksc_host_id is not None and not a.zone_id}
    pins = {}
    if hosts:
        rows = await db.execute(select(ZonePin.source_id, ZonePin.host_id, ZonePin.zone_id)
                                .where(tuple_(ZonePin.source_id, ZonePin.host_id).in_(hosts)))
        pins = {hosts[s, h]: z for s, h, z in rows}
    proposals = await G.placement_proposals(db, by_id, now, ("zone_id", "location_id"), include_saved_zones=True)
    zone_ids = {i: a.zone_id or pins.get(i) or (UUID(value[0]) if (value := proposals.get(i, {}).get("zone_id")) else None)
                for i, a in by_id.items()}
    zones = {z.id: z for z in await db.scalars(select(Zone).where(
        Zone.id.in_(set(zone_ids.values()) - {None}), Zone.enabled.is_(True)))}
    for i, a in by_id.items():
        z = zones.get(zone_ids[i])
        if z is None:
            continue
        scope = None if a.zone_id else a.ksc_source_id
        explicit = named(z.city, "zone", z.name, source_id=scope)
        if explicit and explicit["lat"] is None and not explicit["country"] and default_country:
            explicit.update(lookup(explicit["city"], default_country))
        if result := (from_location(z.city_location_id, locations, "zone", z.name, scope)
                      or explicit or inferred_name(z.name, "zone", z.name, scope, country=default_country)):
            prepared[i] = result
    for i, a in by_id.items():
        if i not in prepared and (result := from_location(a.location_id, locations, "location")):
            prepared[i] = result

    remaining = {i: a for i, a in by_id.items() if i not in prepared}
    people_ids = {person for a in remaining.values() for person in (a.user_id, a.owner_id) if person}
    people = list(await db.scalars(select(InvPerson).where(InvPerson.id.in_(people_ids), InvPerson.active.is_(True)))) if people_ids else []
    ad = await cities_for_owners(db, people) if people else {}
    branches = {b.id: b.name for b in await db.scalars(select(InvRef).where(
        InvRef.id.in_({a.branch_id for a in remaining.values() if a.branch_id}), InvRef.kind == "branch", InvRef.active.is_(True)))}
    for i, a in remaining.items():
        person = ad.get(a.user_id) or ad.get(a.owner_id)
        if person:
            basis = "Пользователь карточки" if a.user_id in ad else "Владелец карточки"
            prepared[i] = named(person["city"], "ad", basis, country=person["country_code"] or default_country, region=person["region"])
        elif (prop := proposals.get(i, {}).get("location_id")) and (result := from_location(
                prop[0], locations, "rule", "Правило принадлежности", a.ksc_source_id)):
            prepared[i] = result
        elif (branch := branches.get(a.branch_id)) and (result := inferred_name(branch, "rule", branch, country=default_country)):
            prepared[i] = result
    return prepared


def selection(source_ids):
    row = InvAssetCity
    clauses = [row.asset_id == InvAsset.id, row.asset_version == InvAsset.version]
    if source_ids is not None:
        clauses.append(or_(row.source_id.is_(None), row.source_id.in_(source_ids)))
    return and_(*clauses)


def output(row):
    if not row:
        return None
    return {"city": row.city, "country": row.country, "region": row.region, "source": row.origin,
            "basis": row.basis, "lat": row.lat, "lon": row.lon}


async def collect(sm, lease):
    cursor = total = 0
    while True:
        async with sm() as db:
            assets = list(await db.scalars(select(InvAsset).where(InvAsset.id > cursor).order_by(InvAsset.id).limit(BATCH)))
            if not assets:
                return total
            cursor = assets[-1].id
            fresh = await prepare(db, assets, utcnow())
            ids = [a.id for a in assets]
            rows = {r.asset_id: r for r in await db.scalars(select(InvAssetCity).where(InvAssetCity.asset_id.in_(ids)))}
            for a in assets:
                row, data = rows.get(a.id), fresh.get(a.id)
                if data:
                    data = {**data, "asset_version": a.version}
                    if row is None:
                        db.add(InvAssetCity(asset_id=a.id, **data))
                    else:
                        for field in FIELDS:
                            setattr(row, field, data[field])
                    total += 1
                elif row is not None:
                    await db.delete(row)
            await lease.fence(db)
            await db.commit()
        await lease.stage("Учётные города", str(cursor))
        await RES.breathe("учётные города")


async def loop(sm):
    while True:
        try:
            async with JOBS.run_heavy("inv_cities", "", task="учётные города оборудования") as lease:
                if lease is not None:
                    await collect(sm, lease)
        except Exception:
            log.exception("Не удалось пересчитать учётные города оборудования")
        await asyncio.sleep(300)
