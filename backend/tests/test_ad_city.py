"""Снимок города AD читается по точной личности и переживает сбой каталога."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import UUID, uuid4

from app.ad import client as A
from app.ad import filters as F
from app.adaudit import city as C
from app.auth.ldap import LdapConfig
from app.models import AdCityIdentity, LdapConnection
from app.services.jobs import JOBS
from tests.ad_fake import BASE, Dir, user

NOW = datetime(2026, 12, 9, tzinfo=timezone.utc)
DOMAIN = "corp.example.local"
HOST = f"dc1.{DOMAIN}"


def person(id_, *, login="", mail="", key=""):
    return SimpleNamespace(id=id_, login=login, email=mail, ext_key=key, active=True)


async def test_city_uses_l_and_exact_identity_and_keeps_last_good(app, monkeypatch):
    cfg = LdapConfig(id=str(uuid4()), host=HOST, base_dn=BASE, domain_dns=DOMAIN, netbios="EXAMPLE")
    connection_id = UUID(cfg.id)
    sm = app.state.session_maker
    JOBS.configure(sm, ttl=60)
    async with sm() as db:
        db.add(LdapConnection(id=connection_id, name="Example domain", host=HOST, base_dn=BASE, domain_dns=DOMAIN, netbios="EXAMPLE"))
        await db.commit()
    a = user("Example One", "one", "one@example.local", l=" Москва ", c="ru", st=" Москва ", physicalDeliveryOfficeName="Другой город")
    b = user("Example Two", "two", "shared@example.local", l="Казань", c="RU", st="Татарстан")
    c = user("Example Three", "three", "shared@example.local", physicalDeliveryOfficeName="Офис")
    d = user("Example Four", "four", "four@example.local", c="RU", st="Moscow")
    directory = Dir([a, b, c, d])
    partial = False

    def search(cfg, base, flt, attrs, **opts):
        assert attrs == ["objectGUID", "userPrincipalName", "mail", "sAMAccountName", "l", "c", "st"]
        rows, _ = directory.search(base, flt, attrs, max_n=opts["max_n"])
        return rows, partial

    monkeypatch.setattr(A, "run_search", search)
    await C.refresh(sm, cfg, None, NOW)
    guid = F.first(F.values(directory.render(a, ["objectGUID"])), "objectGUID")
    people = [
        person(1, key=f"ad:{guid.upper()}", mail="shared@example.local"),
        person(2, login=f"ONE@{DOMAIN.upper()}"),
        person(3, mail="shared@example.local"),
        person(4, login="EXAMPLE\\one"),
        person(5, login="one"),
        person(6, login=f"three@{DOMAIN}"),
        person(7, login=f"one@{DOMAIN}", mail="shared@example.local"),
        person(8, login=f"four@{DOMAIN}"),
    ]
    good = {"city": "Москва", "country_code": "RU", "region": "Москва"}
    async with sm() as db:
        assert await C.cities_for_owners(db, people) == {1: good, 2: good, 4: good, 8: good}
        pending = LdapConnection(name="Example other", host=HOST, base_dn=BASE)
        db.add(pending)
        await db.flush()
        assert await C.cities_for_owners(db, people) == {1: good}
        await db.rollback()

    partial = True
    del directory.e[a["dn"].lower()]
    await C.refresh(sm, cfg, None, NOW + timedelta(hours=1))
    async with sm() as db:
        assert await C.cities_for_owners(db, people) == {1: good, 2: good, 4: good, 8: good}
        conn = await db.get(LdapConnection, connection_id)
        conn.base_dn = f"OU=Other,{BASE}"
        await db.commit()
        assert await C.cities_for_owners(db, people) == {}
        old = await db.get(AdCityIdentity, (connection_id, guid))
        assert old.city == "Москва"
