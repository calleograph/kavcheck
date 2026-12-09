"""Каталог ОС читает только опубликованные снимки в доступной области."""
from datetime import timedelta
from ipaddress import IPv4Address

from sqlalchemy import select

from app.models import EolOsLabel, KscSource, User, ZcHost, ZcSource, utcnow
from tests.conftest import login

CATALOG = "/api/v1/catalog/os"


async def test_os_inventory_scope_versions_and_computers(client, app):
    now = utcnow()
    async with app.state.session_maker() as db:
        one = KscSource(name="Primary", host="primary.example.local", database="Example", username="reader", position=1)
        two = KscSource(name="Secondary", host="secondary.example.local", database="Example", username="reader", position=2)
        duplicate = KscSource(name="Duplicate", host=one.host, database=one.database, username="reader", position=3)
        hidden = KscSource(name="Restricted", host="hidden.example.local", database="Example", username="reader", position=4)
        pending = KscSource(name="Pending", host="pending.example.local", database="Example", username="reader", position=5)
        db.add_all([one, two, duplicate, hidden, pending])
        await db.flush()
        db.add_all([ZcSource(source_id=s.id, gen=2, built_at=now) for s in (one, two, duplicate, hidden)])

        def host(src, hid, name, os_name, version, platform="Windows", *, gen=2, active=True):
            ip = f"192.0.2.{hid}"
            db.add(ZcHost(source_id=src.id, host_id=hid, gen=gen, name=name, os=os_name, active=active, ip_num=int(IPv4Address(ip)),
                          last_connected=now if active else now - timedelta(days=180),
                          data={"os_version": version, "platform": platform, "group": "Example Lab",
                                "fqdn": name + ".example.local"}))

        host(one, 1, "example-a", "Microsoft Windows 10", "10.0 (19045)")
        host(one, 1, "example-archived-generation", "Microsoft Windows 10", "10.0 (1234)", gen=1)
        host(one, 2, "example-legacy", "Microsoft Windows 8.1", "6.3 (9600)")
        host(one, 3, "example-linux", "Linux", "", "Linux")
        host(one, 7, "example-lts", "Ubuntu 22.04.5 LTS", "5.15", "Linux")
        host(two, 1, "example-b", "Microsoft Windows 10", "10.0 (19045)")
        host(two, 4, "example-inactive", "Microsoft Windows 10", "10.0 (19045)", active=False)
        host(duplicate, 5, "example-duplicate", "Microsoft Windows 10", "10.0 (19045)")
        host(hidden, 6, "example-hidden", "Microsoft Windows 10", "10.0 (19045)")
        db.add(EolOsLabel(source_id=one.id, host_id=3, label="Ubuntu 22.04"))
        user = (await db.scalars(select(User).where(User.username == "viewer"))).one()
        user.all_sources = False
        user.source_ids = [str(s.id) for s in (one, two, duplicate, pending)]
        hidden_id = str(hidden.id)
        await db.commit()
    await login(client, "viewer", "Viewer-Passw0rd-123")
    all_scope = {"X-Source-Id": "all"}
    params = {"platform": "windows", "sort": "build", "desc": "false"}
    page = await client.get(CATALOG, params={**params, "limit": 1}, headers=all_scope)
    assert page.status_code == 200, page.text
    assert page.json()["total"] == 2 and page.json()["items"][0]["build"] == "9600"
    states = {state["source"]: state["built_at"] for state in page.json()["states"]}
    assert set(states) == {"Primary", "Secondary", "Pending"}
    assert states["Primary"] and states["Secondary"] and states["Pending"] is None
    second = (await client.get(CATALOG, params={**params, "offset": 1, "limit": 1}, headers=all_scope)).json()
    row = second["items"][0]
    assert (row["version"], row["build"], row["computers"]) == ("10.0", "19045", 2)

    linux = (await client.get(CATALOG, params={"platform": "linux", "q": "ubuntu"}, headers=all_scope)).json()
    assert linux["total"] == 2
    assert {(r["name"], r["version"], r["build"]) for r in linux["items"]} == {("Ubuntu", "22.04", ""), ("Ubuntu", "22.04.5", "")}
    assert (await client.get(CATALOG, params={"computers_min": 3}, headers=all_scope)).json()["total"] == 0
    assert (await client.get(CATALOG, params={"computers_min": 3, "all_hosts": "true"}, headers=all_scope)).json()["total"] == 1

    release = {"release_name": row["name"], "release_version": row["version"], "release_build": row["build"],
               "release_platform": row["platform"]}
    hosts = (await client.get(f"{CATALOG}/hosts", params={**release, "sort": "name", "desc": "true"}, headers=all_scope)).json()
    assert hosts["total"] == 2
    assert [h["name"] for h in hosts["items"]] == ["example-b", "example-a"]
    filtered = (await client.get(f"{CATALOG}/hosts", params={**release, "source_name": "Secondary"}, headers=all_scope)).json()
    assert filtered["total"] == 1 and filtered["items"][0]["ip"] == "192.0.2.1"
    assert (await client.get(f"{CATALOG}/hosts", params={**release, "ip": "not-an-address"}, headers=all_scope)).status_code == 422
    assert (await client.get(CATALOG, headers={"X-Source-Id": hidden_id})).status_code == 403
