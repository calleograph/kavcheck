"""Загрузка базы endoflife.date как источника подсистемы баз: условный запрос (ETag), записываются только изменившиеся продукты, при сбое остаётся прежняя копия."""
import copy
import json
from pathlib import Path

import httpx
from sqlalchemy import func, select

from app.models import EolProduct, EolRelease, VdbSource
from app.vdb import store
from app.vdb.fetch import Http
from app.vdb.sync import VdbSync

DOC = json.loads((Path(__file__).parent / "fixtures" / "eol_sample.json").read_text(encoding="utf-8"))


def make(app, state: dict):
    async def nosleep(_s):
        return None

    def handler(req: httpx.Request) -> httpx.Response:
        state["calls"] = state.get("calls", 0) + 1
        state["inm"] = req.headers.get("if-none-match", "")
        if state.get("fail"):
            return httpx.Response(503, text="maintenance")
        if state["inm"] == state["etag"]:
            return httpx.Response(304)
        return httpx.Response(200, json=state["doc"], headers={"etag": state["etag"]})
    return VdbSync(app.state.session_maker, app.state.settings, app.state.settings_svc, app.state.journal, http_factory=lambda key: Http(transport=httpx.MockTransport(handler), sleep=nosleep), sleep=nosleep)


async def counts(app):
    async with app.state.session_maker() as db:
        return (int((await db.execute(select(func.count()).select_from(EolProduct))).scalar_one()), int((await db.execute(select(func.count()).select_from(EolRelease))).scalar_one()),
                (await db.get(VdbSource, "eol")))


async def test_incremental_load_etag_changes_removals_and_failure_keeps_old_copy(app):
    async with app.state.session_maker() as db:
        await store.ensure_sources(db)
    st = {"doc": copy.deepcopy(DOC), "etag": '"v1"'}
    sync = make(app, st)
    assert await sync.run_source("eol", "manual")
    n, rel, src = await counts(app)
    assert n == len(DOC["result"]) and rel > 100 and src.status == "ok" and src.records == n and src.cursor["etag"] == '"v1"'
    # ничего не изменилось: условный запрос, 304, записей не затронуто
    assert await sync.run_source("eol", "schedule") and st["inm"] == '"v1"'
    # Утерянная при восстановлении ветка должна восстановиться даже при неизменном ETag и хэше продукта.
    async with app.state.session_maker() as db:
        await db.delete(await db.scalar(select(EolRelease).limit(1)))
        await db.commit()
    assert await sync.run_source("eol", "schedule") and not st["inm"]
    assert (await counts(app))[1] == rel
    # изменился один продукт и исчез другой: переписывается один, удаляется один
    st["doc"] = copy.deepcopy(DOC)
    st["doc"]["result"] = [p for p in st["doc"]["result"] if p["name"] != "mysql"]
    st["doc"]["total"] = len(st["doc"]["result"])
    next(p for p in st["doc"]["result"] if p["name"] == "php")["label"] = "PHP (изм.)"
    st["etag"] = '"v2"'
    assert await sync.run_source("eol", "schedule")
    async with app.state.session_maker() as db:
        names = set((await db.execute(select(EolProduct.name))).scalars())
        php = await db.get(EolProduct, "php")
        src = await db.get(VdbSource, "eol")
    assert "mysql" not in names and php.label == "PHP (изм.)" and src.cursor["added"] == 0 and src.cursor["removed"] == 1 and src.records == n - 1
    # сайт недоступен: загрузка помечена ошибкой, прежняя копия остаётся и используется
    st["fail"] = True
    assert not await sync.run_source("eol", "schedule")
    n2, _rel2, src = await counts(app)
    assert n2 == n - 1 and src.status == "error" and src.last_error and src.last_ok_at
    # документ неверного формата тоже не портит копию
    st["fail"], st["doc"], st["etag"] = False, {"result": "это не список продуктов"}, '"v3"'
    assert not await sync.run_source("eol", "schedule")
    assert (await counts(app))[0] == n - 1


async def test_offline_file_admin_validation_and_next_network_update(app, client, monkeypatch):
    from app.api.vdb import MAX_UPLOAD
    from app.vdb.sync import upload_path
    from tests.conftest import login

    async with app.state.session_maker() as db:
        await store.ensure_sources(db)
        for source in await db.scalars(select(VdbSource)):
            source.enabled = False
        await db.commit()
    url = "/api/v1/vdb/sources/eol/upload"
    raw = json.dumps(DOC).encode()
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.post(url, content=raw)).status_code == 403
    await login(client, "admin", "Admin-Passw0rd-123")
    sources = (await client.get("/api/v1/vdb/sources")).json()["items"]
    assert {s["key"] for s in sources if s["upload"]} == {"eol", "bdu", "kev", "ovaldb"}
    assert (await client.post(url.replace("/eol/", "/nvd/"), content=raw)).status_code == 404
    path = upload_path(app.state.settings, "eol")
    assert (await client.post(url, content=b"{}")).status_code == 422
    with monkeypatch.context() as patch:
        patch.setitem(MAX_UPLOAD, "eol", 200)
        assert (await client.post(url, content=raw)).status_code == 413
    assert not path.exists() and not list(path.parent.glob("*.part"))
    net = {"doc": DOC, "etag": '"online"'}
    sync = make(app, net)
    assert await sync.run_source("eol", "manual")
    n, rel, first = await counts(app)
    assert n == len(DOC["result"]) and net["calls"] == 1
    # Неуспешная замена не меняет ни локальную базу, ни условие следующего запроса.
    for bad in [{"total": 999}, {"generated_at": "2000-01-01T00:00:00Z"},
                {"result": [*DOC["result"][:-1], dict(DOC["result"][-1], links={"html": "file:///example"})]},
                {"result": [DOC["result"][0]] * n}, {"result": [*DOC["result"][:-1], {"name": "sample", "releases": []}]}]:
        assert (await client.post(url, json={**DOC, **bad})).status_code == 202
        assert (await client.post(url, content=raw)).status_code == 409
        await sync.tick()
        n2, rel2, src = await counts(app)
        assert not path.exists() and src.status == "error" and src.last_error
        assert (n2, rel2, src.data_ver, src.cursor) == (n, rel, first.data_ver, first.cursor)
    doc = copy.deepcopy(DOC)
    doc["result"][0]["label"] = "Example"
    assert (await client.post(url, json=doc)).status_code == 202
    await sync.tick()
    _, _, local = await counts(app)
    assert net["calls"] == 1 and local.channel == "file" and local.status == "ok" and not local.enabled
    assert local.data_ver == first.data_ver + 1 and local.cursor["etag"] == ""
    assert await sync.run_source("eol", "schedule") and net["calls"] == 2 and not net["inm"]
    _, _, online = await counts(app)
    assert online.channel == "api" and online.cursor["etag"] == net["etag"]


async def test_eol_large_drop_and_late_error_rollback(app, monkeypatch):
    from app.eol import sync as eol_sync

    async with app.state.session_maker() as db:
        await store.ensure_sources(db)
    products = [{"name": f"example-{i}", "releases": [{"name": "1"}]} for i in range(90)]
    st = {"doc": {"result": products}, "etag": '"a"'}
    sync = make(app, st)
    assert await sync.run_source("eol", "manual")
    n, rel, src = await counts(app)
    st.update(doc={"result": products[:40]}, etag='"b"')
    assert not await sync.run_source("eol", "manual")
    assert "слишком мало" in (await counts(app))[2].last_error
    st.update(doc={"result": [dict(p, label="Modified") for p in products]}, etag='"c"')
    write = eol_sync.write_products

    async def interrupted(*args, **kwargs):
        await write(*args, **kwargs)
        raise eol_sync.EolFormatError("Обработка прервана")

    monkeypatch.setattr(eol_sync, "write_products", interrupted)
    assert not await sync.run_source("eol", "manual")
    n2, rel2, after = await counts(app)
    assert after.status == "error" and "Обработка прервана" in after.last_error
    assert (n2, rel2, after.data_ver, after.cursor) == (n, rel, src.data_ver, src.cursor)
    async with app.state.session_maker() as db:
        assert (await db.get(EolProduct, "example-0")).label == "example-0"
