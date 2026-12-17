"""Приложения мобильных устройств (KES для Android): карточка показывает их вместо пустого реестра ПО, компьютеры с Windows отдельный список не запрашивают."""
from app.ksc import queries as q
from app.ksc.driver import KscError
from tests.conftest import login

HOSTS = {7: "Android", 8: "Microsoft Windows 10 Pro"}


class Fixture:
    def __init__(self, fail=False):
        self.mobile_calls, self.fail = [], fail

    async def run(self, sql, params=None, **kwargs):
        if sql == q.HOST_ONE:
            return [{"host_id": params["id"], "name": "TAB-01", "os_name": HOSTS[params["id"]], "group_id": None}]
        if sql.startswith(q.MOBILE_APPS_ON_HOSTS.split("{ids}")[0]):
            self.mobile_calls.append(sql)
            if self.fail:
                raise KscError("timeout", "тайм-аут")
            return [{"host_id": 7, "install_id": 1, "name": "Радио", "version": "2.0", "package": "com.example.radio"},
                    {"host_id": 7, "install_id": 2, "name": None, "version": "1.0", "package": "com.example.noname"}]
        return []


async def test_card_lists_android_apps_and_skips_query_for_windows(client, app, monkeypatch):
    await login(client, "admin", "Admin-Passw0rd-123")
    s = (await client.post("/api/v1/admin/sources", json={"name": "KSC-M", "host": "m.example.local", "database": "KAV", "username": "u", "password": "p"})).json()
    await client.post("/api/v1/auth/source", json={"source_id": s["id"]})
    fx = Fixture()
    monkeypatch.setattr(app.state.sources, "client", lambda src: fx)
    card = (await client.get("/api/v1/hosts/7")).json()
    assert [(a["name"], a["package"]) for a in card["software"]] == [("Радио", "com.example.radio"), ("com.example.noname", "com.example.noname")]   # без названия — пакет
    assert card["software_note"] == "" and len(fx.mobile_calls) == 1
    assert (await client.get("/api/v1/hosts/8")).json()["software"] == [] and len(fx.mobile_calls) == 1                                       # Windows: лишнего запроса нет
    fx.fail = True
    card = (await client.get("/api/v1/hosts/7")).json()
    assert card["software"] == [] and "недоступен" in card["software_note"]                                                                  # ошибка — пояснение, а не «программ нет»
