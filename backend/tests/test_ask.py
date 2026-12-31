import json

from app import llm
from app.ask import agent, tools

from .conftest import login


def _hosts(title="Компьютеры"):
    return tools.table(title, [{"host_id": 7, "name": "WS-ACC-01", "ip": "192.0.2.7", "os": "Windows 10", "owner": {"name": "Иванов Иван"}}], tools.HOST_COLUMNS, lambda h: "/hosts/7")


async def test_agent_hides_names_from_external_model_and_restores_them():
    sent = []
    replies = iter(['{"tool":"computers","args":{"text":"Иванов"}}', '{"tool":"computer","args":{"host_id":"7","text":"<ПК-1>"}}', '{"answer":"У <человек-1> компьютер <ПК-1> (<IP-1>)."}'])
    calls = []

    async def send(system, user):
        sent.append(user)
        return next(replies)

    async def run(name, args):
        calls.append((name, args))
        return [_hosts()]

    aliases = agent.Aliases({}, enabled=True)
    text, tables = await agent.answer("Какой компьютер у Иванова? password=hunter2", [], aliases, send, run)
    assert text == "У Иванов Иван компьютер WS-ACC-01 (192.0.2.7)."
    assert calls[1] == ("computer", {"host_id": "7", "text": "WS-ACC-01"})          # обозначение в аргументах возвращено в имя
    assert all(x not in "".join(sent) for x in ("WS-ACC-01", "192.0.2.7", "Иванов Иван", "hunter2")) and "host_id: 7" in sent[1]
    assert len(tables) == 2 and tables[0]["rows"][0][0] == "WS-ACC-01"              # оператор видит настоящие данные
    # следующий вопрос: известные имена в тексте и истории тоже скрываются
    again = agent.Aliases(aliases.map, enabled=True)
    assert again.hide("что с ws-acc-01?") == "что с <ПК-1>?"
    assert "WS-ACC-01" in agent.render([_hosts()], agent.Aliases({}, enabled=False))


async def test_agent_stops_after_step_limit_and_accepts_plain_text():
    async def loop(system, user):
        return "Нужно уточнить." if "Больше инструменты" in user else '{"tool":"computers","args":{}}'

    async def run(name, args):
        return []

    text, _ = await agent.answer("?", [], agent.Aliases({}, True), loop, run)
    assert text == "Нужно уточнить."


async def test_chat_sessions_are_private_and_tools_use_own_rights(client, app, monkeypatch):
    replies = []

    async def fake(cfg, system, user, **kw):
        replies.append(user)
        return '{"tool":"vulnerabilities","args":{"text":"example"}}' if "РЕЗУЛЬТАТ" not in user else json.dumps({"answer": "Ничего не найдено."}, ensure_ascii=False)

    monkeypatch.setattr(llm, "chat", fake)
    await login(client, "viewer", "Viewer-Passw0rd-123")
    assert (await client.post("/api/v1/ask", json={"text": "привет"})).status_code == 403
    await client.post("/api/v1/auth/logout")
    await login(client, "admin", "Admin-Passw0rd-123")
    assert (await client.post("/api/v1/ask", json={"text": "привет"})).status_code == 409          # модель не подключена
    assert (await client.post("/api/v1/llm/profiles", json={"name": "П", "config": {"base_url": "http://llm.example.local/v1", "model": "m"}})).status_code == 201
    r = (await client.post("/api/v1/ask", json={"text": "есть уязвимости example?"})).json()
    reply = r["messages"][1]
    assert reply["text"] == "Ничего не найдено." and reply["tables"][0]["title"].startswith("База уязвимостей")   # инструмент прошёл через настоящий API с правами пользователя
    assert "всего 0" in replies[1]
    again = (await client.post("/api/v1/ask", json={"text": "а ещё?", "session_id": r["session_id"]})).json()
    assert again["session_id"] == r["session_id"] and "есть уязвимости example?" in replies[2]
    assert len((await client.get(f"/api/v1/ask/sessions/{r['session_id']}")).json()["messages"]) == 4
    await client.post("/api/v1/auth/logout")
    client.headers.pop("X-CSRF-Token", None)
    async with app.state.session_maker() as db:
        from app.services import local_admin as la

        await la.create_local(db, "second", "Second-Passw0rd-123", role="analyst", must_change=False)
        await db.commit()
    await login(client, "second", "Second-Passw0rd-123")
    assert (await client.get("/api/v1/ask/sessions")).json()["items"] == []
    assert (await client.get(f"/api/v1/ask/sessions/{r['session_id']}")).status_code == 404
    assert (await client.delete(f"/api/v1/ask/sessions/{r['session_id']}")).status_code == 404
