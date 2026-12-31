"""Инструменты чата. Каждый — те же GET-запросы, что делают страницы программы, выполненные внутри процесса от имени пользователя:
права, выбранный источник и цифры совпадают с интерфейсом, изменить что-либо нельзя. Результат — плоские таблицы."""
from __future__ import annotations

from urllib.parse import quote

import httpx
from fastapi import Request

from ..ksc.protection import PROBLEMS

API = "/api/v1"
_FORWARD = ("cookie", "user-agent", "x-forwarded-for", "x-source-id", "host")
ROWS = 25


class ToolError(Exception):
    pass


async def get(request: Request, path: str, params: dict | None = None) -> dict:
    peer = (request.client.host, request.client.port) if request.client else ("127.0.0.1", 0)
    headers = {k: v for k in _FORWARD if (v := request.headers.get(k))}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=request.app, client=peer, raise_app_exceptions=False), base_url=str(request.base_url), timeout=90) as c:
        r = await c.get(API + path, params=params, headers=headers)
    if r.status_code != 200:
        detail = r.json().get("detail") if r.headers.get("content-type", "").startswith("application/json") else ""
        raise ToolError(str(detail.get("message") if isinstance(detail, dict) else detail or f"ошибка {r.status_code}")[:300])
    return r.json()


def col(title: str, value, kind: str = "") -> tuple:
    """kind — что заменять обозначением перед отправкой внешней модели: pc, ip, login, person, group."""
    return title, value, kind


def table(title: str, items: list, columns: list[tuple], link=None, total: int | None = None) -> dict:
    rows, links = [], []
    for it in items[:ROWS]:
        rows.append(["" if (v := f(it)) is None else str(v)[:300] for _, f, _ in columns])
        links.append(link(it) if link else "")
    return {"title": title, "columns": [t for t, _, _ in columns], "kinds": [k for _, _, k in columns], "rows": rows, "links": links, "total": total if total is not None else len(items)}


def _date(v) -> str:
    return str(v or "")[:16].replace("T", " ")


def _sub(it: dict, key: str, field: str):
    return (it.get(key) or {}).get(field) or ""


HOST_COLUMNS = [col("Компьютер", lambda h: h.get("name"), "pc"), col("IP", lambda h: h.get("ip"), "ip"), col("ОС", lambda h: h.get("os")), col("Группа KSC", lambda h: h.get("group"), "group"),
                col("Последняя связь", lambda h: _date(h.get("last_connected"))), col("Владелец", lambda h: _sub(h, "owner", "name"), "person"),
                col("Подразделение", lambda h: _sub(h, "owner", "department"), "group"), col("Вход в систему", lambda h: _sub(h, "user", "login"), "login")]


def _host_link(h: dict) -> str:
    return f"/hosts/{h['host_id']}"


async def computers(request, text: str = "", **_):
    d = await get(request, "/hosts", {"q": text, "activity": "all", "limit": ROWS})
    return [table(f"Компьютеры по запросу «{text}»", d["items"], HOST_COLUMNS, _host_link, d["total"])]


async def people(request, text: str = "", **_):
    d = await get(request, "/bi/people", {"q": text, "limit": 10})
    states = (("current", "сейчас"), ("past", "раньше"), ("unknown", "неизвестно"))
    rows = [{**p, "device": name, "when": title} for p in d["items"] for key, title in states for name in (p.get("devices") or {}).get(key, [])] or d["items"]
    return [table(f"Сотрудники по запросу «{text}» (выгрузки BI)", rows,
                  [col("Сотрудник", lambda r: r.get("name"), "person"), col("Подразделение", lambda r: r.get("department"), "group"),
                   col("Компьютер", lambda r: r.get("device"), "pc"), col("Связь", lambda r: r.get("when"))])]


async def computer(request, host_id: int = 0, **_):
    d = await get(request, f"/hosts/{int(host_id)}")
    h = d["host"]
    prot = h.get("protection") or {}
    out = [table("Карточка компьютера", [h], [col("Компьютер", lambda x: x.get("name"), "pc"), col("IP", lambda x: x.get("ip"), "ip"), col("ОС", lambda x: x.get("os")), col("Группа KSC", lambda x: x.get("group"), "group"),
                                               col("Последняя связь", lambda x: _date(x.get("last_connected"))), col("Статус KSC", lambda x: _sub(x, "ksc_status", "status")),
                                               col("Замечания KSC", lambda x: "; ".join(_sub(x, "ksc_status", "reasons") or [])), col("Постоянная защита", lambda x: x.get("rtp_state_label")),
                                               col("Проблемы защиты", lambda _x: "; ".join(PROBLEMS[p][0] for p in prot.get("problems") or [] if p in PROBLEMS))],
                 lambda x: f"/hosts/{x['host_id']}"),
           table("Защита Kaspersky", d.get("kaspersky") or [], [col("Продукт", lambda k: k.get("product")), col("Версия", lambda k: k.get("build")), col("Состояние", lambda k: k.get("state")),
                                                                   col("Базы", lambda k: _date(k.get("av_bases_date")))])]
    try:
        v = await get(request, f"/hosts/{int(host_id)}/vulnerabilities", {"group": "product", "limit": ROWS, "sort": "severity", "desc": True})
    except ToolError:
        return out
    out.append(table("Уязвимые программы на компьютере", v.get("groups") or [],
                     [col("Программа", lambda g: g.get("product")), col("Версия", lambda g: g.get("version")), col("Критичность", lambda g: g.get("severity_ru") or g.get("severity")),
                      col("CVE", lambda g: g.get("cves") or g.get("total")), col("Эксплуатируемых", lambda g: g.get("kev")), col("Примеры", lambda g: ", ".join(map(str, g.get("sample") or g.get("keys") or [])))],
                     lambda _g: f"/hosts/{int(host_id)}", v.get("groups_total")))
    return out


async def software(request, text: str = "", **_):
    d = await get(request, "/catalog", {"q": text, "limit": ROWS})
    return [table(f"Программы по запросу «{text}»", d["items"], [col("Код программы", lambda p: p.get("key")), col("Программа", lambda p: p.get("name")), col("Производитель", lambda p: p.get("publisher")),
                                                                 col("Компьютеров", lambda p: p.get("hosts")), col("Старая версия", lambda p: p.get("oldest_version")), col("Новая версия", lambda p: p.get("latest_version"))],
                  lambda p: f"/software/p/{quote(str(p['key']), safe='')}", d.get("total"))]


async def software_computers(request, key: str = "", version: str = "", **_):
    d = await get(request, f"/catalog/products/{quote(str(key), safe='')}/hosts", {"version": version, "limit": ROWS})
    return [table(f"Компьютеры с программой {key} {version}".strip(), d["items"],
                  [col("Компьютер", lambda h: h.get("name"), "pc"), col("IP", lambda h: h.get("ip"), "ip"), col("ОС", lambda h: h.get("os")),
                   col("Версии", lambda h: ", ".join(sorted({str(x.get("app_version") or "") for x in h.get("versions") or []}))), col("Владелец", lambda h: _sub(h, "owner", "name"), "person"),
                   col("Последняя связь", lambda h: _date(h.get("last_connected")))], _host_link, d.get("total"))]


async def cve(request, id: str = "", **_):  # noqa: A002
    d = await get(request, "/vdb/lookup", {"id": str(id).strip()})
    local, live = d.get("local") or {}, d.get("live") or {}
    info = {"id": local.get("key") or live.get("key") or id}
    out = [table("Уязвимость", [info], [col("Номер", lambda _: info["id"]), col("CVSS", lambda _: local.get("score") if local.get("score") is not None else ((live.get("cvss") or {}).get("primary") or {}).get("score")),
                                          col("Эксплуатируется", lambda _: "да" if local.get("exploited") or live.get("exploited") else "не отмечена"),
                                          col("Описание", lambda _: live.get("description") or local.get("description"))], lambda _: f"/vdb?tab=search&q={info['id']}&v={info['id']}")]
    matches = [m for m in (d.get("infrastructure") or {}).get("matches") or [] if m.get("status") != "fixed" and m.get("hosts")]
    out.append(table("Затронутые программы у нас (компьютеры — по software_computers)", matches,
                     [col("Код программы", lambda m: m.get("product_key")), col("Программа", lambda m: m.get("product")), col("Версия", lambda m: m.get("version")), col("Компьютеров", lambda m: m.get("hosts")),
                      col("Результат", lambda m: m.get("status_ru"))], lambda m: f"/software/p/{quote(str(m['product_key']), safe='')}?version={quote(str(m.get('version') or ''))}"))
    return out


async def vulnerabilities(request, text: str = "", **_):
    d = await get(request, "/vdb/vulns", {"q": text, "limit": 15})
    return [table(f"База уязвимостей по запросу «{text}»", d["items"], [col("Номер", lambda v: v.get("key")), col("Название", lambda v: v.get("title")), col("CVSS", lambda v: v.get("score")),
                                                                        col("Эксплуатируется", lambda v: "да" if v.get("exploited") else ""), col("Опубликована", lambda v: _date(v.get("published"))[:10])],
                  lambda v: f"/vdb?tab=search&q={v['key']}&v={v['key']}", d.get("total"))]


# имя → (функция, описание для модели)
TOOLS = {
    "computers": (computers, 'найти компьютеры по имени, IP или логину вошедшего. args: {"text": "WS-01"}'),
    "people": (people, 'найти сотрудника по ФИО, почте или подразделению и его компьютеры. args: {"text": "Иванов"}'),
    "computer": (computer, 'подробности одного компьютера: защита, статус, уязвимые программы. args: {"host_id": число из ссылки найденного компьютера}'),
    "software": (software, 'найти установленные программы и версии. args: {"text": "chrome"}'),
    "software_computers": (software_computers, 'на каких компьютерах программа. args: {"key": "Код программы", "version": "версия или пусто"}'),
    "cve": (cve, 'уязвимость по номеру: описание и затронутые программы у нас. args: {"id": "CVE-2026-12345"}'),
    "vulnerabilities": (vulnerabilities, 'поиск уязвимостей в базе по слову или названию продукта. args: {"text": "outlook"}'),
}
