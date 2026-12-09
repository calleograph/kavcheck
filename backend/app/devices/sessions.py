"""Кто вошёл в систему сейчас — живой запрос к KSC по одному или нескольким источникам.

KSC хранит для каждого устройства «текущий список вошедших» (`hst_user_visited.bActual <> 0`) — его обновляет Агент администрирования при синхронизации; дат входа нет.
Здесь берётся именно этот список (не «входившие когда-либо»), по умолчанию — только на компьютерах, которые KSC сейчас видит в сети (бит 0 `nStatus`), без служебных и
системных учётных записей. Поиск — по логину, UPN и имени пользователя с масками `*`, при необходимости — по компьютеру или IP. Только чтение, TOP и параметры."""
from __future__ import annotations

import asyncio
from ipaddress import IPv4Address

from ..ksc import hosts as H
from ..ksc import queries as q
from ..ksc.driver import KscError
from ..netsearch import parse as parse_query
from ..search import matcher, mssql_like
from .users import classify, split_login

MAX_TOKENS = 20


def where(user_q: str, host_q: str, *, online_only: bool, params: dict, ip: str = "", os: str = "",
          connected_from: str | None = None, connected_to: str | None = None, online_state: str = "") -> str:
    """Отбор для SESSIONS_NOW: несколько значений через запятую или пробел — подходит любое; значения только параметрами."""
    parts = []
    conds = []
    for i, t in enumerate(parse_query(user_q)[:MAX_TOKENS]):          # адрес в поле пользователя — тоже текст: пропуск снял бы отбор и показал всех
        params[f"u{i}"] = mssql_like(t.text)
        conds.append(f"u.wstrSamAccountName LIKE %(u{i})s OR u.wstrUserPrincipalName LIKE %(u{i})s OR u.wstrDisplayName LIKE %(u{i})s")
    if conds:
        parts.append("(" + " OR ".join(f"({c})" for c in conds) + ")")
    hw, hp = H.hosts_where(qtext=host_q, os_contains=os, exclude_slaves=False, ip=ip, connected_from=connected_from,
                            connected_to=connected_to, online_state=online_state or ("online" if online_only else ""))
    parts.append(hw)
    params.update(hp)
    return "".join(f" AND {p}" for p in parts)


def row_out(r: dict, groups: dict | None, masks: list[str]) -> dict:
    h = H.host_row(r, groups)
    login, domain = split_login(r.get("login") or "", r.get("upn") or "")
    local = r.get("local_host") is not None
    return {"login": login, "domain": domain or ("локальная" if local else ""), "upn": r.get("upn") or "", "user_name": r.get("user_display") or "",
            "kind": classify(login, domain, masks, local=local), "local": local, "host_id": h["host_id"], "host": h["name"], "fqdn": h["fqdn"], "ip": h["ip"], "os": h["os"],
            "group": h["group"] or (r.get("group_name") or ""), "online": h["online"], "last_connected": h["last_connected"]}


CHUNK = 2000
SCAN_MAX = 50_000          # строк KSC за один запрос страницы: служебные сеансы (SYSTEM, DWM-N…) отсеиваются здесь, и на крупной базе их тысячи впереди пользователей


def ordered(rows: list[dict], sort: str, desc: bool) -> list[dict]:
    def key(row):
        value = row.get(sort)
        if sort == "ip" and value:
            return int(IPv4Address(value))
        return value.casefold() if isinstance(value, str) else value

    rows = sorted(rows, key=lambda r: (r["login"].casefold(), r["host"].casefold(), r.get("source", "").casefold(), r["host_id"], r["domain"].casefold()))
    filled = [(key(row), row) for row in rows]
    known = [(value, row) for value, row in filled if value not in (None, "")]
    known.sort(key=lambda item: item[0], reverse=desc)
    return [row for _, row in known] + [row for value, row in filled if value in (None, "")]


async def fetch(client, *, user_q: str = "", host_q: str = "", online_only: bool = True, show_service: bool = False, masks: list[str] | None = None, top: int = 500,
                groups: dict | None = None, group: str = "", ip: str = "", os: str = "", connected_from: str | None = None,
                connected_to: str | None = None, online_state: str = "", sort: str = "", desc: bool = False) -> tuple[list[dict], bool]:
    """Строки одного источника и признак неполной выдачи. Пользовательская сортировка сравнивает отображаемые поля, в том числе полный путь группы, до отсечения списка."""
    params: dict = {}
    sql = q.SESSIONS_NOW.format(where=where(user_q, host_q, online_only=online_only, params=params, ip=ip,
                                             os=os, connected_from=connected_from, connected_to=connected_to, online_state=online_state))
    group_matches = matcher(group)
    out: list[dict] = []
    offset = 0
    more = False
    explicit = sort not in ("", "source")
    while offset < SCAN_MAX:
        limit = min(CHUNK, SCAN_MAX - offset)
        page = await client.run(sql, {**params, "offset": offset, "limit": limit}, max_rows=limit)
        offset += len(page)
        out += [r for r in (row_out(x, groups, masks or []) for x in page) if (show_service or r["kind"] == "user") and (group_matches is None or group_matches(r["group"]))]
        if len(out) > top:
            more = True
            if not explicit:
                return out[:top], more
            out = ordered(out, sort, desc)[:top]
        if len(page) < limit:
            return (ordered(out, sort, desc) if explicit else out), more
    return (ordered(out, sort, desc) if explicit else out), True


async def fetch_many(sources: list, client_for, **kw) -> tuple[list[dict], list[dict]]:
    """По нескольким источникам параллельно; ошибка одного источника не скрывает остальные. Возвращает (строки с именем источника, состояние по источникам)."""
    async def one(src):
        try:
            client = client_for(src)
            groups = await H.groups_map(client)
            rows, more = await fetch(client, groups=groups, **kw)
            return src, rows, {"source_id": str(src.id), "source": src.name, "rows": len(rows), "more": more, "error": ""}
        except KscError as exc:
            return src, [], {"source_id": str(src.id), "source": src.name, "rows": 0, "more": False, "error": exc.message}
    out: list[dict] = []
    states: list[dict] = []
    for src, rows, st in await asyncio.gather(*(one(s) for s in sources)):
        out += [{**r, "source_id": str(src.id), "source": src.name} for r in rows]
        states.append(st)
    return ordered(out, kw.get("sort") or "login", bool(kw.get("desc"))), states
