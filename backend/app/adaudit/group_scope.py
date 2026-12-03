"""Членство в группах для фильтров сохранённой проверки."""
from __future__ import annotations

from functools import lru_cache
from hashlib import sha256
from typing import Annotated

from pydantic import Field
from sqlalchemy import Boolean, func, or_, select
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement

from ..ad import filters as F
from ..models import AdAuditAccount as A
from ..models import AdAuditRun as R
from ..search import matcher

MAX_EXCLUDED_GROUPS = 16
GroupKey = Annotated[str, Field(min_length=1, max_length=512, pattern=r"^(sid:S-1-[0-9-]+|dn:[0-9a-f]{64}|name:.+)$")]


def _dn_key(dn):
    return "dn:" + sha256(dn.encode()).hexdigest()


def member_of(values):
    return [dn for name in values if name == "memberof" or name.startswith("memberof;range=")
            for dn in F.many(values, name) if dn]


def catalog(entries, accounts):
    """Связи от прямых и первичных групп вверх по memberOf, включая циклы."""
    by_dn, by_sid = {}, {}
    partial = False
    for entry in entries:
        dn = str(entry.get("dn") or "")
        if not dn:
            continue
        attrs = F.values(entry)
        sid = F.first(attrs, "objectSid")
        key = f"sid:{sid}" if sid.startswith("S-1-") else _dn_key(dn.casefold())
        node = {"key": key, "name": F.first(attrs, "cn") or F.cn_of(dn), "dn": dn}
        by_dn[dn.casefold()] = (node, [p.casefold() for p in member_of(attrs)])
        if sid:
            by_sid[sid] = dn.casefold()
        partial |= any(name.startswith("memberof;range=") for name in attrs)

    @lru_cache(maxsize=4096)
    def parents(dn):
        nonlocal partial
        visited, pending = set(), [dn]
        while pending:
            current = pending.pop()
            if current in visited:
                continue
            visited.add(current)
            if current in by_dn:
                pending.extend(by_dn[current][1])
            else:
                partial = True
                by_dn[current] = ({"key": _dn_key(current), "name": F.cn_of(current), "dn": current}, ())
        return visited

    groups = {}
    for account in accounts:
        direct = account.get("group_dns", [])
        primary = account.pop("primary_group_id", None)
        if primary:
            sid = f"{F.domain_sid(account['sid'])}-{primary}"
            if sid in by_sid:
                direct = [*direct, by_sid[sid]]
            else:
                partial = True
        partial |= account.pop("group_range_partial", False)
        closure = set().union(*(parents(dn) for dn in direct))
        nodes = [by_dn[dn][0] for dn in closure]
        groups.update((node["key"], node) for node in nodes)
        account["group_keys"] = sorted(node["key"] for node in nodes)
    return groups, partial


class _GroupHasAny(FunctionElement):
    type = Boolean()
    inherit_cache = True


@compiles(_GroupHasAny)
def _sqlite_has_any(element, compiler, **kwargs):
    attr, *keys = [compiler.process(expr, **kwargs) for expr in element.clauses]
    return f"EXISTS (SELECT 1 FROM json_each({attr}) AS g WHERE g.value IN ({', '.join(keys)}))"


@compiles(_GroupHasAny, "postgresql")
def _pg_has_any(element, compiler, **kwargs):
    attr, *keys = [compiler.process(expr, **kwargs) for expr in element.clauses]
    return f"COALESCE({attr} ?| ARRAY[{', '.join(keys)}]::text[], false)"


def without_groups(table, keys):
    names = [name for key in keys if (name := key.removeprefix("name:")) != key]
    exact = [key for key in keys if not key.startswith("name:")]
    conditions = []
    if names:
        conditions.append(or_(table.group_keys.is_not(None), ~_GroupHasAny(table.groups, *names)))
    if exact:
        conditions.append(~_GroupHasAny(table.group_keys, *exact))
    return conditions


def membership(run):
    return (run.coverage or {}).get("group_membership", "legacy") if run else "legacy"


async def available(db, run, keys=(), *, q="", limit=100):
    catalog = await db.scalar(select(R.group_catalog).where(R.id == run.id)) if run else {}
    if catalog is None:
        fn = func.jsonb_array_elements_text if db.bind.dialect.name == "postgresql" else func.json_each
        values = fn(A.groups).table_valued("value", joins_implicitly=True)
        names = (await db.scalars(select(values.c.value).select_from(A).where(A.run_id == run.id).distinct())).all()
        catalog = {f"name:{name}": {"key": f"name:{name}", "name": name, "dn": ""} for name in names if name}
    selected = [catalog.get(key, {"key": key, "name": key.removeprefix("name:"), "dn": "", "missing": True}) for key in dict.fromkeys(keys)]
    items = []
    if limit:
        text_ok = matcher(q.strip()) if q.strip() else None
        items = sorted((g for g in catalog.values() if text_ok is None or text_ok(g["name"]) or text_ok(g["dn"])),
                       key=lambda g: (g["name"].casefold(), g["dn"].casefold(), g["key"]))
    return {"items": items[:limit], "total": len(items), "selected": selected, "membership": membership(run)}
