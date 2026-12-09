"""Отбор объектов, расхождений и адресов для страниц и отчётов инфраструктуры."""
from __future__ import annotations

from datetime import date
from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import String, case, cast, func, or_, select

from ..sql_filters import range_where, utc_date_range
from ..models import InfraFinding, InfraObject, InfraSource, InvAsset
from ..search import any_field, any_of, column_like
from .connectors import OBJ_RU
from .sync import STATUS_RU


def _asset_scope(acc, asset_column) -> list:
    scope = acc.asset_filter()
    return [or_(asset_column.is_(None), asset_column.in_(select(InvAsset.id).where(scope)))] if scope is not None else []


class InfraOrder(BaseModel):
    sort: str = Field(default="", max_length=24)
    desc: bool = False


def _column_order(column, desc: bool):
    return (column.desc() if desc else column.asc()).nulls_last()


def _asset_number(model):
    return select(InvAsset.inv_no).where(InvAsset.id == model.asset_id).correlate(model).scalar_subquery()


class ObjectColumns(InfraOrder):
    q: str = Field(default="", max_length=200)
    kind: str = Field(default="", max_length=80)
    source: int | None = None
    match: str = Field(default="", max_length=60)
    present: bool | None = None
    asset: int | None = None
    object_name: str = Field(default="", max_length=200)
    address: str = Field(default="", max_length=100)
    asset_q: str = Field(default="", max_length=200)
    cpu_min: int | None = Field(default=None, ge=0)
    cpu_max: int | None = Field(default=None, ge=0)
    ram_min: int | None = Field(default=None, ge=0)
    ram_max: int | None = Field(default=None, ge=0)
    power_off: bool = False
    unavailable: bool = False


def objects_order(f: ObjectColumns) -> tuple:
    o = InfraObject
    columns = {
        "name": func.lower(func.coalesce(func.nullif(o.name, ""), o.ext_id)),
        "kind": case(OBJ_RU, value=o.kind, else_=o.kind),
        "source": select(InfraSource.name).where(InfraSource.id == o.source_id).correlate(o).scalar_subquery(),
        "ips": cast(o.ips, String),
        "resources": o.attrs["cpu"].as_integer(),
        "asset": _asset_number(o),
    }
    if f.sort not in columns:
        return o.present.desc(), o.name, o.id
    order = [_column_order(columns[f.sort], f.desc)]
    if f.sort == "resources":
        order.append(_column_order(o.attrs["ram_mb"].as_integer(), f.desc))
    if f.sort == "asset":
        order.append(o.match)
    return *order, o.id


def objects_where(f: ObjectColumns, acc) -> list:
    o = InfraObject
    w = _asset_scope(acc, o.asset_id)
    for column, value in ((o.source_id, f.source), (o.asset_id, f.asset)):
        if value is not None:
            w.append(column == value)
    for column, value in ((o.kind, f.kind), (o.match, f.match)):
        if value:
            w.append(column.in_(value.split(",")))
    if f.present is not None:
        w.append(o.present.is_(f.present))
    for word in f.q.split()[:5]:
        if (condition := column_like(o.search, word)) is not None:
            w.append(condition)
    if (name := any_of(f.object_name, o.name, o.ext_id, o.fqdn)) is not None:
        w.append(name)
    if (address := column_like(cast(o.ips, String), f.address)) is not None:
        w.append(address)
    if (match := column_like(o.match_basis, f.asset_q)) is not None:
        w.append(or_(match, o.asset_id.in_(select(InvAsset.id).where(column_like(InvAsset.search, f.asset_q)))))
    w += range_where(o.attrs["cpu"].as_integer(), f.cpu_min, f.cpu_max)
    w += range_where(o.attrs["ram_mb"].as_integer(), f.ram_min, f.ram_max)
    if f.power_off:
        w.append(o.attrs["power"].as_string() == "off")
    if f.unavailable:
        w.append(o.attrs["available"].as_boolean().is_(False))
    return w


class FindingColumns(InfraOrder):
    q: str = Field(default="", max_length=200)
    status: str = Field(default="", max_length=80)
    code: str = Field(default="", max_length=200)
    asset: int | None = None
    severity: Literal["", "high", "medium", "low"] = ""
    title_q: str = Field(default="", max_length=200)
    source_q: str = Field(default="", max_length=200)
    asset_q: str = Field(default="", max_length=200)
    values_q: str = Field(default="", max_length=200)
    action_q: str = Field(default="", max_length=200)
    decision_q: str = Field(default="", max_length=200)
    first_from: date | None = None
    first_to: date | None = None
    due_from: date | None = None
    due_to: date | None = None


def findings_where(f: FindingColumns, acc) -> list:
    row = InfraFinding
    w = _asset_scope(acc, row.asset_id)
    if f.status == "open":
        w.append(row.status.in_(("attention", "review", "fixing")))
    elif f.status and f.status != "all":
        w.append(row.status.in_(f.status.split(",")))
    if f.code:
        w.append(row.code.in_(f.code.split(",")))
    if f.severity:
        w.append(row.severity == f.severity)
    if f.asset is not None:
        w.append(row.asset_id == f.asset)
    if (asset := column_like(InvAsset.search, f.asset_q)) is not None:
        w.append(row.asset_id.in_(select(InvAsset.id).where(asset)))
    if (q := any_of(f.q, row.title, row.found, row.expected, row.source)) is not None:
        w.append(or_(q, row.asset_id.in_(select(InvAsset.id).where(column_like(InvAsset.search, f.q)))))
    for value, cols in (
        (f.title_q, (row.title,)), (f.source_q, (row.source,)), (f.values_q, (row.found, row.expected)),
        (f.action_q, (row.action,)), (f.decision_q, (row.owner, row.comment)),
    ):
        if (condition := any_of(value, *cols)) is not None:
            w.append(condition)
    w += utc_date_range(row.first_seen, f.first_from, f.first_to)
    w += range_where(row.due, f.due_from, f.due_to)
    return w


FINDINGS_ORDER = (InfraFinding.status != "attention",
                  case((InfraFinding.severity == "high", 0), (InfraFinding.severity == "medium", 1), else_=2),
                  InfraFinding.status, InfraFinding.last_seen.desc(), InfraFinding.id)


def findings_order(f: FindingColumns) -> tuple:
    row = InfraFinding
    columns = {
        "title": func.lower(row.title), "asset": _asset_number(row),
        "values": func.lower(func.coalesce(func.nullif(row.found, ""), row.expected)),
        "action": func.lower(row.action), "status": case(STATUS_RU, value=row.status, else_=row.status),
    }
    return (_column_order(columns[f.sort], f.desc), row.id) if f.sort in columns else FINDINGS_ORDER


class IpColumns(InfraOrder):
    q: str = Field(default="", max_length=100)
    dup: bool = False
    ip_q: str = Field(default="", max_length=100)
    account_q: str = Field(default="", max_length=200)
    object_q: str = Field(default="", max_length=200)
    source_q: str = Field(default="", max_length=200)
    registered: Literal["", "yes", "no"] = ""


def _ip_sort(row: dict) -> tuple:
    try:
        address = ip_address(row["ip"])
    except ValueError:
        return 9, row["ip"]
    return address.version, int(address)


async def ip_rows(db, f: IpColumns, acc) -> list[dict]:
    o, a = InfraObject, InvAsset
    q = (select(o.kind, o.name, o.ips, InfraSource.name, a.id, a.inv_no, a.name, a.hostname)
         .join(InfraSource, InfraSource.id == o.source_id).outerjoin(a, a.id == o.asset_id)
         .where(o.present.is_(True), o.kind.in_(("server", "vm", "network", "monitor", "ip", "resource")),
                *_asset_scope(acc, o.asset_id)).execution_options(yield_per=1000))
    by_ip = {}
    async for kind, name, addresses, src, aid, no, asset_name, hostname in await db.stream(q):
        for ip in addresses or []:
            r = by_ip.setdefault(ip, {"ip": ip, "objects": set(), "assets": {}, "sources": set()})
            if kind != "ip":
                r["objects"].add(f"{name} ({src})")
            r["sources"].add(src)
            if aid is not None:
                r["assets"][aid] = {"id": aid, "inv_no": no, "name": asset_name or hostname}
    out = []
    search, address, account, obj, source = (any_field(getattr(f, key)) for key in ("q", "ip_q", "account_q", "object_q", "source_q"))
    for item in by_ip.values():
        assets = item["assets"]
        dup = len(assets) > 1
        if f.dup and not dup:
            continue
        if f.registered and bool(assets) != (f.registered == "yes"):
            continue
        if search and not search(item["ip"], *item["objects"]):
            continue
        if address and not address(item["ip"]):
            continue
        if account and not any(account(a["inv_no"], a["name"]) for a in assets.values()):
            continue
        if obj and not obj(*item["objects"]):
            continue
        if source and not source(*item["sources"]):
            continue
        out.append({**item, "assets": sorted(assets.values(), key=lambda a: a["inv_no"]), "objects": sorted(item["objects"]),
                    "sources": sorted(item["sources"]), "dup": dup})
    out.sort(key=_ip_sort, reverse=f.sort == "ip" and f.desc)
    if f.sort == "account":
        out.sort(key=lambda r: tuple(a["inv_no"] for a in r["assets"]), reverse=f.desc)
    elif f.sort in {"objects", "sources"}:
        out.sort(key=lambda r: tuple(value.casefold() for value in r[f.sort]), reverse=f.desc)
    return out
