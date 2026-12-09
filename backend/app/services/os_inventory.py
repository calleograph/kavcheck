"""ОС и компьютеры из последнего готового снимка каждого источника KSC."""
from __future__ import annotations

from datetime import date
from typing import Annotated, Literal

from pydantic import BaseModel, Field
from sqlalchemy import BigInteger, and_, case, cast, func, or_, select

from ..eol.os_labels import GENERIC_LINUX, label_join, os_display
from ..ksc.hosts import ip_str
from ..models import EolOsLabel, KscSource, ZcHost, ZcSource
from ..netsearch import addresses
from ..search import any_of, column_like
from ..sql_filters import range_where, utc_date_range
from .catalog_filters import Count, Text

Platform = Literal["", "windows", "linux", "other"]
ReleaseSort = Literal["name", "version", "build", "platform", "computers"]
HostSort = Literal["name", "ip", "group", "source", "last_connected"]
OsSort = Literal["name", "version", "build", "platform", "computers", "ip", "group", "source", "last_connected"]


class OsFilters(BaseModel):
    q: Text = ""
    os_name: Text = ""
    os_version: Text = ""
    os_build: Text = ""
    platform: Platform = ""
    computers_min: Count | None = None
    computers_max: Count | None = None
    all_hosts: bool = False
    release_name: Annotated[str, Field(max_length=300)] = ""
    release_version: Text = ""
    release_build: Text = ""
    release_platform: Platform = ""
    host_name: Text = ""
    ip: Text = ""
    host_group: Text = ""
    source_name: Text = ""
    connected_from: date | None = None
    connected_to: date | None = None


def _position(db, column, needle):
    locate = func.strpos if db.get_bind().dialect.name == "postgresql" else func.instr
    return locate(column, needle)


def _numeric(column):
    return case((column.regexp_match(r"^[0-9]{1,18}$"), cast(column, BigInteger)))


def _version_order(db, version):
    if db.get_bind().dialect.name == "postgresql":
        return [_numeric(func.split_part(version, ".", i)) for i in range(1, 5)]
    rest, parts = version, []
    for _ in range(4):
        dot = _position(db, rest + ".", ".")
        parts.append(_numeric(func.substr(rest, 1, dot - 1)))
        rest = func.substr(rest, dot + 1)
    return parts


def _population(db, source_ids, filters):
    host, src = ZcHost, ZcSource
    stored = func.coalesce(host.data["os_version"].as_string(), "")
    raw_os = func.trim(os_display(host))
    ksc_platform = func.lower(host.data["platform"].as_string())
    raw_lower = func.lower(raw_os)
    platform = case((or_(ksc_platform == "windows", raw_lower.like("%windows%")), "windows"),
                    (or_(ksc_platform == "linux", func.lower(func.trim(host.os)) == GENERIC_LINUX, raw_lower.like("%linux%")), "linux"),
                    else_="other")
    open_paren = _position(db, stored, "(")
    parsed_version = func.trim(case((open_paren > 0, func.substr(stored, 1, open_paren - 1)), else_=stored))
    build = case((open_paren > 0, func.rtrim(func.substr(stored, open_paren + 1), ") ")), else_="")
    linux_release = case((raw_lower.like("% lts"), func.rtrim(func.substr(raw_os, 1, func.length(raw_os) - 4))), else_=raw_os)
    linux_name = func.rtrim(linux_release, "0123456789.")
    linux_version = func.substr(linux_release, func.length(linux_name) + 1)
    has_linux_version = and_(platform == "linux", linux_name.like("% "), linux_version.regexp_match(r"^[0-9]+(\.[0-9]+)*$"))
    name = case((raw_os == "", "ОС не указана"), (has_linux_version, func.trim(linux_name)), else_=raw_os)
    version = case((has_linux_version, linux_version), (or_(platform == "linux", parsed_version.in_(("", "0", "0.0"))), ""), else_=parsed_version)
    statement = (select(host.host_id, host.name.label("host_name"), host.source_id, host.last_connected, host.ip_num,
                        func.coalesce(host.data["fqdn"].as_string(), "").label("fqdn"),
                        func.coalesce(host.data["group"].as_string(), "").label("group"),
                        KscSource.name.label("source"), name.label("name"), version.label("version"),
                        build.label("build"), platform.label("platform"))
                 .select_from(host)
                 .join(src, and_(src.source_id == host.source_id, src.gen == host.gen))
                 .join(KscSource, KscSource.id == host.source_id)
                 .outerjoin(EolOsLabel, label_join(host))
                 .where(host.source_id.in_(source_ids), src.gen > 0))
    if not filters.all_hosts:
        statement = statement.where(host.active.is_(True))
    matches = (
        any_of(filters.q, name, version, build, platform),
        column_like(name, filters.os_name), column_like(version, filters.os_version), column_like(build, filters.os_build),
    )
    statement = statement.where(*(match for match in matches if match is not None))
    if filters.platform:
        statement = statement.where(platform == filters.platform)
    if filters.release_name:
        statement = statement.where(name == filters.release_name, version == filters.release_version, build == filters.release_build)
        if filters.release_platform:
            statement = statement.where(platform == filters.release_platform)
    return statement.subquery()


def _identity(columns):
    return columns.name, columns.version, columns.build, columns.platform


def _groups(population, filters):
    columns = population.c
    ids = _identity(columns)
    count = func.count()
    return select(*ids, count.label("computers")).group_by(*ids).having(
        *range_where(count, filters.computers_min, filters.computers_max)).subquery()


async def list_releases(db, source_ids, filters: OsFilters, *, sort="computers", desc=True, offset=0, limit=50):
    groups = _groups(_population(db, source_ids, filters), filters)
    col = groups.c
    if sort == "version":
        order = _version_order(db, col.version)
    elif sort == "build":
        order = [_numeric(col.build)]
    elif sort in ("name", "platform"):
        order = [func.lower(col[sort])]
    else:
        order = [col.computers]
    total = await db.scalar(select(func.count()).select_from(groups))
    stmt = select(groups).order_by(*[(x.desc() if desc else x.asc()).nulls_last() for x in order],
                                   func.lower(col.name), col.name, col.version, col.build, col.platform)
    rows = (await db.execute(stmt.offset(offset).limit(limit))).mappings()
    return {"items": [dict(row) for row in rows], "total": total, "offset": offset, "limit": limit}


async def list_hosts(db, source_ids, filters: OsFilters, *, sort="name", desc=False, offset=0, limit=50):
    population = _population(db, source_ids, filters)
    col = population.c
    statement = select(col.host_id, col.host_name.label("name"), col.source_id, col.last_connected, col.ip_num,
                       col.fqdn, col.group, col.source, col.name.label("os_name"), col.version, col.build, col.platform)
    if filters.computers_min is not None or filters.computers_max is not None:
        groups = _groups(population, filters)
        statement = statement.join(groups, and_(*(a == b for a, b in zip(_identity(col), _identity(groups.c)))))
    matches = (any_of(filters.host_name, col.host_name, col.fqdn), column_like(col.group, filters.host_group),
               column_like(col.source, filters.source_name))
    statement = statement.where(*(match for match in matches if match is not None),
                                *utc_date_range(col.last_connected, filters.connected_from, filters.connected_to))
    if tokens := addresses(filters.ip):
        statement = statement.where(or_(*(col.ip_num.between(token.lo, token.hi) for token in tokens)))
    order = {"name": func.lower(col.host_name), "ip": col.ip_num, "group": func.lower(col.group),
             "source": func.lower(col.source), "last_connected": col.last_connected}
    value = order.get(sort, order["name"])
    total = await db.scalar(select(func.count()).select_from(statement.subquery()))
    stmt = statement.order_by((value.desc() if desc else value.asc()).nulls_last(), func.lower(col.host_name), col.source_id, col.host_id)
    rows = (await db.execute(stmt.offset(offset).limit(limit))).mappings()
    items = []
    for row in rows:
        item = dict(row)
        item.update(source_id=str(item["source_id"]), ip=ip_str(item.pop("ip_num")))
        items.append(item)
    return {"items": items, "total": total, "offset": offset, "limit": limit}
