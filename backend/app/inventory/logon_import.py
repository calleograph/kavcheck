"""История успешных входов из XML журнала безопасности Windows."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
from uuid import UUID
from xml.etree.ElementTree import ParseError

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import xact_lock
from ..models import InvLogonEvent, InvLogonHistory, ZcHost, ZcSource, utcnow

MAX_BYTES = 8 * 1024 * 1024
RETAIN = timedelta(days=45)
EVENT_RETENTION = timedelta(days=90)
NS = {"w": "http://schemas.microsoft.com/win/2004/08/events/event"}
EVENT = f"{{{NS['w']}}}Event"
INTERACTIVE = {"2", "10", "11", "12"}


class InvalidLogons(ValueError):
    pass


def host_name(value: str) -> str:
    name = value.strip().rstrip(".").casefold()
    if not name or len(name) > 253 or any(c.isspace() for c in name):
        return ""
    try:
        ip_address(name)
    except ValueError:
        return name
    return ""


def parse(payload: bytes, start: datetime, end: datetime, *, exact: list[dict] | None = None, strict_records: bool = False) -> tuple[dict[str, list[dict]], int]:
    try:
        root = fromstring(payload, forbid_dtd=True)
    except (ParseError, DefusedXmlException, LookupError, ValueError):
        raise InvalidLogons("Нужен корректный XML журнала Windows без DTD") from None
    if root.tag not in (EVENT, "Events", f"{{{NS['w']}}}Events"):
        raise InvalidLogons("Ожидается XML журнала Windows с элементами Event или Events")
    records: dict[str, list[dict]] = defaultdict(list)
    events = 0
    for event in (root,) if root.tag == EVENT else root:
        if event.tag != EVENT:
            raise InvalidLogons("В выгрузке присутствует неизвестный формат события")
        system = event.find("w:System", NS)
        if system is None:
            raise InvalidLogons("В событии отсутствует раздел System")
        if system.findtext("w:EventID", namespaces=NS) != "4624":
            continue
        provider = system.find("w:Provider", NS)
        if (provider is None or provider.get("Name") != "Microsoft-Windows-Security-Auditing"
                or system.findtext("w:Channel", namespaces=NS) != "Security"):
            raise InvalidLogons("Событие 4624 не относится к журналу безопасности Windows")
        clock = system.find("w:TimeCreated", NS)
        name = host_name(system.findtext("w:Computer", default="", namespaces=NS))
        try:
            at = datetime.fromisoformat(clock.get("SystemTime", "") if clock is not None else "")
        except ValueError:
            raise InvalidLogons("У события 4624 отсутствует корректная дата входа") from None
        if at.tzinfo is None or not start <= at < end or not name:
            raise InvalidLogons("Проверьте имя компьютера и границы выгрузки: начало включено, конец исключён")
        data = {n.get("Name"): (n.text or "").strip().casefold() for n in event.findall("w:EventData/w:Data", NS)}
        kind = data.get("LogonType", "")
        if not 0 < len(kind) <= 3 or not kind.isascii() or not kind.isdecimal():
            raise InvalidLogons("У события 4624 отсутствует корректный тип входа")
        observations = records[name]
        if kind in INTERACTIVE or exact is not None:
            evidence = {k: data.get(field, "") for k, field in
                        (("sid", "TargetUserSid"), ("domain", "TargetDomainName"), ("login", "TargetUserName"))}
            if any(len(value) > 256 for value in evidence.values()):
                raise InvalidLogons("Некорректные данные учётной записи в событии 4624")
            evidence["sid"] = evidence["sid"].upper()
            at = at.astimezone(timezone.utc)
            if kind in INTERACTIVE:
                observations.append({"at": at.isoformat(), **evidence})
                events += 1
            if exact is None:
                continue
            record = system.findtext("w:EventRecordID", default="", namespaces=NS).strip()
            record_id = int(record) if 0 < len(record) <= 19 and record.isascii() and record.isdecimal() else 0
            if not 0 < record_id <= 2**63 - 1:
                if strict_records:
                    raise InvalidLogons("Для события 4624 нужен исходный EventRecordID")
                continue
            try:
                ip = str(ip_address(data.get("IpAddress", "").split("%", 1)[0]))
            except ValueError:
                ip = ""
            exact.append({"at": at, **evidence, "computer": name, "record_id": record_id, "logon_type": int(kind), "ip": ip})
    if not records:
        raise InvalidLogons("В выгрузке нет событий успешного входа Windows (4624)")
    return records, events


def exact_events(payload: bytes, now: datetime) -> list[dict]:
    rows: list[dict] = []
    parse(payload, datetime.min.replace(tzinfo=timezone.utc), now + timedelta(minutes=5), exact=rows, strict_records=True)
    return rows


async def store_exact(db: AsyncSession, source_id: UUID, rows: list[dict], now: datetime) -> int:
    insert = sqlite_insert if db.get_bind().dialect.name == "sqlite" else pg_insert
    stmt = insert(InvLogonEvent).on_conflict_do_nothing(index_elements=["id"]).returning(InvLogonEvent.id)
    data = {}
    cutoff = now - EVENT_RETENTION
    for row in rows:
        if row["at"] < cutoff:
            continue
        key = sha256(f"{source_id}\n{row['computer']}\n{row['record_id']}\n{row['at'].isoformat()}".encode()).hexdigest()
        data[key] = {**row, "id": key, "source_id": source_id, "received_at": now}
    values = list(data.values())
    added = 0
    if values:
        await xact_lock(db, f"inventory:logons:{source_id}")
    for offset in range(0, len(values), 250):
        added += len((await db.scalars(stmt, values[offset:offset + 250])).all())
    return added


async def host_links(db: AsyncSession, source_id: UUID, names: set[str]) -> dict[str, int]:
    # Отбираем названия только из опубликованного поколения. Для FQDN ищем только
    # точное совпадение, короткое имя может относиться к нескольким доменам.
    rows = await db.stream(select(ZcHost.host_id, ZcHost.name, ZcHost.data["fqdn"].as_string()).join(
        ZcSource, (ZcSource.source_id == ZcHost.source_id) & (ZcSource.gen == ZcHost.gen)).where(
        ZcHost.source_id == source_id, ZcSource.gen != 0).execution_options(yield_per=500))
    matches: dict[str, int | None] = {}
    async for host_id, name, fqdn in rows:
        aliases = {host_name(value) for value in (name, fqdn) if value}
        aliases.update({alias.split(".", 1)[0] for alias in aliases})
        for alias in names.intersection(aliases):
            matches[alias] = host_id if matches.get(alias, host_id) == host_id else None
    return {name: host_id for name, host_id in matches.items() if host_id is not None}


def compact(observations: list[dict], start: datetime, end: datetime) -> list[dict]:
    first_last: dict[tuple, tuple[dict, dict]] = {}
    lower, upper = start.isoformat(), end.isoformat()
    for row in observations:
        at = row["at"]
        if not lower <= at < upper:
            continue
        key = (at[:10], row["sid"], row["domain"], row["login"])
        first, last = first_last.get(key, (row, row))
        first_last[key] = (row if at < first["at"] else first, row if at > last["at"] else last)
    return [row for first, last in first_last.values() for row in ((first,) if first == last else (first, last))]


async def store(db: AsyncSession, source_id: UUID, start: datetime, end: datetime, records: dict[str, list[dict]]) -> dict[str, int]:
    await xact_lock(db, f"inventory:logons:{source_id}")
    links = await host_links(db, source_id, set(records))
    by_host: dict[int, list[dict]] = defaultdict(list)
    for name, host_id in links.items():
        by_host[host_id].extend(records[name])
    skipped = 0
    ids = list(by_host)
    for offset in range(0, len(ids), 500):
        batch = ids[offset:offset + 500]
        saved = {row.host_id: row for row in (await db.scalars(select(InvLogonHistory).where(
            InvLogonHistory.source_id == source_id, InvLogonHistory.host_id.in_(batch))))}
        for host_id in batch:
            observations = by_host[host_id]
            current = saved.get(host_id)
            incoming_start, incoming_end = start, end
            if current is None:
                current = InvLogonHistory(source_id=source_id, host_id=host_id)
                db.add(current)
            elif start <= current.to_at and current.from_at <= end:
                incoming_start = min(start, current.from_at)
                incoming_end = max(end, current.to_at)
                observations += current.observations
            elif end < current.from_at:
                skipped += 1
                continue
            current.from_at = max(incoming_start, incoming_end - RETAIN)
            current.to_at = incoming_end
            current.observations = compact(observations, current.from_at, incoming_end)
        await db.flush()
    return {"hosts": len(by_host) - skipped, "unmatched": len(records) - len(links), "skipped": skipped}
