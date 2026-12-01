"""Подтверждённая привязка BI и актуальный владелец рабочего места."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import and_, exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from ..bi.match import LINKED, RULE, RULE_LOGIN
from ..employee_protection.sources import BI_AGE
from ..models import BiDevice, BiImport, BiMatch, BiOwner, BiPerson, BiSource, utcnow


@dataclass(frozen=True)
class BiOwnerEvidence:
    person_id: int
    name: str
    email: str
    department: str
    title: str = ""


async def candidates(db: AsyncSession, source_id: UUID, host_ids: list[int], *,
                     now: datetime | None = None) -> tuple[dict[int, BiOwnerEvidence], set[int]]:
    """По порции компьютеров возвращает владельцев и отдельно спорные связи BI."""
    if not host_ids:
        return {}, set()
    now = now or utcnow()
    cutoff = now - BI_AGE
    other = aliased(BiMatch)
    competing = exists(select(1).where(
        other.device_id == BiMatch.device_id, other.id != BiMatch.id, other.level.in_(LINKED),
        other.activity.not_in(("stale", "future")),
    ).correlate(BiMatch))
    stmt = (
        select(BiMatch.host_id, BiMatch.device_id, BiMatch.level, BiMatch.decided_by, BiMatch.name_match,
               BiMatch.issues, BiMatch.updated_at, BiImport.finished_at, competing.label("competing"),
               BiPerson.id.label("person_id"), BiPerson.full_name, BiPerson.email, BiPerson.department)
        .join(BiDevice, and_(BiDevice.id == BiMatch.device_id, BiDevice.source_id == BiMatch.bi_source_id))
        .join(BiSource, BiSource.id == BiDevice.source_id)
        .outerjoin(BiImport, BiImport.id == BiSource.last_import_id)
        .join(BiOwner, and_(BiOwner.device_id == BiDevice.id, BiOwner.source_id == BiSource.id))
        .join(BiPerson, and_(BiPerson.id == BiOwner.person_id, BiPerson.source_id == BiSource.id))
        .where(
            BiMatch.ksc_source_id == source_id, BiMatch.host_id.in_(host_ids),
            BiMatch.level.in_((*LINKED, "ambiguous", "conflict", "manual")),
            BiMatch.activity.not_in(("stale", "future")), BiSource.is_active.is_(True),
            BiDevice.present.is_(True), BiDevice.last_seen_at.between(cutoff, now),
            BiOwner.present.is_(True), BiOwner.last_seen_at.between(cutoff, now), BiPerson.present.is_(True),
            or_(BiSource.last_import_id.is_(None), BiOwner.last_import_id == BiSource.last_import_id),
            or_(BiOwner.owned_from.is_(None), BiOwner.owned_from <= now),
            or_(BiOwner.owned_to.is_(None), BiOwner.owned_to >= now),
        )
    )
    people: dict[int, list[BiOwnerEvidence]] = defaultdict(list)
    linked: dict[int, set[int]] = defaultdict(set)
    blocked: set[int] = set()
    for row in await db.execute(stmt):
        codes = {issue.get("code") for issue in row.issues}
        if "gone" in codes:
            continue
        host = row.host_id
        if row.level in ("ambiguous", "conflict", "manual") or row.competing:
            blocked.add(host)
            continue
        linked[host].add(row.device_id)
        # Имя/ОС сами по себе не подтверждают владельца. Правило с входом переводит связь в confirmed.
        if row.level != "confirmed" or row.decided_by == RULE:
            continue
        if row.decided_by == RULE_LOGIN and (
            row.name_match == "exact_dup" or codes & {"os", "user"} or
            row.finished_at and row.finished_at > row.updated_at
        ):
            blocked.add(host)
            continue
        if name := row.full_name or row.email:
            people[host].append(BiOwnerEvidence(row.person_id, name, row.email, row.department))

    blocked.update(host for host, devices in linked.items() if len(devices) != 1)
    blocked.update(host for host, items in people.items() if len(items) != 1)
    return {host: items[0] for host, items in people.items() if host not in blocked}, blocked
