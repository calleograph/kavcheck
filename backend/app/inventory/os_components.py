"""Наблюдения одного компьютера. Пустая выборка никогда не доказывает отсутствие компонента."""
import hashlib
import json
from datetime import timedelta
from functools import cmp_to_key
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import delete, func, insert, select

from ..ksc.versions import compare_numeric
from ..models import AppSetting, InvOsComponent as Row, InvOsSnapshot as Snapshot, utcnow
from ..search import any_of, clean, column_like

Kind = Literal["feature", "service", "os", "kb", "file", "package"]
State = Literal["present", "absent", "unknown"]
Section = Literal["ok", "partial", "unknown"]
KINDS = ("feature", "service", "os", "kb", "file", "package")
FIELDS = ("kind", "name", "state", "version", "status", "start_type")
Mask = Annotated[str, Field(max_length=200), AfterValidator(clean)]


class ComponentFilters(BaseModel):
    evidence_source: Literal["auto", "local", "ksc"] = "auto"
    q: Mask = ""
    kind: Kind | Literal["assessment", "software", ""] = ""
    state: State | Literal[""] = ""
    name: Mask = ""
    version: Mask = ""
    status: Mask = ""
    start_type: Mask = ""
    sort: Literal["kind", "name", "state", "version", "status", "start_type", ""] = "kind"
    desc: bool = False


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: Kind
    name: str = Field(min_length=1, max_length=255)
    state: State
    version: str = Field(default="", max_length=100)
    status: str = Field(default="", max_length=150)
    start_type: str = Field(default="", max_length=40)


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    format: Literal["kavcheck-windows/1"]
    asset_uid: UUID
    computer: str = Field(min_length=1, max_length=255)
    observed_at: AwareDatetime
    sections: dict[Kind, Section]
    items: list[Observation] = Field(max_length=12000)

    @model_validator(mode="after")
    def consistent(self):
        if not set(KINDS[:-1]) <= self.sections.keys():
            raise ValueError("Для каждого раздела требуется результат сбора")
        self.sections.setdefault("package", "unknown")
        if self.observed_at > utcnow() + timedelta(minutes=5):
            raise ValueError("Дата наблюдения в будущем")
        if len({(r.kind, r.name.casefold()) for r in self.items}) != len(self.items):
            raise ValueError("Повторяющиеся компоненты в снимке")
        if any(self.sections[r.kind] == "unknown" and r.state != "unknown" for r in self.items):
            raise ValueError("Недоступный раздел содержит подтверждённое наблюдение")
        if "\x00" in self.computer or any("\x00" in value for row in self.items
                                              for value in (row.name, row.version, row.status, row.start_type)):
            raise ValueError("Недопустимый символ в снимке")
        return self


async def store(db, asset_id, payload):
    """Вызывающий код держит блокировку карточки до фиксации аудита и замены."""
    from .os_assessment import assessments

    old = await db.get(Snapshot, asset_id)
    digest = hashlib.sha256(json.dumps(payload.model_dump(mode="json"), sort_keys=True).encode()).hexdigest()
    if old and payload.observed_at <= old.observed_at:
        if digest == old.digest:
            return False
        raise ValueError("Уже загружен более новый или другой снимок с этой датой")
    if old is None:
        old = Snapshot(asset_id=asset_id)
        db.add(old)
    old.observed_at, old.computer, old.sections, old.digest = payload.observed_at, payload.computer, payload.sections, digest
    old.msrc_assessed_at = None
    await db.flush()
    await db.execute(delete(Row).where(Row.asset_id == asset_id))
    rows = [r.model_dump() for r in payload.items]
    rows.extend(assessments(rows))
    versions = sorted({r["version"] for r in rows}, key=cmp_to_key(compare_numeric))
    rank = {v: i for i, v in enumerate(versions)}
    for pos in range(0, len(rows), 300):
        await db.execute(insert(Row), [dict(asset_id=asset_id, version_rank=rank[r["version"]], **r)
                                       for r in rows[pos:pos + 300]])
    return True


async def select_rows(db, asset_id, filters, offset, limit):
    ksc = filters.evidence_source == "ksc" or (filters.evidence_source == "auto" and filters.kind == "software")
    snap = None if ksc else await db.get(Snapshot, asset_id, with_for_update={"read": True})
    if snap is None and filters.evidence_source == "local":
        return {"source": "", "computer": "", "observed_at": None, "sections": dict.fromkeys(KINDS, "unknown"),
                "items": [], "total": 0}
    if snap is None:
        from .ksc_components import select_ksc_rows
        return await select_ksc_rows(db, asset_id, filters, offset, limit)
    catalog = await db.get(AppSetting, "inv_msrc_catalog")
    meta = catalog.value if catalog else {}
    info = {"msrc_catalog_at": meta.get("published_at"), "msrc_since": meta.get("since"),
            "msrc_assessed_at": snap.msrc_assessed_at.isoformat() if snap.msrc_assessed_at else None,
            "source": "Локальный снимок Windows", "computer": snap.computer,
            "observed_at": snap.observed_at.isoformat(), "sections": dict.fromkeys(KINDS, "unknown") | snap.sections}
    where = [Row.asset_id == asset_id]
    for key in ("kind", "state"):
        if v := getattr(filters, key):
            where.append(getattr(Row, key) == v)
    for key in ("name", "version", "status", "start_type"):
        if (expr := column_like(getattr(Row, key), getattr(filters, key))) is not None:
            where.append(expr)
    if (expr := any_of(filters.q, Row.name, Row.version, Row.status, Row.start_type)) is not None:
        where.append(expr)
    total = await db.scalar(select(func.count()).select_from(Row).where(*where))
    order = Row.version_rank if filters.sort == "version" else func.lower(getattr(Row, filters.sort or "kind"))
    stmt = select(*(getattr(Row, k) for k in FIELDS)).where(*where).order_by(
        order.desc() if filters.desc else order, Row.kind, Row.name).offset(offset).limit(limit)
    return {**info, "total": total, "items": [dict(row) for row in (await db.execute(stmt)).mappings()]}
