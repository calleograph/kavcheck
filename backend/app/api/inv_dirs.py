"""Справочники раздела «Инвентаризация»: местоположения (дерево с числом единиц), справочники (типы, производители, модели, статусы, поставщики, подразделения, филиалы,
типы лицензий, категории программ), дополнительные свойства, сотрудники учёта (свои и перенесённые из BI и адресной книги)."""
from __future__ import annotations

import asyncio
import hashlib
import re
from collections import defaultdict
from datetime import timedelta, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import AwareDatetime, BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..ad import client as AD
from ..ad import filters as AF
from ..auth.deps import get_db
from ..auth.ldap import LdapConfig, escape_filter, user_filter
from ..db import xact_lock
from ..devices.users import qualified_address
from ..employee_protection import service as protection
from ..inventory import core as C
from ..inventory import model as M
from ..inventory.query import PeopleColumns, RegistryOrder, people_counts, people_order, people_where
from ..inventory import logon_import, owners
from ..models import BiPerson, DevicesState, DeviceUser, HierSnapshot, InvAsset, InvCount, InvCountItem, InvDoc, InvHistory, InvLicense, InvLocation, InvPerson, InvProp, InvRef, KscSource, utcnow
from ..search import column_like
from .ad import _run as read_ad, ad_user
from .inv import Ix, audit, bad, get_asset, inv_ctx, prop_out

router = APIRouter(prefix="/inv", tags=["inventory"])


@router.post("/logons/import")
async def import_logons(request: Request, source_id: UUID, from_at: AwareDatetime, to_at: AwareDatetime, complete: bool,
                        ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    """Загрузить полный за указанный интервал XML событий 4624 для компьютеров выбранного источника."""
    if not ix.su.is_admin or not ix.su.can_use_source(source_id):
        raise HTTPException(status_code=403, detail="Импорт журнала доступен администратору")
    ix.acc.need("people")
    src = await db.get(KscSource, source_id)
    if src is None or not src.is_active:
        raise HTTPException(status_code=404, detail="Действующий источник KSC не найден")
    start, end = from_at.astimezone(timezone.utc), to_at.astimezone(timezone.utc)
    if not complete or start >= end or end > utcnow():
        raise HTTPException(status_code=422, detail="Укажите завершённый интервал и подтвердите полноту выгрузки событий 4624 без фильтра по пользователям")
    payload = bytearray()
    async for chunk in request.stream():
        if len(payload) + len(chunk) > logon_import.MAX_BYTES:
            raise HTTPException(status_code=413, detail="XML журнала больше 8 МБ. Разделите выгрузку на смежные интервалы")
        payload.extend(chunk)
    exact: list[dict] = []
    try:
        records, events = await asyncio.to_thread(logon_import.parse, payload, start, end, exact=exact)
    except logon_import.InvalidLogons as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    result = {"events": events, **await logon_import.store(db, source_id, start, end, records)}
    added = await logon_import.store_exact(db, source_id, exact, utcnow())
    if result["hosts"] or added:
        await owners.request_after_import(db, source_id)
    audit(db, ix, "logons.import", str(source_id), result)
    await db.commit()
    return result


# ------------------------------------------------------------------------------------------------ местоположения
def loc_out(x: InvLocation, direct: int = 0, total: int = 0, cost: int = 0) -> dict:
    return {"id": x.id, "parent_id": x.parent_id, "kind": x.kind, "kind_ru": M.LOC_RU.get(x.kind, x.kind), "name": x.name, "code": x.code, "note": x.note, "path": x.path,
            "data": x.data or {}, "active": x.active, "sort": x.sort, "n": direct, "total": total, "cost": cost}


@router.get("/locations")
async def locations(ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    """Всё дерево местоположений с числом действующих единиц: прямо в узле и во всём поддереве (для карты площадок). Пользователь с ограничением видит свои поддеревья и их предков."""
    rows = (await db.execute(select(InvLocation).order_by(InvLocation.sort, InvLocation.name))).scalars().all()
    counts = select(InvAsset.location_id, InvAsset.cls, func.count()).where(InvAsset.st_cls.in_(M.ST_ACTIVE))
    if (scope := ix.acc.asset_filter()) is not None:
        counts = counts.where(scope)
    direct = defaultdict(int)
    by_cls: dict[int, dict] = defaultdict(dict)
    for lid, cls, n in (await db.execute(counts.group_by(InvAsset.location_id, InvAsset.cls))).all():
        direct[lid] += n
        by_cls[lid][cls] = n
    total: dict[int, int] = defaultdict(int)
    cls_total: dict[int, dict] = defaultdict(lambda: defaultdict(int))
    for x in rows:
        ids = [int(i) for i in x.ids_path.strip("/").split("/") if i]
        for anc in ids:
            total[anc] += direct.get(x.id, 0)
            for c, n in by_cls.get(x.id, {}).items():
                cls_total[anc][c] += n
    vis = rows
    if ix.acc.scopes:
        vis = [x for x in rows if any(x.ids_path.startswith(p) or p.startswith(x.ids_path) for p in ix.acc.scopes)]
    return {"items": [{**loc_out(x, direct.get(x.id, 0), total.get(x.id, 0)), "by_cls": dict(cls_total.get(x.id, {})), "in_scope": ix.acc.loc_ok(x)} for x in vis],
            "unplaced": direct.get(None, 0)}


class LocBody(BaseModel):
    parent_id: int | None = None
    kind: str = Field(default="room", max_length=12)
    name: str = Field(min_length=1, max_length=200)
    code: str = Field(default="", max_length=60)
    note: str = Field(default="", max_length=1000)
    data: dict = Field(default_factory=dict)
    active: bool = True
    sort: int = 0

    @field_validator("data")
    @classmethod
    def coordinates(cls, data: dict) -> dict:
        if data.get("lat") is None and data.get("lon") is None:
            return {k: v for k, v in data.items() if k not in ("lat", "lon")}
        try:
            lat, lon = float(data["lat"]), float(data["lon"])
        except (KeyError, TypeError, ValueError):
            raise ValueError("Укажите широту и долготу") from None
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError("Широта от −90 до 90, долгота от −180 до 180")
        return {**data, "lat": lat, "lon": lon}


async def _repath(db: AsyncSession, x: InvLocation) -> None:
    """Путь узла и всего поддерева (после создания, переименования, переноса)."""
    parent = await db.get(InvLocation, x.parent_id) if x.parent_id else None
    x.path = f"{parent.path} / {x.name}" if parent else x.name
    x.ids_path = f"{parent.ids_path if parent else '/'}{x.id}/"
    kids = (await db.execute(select(InvLocation).where(InvLocation.parent_id == x.id))).scalars().all()
    for k in kids:
        await _repath(db, k)


@router.post("/locations", status_code=201)
async def add_location(body: LocBody, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    ix.acc.need("refs")
    if body.kind not in M.LOC_RU:
        raise HTTPException(status_code=422, detail="Неизвестный вид местоположения")
    parent = await db.get(InvLocation, body.parent_id) if body.parent_id else None
    if body.parent_id and parent is None:
        raise HTTPException(status_code=404, detail="Родительский узел не найден")
    if ix.acc.scopes and not ix.acc.loc_ok(parent):
        raise HTTPException(status_code=403, detail="Узел вне вашей области учёта")
    if (await db.execute(select(InvLocation.id).where(InvLocation.parent_id.is_(body.parent_id) if body.parent_id is None else InvLocation.parent_id == body.parent_id,
                                                       func.lower(InvLocation.name) == body.name.strip().casefold()))).first():
        raise HTTPException(status_code=409, detail=f"«{body.name}» здесь уже есть")
    x = InvLocation(parent_id=body.parent_id, kind=body.kind, name=body.name.strip(), code=body.code.strip(), note=body.note, data=body.data, active=body.active, sort=body.sort)
    db.add(x)
    await db.flush()
    await _repath(db, x)
    audit(db, ix, "location.add", x.path[:120], {"id": x.id})
    await db.commit()
    return loc_out(x)


@router.put("/locations/{lid}")
async def edit_location(lid: int, body: LocBody, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    """Изменение узла; смена родителя переносит поддерево (с оборудованием). Пути карточек пересчитываются в строке поиска."""
    ix.acc.need("refs")
    x = await db.get(InvLocation, lid)
    if x is None:
        raise HTTPException(status_code=404, detail="Местоположение не найдено")
    if ix.acc.scopes and not ix.acc.loc_ok(x):
        raise HTTPException(status_code=403, detail="Узел вне вашей области учёта")
    p = await db.get(InvLocation, body.parent_id) if body.parent_id else None
    if x.parent_id != body.parent_id and not ix.acc.loc_ok(p):
        raise HTTPException(status_code=403, detail="Нельзя перенести узел за пределы вашей области учёта")
    if body.parent_id:
        if p is None:
            raise HTTPException(status_code=404, detail="Новый родительский узел не найден")
        if p.ids_path.startswith(x.ids_path):
            raise HTTPException(status_code=422, detail="Нельзя перенести узел внутрь самого себя")
    if body.kind not in M.LOC_RU:
        raise HTTPException(status_code=422, detail="Неизвестный вид местоположения")
    renamed = x.name != body.name.strip() or x.parent_id != body.parent_id
    x.parent_id, x.kind, x.name, x.code, x.note, x.data, x.active, x.sort = body.parent_id, body.kind, body.name.strip(), body.code.strip(), body.note, body.data, body.active, body.sort
    await _repath(db, x)
    if renamed:                                                   # строка поиска карточек содержит путь местоположения
        await db.flush()
        sub = select(InvLocation.id).where(InvLocation.ids_path.like(x.ids_path + "%"))
        last = 0
        while part := (await db.execute(select(InvAsset).where(InvAsset.location_id.in_(sub), InvAsset.id > last).order_by(InvAsset.id).limit(500))).scalars().all():
            last = part[-1].id
            n = await C.names_for(db, part)
            for a in part:
                a.search = C.search_text(a, n)
    audit(db, ix, "location.edit", x.path[:120], {"id": x.id})
    await db.commit()
    return loc_out(x)


@router.delete("/locations/{lid}")
async def del_location(lid: int, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    ix.acc.need("refs")
    x = await db.get(InvLocation, lid)
    if x is None:
        raise HTTPException(status_code=404, detail="Местоположение не найдено")
    if not ix.acc.loc_ok(x):
        raise HTTPException(status_code=403, detail="Узел вне вашей области учёта")
    if (await db.execute(select(InvLocation.id).where(InvLocation.parent_id == lid).limit(1))).first():
        raise HTTPException(status_code=409, detail="Сначала удалите или перенесите вложенные местоположения")
    used = await db.scalar(select(or_(
        select(InvAsset.id).where(InvAsset.location_id == lid).exists(),
        select(InvDoc.id).where(or_(InvDoc.from_location_id == lid, InvDoc.to_location_id == lid)).exists(),
        select(InvCount.id).where(InvCount.location_id == lid).exists(),
        select(InvCountItem.id).where(or_(InvCountItem.exp_location_id == lid, InvCountItem.found_location_id == lid)).exists(),
    )))
    if used:
        x.active = False
        audit(db, ix, "location.deactivate", x.path[:120], {"id": lid})
        await db.commit()
        return {"deleted": False, "deactivated": True, "note": "Местоположение используется в учёте. Оно скрыто из выбора, история сохранена."}
    audit(db, ix, "location.delete", x.path[:120], {"id": lid})
    await db.delete(x)
    await db.commit()
    return {"deleted": True}


# ------------------------------------------------------------------------------------------------ справочники
class RefBody(BaseModel):
    kind: str = Field(pattern=r"^(" + "|".join(M.REF_RU) + ")$")
    name: str = Field(min_length=1, max_length=300)
    code: str = Field(default="", max_length=60)
    parent_id: int | None = None
    data: dict = Field(default_factory=dict)
    active: bool = True
    sort: int = 0


def _ref_data(kind: str, data: dict) -> dict:
    if kind == "type":
        if data.get("cls") not in M.CLS_RU:
            raise HTTPException(status_code=422, detail="Для типа укажите класс оборудования")
        return {"cls": data["cls"], "prefix": str(data.get("prefix") or "")[:20]}
    if kind == "status":
        if data.get("cls") not in M.ST_RU:
            raise HTTPException(status_code=422, detail="Для статуса укажите состояние учёта")
        return {"cls": data["cls"]}
    if kind == "supplier":
        return {"service": bool(data.get("service")), "contacts": str(data.get("contacts") or "")[:500], "inn": str(data.get("inn") or "")[:20]}
    if kind == "model":
        out = {"type_id": int(data["type_id"]) if data.get("type_id") else None}
        if isinstance(data.get("defaults"), dict):                  # значения свойств по умолчанию для модели (подставляются при создании карточки)
            out["defaults"] = {str(k)[:40]: v for k, v in list(data["defaults"].items())[:30]}
        return out
    return {}


@router.post("/refs", status_code=201)
async def add_ref(body: RefBody, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    ix.acc.need("refs")
    if body.kind == "model" and not body.parent_id:
        raise HTTPException(status_code=422, detail="Для модели укажите производителя")
    if (await db.execute(select(InvRef.id).where(InvRef.kind == body.kind, func.lower(InvRef.name) == body.name.strip().casefold(),
                                                 InvRef.parent_id == body.parent_id if body.parent_id else InvRef.parent_id.is_(None)))).first():
        raise HTTPException(status_code=409, detail=f"«{body.name}» уже есть в справочнике")
    r = InvRef(kind=body.kind, name=body.name.strip(), code=body.code.strip(), parent_id=body.parent_id, data=_ref_data(body.kind, body.data), active=body.active, sort=body.sort)
    db.add(r)
    await db.flush()
    audit(db, ix, "ref.add", f"{body.kind}:{r.name}"[:120], {"id": r.id})
    await db.commit()
    return {"id": r.id, "kind": r.kind, "name": r.name, "code": r.code, "parent_id": r.parent_id, "data": r.data, "active": r.active}


REF_USE = {"type": [InvAsset.type_id], "manufacturer": [InvAsset.manufacturer_id], "model": [InvAsset.model_id], "status": [InvAsset.status_id], "dept": [InvAsset.dept_id],
           "branch": [InvAsset.branch_id], "supplier": [InvAsset.supplier_id, InvLicense.supplier_id], "license_type": [InvLicense.type_id], "sw_category": [InvLicense.category_id]}


@router.put("/refs/{rid}")
async def edit_ref(rid: int, body: RefBody, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    """Изменение значения справочника. Переименование видно во всех карточках; в истории остаются прежние названия (история хранит имена на момент события)."""
    ix.acc.need("refs")
    r = await db.get(InvRef, rid)
    if r is None or r.kind != body.kind:
        raise HTTPException(status_code=404, detail="Значение не найдено")
    data = _ref_data(body.kind, body.data)
    if body.kind in ("type", "status") and (r.data or {}).get("cls") != data["cls"]:
        if body.kind == "status" and data["cls"] in M.WRITEOFF_STATES:
            ix.acc.need("writeoff")
        if ix.acc.scopes:
            raise HTTPException(403, "Изменение класса справочника требует доступа ко всем местоположениям")
        col, val = (InvAsset.type_id, {"cls": data["cls"]}) if body.kind == "type" else (InvAsset.status_id, {"st_cls": data["cls"]})
        await db.execute(update(InvAsset).where(col == rid).values(**val))
    r.name, r.code, r.parent_id, r.data, r.active, r.sort = body.name.strip(), body.code.strip(), body.parent_id, data, body.active, body.sort
    audit(db, ix, "ref.edit", f"{body.kind}:{r.name}"[:120], {"id": rid})
    await db.commit()
    return {"ok": True}


@router.delete("/refs/{rid}")
async def del_ref(rid: int, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    ix.acc.need("refs")
    r = await db.get(InvRef, rid)
    if r is None:
        raise HTTPException(status_code=404, detail="Значение не найдено")
    used = 0
    for col in REF_USE.get(r.kind, []):
        used += (await db.execute(select(func.count()).select_from(col.class_).where(col == rid))).scalar_one()
    used += (await db.execute(select(func.count()).select_from(InvRef).where(InvRef.parent_id == rid))).scalar_one()
    if used:
        r.active = False
        await db.commit()
        return {"deleted": False, "deactivated": True, "note": f"Значение используется ({used}) — скрыто из выбора, в карточках сохранено"}
    audit(db, ix, "ref.delete", f"{r.kind}:{r.name}"[:120], {"id": rid})
    await db.delete(r)
    await db.commit()
    return {"deleted": True}


# ------------------------------------------------------------------------------------------------ дополнительные свойства
class PropBody(BaseModel):
    code: str = Field(default="", max_length=40)
    name: str = Field(min_length=1, max_length=200)
    descr: str = Field(default="", max_length=500)
    type: str = Field(pattern=r"^(" + "|".join(M.PROP_TYPES) + ")$")
    options: list[str] = Field(default_factory=list, max_length=200)
    default: object = None
    required: bool = False
    type_ids: list[int] = Field(default_factory=list, max_length=100)
    in_list: bool = False
    sort: int = 0
    active: bool = True


def _code(name: str) -> str:
    tr = str.maketrans("абвгдеёжзийклмнопрстуфхцчшщъыьэюя", "abvgdeejziiklmnoprstufhccss_y_eua")
    c = re.sub(r"[^a-z0-9_]+", "_", name.casefold().translate(tr)).strip("_")[:36]
    return c or "prop"


@router.post("/props", status_code=201)
async def add_prop(body: PropBody, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    ix.acc.need("refs")
    code = (body.code.strip() or _code(body.name)).lower()
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", code):
        raise HTTPException(status_code=422, detail="Код свойства: латинские буквы, цифры и «_», начинается с буквы")
    base, i = code, 2
    while (await db.execute(select(InvProp.id).where(InvProp.code == code))).first():
        if body.code.strip():
            raise HTTPException(status_code=409, detail=f"Код «{code}» уже занят")
        code, i = f"{base[:36]}_{i}", i + 1
    p = InvProp(code=code, name=body.name.strip(), descr=body.descr, type=body.type, options=[o.strip() for o in body.options if o.strip()], required=body.required,
                type_ids=body.type_ids, in_list=body.in_list, sort=body.sort, active=body.active)
    if body.type in ("select", "multiselect") and not p.options:
        raise HTTPException(status_code=422, detail="Для списка задайте варианты значений")
    try:
        p.default = {"v": C.prop_value(p, body.default)} if body.default not in (None, "") else {}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Значение по умолчанию: {exc}") from None
    db.add(p)
    await db.flush()
    audit(db, ix, "prop.add", code, {"name": p.name, "type": p.type})
    await db.commit()
    return prop_out(p)


@router.put("/props/{pid}")
async def edit_prop(pid: int, body: PropBody, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    """Код свойства не меняется (значения карточек хранятся по коду); тип менять можно — значения, не подходящие новому типу, остаются и показываются как текст."""
    ix.acc.need("refs")
    p = await db.get(InvProp, pid)
    if p is None:
        raise HTTPException(status_code=404, detail="Свойство не найдено")
    p.name, p.descr, p.type, p.options, p.required, p.type_ids, p.in_list, p.sort, p.active = (body.name.strip(), body.descr, body.type, [o.strip() for o in body.options if o.strip()],
                                                                                         body.required, body.type_ids, body.in_list, body.sort, body.active)
    try:
        p.default = {"v": C.prop_value(p, body.default)} if body.default not in (None, "") else {}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Значение по умолчанию: {exc}") from None
    audit(db, ix, "prop.edit", p.code, {"name": p.name})
    await db.commit()
    return prop_out(p)


@router.delete("/props/{pid}")
async def del_prop(pid: int, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    """Свойство скрывается (значения в карточках и истории сохраняются): удаление определения не уничтожает данные."""
    ix.acc.need("refs")
    p = await db.get(InvProp, pid)
    if p is None:
        raise HTTPException(status_code=404, detail="Свойство не найдено")
    p.active = False
    audit(db, ix, "prop.deactivate", p.code, {})
    await db.commit()
    return {"ok": True}


# ------------------------------------------------------------------------------------------------ сотрудники
def person_out(p: InvPerson, counts: dict | None = None) -> dict:
    return {"id": p.id, "name": p.name, "login": p.login, "email": p.email, "dept": p.dept, "title": p.title, "phone": p.phone, "source": p.source, "active": p.active, "note": p.note,
            "counts": counts or {}}


class OwnerSession(BaseModel, extra="forbid"):
    login: str = Field(min_length=1, max_length=256)
    domain: str = Field(min_length=1, max_length=256)


class OwnerBody(BaseModel, extra="forbid"):
    ad_ref: str | None = Field(default=None, min_length=1, max_length=1200)
    session: OwnerSession | None = None
    version: int | None = Field(default=None, ge=1)
    replace: bool = False

    @model_validator(mode="after")
    def one_identity(self):
        if (self.ad_ref is None) == (self.session is None):
            raise ValueError("Выберите одну учётную запись")
        return self


async def _owner_session(db: AsyncSession, request: Request, a: InvAsset, selected: OwnerSession) -> str:
    if not a.ksc_source_id or a.ksc_host_id is None or a.ksc_link != "confirmed":
        raise HTTPException(status_code=409, detail="Для назначения по сеансу нужна действующая связь с компьютером KSC")
    st = await db.get(DevicesState, a.ksc_source_id, populate_existing=True)
    settings = await request.app.state.settings_svc.get(db, "devices")
    now = utcnow()
    if (not settings.enabled or st is None or not st.polled_at or st.error
            or not now - timedelta(minutes=max(15, int(settings.interval_minutes) * 2)) <= st.polled_at <= now):
        raise HTTPException(status_code=409, detail="Нужен свежий успешный опрос пользователей KSC. Можно выбрать владельца через «Найти в AD».")
    item = (await db.execute(select(DeviceUser).where(
        DeviceUser.source_id == a.ksc_source_id, DeviceUser.host_id == a.ksc_host_id,
        func.lower(DeviceUser.login) == selected.login.lower(), func.lower(DeviceUser.domain) == selected.domain.lower(),
        DeviceUser.kind == "user", DeviceUser.resolved.is_(True), DeviceUser.identity_verified.is_(True),
        DeviceUser.session_now.is_(True), DeviceUser.last_session_at == st.polled_at,
    ).limit(2))).scalars().all()
    if len(item) != 1:
        raise HTTPException(status_code=409, detail="Этот доменный сеанс больше не подтверждается в KSC")
    return qualified_address((item[0].verified_observations or {}).get("upn"))


def _owner_ad_entry(cfg: LdapConfig, body: OwnerBody, upn: str) -> tuple[dict, str]:
    attrs = [*AD.list_attrs(cfg), "objectClass"]
    if body.session:
        session = body.session
        domain_ok = session.domain.casefold() in {cfg.netbios.casefold(), cfg.domain_dns.casefold()} - {""}
        if not domain_ok and not upn:
            raise AF.AdQueryError("Домен сеанса отличается от каталога. Выберите владельца через «Найти в AD».")
        search_login = upn or session.login
        if not domain_ok:
            base = cfg.user_filter or "(objectClass=user)"
            if "{login}" in base:
                base = user_filter(cfg, upn)
            flt = f"(&{base}(userPrincipalName={escape_filter(upn)}))"
        else:
            flt = user_filter(cfg, search_login)
        entries, truncated = AD.run_search(cfg, cfg.base_dn, flt, attrs, max_n=2)
        if truncated or len(entries) != 1:
            raise AF.AdQueryError("Сеансу не соответствует одна учётная запись в AD. Выберите владельца вручную.")
        entry = entries[0]
    else:
        entry = AD.entry_by_ref(cfg, body.ad_ref, attrs)
    account = AD.user_row(entry, cfg.login_attribute)
    classes = {x.casefold() for x in AF.many(AF.values(entry), "objectClass")}
    if (not classes & {"user", "inetorgperson", "posixaccount"} or classes & {"computer", "group"}
            or not account["login"] or account["login"].endswith("$") or account["disabled"]):
        raise AF.AdQueryError("Владельцем можно назначить действующую пользовательскую учётную запись AD")
    if body.session:
        actual = account["upn"] if upn else account["login"]
        if actual.casefold() != (upn or body.session.login).casefold():
            raise AF.AdQueryError("Учётная запись AD не совпадает с доменным сеансом")
    domain = cfg.domain_dns or cfg.netbios
    login = qualified_address(account["upn"]) or (f"{domain}\\{account['login']}".casefold() if domain else "")
    ref = account["ref"]
    key = f"ad:{ref.casefold()}" if not ref.startswith("d:") else "ad:" + hashlib.sha256(f"{cfg.id}:{account['dn'].casefold()}".encode()).hexdigest()
    return {**account, "login": login}, key


@router.post("/assets/{aid}/owner")
async def set_owner(aid: int, body: OwnerBody, request: Request, ix: Ix = Depends(inv_ctx),
                    ad_ctx=Depends(ad_user), db: AsyncSession = Depends(get_db)):
    """Заполнить учётного владельца по выбранной записи AD или подтверждённому текущему доменному сеансу."""
    ix.acc.need("people")
    asset = await get_asset(db, ix, aid)
    if asset.ksc_source_id and not ix.su.can_use_source(asset.ksc_source_id):
        raise HTTPException(status_code=403, detail="Нет доступа к источнику KSC")
    _, cfg = ad_ctx
    version = asset.version
    if body.version is not None and version != body.version:
        raise HTTPException(status_code=409, detail="Карточка изменилась. Обновите её перед назначением владельца.")
    upn = await _owner_session(db, request, asset, body.session) if body.session else ""
    account, key = await read_ad(request, db, cfg, ("inventory-owner", body.ad_ref, upn, body.session and body.session.login,
                                                    body.session and body.session.domain), lambda lc: _owner_ad_entry(lc, body, upn), refresh=True)
    await xact_lock(db, "inventory:ad-owner")
    asset = await get_asset(db, ix, aid, lock=True)
    await db.refresh(asset)
    if asset.version != version:
        raise HTTPException(status_code=409, detail="Карточка изменилась. Обновите её перед назначением владельца.")
    if body.session and await _owner_session(db, request, asset, body.session) != upn:
        raise HTTPException(status_code=409, detail="Доменный сеанс изменился")

    email = qualified_address(account["mail"])
    person, conflict = await owners.find_person(db, key, account["login"], email)
    if conflict:
        raise HTTPException(status_code=409, detail="В учёте есть неоднозначная или отключённая запись сотрудника")
    if asset.owner_id and (person is None or person.id != asset.owner_id) and (not body.replace or body.version is None):
        raise HTTPException(status_code=409, detail="Владелец уже назначен. Подтвердите его замену в актуальной карточке.")
    if person is None:
        person = InvPerson(name=(account["name"] or account["login"] or account["cn"])[:300], login=account["login"][:256],
                           email=email[:320], dept=account["department"][:300], title=account["title"][:300], source="ad", ext_key=key)
        person.search = C.person_search(person)
        db.add(person)
        await db.flush()
    try:
        changes = await C.apply_changes(db, asset, {"owner_id": person.id}, ix.acc)
    except C.Invalid as exc:
        raise bad(exc) from None
    if changes:
        basis = "Текущий доменный сеанс KSC, подтверждённый в AD" if body.session else "Учётная запись выбрана в Active Directory"
        await C.record(db, asset, C.kind_of(changes), changes, ix.su.display_name, basis=basis)
        audit(db, ix, "asset.owner", asset.inv_no, {"id": aid, "person_id": person.id, "via": "session" if body.session else "ad"})
        if asset.cls in M.COMPUTERS:
            await protection.request_refresh(db)
    await db.commit()
    return {"owner_id": person.id, "owner": person.name, "version": asset.version}


class PeoplePage(PeopleColumns, RegistryOrder):
    q: str = Field(default="", max_length=200)
    with_bi: bool = True
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=50, ge=1, le=500)


@router.get("/people")
async def people(filters: Annotated[PeoplePage, Query()], ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    """Сотрудники учёта с числом закреплённых единиц по ролям. При поиске — также сотрудники BI, ещё не перенесённые в учёт (можно выбрать — запись создастся)."""
    q, offset, limit = filters.q, filters.offset, filters.limit
    w = people_where(q, filters, ix.acc)
    total = (await db.execute(select(func.count()).select_from(InvPerson).where(*w))).scalar_one()
    rows = (await db.execute(select(InvPerson).where(*w).order_by(*people_order(filters.sort, filters.desc, ix.acc)).offset(offset).limit(limit))).scalars().all()
    counts = await people_counts(db, [p.id for p in rows], ix.acc)
    bi = []
    if q.strip() and filters.with_bi and ix.su.is_analyst and offset == 0:
        have = {(p.email or "").casefold() for p in rows if p.email}
        bw = [c for word in q.split()[:5] if (c := column_like(BiPerson.search, word)) is not None]
        for b in (await db.execute(select(BiPerson).where(*bw, BiPerson.present.is_(True)).order_by(BiPerson.full_name).limit(15))).scalars():
            if b.email and b.email.casefold() in have:
                continue
            if (await db.execute(select(InvPerson.id).where(InvPerson.ext_key == f"bi:{b.id}"))).first():
                continue
            bi.append({"bi_id": b.id, "name": b.full_name or b.email, "email": b.email, "dept": b.department, "source": "bi"})
    return {"items": [person_out(p, counts.get(p.id)) for p in rows], "total": total, "offset": offset, "limit": limit, "bi": bi}


class PersonBody(BaseModel):
    name: str = Field(default="", max_length=300)
    login: str = Field(default="", max_length=256)
    email: str = Field(default="", max_length=320)
    dept: str = Field(default="", max_length=300)
    title: str = Field(default="", max_length=300)
    phone: str = Field(default="", max_length=60)
    note: str = Field(default="", max_length=1000)
    active: bool = True
    bi_id: int | None = None                                        # перенести сотрудника из BI


@router.post("/people", status_code=201)
async def add_person(body: PersonBody, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    """Новый сотрудник учёта или перенос из BI (bi_id): ФИО, почта, подразделение берутся из выгрузки. Повторный перенос возвращает уже созданную запись."""
    if not (ix.acc.can("people") or ix.acc.can("create") or ix.acc.can("docs")):
        ix.acc.need("people")
    if body.bi_id:
        if not ix.su.is_analyst:
            raise HTTPException(status_code=403, detail="Сведения BI доступны аналитику и выше")
        b = await db.get(BiPerson, body.bi_id)
        if b is None:
            raise HTTPException(status_code=404, detail="Сотрудник BI не найден")
        ex = (await db.execute(select(InvPerson).where(or_(InvPerson.ext_key == f"bi:{b.id}", func.lower(InvPerson.email) == (b.email or "-").casefold())).limit(1))).scalar_one_or_none()
        if ex is not None:
            return person_out(ex)
        p = InvPerson(name=(b.full_name or b.email)[:300], email=b.email, dept=b.department, source="bi", ext_key=f"bi:{b.id}", login=(b.email.split("@")[0] if b.email else "")[:256])
    else:
        if not body.name.strip():
            raise HTTPException(status_code=422, detail="Укажите ФИО")
        if body.email and (await db.execute(select(InvPerson.id).where(func.lower(InvPerson.email) == body.email.strip().casefold()))).first():
            raise HTTPException(status_code=409, detail="Сотрудник с такой почтой уже есть")
        p = InvPerson(name=body.name.strip(), login=body.login.strip(), email=body.email.strip(), dept=body.dept.strip(), title=body.title.strip(), phone=body.phone.strip(), note=body.note,
                      active=body.active, source="manual")
    p.search = C.person_search(p)
    db.add(p)
    await db.flush()
    audit(db, ix, "person.add", p.name[:120], {"id": p.id, "source": p.source})
    await db.commit()
    return person_out(p)


@router.put("/people/{pid}")
async def edit_person(pid: int, body: PersonBody, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    ix.acc.need("people")
    p = await db.get(InvPerson, pid)
    if p is None:
        raise HTTPException(status_code=404, detail="Сотрудник не найден")
    if not body.name.strip():
        raise HTTPException(status_code=422, detail="Укажите ФИО")
    p.name, p.login, p.email, p.dept, p.title, p.phone, p.note, p.active = (body.name.strip(), body.login.strip(), body.email.strip(), body.dept.strip(), body.title.strip(),
                                                                            body.phone.strip(), body.note, body.active)
    p.search = C.person_search(p)
    audit(db, ix, "person.edit", p.name[:120], {"id": pid, "active": p.active})
    await db.commit()
    return person_out(p)


@router.get("/people/{pid}")
async def person_card(pid: int, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    """Сотрудник: закреплённое оборудование по ролям (только действующее) и история — какие единицы и когда закреплялись за ним или снимались."""
    p = await db.get(InvPerson, pid)
    if p is None:
        raise HTTPException(status_code=404, detail="Сотрудник не найден")
    cols = [getattr(InvAsset, f) for f in M.PEOPLE_FIELDS]
    stmt = select(InvAsset).where(or_(*[c == pid for c in cols]))
    if (af := ix.acc.asset_filter()) is not None:
        stmt = stmt.where(af)
    rows = (await db.execute(stmt.order_by(InvAsset.inv_no).limit(2000))).scalars().all()
    n = await C.names_for(db, list(rows), acc=ix.acc)
    items = []
    for a in rows:
        r = C.asset_row(a, n)
        r["roles"] = [M.ROLES_RU[f[:-3]] for f in M.PEOPLE_FIELDS if getattr(a, f) == pid]
        items.append(r)
    hq = (select(InvHistory, InvAsset.inv_no, InvAsset.name).join(InvAsset, InvAsset.id == InvHistory.asset_id).where(InvHistory.people.like(f"%,{pid},%"))
          .order_by(InvHistory.at.desc()).limit(300))
    if af is not None:
        hq = hq.where(af)
    hist = []
    for h, no, nm in (await db.execute(hq)).all():
        for c in h.changes or []:
            if c.get("f") in M.PEOPLE_FIELDS and pid in (c.get("oid"), c.get("nid")):
                hist.append({"at": C._iso(h.at), "by": h.by, "asset_id": h.asset_id, "inv_no": no, "name": nm, "role": c["label"], "action": "закреплено" if c.get("nid") == pid else "снято",
                             "title": h.title, "doc_id": h.doc_id})
    return {**person_out(p), "assets": items, "history": hist}


@router.post("/people/import-hier")
async def import_hier(request: Request, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    """Перенести сотрудников из последней успешной выгрузки адресной книги (раздел «Иерархия»): ФИО, почта, должность, подразделение. Совпадение — по почте; существующие записи
    обновляются, новые создаются; никто не удаляется (уволенных отмечают «не работает» вручную)."""
    ix.acc.need("refs")
    from ..hier.service import records_of  # noqa: PLC0415

    snap = (await db.execute(select(HierSnapshot).where(HierSnapshot.status == "ok").order_by(HierSnapshot.finished_at.desc()).limit(1))).scalar_one_or_none()
    if snap is None:
        raise HTTPException(status_code=409, detail="Выгрузки адресной книги ещё нет (раздел «Иерархия предприятия»)")
    recs = await records_of(db, snap)
    have = {(p.email or "").casefold(): p for p in (await db.execute(select(InvPerson).where(InvPerson.email != ""))).scalars()}
    added = updated = 0
    for r in recs[:200_000]:
        name, email, title, dept = (r + [""] * 8)[:4]
        email = (email or "").strip()
        if not email or not name:
            continue
        p = have.get(email.casefold())
        if p is None:
            p = InvPerson(name=name[:300], email=email[:320], title=(title or "")[:300], dept=(dept or "")[:300], source="hier", ext_key=f"mail:{email.casefold()}"[:400], login=email.split("@")[0][:256])
            db.add(p)
            have[email.casefold()] = p
            added += 1
        elif p.source in ("hier", "bi") and (p.title != (title or "")[:300] or p.dept != (dept or "")[:300]):
            p.title, p.dept = (title or "")[:300], (dept or "")[:300]
            updated += 1
        p.search = C.person_search(p)
    audit(db, ix, "person.import_hier", "адресная книга", {"added": added, "updated": updated})
    await db.commit()
    return {"added": added, "updated": updated}
