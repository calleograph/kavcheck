"""Общий отбор оборудования, документов и лицензий для страниц и отчётов."""
from __future__ import annotations

import re
import uuid
from collections import defaultdict
from datetime import date, timedelta
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import and_, case, false, func, literal, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import InvAsset, InvAssetCity, InvCount, InvDoc, InvDocItem, InvLicAssign, InvKscSoftware, InvKscUpdates, InvLicense, InvLocation, InvOsComponent, InvPerson, InvProp, InvRef, utcnow
from ..search import any_of, column_like
from ..sql_filters import range_where, utc_date_range
from ..services.settings import InventorySettings
from . import core as C
from . import model as M
from . import cities
from .os_assessment import PossibleCve

REPORTS_WITH_DOCUMENT_SCOPE = {"docs", "repair", "card", "count", "count_diff", "count_registry", "people", "infra_objects"}

ASSET_SORT = {"inv_no": InvAsset.inv_no, "name": InvAsset.name, "hostname": InvAsset.hostname, "serial": func.lower(func.trim(InvAsset.serial)),
              "updated": InvAsset.updated_at, "created": InvAsset.created_at, "warranty": InvAsset.warranty_until,
              "cost": InvAsset.cost, "purchase": InvAsset.purchase_date, "cls": InvAsset.cls, "status": InvAsset.st_cls}


async def asset_order(db: AsyncSession, sort: str, desc: bool, access: C.Access) -> list:
    A = InvAsset
    order = ASSET_SORT.get(sort, A.inv_no)
    if sort in ("resp", "user"):
        person_id = A.resp_id if sort == "resp" else A.user_id
        order = select(func.lower(InvPerson.name)).where(InvPerson.id == person_id).correlate(A).scalar_subquery()
    elif sort == "location":
        path = select(InvLocation.path).where(InvLocation.id == A.location_id).correlate(A).scalar_subquery()
        sources = None if access.ksc_source_ids is None else [uuid.UUID(s) for s in access.ksc_source_ids]
        city = select(InvAssetCity.city).where(cities.selection(sources)).correlate(A).scalar_subquery()
        order = func.lower(func.coalesce(func.nullif(path, ""), func.nullif(city, "")))
    elif sort.startswith("p."):
        code = sort[2:]
        prop_type = await db.scalar(select(InvProp.type).where(InvProp.code == code, InvProp.active.is_(True), InvProp.in_list.is_(True)))
        value = A.props[code]
        if prop_type in ("number", "money"):
            pg = db.bind.dialect.name == "postgresql"
            number_type = func.jsonb_typeof(value) == "number" if pg else func.json_type(value).in_(("integer", "real"))
            order = case((number_type, value.as_float()))
        elif prop_type:
            order = func.lower(value.as_string())
    return [(order.desc() if desc else order.asc()).nulls_last(), A.id]

Quality = Literal["", "complete", "incomplete", "no_serial", "duplicate_serial", "no_cost"]
QUALITY_RU = {"complete": "Основные поля заполнены", "incomplete": "Не заполнены основные поля",
              "no_serial": "Без серийного номера (кроме ВМ)", "duplicate_serial": "Повтор серийного номера у действующих",
              "no_cost": "Не указана стоимость"}


def quality_conditions(acc: C.Access) -> dict:
    """Обзор и реестр. Совпадения проверяем среди всех доступных действующих карточек до отбора класса."""
    a = InvAsset
    serial = func.lower(func.trim(a.serial))
    missing = and_(a.cls != "vm", serial == "")
    incomplete = or_(missing, a.location_id.is_(None), a.resp_id.is_(None))
    active = a.st_cls.in_(M.ST_ACTIVE)
    repeats = select(serial).where(active, serial != "").group_by(serial).having(func.count() > 1).correlate(None)
    if (scope := acc.asset_filter()) is not None:
        repeats = repeats.where(scope)
    return {"complete": ~incomplete, "incomplete": incomplete, "no_serial": missing, "no_cost": a.cost.is_(None),
            "duplicate_serial": and_(active, serial.in_(repeats))}


class AssetGroupFilters(BaseModel):
    """Точное значение группы дополняет исходный отбор по поддереву и сотруднику."""
    exact_location: int | None = Field(default=None, ge=1, le=2**63 - 1)
    exact_user: int | None = Field(default=None, ge=1, le=2**63 - 1)
    exact_owner: int | None = Field(default=None, ge=1, le=2**63 - 1)
    exact_resp: int | None = Field(default=None, ge=1, le=2**63 - 1)
    exact_mol: int | None = Field(default=None, ge=1, le=2**63 - 1)


class Filters(AssetGroupFilters):
    """Отбор реестра — общий для списка, группировки, массовых операций и отчётов (тот же набор параметров передаётся в конструктор отчёта)."""
    q: str = Field(default="", max_length=300)
    inv_no_q: str = Field(default="", max_length=120)
    asset_name_q: str = Field(default="", max_length=200)
    serial_q: str = Field(default="", max_length=120)
    loc_detail_q: str = Field(default="", max_length=200)
    city_q: str = Field(default="", max_length=200)
    resp_q: str = Field(default="", max_length=200)
    installed_component: str = Field(default="", max_length=200)
    possible_cve: PossibleCve = ""
    cls: str = Field(default="", max_length=200)                # через запятую
    type_id: int | None = None
    model_id: int | None = None
    manufacturer_id: int | None = None
    status_id: int | None = None
    st: str = Field(default="", max_length=100)                 # active | состояния через запятую
    location: int | None = None                                  # поддерево
    no_location: bool = False
    person: int | None = None
    role: str = Field(default="", pattern=r"^(|user|owner|resp|mol|it)$")
    dept_id: int | None = None
    branch_id: int | None = None
    zone_id: uuid.UUID | None = None
    supplier_id: int | None = None
    ksc: str = Field(default="", pattern=r"^(|linked|unlinked|lost|auto)$")
    ksc_source_id: uuid.UUID | None = None
    warranty: str = Field(default="", pattern=r"^(|soon|expired|none|valid)$")
    warranty_from: date | None = None
    warranty_to: date | None = None
    transit: bool = False
    no_owner: bool = False
    owner_missing: bool = False
    quality: Quality = ""
    no_resp: bool = False
    stale: bool = False
    parent: int | None = None
    ids: list[int] = Field(default_factory=list, max_length=5000)
    props: dict[str, str] = Field(default_factory=dict)          # код свойства → значение (для текста — вхождение)



async def where_of(db: AsyncSession, f: Filters, acc: C.Access, cfg: InventorySettings, *, owner_confirmation: bool = False) -> list:
    """Условия отбора карточек: область учёта пользователя и параметры отбора."""
    w = []
    if (af := acc.asset_filter()) is not None:
        w.append(af)
    if owner_confirmation:
        f = f.model_copy(update={"owner_missing": True})
        w.append(InvAsset.st_cls.in_(M.ST_ACTIVE))
    for key in AssetGroupFilters.model_fields:
        if (value := getattr(f, key)) is not None:
            w.append(getattr(InvAsset, key.removeprefix("exact_") + "_id") == value)
    for word in f.q.split()[:8]:
        if (c := column_like(InvAsset.search, word)) is not None:
            w.append(c)
    if (number := column_like(InvAsset.inv_no, f.inv_no_q)) is not None:
        w.append(or_(number, column_like(InvAsset.acc_no, f.inv_no_q)))
    if (name := column_like(InvAsset.name, f.asset_name_q)) is not None:
        matches = select(InvRef.id).where(column_like(InvRef.name, f.asset_name_q))
        w.append(or_(name, column_like(InvAsset.hostname, f.asset_name_q), InvAsset.type_id.in_(matches),
                     InvAsset.model_id.in_(matches), InvAsset.manufacturer_id.in_(matches)))
    if (serial := column_like(InvAsset.serial, f.serial_q)) is not None:
        w.append(serial)
    if (detail := column_like(InvAsset.loc_detail, f.loc_detail_q)) is not None:
        w.append(detail)
    if (city := column_like(InvAssetCity.city, f.city_q)) is not None:
        source_ids = None if acc.ksc_source_ids is None else [uuid.UUID(s) for s in acc.ksc_source_ids]
        w.append(select(InvAssetCity.asset_id).where(cities.selection(source_ids), city).correlate(InvAsset).exists())
    if (responsible := column_like(InvPerson.name, f.resp_q)) is not None:
        w.append(InvAsset.resp_id.in_(select(InvPerson.id).where(responsible)))
    if (component := column_like(InvOsComponent.name, f.installed_component)) is not None:
        matches = [select(InvOsComponent.asset_id).where(InvOsComponent.asset_id == InvAsset.id,
                   InvOsComponent.kind != "assessment", InvOsComponent.state == "present", component).exists()]
        # Проверяем каждое имя отдельно. Маска не должна совпадать поперёк двух продуктов или по номеру версии.
        keys = (func.jsonb_object_keys(InvKscSoftware.products).table_valued("key").render_derived()
                if db.bind.dialect.name == "postgresql" else func.json_each(InvKscSoftware.products).table_valued("key"))
        names = select(keys.c.key).where(column_like(keys.c.key, f.installed_component)).correlate(InvKscSoftware)
        matches.append(and_(InvAsset.ksc_link.in_(("auto", "confirmed")), select(InvKscSoftware.host_id).where(
            InvKscSoftware.source_id == InvAsset.ksc_source_id, InvKscSoftware.host_id == InvAsset.ksc_host_id, names.exists()).exists()))
        article = f.installed_component.strip().upper()
        if re.fullmatch(r"KB[0-9]{4,10}", article):
            matches.append(and_(InvAsset.ksc_link.in_(("auto", "confirmed")), select(InvKscUpdates.host_id).where(
                InvKscUpdates.source_id == InvAsset.ksc_source_id, InvKscUpdates.host_id == InvAsset.ksc_host_id,
                InvKscUpdates.articles[article].as_integer().in_((5, 7))).exists()))
        w.append(or_(*matches))
    if f.possible_cve:
        w.append(select(InvOsComponent.asset_id).where(InvOsComponent.asset_id == InvAsset.id,
                 InvOsComponent.kind == "assessment", InvOsComponent.name == f.possible_cve,
                 InvOsComponent.possible.is_(True)).exists())
    if (f.installed_component or f.possible_cve) and acc.ksc_source_ids is not None:
        w.append(or_(InvAsset.ksc_source_id.is_(None), InvAsset.ksc_source_id.in_([uuid.UUID(s) for s in acc.ksc_source_ids])))
    if f.cls:
        w.append(InvAsset.cls.in_([x for x in f.cls.split(",") if x in M.CLS_RU]))
    for col, v in ((InvAsset.type_id, f.type_id), (InvAsset.model_id, f.model_id), (InvAsset.manufacturer_id, f.manufacturer_id), (InvAsset.status_id, f.status_id),
                   (InvAsset.dept_id, f.dept_id), (InvAsset.branch_id, f.branch_id), (InvAsset.zone_id, f.zone_id), (InvAsset.supplier_id, f.supplier_id), (InvAsset.parent_id, f.parent)):
        if v is not None:
            w.append(col == v)
    if f.st == "active":
        w.append(InvAsset.st_cls.in_(M.ST_ACTIVE))
    elif f.st:
        w.append(InvAsset.st_cls.in_([x for x in f.st.split(",") if x in M.ST_RU]))
    if f.location is not None:
        loc = await db.get(InvLocation, f.location)
        w.append(InvAsset.location_id.in_(select(InvLocation.id).where(InvLocation.ids_path.like((loc.ids_path if loc else "/-/") + "%"))))
    if f.no_location:
        w.append(InvAsset.location_id.is_(None))
    if f.person is not None:
        cols = [getattr(InvAsset, f"{f.role}_id")] if f.role else [getattr(InvAsset, x) for x in M.PEOPLE_FIELDS]
        w.append(or_(*[c == f.person for c in cols]))
    if f.ksc == "linked":
        w.append(and_(InvAsset.ksc_host_id.is_not(None), InvAsset.ksc_link != "lost"))
    elif f.ksc == "unlinked":
        w.append(and_(InvAsset.ksc_host_id.is_(None), InvAsset.cls.in_(M.COMPUTERS)))
    elif f.ksc:
        w.append(InvAsset.ksc_link == f.ksc)
    if f.ksc_source_id is not None:
        w.append(InvAsset.ksc_source_id == f.ksc_source_id)
    if (f.owner_missing or f.ksc_source_id is not None) and acc.ksc_source_ids is not None:
        w.append(or_(InvAsset.ksc_source_id.is_(None), InvAsset.ksc_source_id.in_([uuid.UUID(s) for s in acc.ksc_source_ids])))
    today = date.today()
    if f.warranty == "soon":
        w.append(and_(InvAsset.warranty_until >= today, InvAsset.warranty_until <= today + timedelta(days=cfg.warranty_days)))
    elif f.warranty == "expired":
        w.append(InvAsset.warranty_until < today)
    elif f.warranty == "valid":
        w.append(InvAsset.warranty_until >= today)
    elif f.warranty == "none":
        w.append(InvAsset.warranty_until.is_(None))
    w += range_where(InvAsset.warranty_until, f.warranty_from, f.warranty_to)
    if f.transit:
        w.append(InvAsset.transit_doc_id.is_not(None))
    if f.no_owner:
        w.append(and_(InvAsset.user_id.is_(None), InvAsset.owner_id.is_(None)))
    if f.owner_missing:
        w.append(InvAsset.owner_id.is_(None))
    if f.quality:
        w.append(quality_conditions(acc)[f.quality])
    if f.no_resp:
        w.append(InvAsset.resp_id.is_(None))
    if f.stale:
        w.append(InvAsset.updated_at < utcnow() - timedelta(days=cfg.stale_days))
    if f.ids:
        w.append(InvAsset.id.in_(f.ids))
    if f.props:
        defs = {p.code: p for p in (await db.execute(select(InvProp).where(InvProp.code.in_(f.props)))).scalars()}
        postgres = db.get_bind().dialect.name == "postgresql"
        for code, v in f.props.items():
            p = defs.get(code)
            if p is None or not v:
                continue
            prop = InvAsset.props[code]
            el = prop.as_string()
            kind = func.jsonb_typeof(prop) if postgres else func.json_type(InvAsset.props, f'$."{code}"')
            if p.type == "multiselect" and v in p.options:
                array = case((kind == "array", prop))
                options = (func.jsonb_array_elements_text(array) if postgres else func.json_each(array)).table_valued("value")
                w.append(select(1).select_from(options).where(options.c.value == v).correlate(InvAsset).exists())
            elif p.type in ("text", "multiline", "url", "multiselect"):
                if (term := column_like(el, v)) is not None:
                    w.append(term)
            elif p.type == "bool":
                is_boolean = kind == "boolean" if postgres else kind.in_(("true", "false"))
                w.append(case((is_boolean, prop.as_boolean())).is_(C.prop_value(p, v)))
            elif p.type in ("number", "money"):
                try:
                    value = C.prop_value(p, v)
                except ValueError:
                    w.append(false())
                else:
                    # После смены типа старые значения остаются в карточках. Приведение разрешено только для JSON-чисел.
                    is_number = kind == "number" if postgres else kind.in_(("integer", "real"))
                    w.append(case((is_number, prop.as_float())) == value)
            else:
                w.append(el == v)
    return w


def document_where(acc: C.Access, actor: str, *, kind="", status="", q="", open_only=False, asset=None, person=None,
                   doc_no="", doc_party="", date_from=None, date_to=None, doc_items_min=None, doc_items_max=None) -> list:
    scope = acc.document_filter(actor)
    w = [scope] if scope is not None else []
    if kind:
        w.append(InvDoc.kind.in_(kind.split(",")))
    if status:
        w.append(InvDoc.status.in_(status.split(",")))
    if open_only:
        w.append(InvDoc.status.not_in(("done", "cancelled")))
    if q := q.strip():
        cols = (InvDoc.no, InvDoc.basis, InvDoc.comment)
        conds = [f for col in cols if (f := column_like(col, q)) is not None]
        if conds:
            w.append(or_(*conds, InvDoc.id.in_(select(InvDocItem.doc_id).join(InvAsset, InvAsset.id == InvDocItem.asset_id).where(column_like(InvAsset.search, q)))))
    if asset:
        w.append(InvDoc.id.in_(select(InvDocItem.doc_id).where(InvDocItem.asset_id == asset)))
    if person:
        w.append(or_(InvDoc.from_person_id == person, InvDoc.to_person_id == person, InvDoc.resp_id == person))
    if (number := column_like(InvDoc.no, doc_no)) is not None:
        w.append(number)
    if (party := column_like(InvPerson.name, doc_party)) is not None:
        people = select(InvPerson.id).where(party)
        locs = select(InvLocation.id).where(column_like(InvLocation.path, doc_party))
        w.append(or_(
            InvDoc.from_person_id.in_(people),
            InvDoc.to_person_id.in_(people),
            and_(InvDoc.from_person_id.is_(None), InvDoc.from_location_id.in_(locs)),
            and_(InvDoc.to_person_id.is_(None), InvDoc.to_location_id.in_(locs)),
        ))
    w += range_where(InvDoc.doc_date, date_from, date_to)
    if doc_items_min is not None or doc_items_max is not None:
        count = select(func.count()).where(InvDocItem.doc_id == InvDoc.id).scalar_subquery()
        w += range_where(count, doc_items_min, doc_items_max)
    return w


def _column_order(column, desc: bool):
    return (column.desc() if desc else column.asc()).nulls_last()


class RegistryOrder(BaseModel):
    sort: str = Field(default="", max_length=20)
    desc: bool = False


def document_order(sort: str, desc: bool) -> list:
    D = InvDoc
    columns = {"no": D.no, "kind": case(M.DOC_SHORT, value=D.kind, else_=D.kind),
               "date": D.doc_date, "status": case(M.DOC_STATUS_RU, value=D.status, else_=D.status),
               "items": select(func.count()).where(InvDocItem.doc_id == D.id).scalar_subquery()}
    if sort == "party":
        def party(person, location):
            name = select(InvPerson.name).where(InvPerson.id == person).scalar_subquery()
            path = select(InvLocation.path).where(InvLocation.id == location).scalar_subquery()
            return func.coalesce(name, path, "")

        columns["party"] = func.lower(party(D.from_person_id, D.from_location_id) + literal(" ") + party(D.to_person_id, D.to_location_id))
    return [_column_order(columns[sort], desc), D.id.desc()] if sort in columns else [D.doc_date.desc(), D.id.desc()]


class CountColumns(BaseModel):
    q: str = Field(default="", max_length=200)
    status: str = Field(default="", max_length=40)
    scope_q: str = Field(default="", max_length=200)
    scope_cls: str = Field(default="", max_length=80)
    expected_min: int | None = Field(default=None, ge=0)
    expected_max: int | None = Field(default=None, ge=0)
    started_from: date | None = None
    started_to: date | None = None
    closed_from: date | None = None
    closed_to: date | None = None


def count_where(acc: C.Access, filters: CountColumns) -> list:
    w = []
    if (scope := acc.count_filter()) is not None:
        w.append(scope)
    if filters.status:
        w.append(InvCount.status.in_(filters.status.split(",")))
    if (number := column_like(InvCount.no, filters.q)) is not None:
        w.append(or_(number, column_like(InvCount.title, filters.q)))
    if (location := column_like(InvLocation.path, filters.scope_q)) is not None:
        scope_path = select(InvLocation.id).where(location)
        w.append(InvCount.location_id.in_(scope_path))
    if filters.scope_cls:
        w.append(or_(InvCount.cls == "", (literal(",") + InvCount.cls + literal(",")).contains(f",{filters.scope_cls},", autoescape=True)))
    w += range_where(InvCount.stats["expected"].as_integer(), filters.expected_min, filters.expected_max)
    w += utc_date_range(InvCount.started_at, filters.started_from, filters.started_to)
    w += utc_date_range(InvCount.closed_at, filters.closed_from, filters.closed_to)
    return w


def count_order(sort: str, desc: bool) -> list:
    K = InvCount
    path = select(InvLocation.path).where(InvLocation.id == K.location_id).correlate(K).scalar_subquery()
    columns = {"no": K.no, "location": func.lower(path), "status": case(M.COUNT_STATUS_RU, value=K.status, else_=K.status),
               "expected": K.stats["expected"].as_integer(), "start": K.started_at, "end": K.closed_at}
    return [_column_order(columns[sort], desc), K.id.desc()] if sort in columns else [K.created_at.desc(), K.id.desc()]


class PeopleColumns(BaseModel):
    person_q: str = Field(default="", max_length=200)
    dept: str = Field(default="", max_length=200)
    person_source: Literal["", "manual", "bi", "hier", "ad"] = ""
    person_state: Literal["", "active", "inactive"] = ""
    linked_role: Literal["", "user", "owner", "resp", "mol", "it"] = ""
    linked_min: int | None = Field(default=None, ge=0)
    linked_max: int | None = Field(default=None, ge=0)


def _active_asset_scope(acc: C.Access) -> list:
    w = [InvAsset.st_cls.in_(M.ST_ACTIVE)]
    if (scope := acc.asset_filter()) is not None:
        w.append(scope)
    return w


def people_where(q: str, filters: PeopleColumns, acc: C.Access) -> list:
    w = [c for word in q.split()[:5] if (c := column_like(InvPerson.search, word)) is not None]
    if (person := any_of(filters.person_q, InvPerson.name, InvPerson.login, InvPerson.email, InvPerson.title)) is not None:
        w.append(person)
    if (dept := column_like(InvPerson.dept, filters.dept)) is not None:
        w.append(dept)
    if filters.person_source:
        w.append(InvPerson.source == filters.person_source)
    if filters.person_state:
        w.append(InvPerson.active.is_(filters.person_state == "active"))
    if filters.linked_role or filters.linked_min is not None or filters.linked_max is not None:
        fields = (f"{filters.linked_role}_id",) if filters.linked_role else M.PEOPLE_FIELDS
        links = or_(*(getattr(InvAsset, field) == InvPerson.id for field in fields))
        count = select(func.count()).where(links, *_active_asset_scope(acc)).scalar_subquery()
        lower = filters.linked_min if filters.linked_min is not None else (1 if filters.linked_role and filters.linked_max is None else None)
        w += range_where(count, lower, filters.linked_max)
    return w


def people_order(sort: str, desc: bool, acc: C.Access) -> list:
    P = InvPerson
    columns = {"name": func.lower(P.name), "dept": func.lower(P.dept), "source": P.source}
    if sort == "linked":
        parts = [case((getattr(InvAsset, field) == P.id, 1), else_=0) for field in M.PEOPLE_FIELDS]
        links = or_(*(getattr(InvAsset, field) == P.id for field in M.PEOPLE_FIELDS))
        columns["linked"] = select(func.coalesce(func.sum(sum(parts)), 0)).where(links, *_active_asset_scope(acc)).scalar_subquery()
    return [_column_order(columns[sort], desc), P.id] if sort in columns else [P.active.desc(), P.name, P.id]


async def people_counts(db: AsyncSession, ids: list[int], acc: C.Access) -> dict[int, dict]:
    counts: dict[int, dict] = defaultdict(dict)
    if ids:
        scope = _active_asset_scope(acc)
        for field in M.PEOPLE_FIELDS:
            column = getattr(InvAsset, field)
            for pid, n in (await db.execute(select(column, func.count()).where(column.in_(ids), *scope).group_by(column))).all():
                counts[pid][field[:-3]] = n
    return counts


class LicenseColumns(BaseModel):
    license_type: int | None = None
    valid_from: date | None = None
    valid_to: date | None = None
    license_term: Literal["", "perpetual", "limited"] = ""
    license_qty: Literal["", "unlimited", "limited"] = ""
    qty_min: int | None = Field(default=None, ge=0)
    qty_max: int | None = Field(default=None, ge=0)
    assigned_min: int | None = Field(default=None, ge=0)
    assigned_max: int | None = Field(default=None, ge=0)
    installs_min: int | None = Field(default=None, ge=0)
    installs_max: int | None = Field(default=None, ge=0)
    install_status: Literal["", "known", "unknown"] = ""
    issue_status: Literal["", "none", "late", "soon", "assigned", "installed", "unassigned"] = ""


def license_where(q: str, state: str, today: date, soon_days: int, columns: LicenseColumns | None = None) -> list:
    columns = columns or LicenseColumns()
    w = [InvLicense.active.is_(state != "inactive")]
    for word in q.split()[:5]:
        conds = [f for col in (InvLicense.name, InvLicense.vendor, InvLicense.version, InvLicense.edition) if (f := column_like(col, word)) is not None]
        if conds:
            w.append(or_(*conds))
    if state == "soon":
        w += [InvLicense.valid_until >= today, InvLicense.valid_until <= today + timedelta(days=soon_days)]
    elif state == "expired":
        w.append(InvLicense.valid_until < today)
    if columns.license_type is not None:
        w.append(InvLicense.type_id == columns.license_type)
    if columns.license_term:
        w.append(InvLicense.valid_until.is_(None) if columns.license_term == "perpetual" else InvLicense.valid_until.is_not(None))
    if columns.license_qty:
        w.append(InvLicense.qty.is_(None) if columns.license_qty == "unlimited" else InvLicense.qty.is_not(None))
    assigned = select(func.count()).where(InvLicAssign.license_id == InvLicense.id).scalar_subquery()
    installs = InvLicense.usage["installs"].as_integer()
    w += range_where(InvLicense.valid_until, columns.valid_from, columns.valid_to)
    w += range_where(InvLicense.qty, columns.qty_min, columns.qty_max)
    w += range_where(assigned, columns.assigned_min, columns.assigned_max)
    w += range_where(installs, columns.installs_min, columns.installs_max)
    if columns.install_status:
        w.append(installs.is_not(None) if columns.install_status == "known" else installs.is_(None))
    if state == "issues" or columns.issue_status:
        issues = _license_issues(assigned, installs, today, soon_days)
        any_issue = or_(*(func.coalesce(issue, False) for issue in issues.values()))
        if state == "issues":
            w.append(any_issue)
        if columns.issue_status == "none":
            w.append(~any_issue)
        elif columns.issue_status:
            w.append(issues[columns.issue_status])
    return w


def _license_issues(assigned, installs, today, soon_days):
    L = InvLicense
    return {"late": L.valid_until < today, "soon": L.valid_until.between(today, today + timedelta(days=soon_days)),
            "assigned": assigned > L.qty, "installed": and_(L.metric == "device", installs > L.qty),
            "unassigned": and_(L.metric == "device", installs > assigned, assigned > 0)}


def license_order(sort: str, desc: bool, today: date, soon_days: int) -> list:
    L = InvLicense
    assigned = select(func.count()).where(InvLicAssign.license_id == L.id).scalar_subquery()
    installs = L.usage["installs"].as_integer()
    columns = {"name": func.lower(L.name), "qty": L.qty, "assigned": assigned, "installs": installs, "valid": L.valid_until}
    if sort == "issues":
        columns["issues"] = sum(case((issue, 1), else_=0) for issue in _license_issues(assigned, installs, today, soon_days).values())
    return [_column_order(columns[sort], desc), L.id] if sort in columns else [L.name, L.id]


async def license_assignments(db: AsyncSession, ids: list[int]) -> dict[int, int]:
    if not ids:
        return {}
    return dict((await db.execute(select(InvLicAssign.license_id, func.count()).where(
        InvLicAssign.license_id.in_(ids)).group_by(InvLicAssign.license_id))).all())


def license_state(lc: InvLicense, assigned: int, today: date, soon_days: int) -> dict:
    def num(n):
        return f"{n:,}".replace(",", "\u00a0")

    u = lc.usage or {}
    inst = u.get("installs")
    issues = []
    if lc.valid_until and lc.valid_until < today:
        issues.append("срок действия истёк")
    elif lc.valid_until and lc.valid_until <= today + timedelta(days=soon_days):
        issues.append(f"срок истекает {lc.valid_until:%d.%m.%Y}")
    if lc.qty is not None and assigned > lc.qty:
        issues.append(f"назначено больше, чем куплено ({num(assigned)} из {num(lc.qty)})")
    if lc.qty is not None and inst is not None and inst > lc.qty and lc.metric == "device":
        issues.append(f"установлено больше, чем куплено ({num(inst)} из {num(lc.qty)})")
    if inst is not None and lc.metric == "device" and inst > assigned and assigned:
        issues.append(f"установлено без назначения: {inst - assigned}")
    return {"installs": inst, "assigned": assigned, "free": (lc.qty - assigned) if lc.qty is not None else None,
            "issues": issues, "usage_at": u.get("at"), "usage_errors": u.get("errors") or []}
