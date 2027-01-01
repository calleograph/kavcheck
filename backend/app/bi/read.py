"""Чтение данных BI для страниц, карточек и отчётов. Только PostgreSQL: KSC не опрашивается.

Состояние связи «устройство × сотрудник» (одно правило для всех мест):
* current — устройство есть в последнем снимке и указано за сотрудником;
* past — устройство есть в последнем снимке, но уже за другим сотрудником (известно лишь, что смена произошла между двумя выгрузками);
* unknown — устройства нет в последнем снимке: «Историческая связь, текущий статус неизвестен».
Даты — даты выгрузок, в которых связь наблюдалась, а не даты передачи устройства. Почта — только для аналитика и администратора (`pd`)."""
from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime

import re

from sqlalchemy import String, and_, case, cast, exists, false, func, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from ..ksc.hosts import connected_bounds
from ..ksc.protection import PROBLEMS
from ..models import BiDevice, BiImport, BiMatch, BiOwner, BiPerson, BiRecord, BiSource, DeviceUser, InvAsset, InvPerson, KscSource, ZcHost, ZcSource
from ..devices.read import zone_names
from ..search import any_of, column_like, local_like
from .filter_columns import BiDeviceColumns, BiMatchColumns, BiPeopleColumns
from .match import ACT_RU, LEVEL_RU, LINKED

STATE_RU = {"current": "Текущий владелец по BI", "past": "Прежний владелец", "unknown": "Историческая связь, текущий статус неизвестен"}
CONF_RU = {"high": "высокая (устойчивый идентификатор и почта)", "medium": "средняя (имя устройства и почта)", "low": "низкая (условное имя или только ФИО)"}
KSC_PROBLEMS = (("p_no_av", "no_av"), ("p_rtp", "rtp_off"), ("p_inf", "infected"), ("p_lic", "license"))


def state(owner_present: bool, device_present: bool) -> str:
    return "unknown" if not device_present else "current" if owner_present else "past"


def state_sql():
    """Состояние связи в SQL (для фильтров и сортировки) — то же правило, что `state`."""
    return case((BiDevice.present.is_(False), "unknown"), (BiOwner.present.is_(True), "current"), else_="past")


def d(v: datetime | None) -> str:
    return v.strftime("%d.%m.%Y") if v else "—"


def person_out(p: BiPerson, pd: bool) -> dict:
    return {"id": p.id, "name": p.full_name or (p.email if pd else "") or "Без ФИО", "email": p.email if pd else "", "department": p.department, "present": p.present,
            "first_seen_at": p.first_seen_at, "last_seen_at": p.last_seen_at, "source_id": str(p.source_id)}


async def _imports(db: AsyncSession, ids) -> dict:
    ids = [i for i in set(ids) if i]
    if not ids:
        return {}
    return {i.id: {"id": str(i.id), "file": i.file_name, "at": i.snapshot_at or i.started_at} for i in (await db.execute(select(BiImport).where(BiImport.id.in_(ids)))).scalars()}


async def _src_names(db: AsyncSession) -> tuple[dict, dict]:
    bi = {s.id: s for s in (await db.execute(select(BiSource))).scalars()}
    ksc = {s.id: s.name for s in (await db.execute(select(KscSource))).scalars()}
    return bi, ksc


async def ksc_host(db: AsyncSession, sid: uuid.UUID, hid: int) -> dict | None:
    """Сводка компьютера KSC из подготовленных данных зон: защита, связь, последний замеченный пользователь KSC."""
    gen = (await db.execute(select(ZcSource.gen).where(ZcSource.source_id == sid))).scalar()
    if not gen:
        return None
    h = (await db.execute(select(ZcHost).where(ZcHost.source_id == sid, ZcHost.host_id == hid, ZcHost.gen == gen))).scalars().first()
    if h is None:
        return None
    last = (await db.execute(select(DeviceUser).where(DeviceUser.source_id == sid, DeviceUser.host_id == hid, DeviceUser.kind == "user", DeviceUser.resolved.is_(True))
                             .order_by(DeviceUser.session_now.desc(), DeviceUser.last_session_at.desc().nulls_last(), DeviceUser.last_seen_at.desc()).limit(1))).scalars().first()
    data = h.data or {}
    av = data.get("av") or {}
    problems = [PROBLEMS[k][0] for col, k in KSC_PROBLEMS if getattr(h, col)]
    zn = await zone_names(db) if data.get("zones") else {}
    return {"source_id": str(sid), "host_id": hid, "name": h.name, "os": h.os, "ip": data.get("ip", ""), "last_connected": h.last_connected, "online": h.online, "active": h.active,
            "has_av": h.has_av, "av_product": av.get("product") or "", "problems": problems, "protection_ru": ", ".join(problems) if problems else ("Kaspersky установлен, проблем нет" if h.has_av else "нет сведений о Kaspersky"),
            "ksc_user": (f"{last.domain}\\{last.login}" if last.domain else last.login) if last else "", "ksc_user_at": (last.last_session_at or last.last_seen_at) if last else None,
            "zones": [zn.get(str(z), str(z)) for z in data.get("zones") or []]}


async def device_card(db: AsyncSession, device_id: int, *, pd: bool, can_source=lambda _s: True) -> dict | None:
    """Карточка устройства BI: владельцы с датами наблюдения и снимками-основаниями, версии сведений, сопоставление с KSC, расхождения."""
    dev = await db.get(BiDevice, device_id)
    if dev is None:
        return None
    bi, ksc = await _src_names(db)
    src = bi.get(dev.source_id)
    rows = (await db.execute(select(BiOwner, BiPerson).join(BiPerson, BiPerson.id == BiOwner.person_id).where(BiOwner.device_id == device_id).order_by(BiOwner.last_seen_at.desc()))).all()
    recs = (await db.execute(select(BiRecord).where(BiRecord.device_id == device_id).order_by(BiRecord.first_seen_at.desc(), BiRecord.id.desc()).limit(60))).scalars().all()
    imps = await _imports(db, [o.first_import_id for o, _ in rows] + [o.last_import_id for o, _ in rows] + [r.first_import_id for r in recs] + [r.last_import_id for r in recs])
    firsts = sorted(o.first_seen_at for o, _ in rows)
    owners = []
    for o, p in rows:
        st = state(o.present, dev.present)
        nxt = next((f for f in firsts if f > o.last_seen_at), None)
        note = {"current": f"указан в выгрузках с {d(o.first_seen_at)} по {d(o.last_seen_at)}",
                "past": f"указан до выгрузки от {d(o.last_seen_at)}" + (f"; в выгрузке от {d(nxt)} — другой сотрудник (точная дата передачи неизвестна)" if nxt else ""),
                "unknown": f"последний раз указан в выгрузке от {d(o.last_seen_at)}; в последующих выгрузках устройства нет"}[st]
        owners.append({"person": person_out(p, pd), "state": st, "state_ru": STATE_RU[st], "note": note, "first_seen_at": o.first_seen_at, "last_seen_at": o.last_seen_at, "seen_n": o.seen_n,
                       "src_seen_at": o.src_seen_at, "owned_from": o.owned_from, "owned_to": o.owned_to, "confidence": o.confidence, "confidence_ru": CONF_RU.get(o.confidence, o.confidence),
                       "basis": o.basis, "first_import": imps.get(o.first_import_id), "last_import": imps.get(o.last_import_id)})
    owners.sort(key=lambda x: ({"current": 0, "past": 1, "unknown": 2}[x["state"]], -x["last_seen_at"].timestamp()))
    hide = () if pd else ("email", "extra")                 # без прав на персональные данные: ни почты, ни несопоставленных столбцов выгрузки
    versions = [{"first_seen_at": r.first_seen_at, "last_seen_at": r.last_seen_at, "row": r.row_n, "first_import": imps.get(r.first_import_id), "last_import": imps.get(r.last_import_id),
                 "attrs": {k: v for k, v in (r.attrs or {}).items() if k not in hide}, "flags": r.flags} for r in recs]
    matches, issues = [], []
    for m in (await db.execute(select(BiMatch).where(BiMatch.device_id == device_id).order_by(BiMatch.level))).scalars():
        if not can_source(m.ksc_source_id):
            continue
        item = {"id": m.id, "ksc_source_id": str(m.ksc_source_id), "ksc_source": ksc.get(m.ksc_source_id, ""), "host_id": m.host_id, "host_name": m.host_name, "level": m.level,
                "level_ru": LEVEL_RU.get(m.level, m.level), "signals": m.signals, "issues": m.issues, "decided_by": m.decided_by, "decided_at": m.decided_at, "note": m.note,
                "last_connected": m.host_last_connected, "activity": m.activity, "activity_ru": ACT_RU.get(m.activity, ""), "name_match": m.name_match}
        if m.level in LINKED:
            item["ksc"] = await ksc_host(db, m.ksc_source_id, m.host_id)
            issues += m.issues
        matches.append(item)
    cur = [o for o in owners if o["state"] == "current"]
    if len(cur) > 1:
        issues.insert(0, {"code": "multi_owner", "text": f"В последней выгрузке устройство указано за несколькими сотрудниками ({len(cur)}): текущий владелец не выбирается"})
    linked = [m for m in matches if m["level"] in LINKED]
    return {"id": dev.id, "source_id": str(dev.source_id), "source": src.name if src else "", "name": dev.name, "names": dev.names, "generic": dev.generic, "os": dev.os, "os_family": dev.os_family,
            "personal": dev.personal, "av": dev.av, "present": dev.present, "first_seen_at": dev.first_seen_at, "last_seen_at": dev.last_seen_at,
            "snapshot_at": (await _imports(db, [src.last_import_id])).get(src.last_import_id, {}).get("at") if src and src.last_import_id else None,
            "owner": cur[0] if len(cur) == 1 else None, "owners": owners, "versions": versions, "matches": matches, "issues": issues,
            "ksc_state": (st := ksc_state(m["level"] for m in matches)),
            "ksc_state_ru": {"linked": "Сопоставлено с KSC", "candidates": "Есть возможные соответствия в KSC — требуется решение администратора",
                             "inactive": "Актуальный компьютер KSC не найден: записи с таким именем есть, но не подключались за период активности",
                             "none": "Не найдено соответствие в подключённых источниках KSC"}[st]}


async def host_block(db: AsyncSession, ksc_sid: uuid.UUID, host_id: int, *, pd: bool) -> dict:
    """Блок «Владелец и история принадлежности» карточки компьютера KSC."""
    ms = (await db.execute(select(BiMatch).where(BiMatch.ksc_source_id == ksc_sid, BiMatch.host_id == host_id))).scalars().all()
    linked = [m for m in ms if m.level in LINKED]
    cards = [c for m in linked if (c := await device_card(db, m.device_id, pd=pd, can_source=lambda s: s == ksc_sid))]
    bi, ksc = await _src_names(db)
    moved = set()
    if not cards:                                  # прежняя или устаревшая запись KSC устройства, сопоставленного сейчас с другой записью: владелец тот же, с пояснением
        for m in ms:
            if m.level not in ("history", "stale") or m.device_id in moved:
                continue
            now = (await db.execute(select(BiMatch).where(BiMatch.device_id == m.device_id, BiMatch.level.in_(LINKED)).limit(1))).scalars().first()
            if now is not None and (c := await device_card(db, m.device_id, pd=pd, can_source=lambda s: s == ksc_sid)):
                c["via"] = {"host_id": now.host_id, "host_name": now.host_name, "ksc_source_id": str(now.ksc_source_id), "ksc_source": ksc.get(now.ksc_source_id, ""),
                            "same_source": now.ksc_source_id == ksc_sid, "why": (m.note or (m.signals or [""])[0])}
                cards.append(c)
                moved.add(m.device_id)
    cands = []
    for m in ms:
        if m.level not in LINKED and m.level != "rejected" and m.device_id not in moved:
            dev = await db.get(BiDevice, m.device_id)
            cands.append({"device_id": m.device_id, "name": dev.name if dev else "", "source": bi[dev.source_id].name if dev and dev.source_id in bi else "", "level": m.level,
                          "level_ru": LEVEL_RU.get(m.level, m.level), "signals": m.signals})
    has_bi = bool(bi)
    note = "" if cards else ("BI-источники не подключены" if not has_bi else
                             "Есть устройство BI с тем же именем, но соответствие не подтверждено: владелец не показывается, пока администратор не подтвердит сопоставление" if cands else
                             "Сведений BI об этом компьютере нет")
    return {"devices": cards, "candidates": cands, "note": note, "bi_sources": len(bi)}


async def owners_for(db: AsyncSession, ksc_sid: uuid.UUID, host_ids: list[int], *, pd: bool, inv: bool = True) -> dict[int, dict]:
    """Учётный владелец связанной карточки имеет приоритет. Если его нет, используются текущий или последний известный владелец BI.
    inv=False оставляет только сведения BI для отдельного блока в карточке учёта."""
    out: dict[int, dict] = {}
    if not host_ids:
        return out
    for i in range(0, len(host_ids), 1000):
        elsewhere = exists(select(1).where(BiMatch.device_id == BiDevice.id, BiMatch.level.in_(LINKED)).correlate(BiDevice))
        q = (select(BiMatch.host_id, BiPerson.full_name, BiPerson.email, BiPerson.department, BiOwner.present, BiDevice.present, BiOwner.last_seen_at, BiMatch.level, BiDevice.owners_now)
             .join(BiDevice, BiDevice.id == BiMatch.device_id).join(BiOwner, BiOwner.device_id == BiDevice.id).join(BiPerson, BiPerson.id == BiOwner.person_id)
             .where(BiMatch.ksc_source_id == ksc_sid, BiMatch.host_id.in_(host_ids[i:i + 1000]),
                    or_(BiMatch.level.in_(LINKED), and_(BiMatch.level.in_(("history", "stale")), elsewhere))))     # прежняя запись KSC сопоставленного устройства — тот же владелец
        rank: dict[int, tuple] = {}
        for hid, name, email, dept, op, dp, last, level, n_now in (await db.execute(q)).all():
            st = state(op, dp)
            k = (level not in LINKED, {"current": 0, "past": 2, "unknown": 1}[st], -last.timestamp())
            if hid not in rank or k < rank[hid]:
                rank[hid] = k
                out[int(hid)] = {"name": name or (email if pd else ""), "email": email if pd else "", "department": dept, "state": st, "state_ru": STATE_RU[st], "level": level,
                                 "multi": st == "current" and n_now > 1, "seen_at": last, "old_record": level not in LINKED}
    if inv:
        for i in range(0, len(host_ids), 1000):
            q = (select(InvAsset.ksc_host_id, InvPerson.name, InvPerson.email, InvPerson.dept).join(InvPerson, InvPerson.id == InvAsset.owner_id)
                 .where(InvAsset.ksc_source_id == ksc_sid, InvAsset.ksc_host_id.in_(host_ids[i:i + 1000]), InvAsset.ksc_link.in_(("confirmed", "auto"))))
            for hid, name, email, dept in (await db.execute(q)).all():
                out[int(hid)] = {"name": name, "email": email if pd else "", "department": dept, "state": "current", "state_ru": "Владелец по карточке учёта (инвентаризация)", "level": "inv",
                                 "multi": False, "seen_at": None, "old_record": False}
    return out


async def attach_owners(db: AsyncSession, items: list[dict], *, pd: bool, source_id: uuid.UUID | None = None) -> list[dict]:
    """Владелец компьютера по BI или учёту. Источник KSC один на список или указан в каждой строке."""
    by: dict[uuid.UUID, list[dict]] = defaultdict(list)
    for item in items:
        sid = source_id or item.get("source_id")
        if sid:
            by[uuid.UUID(str(sid))].append(item)
        else:
            item["owner"] = None
    for sid, hosts in by.items():
        host_ids = list(dict.fromkeys(int(item["host_id"]) for item in hosts))
        owners = await owners_for(db, sid, host_ids, pd=pd)
        for item in hosts:
            item["owner"] = owners.get(int(item["host_id"]))
    return items


def _owns(st: str, p: str | None = None):
    """Есть связь сотрудника (с устройством по шаблону p) в состоянии st: current — текущая; past — прежняя или со статусом «неизвестен»."""
    c = [BiOwner.person_id == BiPerson.id]
    if p is not None:
        c.append(BiDevice.search.like(p, escape="\\"))
    if st == "current":
        c += [BiOwner.present.is_(True), BiDevice.present.is_(True)]
    elif st == "past":
        c.append(or_(BiOwner.present.is_(False), BiDevice.present.is_(False)))
    return exists(select(1).select_from(BiOwner).join(BiDevice, BiDevice.id == BiOwner.device_id).where(*c))


def _time_range(column, start, end):
    if start is not None:
        yield column >= start
    if end is not None:
        yield column < end


async def people(db: AsyncSession, *, q: str = "", source_id: uuid.UUID | None = None, dept: str = "", st: str = "", offset: int = 0, limit: int = 50, pd: bool,
                 cols: BiPeopleColumns | None = None, sort: str = "", desc: bool = False) -> dict:
    """Сотрудники BI: поиск по ФИО, почте, подразделению, текущим и прежним именам устройств; отбор «текущие» / «прежние» владельцы (вместе с поиском по устройству — владельцы этого устройства)."""
    w = []
    if source_id:
        w.append(BiPerson.source_id == source_id)
    p = local_like(q)
    if p is not None:                            # совпадение по ФИО/почте/подразделению либо по имени устройства — тогда состояние относится именно к связи с этим устройством
        w.append(or_(and_(BiPerson.search.like(p, escape="\\"), *([_owns(st)] if st else [])), _owns(st, p)))
    elif st:
        w.append(_owns(st))
    if (c := column_like(BiPerson.department, dept)) is not None:
        w.append(c)
    if cols is not None:
        if (match := any_of(cols.person_name, BiPerson.full_name, BiPerson.email)) is not None:
            w.append(match)
        for st_name, val in (("current", cols.current_device), ("past", cols.previous_device)):
            if (mask := local_like(val)) is not None:
                w.append(_owns(st_name, mask))
        w.extend(_time_range(BiPerson.last_seen_at, cols.seen_from, cols.seen_to))
    total = int((await db.execute(select(func.count()).select_from(BiPerson).where(*w))).scalar_one())
    order = {"name": func.lower(BiPerson.full_name), "dept": func.lower(BiPerson.department), "seen": BiPerson.last_seen_at}
    if sort in ("current", "previous"):
        is_current = state_sql() == "current"
        order[sort] = (select(func.count()).select_from(BiOwner).join(BiDevice, BiDevice.id == BiOwner.device_id)
                       .where(BiOwner.person_id == BiPerson.id, is_current if sort == "current" else ~is_current).scalar_subquery())
    col = order.get(sort, order["name"])
    ps = (await db.execute(select(BiPerson).where(*w).order_by((col.desc() if desc else col.asc()).nulls_last(), BiPerson.id)
                           .offset(offset).limit(limit))).scalars().all()
    devs: dict[int, dict] = defaultdict(lambda: {"current": [], "past": [], "unknown": []})
    for i in range(0, len(ps), 1000):
        q2 = (select(BiOwner.person_id, BiDevice.name, BiOwner.present, BiDevice.present)
              .join(BiDevice, BiDevice.id == BiOwner.device_id)
              .where(BiOwner.person_id.in_([p.id for p in ps[i:i + 1000]])).order_by(BiOwner.last_seen_at.desc()))
        for pid, name, op, dp in (await db.execute(q2)).all():
            devs[pid][state(op, dp)].append(name)
    bi, _ = await _src_names(db)
    return {"total": total, "items": [{**person_out(p, pd), "source": bi[p.source_id].name if p.source_id in bi else "", "devices": devs[p.id]} for p in ps]}


async def person_card(db: AsyncSession, pid: int, *, pd: bool, can_source=lambda _s: True) -> dict | None:
    p = await db.get(BiPerson, pid)
    if p is None:
        return None
    bi, ksc = await _src_names(db)
    rows = (await db.execute(select(BiOwner, BiDevice).join(BiDevice, BiDevice.id == BiOwner.device_id).where(BiOwner.person_id == pid).order_by(BiOwner.last_seen_at.desc()))).all()
    ms = defaultdict(list)
    if rows:
        for m in (await db.execute(select(BiMatch).where(BiMatch.device_id.in_([dv.id for _, dv in rows]), BiMatch.level.notin_(("rejected", "history"))))).scalars():
            if can_source(m.ksc_source_id):
                ms[m.device_id].append({"ksc_source_id": str(m.ksc_source_id), "ksc_source": ksc.get(m.ksc_source_id, ""), "host_id": m.host_id, "host_name": m.host_name, "level": m.level,
                                        "level_ru": LEVEL_RU[m.level], "last_connected": m.host_last_connected, "activity": m.activity})
    out = {"current": [], "past": [], "unknown": []}
    for o, dv in rows:
        st = state(o.present, dv.present)
        out[st].append({"device_id": dv.id, "name": dv.name, "os": dv.os, "personal": dv.personal, "generic": dv.generic, "first_seen_at": o.first_seen_at, "last_seen_at": o.last_seen_at,
                        "state": st, "state_ru": STATE_RU[st], "confidence_ru": CONF_RU.get(o.confidence, ""), "ksc": [m for m in ms.get(dv.id, []) if m["level"] in LINKED] or [m for m in ms.get(dv.id, []) if m["level"] in PENDING][:1] or [m for m in ms.get(dv.id, []) if m["level"] in ("stale", "inactive")][:1],
                        "others_now": max(0, dv.owners_now - (1 if st == "current" else 0))})
    return {**person_out(p, pd), "source": bi[p.source_id].name if p.source_id in bi else "", "account_created": p.account_created, "devices": out,
            "note": "Дата создания учётной записи — не дата начала владения устройством. Даты связей — даты выгрузок, в которых связь наблюдалась."}


DEVICE_FILTERS = ("", "unknown_owner", "multi", "no_ksc", "candidates", "issues", "linked")


def _device_where(q: str, source_id, flt: str, os_family: str, personal: str, cols: BiDeviceColumns | None = None):
    w = []
    if source_id:
        w.append(BiDevice.source_id == source_id)
    p = local_like(q)
    if p is not None:
        by_person = exists(select(1).select_from(BiOwner).join(BiPerson, BiPerson.id == BiOwner.person_id).where(BiOwner.device_id == BiDevice.id, BiPerson.search.like(p, escape="\\")))
        w.append(or_(BiDevice.search.like(p, escape="\\"), by_person))
    if os_family:
        w.append(BiDevice.os_family == ("" if os_family == "unknown" else os_family))
    if personal in ("yes", "no"):
        w.append(BiDevice.personal.is_(personal == "yes"))
    linked = exists(select(1).where(BiMatch.device_id == BiDevice.id, BiMatch.level.in_(LINKED)))
    if flt == "unknown_owner":                    # «Неопределённые владельцы»: нет ровно одного текущего владельца либо устройства нет в последнем снимке, либо связь низкой достоверности
        low = exists(select(1).where(BiOwner.device_id == BiDevice.id, BiOwner.present.is_(True), BiOwner.confidence == "low"))
        w.append(or_(BiDevice.present.is_(False), BiDevice.owners_now != 1, low))
    elif flt == "multi":
        w.append(and_(BiDevice.present.is_(True), BiDevice.owners_now > 1))
    elif flt == "no_ksc":
        w.append(~exists(select(1).where(BiMatch.device_id == BiDevice.id, BiMatch.level.in_(LIVE))))      # нет записи KSC, с которой можно сопоставить: нет такого имени либо ни одна не активна
    elif flt == "candidates":
        w.append(and_(~linked, exists(select(1).where(BiMatch.device_id == BiDevice.id, BiMatch.level.in_(("candidate", "ambiguous", "conflict"))))))
    elif flt == "linked":
        w.append(linked)
    elif flt == "issues":                        # «Расхождения BI и KSC»: противоречия сопоставленных пар, неоднозначные и противоречивые совпадения, несколько владельцев
        iss = exists(select(1).where(BiMatch.device_id == BiDevice.id, or_(BiMatch.level.in_(("ambiguous", "conflict")), and_(BiMatch.level.in_(LINKED), cast(BiMatch.issues, String) != "[]"))))
        w.append(or_(iss, and_(BiDevice.present.is_(True), BiDevice.owners_now > 1)))
    if cols is not None:
        for column, value in ((BiDevice.search, cols.device_name), (BiDevice.os, cols.os_name)):
            if (cond := column_like(column, value)) is not None:
                w.append(cond)
        for current, value in ((True, cols.owner_name), (False, cols.previous_owner)):
            if (person := any_of(value, BiPerson.full_name, BiPerson.email, BiPerson.department)) is not None:
                active = and_(BiOwner.present.is_(True), BiDevice.present.is_(True))
                w.append(exists(select(1).select_from(BiOwner).join(BiPerson, BiOwner.person_id == BiPerson.id)
                                .where(BiOwner.device_id == BiDevice.id, active if current else ~active, person)))
        if (host := any_of(cols.ksc_query, BiMatch.host_name, KscSource.name)) is not None:
            w.append(exists(select(1).select_from(BiMatch).join(KscSource, KscSource.id == BiMatch.ksc_source_id)
                            .where(BiMatch.device_id == BiDevice.id, BiMatch.level != "history", host)))
        if cols.ksc_state:
            pending = exists(select(1).where(BiMatch.device_id == BiDevice.id, BiMatch.level.in_(PENDING)))
            observed = exists(select(1).where(BiMatch.device_id == BiDevice.id, ~BiMatch.level.in_(("rejected", "history"))))
            w.append({"linked": linked, "candidates": and_(~linked, pending), "inactive": and_(~linked, ~pending, observed), "none": ~observed}[cols.ksc_state])
    return w


async def device_order(db, sort, desc, can_source=lambda _s: True):
    D, O, M = BiDevice, BiOwner, BiMatch
    columns = {"name": func.lower(D.name), "os": func.lower(D.os)}
    if sort == "owner":
        name = func.lower(func.coalesce(func.nullif(BiPerson.full_name, ""), BiPerson.email))
        columns[sort] = (select(func.min(name)).select_from(O).join(BiPerson, BiPerson.id == O.person_id)
                         .where(O.device_id == D.id, O.present.is_(True), D.present.is_(True)).scalar_subquery())
    elif sort == "previous":
        columns[sort] = select(func.count()).where(O.device_id == D.id, or_(O.present.is_(False), D.present.is_(False))).scalar_subquery()
    elif sort == "ksc":
        sids = [sid for sid in (await db.scalars(select(KscSource.id))).all() if can_source(sid)]
        active = [M.ksc_source_id.in_(sids), M.device_id == D.id, M.level != "history"]
        columns[sort] = case(
            (exists(select(1).where(*active, M.level.in_(LINKED))), 3),
            (exists(select(1).where(*active, M.level.in_(PENDING))), 2),
            (exists(select(1).where(*active, M.level != "rejected")), 1), else_=0)
    col = columns.get(sort, D.short)
    return [(col.desc() if desc else col.asc()).nulls_last(), D.id]


async def devices(db: AsyncSession, *, q: str = "", source_id=None, flt: str = "", os_family: str = "", personal: str = "", offset: int = 0, limit: int = 50, pd: bool,
                  can_source=lambda _s: True, cols: BiDeviceColumns | None = None, sort: str = "", desc: bool = False) -> dict:
    """Устройства BI с текущим (или последним известным) владельцем и состоянием сопоставления с KSC."""
    w = _device_where(q, source_id, flt, os_family, personal, cols)
    total = int((await db.execute(select(func.count()).select_from(BiDevice).where(*w))).scalar_one())
    order = await device_order(db, sort, desc, can_source)
    ds = (await db.execute(select(BiDevice).where(*w).order_by(*order).offset(offset).limit(limit))).scalars().all()
    return {"total": total, "items": await device_rows(db, ds, pd=pd, can_source=can_source)}


async def device_rows(db: AsyncSession, ds: list[BiDevice], *, pd: bool, can_source=lambda _s: True, full=False) -> list[dict]:
    ids = [x.id for x in ds]
    own: dict[int, list] = defaultdict(list)
    mt: dict[int, list] = defaultdict(list)
    bi, ksc = await _src_names(db)
    for i in range(0, len(ids), 1000):
        part = ids[i:i + 1000]
        for o, p in (await db.execute(select(BiOwner, BiPerson).join(BiPerson, BiPerson.id == BiOwner.person_id).where(BiOwner.device_id.in_(part)).order_by(BiOwner.last_seen_at.desc()))).all():
            own[o.device_id].append((o, p))
        for m in (await db.execute(select(BiMatch).where(BiMatch.device_id.in_(part), BiMatch.level != "history"))).scalars():
            if can_source(m.ksc_source_id):
                mt[m.device_id].append(m)
    out = []
    for x in ds:
        ow = [(state(o.present, x.present), o, p) for o, p in own[x.id]]
        cur = [(o, p) for s, o, p in ow if s == "current"]
        prev = [(s, o, p) for s, o, p in ow if s != "current"]
        ms = mt[x.id]
        linked = [m for m in ms if m.level in LINKED]
        issues = [i["text"] for m in linked for i in m.issues] + [LEVEL_RU[m.level] for m in ms if m.level in ("ambiguous", "conflict")][:1]
        if len(cur) > 1:
            issues.insert(0, f"несколько владельцев в последней выгрузке ({len(cur)})")
        out.append({"id": x.id, "source_id": str(x.source_id), "source": bi[x.source_id].name if x.source_id in bi else "", "name": x.name, "os": x.os, "os_family": x.os_family, "personal": x.personal,
                    "generic": x.generic, "present": x.present, "last_seen_at": x.last_seen_at, "av": x.av,
                    "owners": [person_out(p, pd) | {"confidence": o.confidence} for o, p in cur], "previous": [person_out(p, pd) | {"state": s, "last_seen_at": o.last_seen_at} for s, o, p in (prev if full else prev[:5])],
                    "previous_n": len(prev), "ksc": [{"ksc_source_id": str(m.ksc_source_id), "ksc_source": ksc.get(m.ksc_source_id, ""), "host_id": m.host_id, "host_name": m.host_name, "level": m.level,
                                                      "level_ru": LEVEL_RU[m.level], "last_connected": m.host_last_connected, "activity": m.activity} for m in shown(ms)],
                    "ksc_state": ksc_state(m.level for m in ms), "issues": issues})
    return out


LIVE = ("auto", "confirmed", "candidate", "ambiguous", "conflict", "manual")     # строки, которые относятся к «живому» соответствию; stale, inactive и history — справочные
PENDING = ("candidate", "ambiguous", "conflict", "manual")


def ksc_state(levels) -> str:
    """linked — есть связь; candidates — есть кандидаты на решение; inactive — записи KSC есть, но ни одна не актуальна; none — записей нет."""
    lv = set(levels)
    return "linked" if lv & set(LINKED) else "candidates" if lv & set(PENDING) else "inactive" if lv - {"rejected"} else "none"


def shown(ms: list) -> list:
    """Какие строки показывать в списках: связь, иначе кандидаты, иначе справочные (без прежних соответствий)."""
    linked = [m for m in ms if m.level in LINKED]
    return linked or [m for m in ms if m.level in PENDING] or [m for m in ms if m.level in ("stale", "inactive")]


MATCH_FILTERS = {"": "требуют решения", "exact": "точные совпадения имени", "auto": "предполагаемые", "ambiguous": "неоднозначные", "unmatched": "не сопоставлены", "stale": "устаревшие записи",
                 "confirmed": "подтверждены", "rejected": "отклонены", "needs_manual": "требуется ручное решение"}
DECIDE = ("candidate", "ambiguous", "conflict", "manual")


def match_where(flt: str, source_id=None) -> list:
    """Условие фильтра вкладки «Сопоставление BI и KSC» (общее для списка, счётчиков и массовых операций)."""
    w = {"": [BiMatch.level.in_(DECIDE)], "exact": [BiMatch.name_match == "exact", BiMatch.level.in_(("auto", "candidate"))], "auto": [BiMatch.level == "auto"],
         "ambiguous": [BiMatch.level == "ambiguous"], "unmatched": [false()], "stale": [BiMatch.level.in_(("stale", "inactive", "history"))], "confirmed": [BiMatch.level == "confirmed"],
         "rejected": [BiMatch.level == "rejected"], "needs_manual": [BiMatch.level.in_(DECIDE), or_(BiMatch.name_match != "exact", BiMatch.level.in_(("ambiguous", "conflict", "manual")))]}[flt]    # без пар для массового подтверждения
    if source_id:
        w.append(BiMatch.bi_source_id == source_id)
    return w


async def match_list(db: AsyncSession, *, level: str = "", q: str = "", source_id=None, offset: int = 0, limit: int = 50, can_source=lambda _s: True,
                     cols: BiMatchColumns | None = None, detail=True, sort: str = "", desc: bool = False) -> dict:
    """Сопоставления для решения администратора и проверки. Порядок стабилен (имя устройства, id): порции бесконечной прокрутки без пропусков и повторов."""
    from .match import NAME_RU  # noqa: PLC0415

    w = match_where(level, source_id)
    ksc_all = (await db.execute(select(KscSource.id))).scalars().all()
    allowed = [k for k in ksc_all if can_source(k)]
    w.append(BiMatch.ksc_source_id.in_(allowed))                       # фильтр прав — в запросе: число и порции совпадают
    if (c := any_of(q, BiMatch.host_name, BiDevice.name)) is not None:
        w.append(c)
    if cols is not None:
        for col, value in ((BiDevice.name, cols.bi_device), (BiDevice.os, cols.bi_device_os), (BiMatch.host_name, cols.ksc_host)):
            if (cond := column_like(col, value)) is not None:
                w.append(cond)
        for model, ident, query in ((BiSource, BiMatch.bi_source_id, cols.bi_name), (KscSource, BiMatch.ksc_source_id, cols.ksc_name)):
            if (cond := column_like(model.name, query)) is not None:
                w.append(exists(select(1).where(model.id == ident, cond)))
        if cols.match_name:
            w.append(BiMatch.name_match.in_(("exact", "exact_dup")) if cols.match_name == "exact" else BiMatch.name_match == cols.match_name)
        if local_like(term := cols.match_basis):
            postgres = db.bind.dialect.name == "postgresql"
            signal_fn = func.jsonb_array_elements_text if postgres else func.json_each
            issue_fn = func.jsonb_array_elements if postgres else func.json_each
            signals = signal_fn(BiMatch.signals).table_valued("value")
            issues = issue_fn(BiMatch.issues).table_valued("value")
            issue_text = issues.c.value.op("->>")("text") if postgres else func.json_extract(issues.c.value, "$.text")
            w.append(or_(exists(select(1).select_from(signals).where(column_like(signals.c.value, term))),
                         exists(select(1).select_from(issues).where(column_like(issue_text, term)))))
        if cols.decision_kind:
            w.append(BiMatch.decided_by != "" if cols.decision_kind == "manual" else BiMatch.decided_by == "")
        if (cond := any_of(cols.decision_text, BiMatch.decided_by, BiMatch.note)) is not None:
            w.append(cond)
        w.extend(_time_range(BiMatch.decided_at, cols.decision_from, cols.decision_to))
        w.extend(_time_range(BiMatch.host_last_connected, cols.match_connected_from, cols.match_connected_to))
    base = select(BiMatch, BiDevice).join(BiDevice, BiDevice.id == BiMatch.device_id).where(*w)
    total = int((await db.execute(select(func.count()).select_from(base.subquery()))).scalar_one())
    order = {"device": BiDevice.short, "host": func.lower(BiMatch.host_name), "level": BiMatch.level, "decision": BiMatch.decided_at}.get(sort, BiDevice.short)
    rows = (await db.execute(base.order_by((order.desc() if desc else order.asc()).nulls_last(), BiMatch.id).offset(offset).limit(limit))).all()
    bi, ksc = await _src_names(db)
    sib: dict[int, list] = defaultdict(list)                           # другие записи KSC того же устройства (в том числе устаревшие) — для ручного решения нужны все
    if rows and detail:
        ids = {m.id for m, _dv in rows}
        for o in (await db.execute(select(BiMatch).where(BiMatch.device_id.in_({dv.id for _m, dv in rows}), BiMatch.ksc_source_id.in_(allowed)).order_by(BiMatch.host_last_connected.desc().nulls_last(), BiMatch.id))).scalars():
            if o.id not in ids:
                sib[o.device_id].append({"ksc_source": ksc.get(o.ksc_source_id, ""), "host_name": o.host_name, "level": o.level, "level_ru": LEVEL_RU[o.level], "last_connected": o.host_last_connected,
                                         "activity": o.activity, "activity_ru": ACT_RU.get(o.activity, ""), "why": (o.signals or [""])[0] if o.level in ("stale", "inactive", "history") else ""})
    items = []
    for m, dv in rows:
        items.append({"id": m.id, "device_id": dv.id, "device": dv.name, "device_os": dv.os, "bi_source": bi[dv.source_id].name if dv.source_id in bi else "", "ksc_source_id": str(m.ksc_source_id),
                      "ksc_source": ksc.get(m.ksc_source_id, ""), "host_id": m.host_id, "host_name": m.host_name, "level": m.level, "level_ru": LEVEL_RU[m.level], "signals": m.signals,
                      "issues": m.issues, "decided_by": m.decided_by, "decided_at": m.decided_at, "note": m.note, "name_match": m.name_match, "name_ru": NAME_RU.get(m.name_match, ""),
                      "last_connected": m.host_last_connected, "activity": m.activity, "activity_ru": ACT_RU.get(m.activity, ""), "others": sib.get(dv.id, [])})
    counts = {}
    for k in MATCH_FILTERS if detail else ():
        if k == "unmatched":                                            # устройства BI, которым не с чем сопоставиться (нет записи KSC или ни одна не активна); список — во вкладке «Пользователи BI»
            counts[k] = int((await db.execute(select(func.count()).select_from(BiDevice).where(*_device_where(q if level == "unmatched" else "", source_id, "no_ksc", "", "")))).scalar_one())
            continue
        counts[k] = int((await db.execute(select(func.count()).select_from(BiMatch).where(*match_where(k, source_id), BiMatch.ksc_source_id.in_(allowed)))).scalar_one())
    return {"total": total, "items": items, "counts": counts}


def ksc_user_host_rows(sids, *, q="", all_os=False, login="", domain=""):
    """Ровно одна строка на учётную запись и компьютер. Домен входит в идентификатор."""
    U, H = DeviceUser, ZcHost
    identity = func.lower(U.login)
    realm = func.lower(func.coalesce(U.domain, ""))
    j = U.__table__.join(ZcSource.__table__, ZcSource.source_id == U.source_id).join(
        H.__table__, and_(H.source_id == U.source_id, H.host_id == U.host_id, H.gen == ZcSource.gen))
    w = [U.source_id.in_(sids), U.kind == "user", U.resolved.is_(True)]
    if not all_os:
        w.append(func.lower(H.os).like("%windows%"))
    if (c := any_of(q, U.login, U.domain, H.name)) is not None:
        w.append(c)
    if login:
        w.extend((identity == login.lower(), realm == domain.lower()))
    return (select(identity.label("login"), realm.label("domain"), H.source_id, H.host_id, H.name,
                   func.max(U.last_session_at).label("last_session_at"), func.max(case((U.session_now.is_(True), 1), else_=0)).label("now"))
            .select_from(j).where(*w).group_by(identity, realm, H.source_id, H.host_id, H.name)).subquery()


async def ksc_users(db: AsyncSession, sids: list[uuid.UUID], *, q: str = "", all_os: bool = False, offset: int = 0, limit: int = 50, names_max: int | None = 3,
                    host_q: str = "", person_q: str = "", hosts_min: int | None = None, hosts_max: int | None = None,
                    session_from: str | None = None, session_to: str | None = None, in_session: bool | None = None, sort: str = "login", desc: bool = False) -> dict:
    """Учётные записи из списков вошедших KSC и число устройств каждой записи."""
    H = ksc_user_host_rows(sids, q=q, all_os=all_os).c
    g = (select(H.login, H.domain, func.count().label("hosts"), func.max(H.last_session_at).label("last_session_at"),
                func.max(H.now).label("now")).group_by(H.login, H.domain))
    if sort == "host_names":
        g = g.add_columns(func.min(func.lower(H.name)).label("host_names"))
    if (host_match := column_like(H.name, host_q)) is not None:
        g = g.having(func.max(case((host_match, 1), else_=0)) == 1)
    first, stop = connected_bounds(session_from, session_to)
    for value, expr in ((hosts_min, func.count() >= hosts_min if hosts_min is not None else None),
                        (hosts_max, func.count() <= hosts_max if hosts_max is not None else None),
                        (first, func.max(H.last_session_at) >= first if first is not None else None),
                        (stop, func.max(H.last_session_at) < stop if stop is not None else None)):
        if value is not None:
            g = g.having(expr)
    if in_session is not None:
        g = g.having(func.max(H.now) == int(in_session))
    grouped = g.subquery()
    statement = select(grouped)
    person_match = any_of(person_q, BiPerson.full_name, BiPerson.department)
    order = grouped.c.get(sort, grouped.c.login)
    if person_match is not None or sort == "bi":
        # Используем ту же запись, которую показываем в строке, включая случай одинакового локального имени в BI.
        escaped = func.replace(func.replace(func.replace(grouped.c.login, "\\", "\\\\"), "%", "\\%"), "_", "\\_")
        person_id = (select(BiPerson.id).where(func.lower(BiPerson.email).like(escaped + "@%", escape="\\"))
                     .order_by(BiPerson.id).limit(1).correlate(grouped).scalar_subquery())
        if person_match is not None:
            statement = statement.where(exists(select(1).where(BiPerson.id == person_id, person_match)))
        if sort == "bi":
            order = select(func.lower(BiPerson.full_name)).where(BiPerson.id == person_id).scalar_subquery()
    total = int((await db.execute(select(func.count()).select_from(statement.subquery()))).scalar_one())
    rows = (await db.execute(statement.order_by((order.desc() if desc else order.asc()).nulls_last(), grouped.c.login, grouped.c.domain).offset(offset).limit(limit))).all()
    names = defaultdict(list)
    if rows:
        accounts = [(r.login, r.domain) for r in rows]
        host_order = func.lower(H.name) if sort == "host_names" else H.last_session_at.desc().nulls_last()
        hq = (select(H.login, H.domain, H.name).where(tuple_(H.login, H.domain).in_(accounts))
              .order_by(host_order, H.name, H.source_id, H.host_id))
        for login, domain, name in (await db.execute(hq)).all():
            group = names[(login, domain)]
            if names_max is None or len(group) < names_max:
                group.append(name)                 # совпадающее имя не объединяет устройства разных источников
    bi_by = {}
    if rows:
        for p in (await db.execute(select(BiPerson).where(BiPerson.present.is_(True), or_(*(func.lower(BiPerson.email).like(re.sub(r"[\\\\%_]", lambda m: "\\" + m.group(), r.login) + "@%", escape="\\") for r in rows))).order_by(BiPerson.id))).scalars():
            bi_by.setdefault(p.email.split("@", 1)[0].lower(), p)
    return {"total": total, "items": [{"login": r.login, "domain": r.domain, "hosts": int(r.hosts), "host_names": names[(r.login, r.domain)], "last_session_at": r.last_session_at, "now": bool(r.now),
                                       "bi_person": ({"id": bi_by[r.login].id, "name": bi_by[r.login].full_name, "department": bi_by[r.login].department} if r.login in bi_by else None)} for r in rows],
            "note": "Учётные записи из списков вошедших KSC (по наблюдениям KAV Checker). " + ("Показаны все ОС." if all_os else "Только Windows-компьютеры: для Linux KSC обычно не передаёт пользователей.")}
