"""Общий список компьютеров из последних готовых поколений источников."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, case, func, or_, select, tuple_

from ..devices.read import search_condition, zone_names
from ..eol.os_labels import GENERIC_LINUX, label_join, os_display
from ..models import EolOsLabel, ZcHost as H, ZcHostZone as Z, ZcSource
from ..netsearch import addresses
from ..search import any_of
from .hosts import activity as host_activity, connected_bounds


async def page(db, names, *, now=None, days=7, activity="active", q="", group="", os="", zone="", sort="name", desc=False,
               offset=0, limit=50, host_refs=(), ip="", connected_from=None, connected_to=None, online_state=""):
    now = now or datetime.now(timezone.utc)
    sources = (await db.scalars(select(ZcSource).where(ZcSource.source_id.in_(names)))).all()
    ready = {s.source_id: s for s in sources if s.gen > 0}
    history = [s.built_at for s in ready.values() if s.built_at is not None]
    result = {
        "items": [], "total": 0, "hidden": 0, "offset": offset, "limit": limit, "activity_days": days,
        "fetched_at": min(history) if history else None,
        "snapshot": "|".join(f"{sid}:{ready[sid].gen}" for sid in sorted(ready)),
        "not_ready": [name for sid, name in names.items() if sid not in ready],
        "stale_sources": [names[s.source_id] for s in ready.values() if s.status == "failed"],
    }
    if not ready:
        return result

    base = [tuple_(H.source_id, H.gen).in_([(s.source_id, s.gen) for s in ready.values()])]
    display = os_display(H)
    joined = H.__table__.outerjoin(EolOsLabel, label_join(H))
    for expr in (search_condition(q, list(ready)), any_of(group, H.data["group"].as_string()), any_of(os, H.os, display)):
        if expr is not None:
            base.append(expr)
    if ranges := addresses(ip):
        base.append(or_(*(H.ip_num.between(t.lo, t.hi) for t in ranges)))
    first, stop = connected_bounds(connected_from, connected_to)
    if first is not None:
        base.append(H.last_connected >= first)
    if stop is not None:
        base.append(H.last_connected < stop)
    if online_state:
        base.append(H.online.is_({"online": True, "offline": False, "unknown": None}[online_state]))
    if zone:
        base.append(select(1).where(Z.source_id == H.source_id, Z.host_id == H.host_id, Z.gen == H.gen, Z.zone_id == zone).exists())
    if host_refs:
        base.append(tuple_(H.source_id, H.host_id).in_([(uuid.UUID(str(ref["source_id"])), ref["host_id"]) for ref in host_refs]))
    active = H.last_connected >= now - timedelta(days=days)
    selected = active if activity == "active" else or_(H.last_connected.is_(None), ~active) if activity == "inactive" else None
    if activity == "active":
        total, matching = (await db.execute(select(func.count(), func.count(case((active, 1)))).select_from(joined if os else H).where(*base))).one()
        result.update(total=matching, hidden=total - matching)
    else:
        result["total"] = await db.scalar(select(func.count()).select_from(joined if os else H).where(*base, *([selected] if selected is not None else [])))
    if not result["total"] or offset >= result["total"]:
        return result

    order = {"name": func.lower(H.name), "group": func.lower(H.data["group"].as_string()), "os": func.lower(display),
             "ip": H.ip_num, "last_connected": H.last_connected, "activity": H.last_connected, "online": H.online}.get(sort, func.lower(H.name))
    # Сортируем только ключи, большие JSON-строки читаем после пагинации.
    page_ids = select(H.source_id, H.host_id, H.gen, order.label("k")).select_from(joined if os or sort == "os" else H).where(*base, *([selected] if selected is not None else []))
    sorting = lambda k: (k.desc() if desc else k.asc()).nulls_last()
    ids = page_ids.order_by(sorting(order), H.host_id, H.source_id).offset(offset).limit(limit).subquery()
    rows = (await db.execute(select(H, display.label("os_display")).select_from(joined)
                             .join(ids, and_(ids.c.source_id == H.source_id, ids.c.host_id == H.host_id, ids.c.gen == H.gen))
                             .order_by(sorting(ids.c.k), ids.c.host_id, ids.c.source_id))).all()
    zones = await zone_names(db) if rows else {}
    for h, shown_os in rows:
        d = h.data or {}
        since, label = host_activity(h.last_connected, now)
        result["items"].append({
            "source_id": str(h.source_id), "source": names[h.source_id], "host_id": h.host_id, "name": h.name,
            "fqdn": d.get("fqdn", ""), "ip": d.get("ip", ""), "os": shown_os, "os_version": "" if h.os.strip().casefold() == GENERIC_LINUX else d.get("os_version", ""), "platform": d.get("platform", ""),
            "group": d.get("group", ""), "last_connected": h.last_connected, "last_visible": None, "online": h.online,
            "days_since_connection": since, "activity": label, "linux_release": "",
            "zone": " / ".join(zones.get(str(z), str(z)) for z in d.get("zones", [])) or "Без ответственного",
        })
    return result
