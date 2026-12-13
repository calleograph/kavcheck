"""Стойки с доступным оборудованием, общие для страницы и отчёта."""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..inventory import core as C
from ..inventory import model as M
from ..models import InvAsset, InvLocation


async def rack_rows(db: AsyncSession, acc: C.Access, rack_id: int | None = None) -> list[dict]:
    locations = select(InvLocation).where(InvLocation.kind == "rack", InvLocation.active.is_(True))
    if acc.scopes:
        locations = locations.where(InvLocation.id.in_(acc.loc_ids()))
    if rack_id is not None:
        locations = locations.where(InvLocation.id == rack_id)
    rows = (await db.scalars(locations.order_by(InvLocation.path))).all()
    w = [InvAsset.location_id.in_([r.id for r in rows]), InvAsset.st_cls.in_(M.ST_ACTIVE)]
    if (scope := acc.asset_filter()) is not None:
        w.append(scope)
    assets = (await db.scalars(select(InvAsset).where(*w))).all() if rows else []
    n = await C.names_for(db, assets, props=False)
    by: dict[int, list] = {}
    for a in assets:
        by.setdefault(a.location_id, []).append({"id": a.id, "inv_no": a.inv_no, "name": C.label(a, n).rsplit(" (", 1)[0], "cls": a.cls, "unit": a.rack_unit, "units": a.rack_units or 1,
                                                 "status": n.ref(a.status_id), "loc_detail": a.loc_detail})
    out = []
    for r in rows:
        units = int((r.data or {}).get("units") or 42)
        items = sorted(by.get(r.id, []), key=lambda x: -(x["unit"] or 0))
        used = sum(x["units"] for x in items if x["unit"])
        out.append({"id": r.id, "name": r.name, "path": r.path, "units": units, "used": used, "free": max(0, units - used), "items": items,
                    "unplaced": [x for x in items if not x["unit"]]})
    return out
