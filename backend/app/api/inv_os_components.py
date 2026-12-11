"""Чтение и импорт локального снимка ОС по одной доступной карточке."""
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import Field, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.deps import get_db
from ..inventory import os_components as O
from ..inventory.model import COMPUTERS
from .inv import Ix, audit, get_asset, inv_ctx

router = APIRouter(prefix="/inv/assets", tags=["inventory"])
MAX_BYTES = 4 * 1024 * 1024


class ComponentPage(O.ComponentFilters):
    offset: int = Field(0, ge=0)
    limit: int = Field(100, ge=1, le=500)


def check_source(ix, asset):
    if asset.ksc_source_id and not ix.su.can_use_source(asset.ksc_source_id):
        raise HTTPException(403, "Нет доступа к источнику KSC карточки")


@router.get("/{aid}/os-components")
async def components(aid: int, filters: ComponentPage = Query(), ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    asset = await get_asset(db, ix, aid)
    check_source(ix, asset)
    return {**await O.select_rows(db, aid, filters, filters.offset, filters.limit), "can_import": asset.cls in COMPUTERS and ix.acc.can("import")}


@router.post("/{aid}/os-components/import")
async def ingest(aid: int, request: Request, ix: Ix = Depends(inv_ctx), db: AsyncSession = Depends(get_db)):
    ix.acc.need("import")
    asset = await get_asset(db, ix, aid)
    check_source(ix, asset)
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_BYTES:
            raise HTTPException(413, "Снимок превышает 4 МиБ")
        data.extend(chunk)
    try:
        payload = O.Payload.model_validate_json(data.decode("utf-8-sig"))
    except (UnicodeError, ValidationError, RecursionError):
        raise HTTPException(422, "Проверьте формат, время наблюдения и состав снимка Windows") from None
    # Пока читали файл, учётная карточка могла измениться.
    db.expire(asset)
    asset = await get_asset(db, ix, aid, lock=True)
    check_source(ix, asset)
    if asset.cls not in COMPUTERS or asset.uid != payload.asset_uid:
        raise HTTPException(422, "Идентификатор или класс карточки не подходит для этого снимка")
    known = [str(n).strip().rstrip(".").casefold() for n in (asset.hostname, asset.ksc_name) if n]
    computer = payload.computer.rstrip(".").casefold()
    if known and not any(computer == n or ("." not in computer or "." not in n) and computer.split(".")[0] == n.split(".")[0] for n in known):
        raise HTTPException(422, "Имя компьютера снимка отличается от имени в карточке")
    try:
        changed = await O.store(db, aid, payload)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    if changed:
        audit(db, ix, "os-components.import", str(aid), {"rows": len(payload.items), "observed_at": payload.observed_at.isoformat()})
    await db.commit()
    return {"imported": len(payload.items), "changed": changed}
