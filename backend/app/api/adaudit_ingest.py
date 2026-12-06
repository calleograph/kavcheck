"""Приём событий 4624 для расследований из браузера и от Windows Event Collector."""
from __future__ import annotations

import asyncio
from hmac import compare_digest
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.deps import SessionUser, get_db, require_admin
from ..inventory import logon_import, owners
from ..models import KscSource, utcnow
from ..services.audit import write_audit

router = APIRouter(prefix="/adaudit/logons", tags=["adaudit"])


async def receive(request: Request, db: AsyncSession, source_id: UUID, actor: str, user_id: UUID | None) -> dict:
    src = await db.get(KscSource, source_id)
    if src is None or not src.is_active:
        raise HTTPException(status_code=404, detail="Действующий источник KSC не найден")
    payload = bytearray()
    async for chunk in request.stream():
        if len(payload) + len(chunk) > logon_import.MAX_BYTES:
            raise HTTPException(status_code=413, detail="XML журнала больше 8 МБ")
        payload.extend(chunk)
    now = utcnow()
    try:
        rows = await asyncio.to_thread(logon_import.exact_events, payload, now)
    except logon_import.InvalidLogons as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    added = await logon_import.store_exact(db, source_id, rows, now)
    if added and any(str(row["logon_type"]) in logon_import.INTERACTIVE for row in rows):
        await owners.request_after_import(db, source_id)
    result = {"events": len(rows), "added": added}
    if user_id is not None or added:
        write_audit(db, actor_user_id=user_id, actor=actor, source_id=source_id, action="adaudit.logons.import",
                    target_type="ksc_source", target_id=str(source_id), details=result)
    await db.commit()
    return result


@router.post("/import")
async def upload(request: Request, source_id: UUID, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    if not su.can_use_source(source_id):
        raise HTTPException(status_code=403, detail="Нет доступа к источнику KSC")
    return await receive(request, db, source_id, su.display_name, su.user_id)


@router.post("/collect")
async def collect(request: Request, db: AsyncSession = Depends(get_db)):
    settings = request.app.state.settings
    key = settings.logon_ingest_token.get_secret_value()
    try:
        source_id = UUID(settings.logon_ingest_source)
    except ValueError:
        raise HTTPException(status_code=404, detail="Приём событий не настроен") from None
    if len(key) < 32:
        raise HTTPException(status_code=404, detail="Приём событий не настроен")
    supplied = request.headers.get("x-kav-logon-key", "")
    if not compare_digest(supplied.encode(), key.encode()):
        raise HTTPException(status_code=401, detail="Неверный ключ приёма событий")
    return await receive(request, db, source_id, "Windows Event Collector", None)
