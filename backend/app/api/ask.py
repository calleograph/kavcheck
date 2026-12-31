"""Чат «Спросить у KAV Checker»: сессии видит только их владелец; модель получает лишь то, что пользователь может увидеть сам."""
from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import llm, llm_profiles as LP
from ..ask import agent, tools
from ..auth.deps import SessionUser, get_db, require_analyst
from ..models import AskMessage, AskSession, utcnow
from ..services.audit import write_audit

router = APIRouter(prefix="/ask", tags=["ask"])
MAX_SESSIONS, MAX_MESSAGES, KEEP_DAYS = 100, 100, 90
_busy: set[uuid.UUID] = set()                    # один вопрос пользователя одновременно


class Question(BaseModel):
    text: str = Field(min_length=2, max_length=4000)
    session_id: uuid.UUID | None = None


async def _own(db: AsyncSession, su: SessionUser, sid: uuid.UUID) -> AskSession:
    row = await db.get(AskSession, sid)
    if row is None or row.user_id != su.user_id:
        raise HTTPException(status_code=404, detail="Разговор не найден")
    return row


async def _messages(db: AsyncSession, sid: uuid.UUID) -> list[AskMessage]:
    return list((await db.execute(select(AskMessage).where(AskMessage.session_id == sid).order_by(AskMessage.id))).scalars())


def _out(m: AskMessage) -> dict:
    return {"id": m.id, "role": m.role, "text": m.text, "tables": (m.data or {}).get("tables", []), "model": (m.data or {}).get("model", ""), "at": m.at.isoformat()}


async def _remove(db: AsyncSession, ids: list[uuid.UUID]) -> None:
    if ids:
        await db.execute(delete(AskMessage).where(AskMessage.session_id.in_(ids)))
        await db.execute(delete(AskSession).where(AskSession.id.in_(ids)))


@router.get("/sessions")
async def sessions(su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    rows = list((await db.execute(select(AskSession).where(AskSession.user_id == su.user_id).order_by(AskSession.updated_at.desc()))).scalars())
    old = [r.id for i, r in enumerate(rows) if i >= MAX_SESSIONS or r.updated_at < utcnow() - timedelta(days=KEEP_DAYS)]
    await _remove(db, old)
    await db.commit()
    return {"items": [{"id": str(r.id), "title": r.title, "updated_at": r.updated_at.isoformat()} for r in rows if r.id not in old], "keep_days": KEEP_DAYS}


@router.get("/sessions/{sid}")
async def session(sid: uuid.UUID, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    row = await _own(db, su, sid)
    return {"id": str(row.id), "title": row.title, "messages": [_out(m) for m in await _messages(db, sid)]}


@router.delete("/sessions/{sid}", status_code=204)
async def remove(sid: uuid.UUID, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    await _own(db, su, sid)
    await _remove(db, [sid])
    await db.commit()


@router.post("")
async def ask(body: Question, request: Request, su: SessionUser = Depends(require_analyst), db: AsyncSession = Depends(get_db)):
    svc = request.app.state.settings_svc
    profile = await LP.resolve(svc, db, "ask")
    if profile is None:
        raise HTTPException(status_code=409, detail="Чат не настроен: администратору нужно подключить языковую модель («Администрирование → Языковая модель»)")
    conn, internal, name = LP.connection(svc, profile), bool(profile.config.get("internal")), profile.name
    session = await _own(db, su, body.session_id) if body.session_id else None
    history = [(m.role, m.text) for m in await _messages(db, session.id)] if session else []
    if len(history) >= MAX_MESSAGES:
        raise HTTPException(status_code=409, detail="Разговор слишком длинный: начните новый")
    aliases = agent.Aliases(session.aliases if session else {}, enabled=not internal)
    if su.user_id in _busy:
        raise HTTPException(status_code=429, detail="Подождите: предыдущий вопрос ещё обрабатывается")
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="llm.ask", target_type="llm", target_id=str(body.session_id or "new"), details={"model": conn.model, "chars": len(body.text)})
    await db.commit()
    _busy.add(su.user_id)
    try:
        text, tables = await agent.answer(body.text, history, aliases,
                                          send=lambda system, user: LP.send(db, "ask", name, conn, system, user, su.display_name),
                                          run_tool=lambda tool, args: tools.TOOLS[tool][0](request, **args))
    except llm.LlmError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from None
    finally:
        _busy.discard(su.user_id)
    if session is None:
        session = AskSession(id=uuid.uuid4(), user_id=su.user_id, title=body.text.strip()[:80], aliases={}, updated_at=utcnow())
        db.add(session)
        await db.flush()
    session.aliases, session.updated_at = aliases.map, utcnow()
    question = AskMessage(session_id=session.id, role="user", text=body.text, data={}, at=utcnow())
    reply = AskMessage(session_id=session.id, role="assistant", text=text, data={"tables": [{k: v for k, v in t.items() if k != "kinds"} for t in tables], "model": conn.model}, at=utcnow())
    db.add_all([question, reply])
    await db.commit()
    return {"session_id": str(session.id), "title": session.title, "messages": [_out(question), _out(reply)]}
