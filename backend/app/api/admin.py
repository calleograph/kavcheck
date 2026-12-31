"""Административная панель: пользователи, источники KSC, настройки, LDAP, правила группировки, журналы, состояние системы. Только администратор; изменения — в аудит."""
from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import AwareDatetime, Field
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .. import llm
from ..auth.deps import SessionUser, get_db, require_admin
from ..auth.sessions import revoke_sessions
from ..db import xact_lock
from ..ksc import schema as ksc_schema
from ..ksc.grouping import BUILTIN_RULES, validate_rule
from ..pentest import reachability as REACH
from ..models import EventLog, GroupingRule, KscSource, ReportJob, User, utcnow
from ..services import local_admin as la
from ..services.audit import write_audit
from ..services.logq import AuditColumns, JournalColumns, audit_order, audit_stmt, journal_order, journal_stmt
from ..services.settings import GROUPS, SettingsError
from ..services.sources import source_out
from ..services.userq import UserColumns, users_stmt
from .schemas import RuleIn, SourceIn, UserIn, UserPatch

router = APIRouter(prefix="/admin", tags=["admin"])


def user_out(u: User) -> dict:
    return {"id": str(u.id), "username": u.username, "display_name": u.display_name, "email": u.email, "auth_source": u.auth_source, "role": u.role, "is_active": u.is_active,
            "all_sources": u.all_sources, "source_ids": [str(x) for x in (u.source_ids or [])], "must_change_password": u.must_change_password, "last_login_at": u.last_login_at,
            "created_at": u.created_at, "totp_enabled": u.totp_enabled, "totp_enabled_at": u.totp_enabled_at}


# ----------------------------------------------------------------------------------------------- пользователи
class UserSelection(UserColumns):
    q: str = Field(default="", max_length=200)
    role: Literal["", "admin", "non_admin"] = ""


@router.get("/users")
async def users(filters: Annotated[UserSelection, Query()], su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    stmt = users_stmt(filters.q, filters.role, filters)
    return {"items": [user_out(u) for u in (await db.execute(stmt)).scalars().all()]}


@router.post("/users", status_code=201)
async def create_user(body: UserIn, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    if not body.password:
        raise HTTPException(status_code=422, detail="Для локального пользователя нужен пароль")
    try:
        la.validate_new_password(body.password, body.username)
        u = await la.create_local(db, body.username, body.password, role=body.role, display_name=body.display_name, must_change=body.must_change_password)
    except la.LocalAdminError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    u.email, u.is_active, u.all_sources, u.source_ids = body.email, body.is_active, body.all_sources, body.source_ids
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="user.create", target_type="user", target_id=str(u.id), details={"username": u.username, "role": u.role})
    await db.commit()
    return user_out(u)


@router.patch("/users/{user_id}")
async def patch_user(user_id: uuid.UUID, body: UserPatch, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    u = await db.get(User, user_id)
    if u is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    changes = body.model_dump(exclude_none=True)
    if u.id == su.user_id and (changes.get("is_active") is False or (changes.get("role") and changes["role"] != "admin")):
        raise HTTPException(status_code=409, detail="Нельзя лишить себя прав администратора или отключить себя")
    pw = changes.pop("password", None)
    if pw is not None:
        if u.auth_source != "local":
            raise HTTPException(status_code=422, detail="Пароль доменного пользователя меняется в каталоге")
        try:
            la.validate_new_password(pw, u.username)
        except la.LocalAdminError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        await la.set_password(db, u, pw, must_change=changes.pop("must_change_password", True))
    role_changed = changes.get("role", u.role) != u.role
    for k, v in changes.items():
        setattr(u, k, v)
    if role_changed or changes.get("is_active") is False or pw is not None:
        await revoke_sessions(db, u.id)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="user.update", target_type="user", target_id=str(u.id), details={"changed": sorted(changes) + (["password"] if pw else [])})
    await db.commit()
    return user_out(u)


@router.delete("/users/{user_id}", status_code=204)
async def delete_user(user_id: uuid.UUID, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    u = await db.get(User, user_id)
    if u is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if u.id == su.user_id:
        raise HTTPException(status_code=409, detail="Нельзя удалить себя")
    await db.delete(u)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="user.delete", target_type="user", target_id=str(user_id), details={"username": u.username})
    await db.commit()


# ----------------------------------------------------------------------------------------------- источники KSC
@router.get("/sources")
async def sources(su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    from ..services.sources import find_overlaps  # noqa: PLC0415

    from ..models import ZcSource  # noqa: PLC0415

    rows = (await db.execute(select(KscSource).order_by(KscSource.position, KscSource.name))).scalars().all()
    ov = find_overlaps(list(rows))
    # фоновое чтение данных (расчёт зон): «проверен» в карточке — только ручная проверка, а ошибку ночного чтения администратор должен видеть здесь же
    zc = {z.source_id: z for z in (await db.execute(select(ZcSource).where(ZcSource.source_id.in_([s.id for s in rows])))).scalars()}
    sync = lambda z: None if z is None else {"status": z.status, "built_at": z.built_at, "finished_at": z.finished_at, "error": z.error or None}  # ошибка последней попытки (прежние данные при этом остаются)  # noqa: E731
    return {"items": [{**source_out(s, full=True), "overlaps": ov.get(str(s.id), []), "sync": sync(zc.get(s.id))} for s in rows]}


def _apply_source(src: KscSource, body: SourceIn, svc) -> None:
    for k in ("name", "host", "port", "database", "auth_type", "username", "tls_mode", "trust_server_cert", "connect_timeout_s", "query_timeout_s", "is_active"):
        setattr(src, k, getattr(body, k))
    if body.password is not None:
        src.password_enc = svc.encrypt(body.password, f"source.{src.id}") if body.password else None


@router.post("/sources", status_code=201)
async def create_source(body: SourceIn, request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    if (await db.execute(select(KscSource).where(KscSource.name == body.name))).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Источник с таким названием уже есть")
    src = KscSource(id=uuid.uuid4(), name=body.name, host=body.host, database=body.database, username=body.username)
    try:
        _apply_source(src, body, request.app.state.settings_svc)
    except SettingsError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    src.position = int((await db.execute(select(func.coalesce(func.max(KscSource.position), 0)))).scalar_one()) + 1
    db.add(src)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="source.create", target_type="source", target_id=str(src.id), details={"name": src.name, "host": src.host, "database": src.database})
    await db.commit()
    return source_out(src, full=True)


@router.put("/sources/{source_id}")
async def update_source(source_id: uuid.UUID, body: SourceIn, request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    src = await db.get(KscSource, source_id)
    if src is None:
        raise HTTPException(status_code=404, detail="Источник не найден")
    try:
        _apply_source(src, body, request.app.state.settings_svc)
    except SettingsError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    request.app.state.sources.forget(src.id)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="source.update", target_type="source", target_id=str(src.id), details={"name": src.name, "password_changed": body.password is not None})
    await db.commit()
    return source_out(src, full=True)


@router.delete("/sources/{source_id}", status_code=204)
async def delete_source(source_id: uuid.UUID, request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    src = await db.get(KscSource, source_id)
    if src is None:
        raise HTTPException(status_code=404, detail="Источник не найден")
    await db.delete(src)
    request.app.state.sources.forget(source_id)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="source.delete", target_type="source", target_id=str(source_id), details={"name": src.name})
    await db.commit()


@router.post("/sources/{source_id}/test")
async def test_source(source_id: uuid.UUID, request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Проверка подключения: версия SQL Server, база, объекты KSC, права, версия KSC. Результат сохраняется у источника."""
    src = await db.get(KscSource, source_id)
    if src is None:
        raise HTTPException(status_code=404, detail="Источник не найден")
    reg = request.app.state.sources
    started = utcnow()
    result = await asyncio.to_thread(ksc_schema.diagnose, reg.params(src))
    src.last_check_at, src.last_check_ok, src.last_check = utcnow(), result["ok"], result
    ms = int((utcnow() - started).total_seconds() * 1000)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="source.test", target_type="source", target_id=str(src.id), source_id=src.id, result="success" if result["ok"] else "failure", duration_ms=ms)
    await db.commit()
    await request.app.state.journal.emit("ksc", "source_test", level="info" if result["ok"] else "warn", user=su.username, source=src.name, duration_ms=ms,
                                         message="; ".join(f"{s['stage']}: {s['message']}" for s in result["stages"])[:600])
    return result


# ----------------------------------------------------------------------------------------------- настройки и LDAP
@router.get("/settings/{group}")
async def get_settings(group: str, request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    if group not in GROUPS:
        raise HTTPException(status_code=404, detail="Неизвестная группа настроек")
    return await request.app.state.settings_svc.public(db, group)


@router.put("/settings/{group}")
async def put_settings(group: str, request: Request, body: dict[str, Any] = Body(...), su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    if group not in GROUPS:
        raise HTTPException(status_code=404, detail="Неизвестная группа настроек")
    svc = request.app.state.settings_svc
    if group in ("geoip", "inventory"):
        await xact_lock(db, group)
    if group == "autoupdate":
        from ..services.autoupdate import CHANNEL_LOCK

        await xact_lock(db, CHANNEL_LOCK)
    try:
        changed = await svc.update(db, group, body, actor=su.display_name)
    except SettingsError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if group == "geoip" and {"provider", "enabled", "mirror_url"}.intersection(changed):
        from ..inventory.geo_service import request_refresh

        await request_refresh(db)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action=f"settings.{group}.update", target_type="settings", target_id=group, details={"changed": changed})
    await db.commit()
    return await svc.public(db, group)


@router.post("/llm/test")
async def llm_test(request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Проверка сохранённого подключения: уходит только служебная фраза."""
    cfg = await request.app.state.settings_svc.get(db, "llm")
    try:
        answer = await llm.chat(cfg, "Отвечай одним словом.", "Напиши: OK")
        out = {"ok": True, "message": f"Модель отвечает: {answer[:100]}"}
    except llm.LlmError as exc:
        out = {"ok": False, "message": str(exc)}
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="llm.test", target_type="settings", target_id="llm", details={"ok": out["ok"]})
    await db.commit()
    return out


# ----------------------------------------------------------------------------------------------- правила группировки
def rule_out(r: GroupingRule) -> dict:
    return {"id": str(r.id), "key": r.key, "name": r.name, "name_like": r.name_like, "name_regex": r.name_regex, "branch_regex": r.branch_regex, "branch_parts": r.branch_parts,
            "exclude_regex": r.exclude_regex, "description": r.description, "builtin": r.builtin, "enabled": r.enabled}


@router.get("/rules")
async def rules(su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    return {"items": [rule_out(r) for r in (await db.execute(select(GroupingRule).order_by(GroupingRule.builtin.desc(), GroupingRule.name))).scalars().all()]}


@router.post("/rules", status_code=201)
async def create_rule(body: RuleIn, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    try:
        validate_rule(body.name_regex, body.branch_regex, body.exclude_regex)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if (await db.execute(select(GroupingRule).where(GroupingRule.key == body.key))).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Правило с таким ключом уже есть")
    r = GroupingRule(**body.model_dump())
    db.add(r)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="rule.create", target_type="rule", target_id=body.key, details={"name": body.name})
    await db.commit()
    return rule_out(r)


@router.put("/rules/{key}")
async def update_rule(key: str, body: RuleIn, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    r = (await db.execute(select(GroupingRule).where(GroupingRule.key == key))).scalar_one_or_none()
    if r is None:
        raise HTTPException(status_code=404, detail="Правило не найдено")
    try:
        validate_rule(body.name_regex, body.branch_regex, body.exclude_regex)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    for k, v in body.model_dump().items():
        if k != "key":
            setattr(r, k, v)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="rule.update", target_type="rule", target_id=key)
    await db.commit()
    return rule_out(r)


@router.delete("/rules/{key}", status_code=204)
async def delete_rule(key: str, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    r = (await db.execute(select(GroupingRule).where(GroupingRule.key == key))).scalar_one_or_none()
    if r is None:
        raise HTTPException(status_code=404, detail="Правило не найдено")
    if r.builtin:
        raise HTTPException(status_code=409, detail="Встроенное правило удалить нельзя (можно выключить)")
    await db.delete(r)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="rule.delete", target_type="rule", target_id=key)
    await db.commit()


@router.post("/rules/reset-builtin")
async def reset_builtin(su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Вернуть встроенные правила к значениям из поставки."""
    for b in BUILTIN_RULES:
        r = (await db.execute(select(GroupingRule).where(GroupingRule.key == b["key"]))).scalar_one_or_none()
        if r is None:
            db.add(GroupingRule(**b, builtin=True, enabled=True))
        else:
            for k, v in b.items():
                setattr(r, k, v)
            r.builtin = True
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="rule.reset_builtin", target_type="rule", target_id="builtin")
    await db.commit()
    return {"ok": True}


# ----------------------------------------------------------------------------------------------- каталог программ
@router.get("/catalog")
async def catalog_states(su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Состояние каталога по каждому источнику: когда построен, сколько продуктов, сколько длилась сборка, ошибки."""
    from ..models import CatalogState  # noqa: PLC0415
    from ..services import catalog as csvc  # noqa: PLC0415

    srcs = (await db.execute(select(KscSource).order_by(KscSource.position, KscSource.name))).scalars().all()
    out = []
    for s in srcs:
        cst = await db.get(CatalogState, s.id)
        out.append({"source_id": str(s.id), "source": s.name, "is_active": s.is_active, **csvc.state_out(cst, await csvc.effective_status(cst))})
    return {"items": out}


@router.post("/catalog/{source_id}/rebuild")
async def catalog_rebuild(source_id: uuid.UUID, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    from ..services import catalog as csvc  # noqa: PLC0415

    if await db.get(KscSource, source_id) is None:
        raise HTTPException(status_code=404, detail="Источник не найден")
    st = await csvc.request_rebuild(db, source_id)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="catalog.rebuild", target_type="catalog", target_id=str(source_id), source_id=source_id)
    await db.commit()
    return csvc.state_out(st)


# ----------------------------------------------------------------------------------------------- журналы
class AuditPage(AuditColumns):
    q: str = Field(default="", max_length=200)
    action: str = Field(default="", max_length=80)
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=100, ge=1, le=500)


@router.get("/audit")
async def audit(filters: Annotated[AuditPage, Query()], su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    stmt = audit_stmt(filters.q, filters.action, filters.since, filters.until, columns=filters)
    offset, limit = filters.offset, filters.limit
    total = (await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    rows = (await db.execute(stmt.order_by(*audit_order(filters)).offset(offset).limit(limit))).scalars().all()
    return {"total": total, "items": [{"id": r.id, "at": r.at, "actor": r.actor, "action": r.action, "target_type": r.target_type, "target_id": r.target_id, "source_id": str(r.source_id) if r.source_id else None,
                       "details": r.details, "result": r.result, "request_id": r.request_id, "ip": r.ip, "duration_ms": r.duration_ms} for r in rows]}


class JournalSelection(JournalColumns):
    q: str = Field(default="", max_length=200)
    level: str = Field(default="", pattern=r"^(|debug|info|warn|error|warn_only)$")
    category: str = Field(default="", max_length=24)
    range: str = Field(default="24h", pattern=r"^(|1h|24h|7d|30d|all)$")
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None

    def statement(self):
        return journal_stmt(self.q, self.level, self.category, self.range, self.since, self.until, columns=self)


class JournalPage(JournalSelection):
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=100, ge=1, le=500)


@router.get("/journal")
async def journal(filters: Annotated[JournalPage, Query()], su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    stmt = filters.statement()
    offset, limit = filters.offset, filters.limit
    total = (await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    rows = (await db.execute(stmt.order_by(*journal_order(filters)).offset(offset).limit(limit))).scalars().all()
    errors24 = (await db.execute(select(func.count()).select_from(EventLog).where(EventLog.level == "error", EventLog.at >= utcnow() - timedelta(hours=24)))).scalar_one()
    return {"items": [{"id": r.id, "at": r.at, "level": r.level, "category": r.category, "event": r.event, "user": r.user, "source": r.source, "message": r.message, "data": r.data,
                       "duration_ms": r.duration_ms, "ip": r.ip, "request_id": r.request_id} for r in rows], "total": total, "errors_24h": errors24}


@router.get("/journal/export.csv")
async def journal_export(filters: Annotated[JournalSelection, Query()], su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """CSV с теми же условиями, что и таблица журнала."""
    import csv  # noqa: PLC0415
    import io  # noqa: PLC0415

    from ..reports.export import safe_text  # noqa: PLC0415

    rows = (await db.execute(filters.statement().order_by(*journal_order(filters)).limit(100_000))).scalars().all()
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["Время (UTC)", "Уровень", "Категория", "Событие", "Пользователь", "Источник", "Сообщение", "Длительность, мс", "IP", "Код запроса"])
    for r in rows:
        w.writerow([r.at.strftime("%Y-%m-%d %H:%M:%S"), r.level, r.category, r.event, safe_text(r.user or ""), safe_text(r.source or ""), safe_text(r.message or ""),
                    r.duration_ms if r.duration_ms is not None else "", r.ip or "", safe_text(r.request_id or "")])
    return StreamingResponse(iter(["﻿" + buf.getvalue()]), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=kavcheck-journal.csv"})


@router.post("/journal/purge")
async def journal_purge(request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    keep = (await request.app.state.settings_svc.get(db, "logs")).journal_days
    n = (await db.execute(delete(EventLog).where(EventLog.at < utcnow() - timedelta(days=keep)))).rowcount
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="journal.purge", target_type="journal", target_id="event_log", details={"deleted": n, "keep_days": keep})
    await db.commit()
    return {"deleted": n}


# ----------------------------------------------------------------------------------------------- состояние системы
def _worker_mem(hb) -> str:
    """Память фоновой службы из её пульса: текущая, пик, пределы ограничителя (подробнее — Администрирование → Расчёт данных зон)."""
    r = ((hb.data or {}) if hb is not None else {}).get("resources") or {}
    return f"; память {r['rss_mb']} МБ (пик {r.get('peak_mb', '?')}, предел {r.get('soft_mb', '?')}/{r.get('hard_mb', '?')}), тяжёлых задач {r.get('used', 0)}" if r.get("rss_mb") is not None else ""


async def _catalog_effective(cs) -> str:
    from ..services import catalog as csvc  # noqa: PLC0415

    return await csvc.effective_status(cs)


async def _jobs_status(db: AsyncSession, hb, srcs: list) -> dict:
    """Наблюдаемость фоновых расчётов: память worker, текущие задачи, по каждому источнику — последние успешные расчёты (длительность, ошибки), очередь и длительность отчётов, долгие запросы PostgreSQL."""
    from ..models import CatalogState, DevicesState, EolState, ZcSource  # noqa: PLC0415

    pulse = (hb.data or {}) if hb is not None else {}
    res = pulse.get("resources") or {}
    per: list[dict] = []
    for x in srcs:
        eol, zc, dv, cs = await db.get(EolState, x.id), await db.get(ZcSource, x.id), await db.get(DevicesState, x.id), await db.get(CatalogState, x.id)
        per.append({"source": x.name, "eol": {"computed_at": eol.computed_at, "duration_ms": eol.duration_ms, "items": eol.items, "error": eol.error, "error_at": eol.error_at, "running": bool(eol.started_at), "progress": eol.progress} if eol else None,
                    "zones": {"status": zc.status, "built_at": zc.built_at, "finished_at": zc.finished_at, "duration_ms": zc.duration_ms, "error": zc.error, "hosts": zc.hosts_n, "progress": zc.progress} if zc else None,
                    "devices": {"polled_at": dv.polled_at, "duration_ms": dv.duration_ms, "error": dv.error} if dv else None,
                    "catalog": {"status": await _catalog_effective(cs), "built_at": cs.built_at} if cs else None})
    done = (await db.execute(select(ReportJob.created_at, ReportJob.started_at, ReportJob.finished_at, ReportJob.rows).where(ReportJob.status == "done", ReportJob.finished_at.is_not(None), ReportJob.started_at.is_not(None))
                             .order_by(ReportJob.finished_at.desc()).limit(20))).all()
    secs = sorted((f - st).total_seconds() for _c, st, f, _r in done)
    failed_24h = (await db.execute(select(func.count()).select_from(ReportJob).where(ReportJob.status == "failed", ReportJob.finished_at >= utcnow() - timedelta(hours=24)))).scalar_one()
    from ..models import JobLease, JobRun  # noqa: PLC0415

    names = {str(x.id): x.name for x in srcs}
    now = utcnow()
    leases = (await db.execute(select(JobLease).order_by(JobLease.kind, JobLease.scope))).scalars().all()
    interrupted = int((await db.execute(select(func.count()).select_from(JobRun).where(JobRun.status.in_(("interrupted", "lost")), JobRun.finished_at >= now - timedelta(hours=24)))).scalar_one())
    out: dict[str, Any] = {"leases": [{"kind": x.kind, "scope": names.get(x.scope, x.scope), "owner": x.owner, "stage": x.stage, "started_at": x.started_at, "heartbeat_age_s": int((now - x.heartbeat_at).total_seconds()), "progress": x.progress,
                                       "alive": x.lease_until >= now, "app_version": x.app_version} for x in leases], "interrupted_24h": interrupted,
                           "worker": {"rss_mb": res.get("rss_mb"), "peak_mb": res.get("peak_mb"), "soft_mb": res.get("soft_mb"), "hard_mb": res.get("hard_mb"), "active": res.get("active") or [], "deferred": res.get("deferred"),
                                      "waiting": res.get("waiting") or [], "lanes": res.get("lanes") or {}, "slots": res.get("slots"), "slots_requested": res.get("slots_requested"), "cpus": res.get("cpus"),
                                      "started_at": hb.started_at if hb is not None else None},
                           "sources": per, "reports": {"median_s": round(secs[len(secs) // 2], 1) if secs else None, "max_s": round(secs[-1], 1) if secs else None, "done_sample": len(secs), "failed_24h": int(failed_24h)}}
    if db.bind.dialect.name == "postgresql":
        try:
            rows = (await db.execute(text("SELECT state, count(*), COALESCE(max(EXTRACT(EPOCH FROM now() - xact_start)), 0)::int FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() "
                                          "AND xact_start IS NOT NULL AND now() - xact_start > interval '60 seconds' GROUP BY state"))).all()
            out["postgres"] = {"long_transactions": [{"state": r[0], "count": int(r[1]), "oldest_s": int(r[2])} for r in rows]}
        except Exception:  # noqa: BLE001
            out["postgres"] = None
    return out


@router.get("/system")
async def system(request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Состояние компонентов (backend, worker, web, PostgreSQL, помощник обновлений), источников KSC, ресурсов сервера и данных; история обновлений, ошибки фоновых задач."""
    import httpx  # noqa: PLC0415

    from ..models import CatalogState, ServiceHeartbeat  # noqa: PLC0415
    from ..services import system as sysmod  # noqa: PLC0415
    from ..services.updates import Channel  # noqa: PLC0415

    s = request.app.state.settings
    ch = Channel(f"{s.data_dir}/updater")
    out: dict[str, Any] = {"version": s.app_version, "commit": s.app_git_commit, "built_at": s.app_built_at, "public_url": s.app_public_url, "checks": {},
                           "master_key_ok": request.app.state.settings_svc.box is not None, "uptime_s": sysmod.uptime_s()}
    comps: list[dict] = [{"key": "backend", "title": "Backend (API)", "ok": True, "detail": f"работает {sysmod.uptime_s() // 60} мин, версия {s.app_version}"}]
    hb = await db.get(ServiceHeartbeat, "worker")
    age = (utcnow() - hb.at).total_seconds() if hb else None
    running = (await db.execute(select(func.count()).select_from(ReportJob).where(ReportJob.status == "running"))).scalar_one()
    queued = (await db.execute(select(func.count()).select_from(ReportJob).where(ReportJob.status == "queued"))).scalar_one()
    oldest = (await db.execute(select(func.min(ReportJob.created_at)).where(ReportJob.status == "queued"))).scalar_one()
    stuck = bool(queued and oldest and oldest < utcnow() - timedelta(minutes=5))
    w_ok = age is not None and age < 120 and not stuck
    comps.append({"key": "worker", "title": "Worker (отчёты и каталог)", "ok": w_ok,
                  "detail": ("нет сигнала от службы — проверьте контейнер worker" if age is None or age >= 120 else
                             "задания не берутся в работу дольше 5 минут" if stuck else f"сигнал {int(age)} с назад; отчётов в работе {running}, в очереди {queued}" + _worker_mem(hb))})
    out["checks"]["worker"] = {"ok": w_ok, "running": running, "queued": queued, "last_done": (await db.execute(select(func.max(ReportJob.finished_at)).where(ReportJob.status == "done"))).scalar_one()}
    pt = await db.get(ServiceHeartbeat, "pentest")                                    # сканер Pentest: необязательная служба (старые установки её не имеют) — «не работает» только при заданиях в очереди
    pt_age = (utcnow() - pt.at).total_seconds() if pt else None
    from ..models import PtJob  # noqa: PLC0415

    pt_queued = int((await db.execute(select(func.count()).select_from(PtJob).where(PtJob.status.in_(("queued", "running", *REACH.STATUS))))).scalar_one())
    pt_ok = (pt_age is not None and pt_age < 120) or (pt is None and not pt_queued)
    comps.append({"key": "pentest", "title": "Сканер Pentest (Nmap)", "ok": True if pt_ok and pt is not None else None if pt is None and not pt_queued else False,
                  "detail": (f"сигнал {int(pt_age)} с назад; Nmap {(pt.data or {}).get('nmap', '—')}, заданий в работе {(pt.data or {}).get('jobs_running', 0)}, в очереди {pt_queued}" if pt_age is not None and pt_age < 120
                             else "служба не запущена: сканирование не используется" if pt is None and not pt_queued else "нет сигнала от сканера — проверьте контейнер pentest; задания ждут в очереди")})
    try:
        async with httpx.AsyncClient(timeout=2.5) as cl:
            r = await cl.get(os.environ.get("WEB_HEALTH_URL", "http://web:8080/healthz"))
        comps.append({"key": "web", "title": "Web (интерфейс и прокси)", "ok": r.status_code == 200, "detail": "отвечает" if r.status_code == 200 else f"ответ {r.status_code}"})
    except Exception as exc:  # noqa: BLE001
        comps.append({"key": "web", "title": "Web (интерфейс и прокси)", "ok": None, "detail": f"не проверен изнутри ({type(exc).__name__})"})
    pg: dict[str, Any] = {"ok": False}
    try:
        await db.execute(text("SELECT 1"))
        pg["ok"] = True
        if db.bind.dialect.name == "postgresql":
            pg["version"] = (await db.execute(text("SHOW server_version"))).scalar_one()
            pg["size"] = int((await db.execute(text("SELECT pg_database_size(current_database())"))).scalar_one())
            pg["connections"] = int((await db.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"))).scalar_one())
    except Exception as exc:  # noqa: BLE001
        pg["error"] = type(exc).__name__
    out["checks"]["postgres"] = pg
    comps.append({"key": "postgres", "title": "PostgreSQL", "ok": pg["ok"], "detail": f"версия {pg.get('version', '?')}, подключений {pg.get('connections', '?')}" if pg["ok"] else pg.get("error")})
    upd = ch.status()
    out["checks"]["updater"] = {"ok": upd["available"], "optional": True}
    comps.append({"key": "updater", "title": "Помощник обновлений (на сервере)", "ok": True if upd["available"] else None,
                  "detail": f"сигнал {upd.get('heartbeat_age_s')} с назад" if upd["available"] else "не запущен: обновление из браузера недоступно (необязательно)"})
    out["components"] = comps
    srcs = (await db.execute(select(KscSource).order_by(KscSource.position))).scalars().all()
    out["sources"] = []
    for x in srcs:
        cs = await db.get(CatalogState, x.id)
        out["sources"].append({"id": str(x.id), "name": x.name, "is_active": x.is_active, "last_check_at": x.last_check_at, "last_check_ok": x.last_check_ok,
                               "ksc_version": (x.last_check or {}).get("ksc_version"), "catalog_status": await _catalog_effective(cs), "catalog_built_at": cs.built_at if cs else None})
    out["counts"] = {"users": (await db.execute(select(func.count()).select_from(User))).scalar_one(), "sources": len(srcs),
                     "reports": (await db.execute(select(func.count()).select_from(ReportJob))).scalar_one(),
                     "events_24h": (await db.execute(select(func.count()).select_from(EventLog).where(EventLog.at >= utcnow() - timedelta(hours=24)))).scalar_one(),
                     "errors_24h": (await db.execute(select(func.count()).select_from(EventLog).where(EventLog.level == "error", EventLog.at >= utcnow() - timedelta(hours=24)))).scalar_one()}
    out["resources"] = sysmod.resources(s.data_dir)
    out["jobs"] = await _jobs_status(db, hb, srcs)
    host = ch._json("system.json") or {}  # noqa: SLF001
    out["storage"] = {"database": pg.get("size"), "reports": await asyncio.to_thread(sysmod.dir_size, s.reports_dir), "backups": host.get("backups_bytes"),
                      "images": host.get("images_bytes"), "images_list": host.get("images", [])[:20], "docker_free": host.get("docker_free_bytes"),
                      "data_free": host.get("data_free_bytes"), "host_checked_at": host.get("checked_at")}
    out["disk_free_bytes"] = (out["resources"].get("disk_data") or {}).get("free")
    errs = (await db.execute(select(EventLog).where(EventLog.level == "error").order_by(EventLog.id.desc()).limit(10))).scalars().all()
    out["recent_errors"] = [{"at": e.at, "category": e.category, "event": e.event, "source": e.source, "message": e.message} for e in errs]
    checks = (await db.execute(select(EventLog).where(EventLog.event.in_(("source_test", "catalog_failed", "catalog_built"))).order_by(EventLog.id.desc()).limit(10))).scalars().all()
    out["recent_checks"] = [{"at": e.at, "level": e.level, "event": e.event, "source": e.source, "message": e.message} for e in checks]
    out["update_history"] = ch.history(10)
    sec = await request.app.state.settings_svc.get(db, "auth_security")
    out["security"] = {"https": s.app_public_url.lower().startswith("https://"), "secure_cookie": s.secure_cookie(request.headers.get("x-forwarded-proto")),
                       "cookie_mode": str(s.cookie_secure), "totp_policy": sec.totp_policy}
    return out


@router.post("/sources/{source_id}/ping")
async def ping_source(source_id: uuid.UUID, request: Request, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Лёгкая проверка доступности источника (SELECT 1): для страницы состояния системы, без нагрузки на SQL Server."""
    src = await db.get(KscSource, source_id)
    if src is None:
        raise HTTPException(status_code=404, detail="Источник не найден")
    from ..ksc.driver import KscError  # noqa: PLC0415

    started = utcnow()
    try:
        await request.app.state.sources.client(src).run("SELECT 1 AS n", max_rows=1)
        return {"ok": True, "ms": int((utcnow() - started).total_seconds() * 1000)}
    except KscError as exc:
        return {"ok": False, "ms": int((utcnow() - started).total_seconds() * 1000), "error": exc.message}
