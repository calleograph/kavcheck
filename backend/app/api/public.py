"""Публичный API для внешних систем: `/api/public/v1/…` — те же запросы, что делают страницы, по токену `Authorization: Bearer`.

Префикс переписывается на внутренний в `main.RequestContext` после проверки по белому списку; cookie там не действуют, а токен не действует на `/api/v1`.
Токен — служебная учётная запись (`users.auth_source = "api"`, без пароля и входа): права, источники, отчёты и журнал действий — как у пользователя этой роли."""
from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
import time
import uuid
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.deps import SessionUser, get_db, require_admin, require_user
from ..models import ApiToken, User, utcnow
from ..services.audit import write_audit

PUBLIC = "/api/public/v1"
INTERNAL = "/api/v1"
ROLES = ("viewer", "analyst", "security")
PER_MINUTE = 600

_DATA = ("ad|adaudit|bi|catalog|checks|dashboard|devices|employee-protection|eol|events|hier|hosts|hunt|inv|licenses|overview|pentest|"
         "protection|report-templates|reports|software|triage|vdb|version|vulnerabilities|zones")
_READ = re.compile(rf"/(?:{_DATA})(?:/.*)?")
_SECRET = re.compile(r"/inv/licenses/[^/]+/key/?")
_ID = "[0-9a-fA-F-]{32,36}"
# POST, которые только читают данные или строят отчёт. Всё остальное, что меняет настройки, карточки или запускает проверки, по токену недоступно.
_POST = re.compile(rf"/(?:reports|reports/{_ID}/(?:cancel|rerun)|quick/preview|audit/preview|software/hosts|events/detections/details)")
_ALIASES = {"/sources": "/auth/sources", "/openapi.json": "/public-openapi.json"}


def internal_path(method: str, path: str) -> str | None:
    """Внутренний путь для запроса публичного API или None, если такого в нём нет."""
    rest = path[len(PUBLIC):]
    if method in ("GET", "HEAD") and rest in _ALIASES:
        return INTERNAL + _ALIASES[rest]
    if method in ("GET", "HEAD") and _READ.fullmatch(rest) and not _SECRET.fullmatch(rest) and "/../" not in rest:
        return INTERNAL + rest
    if method == "POST" and _POST.fullmatch(rest):
        return INTERNAL + rest
    return None


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _denied() -> HTTPException:
    return HTTPException(status_code=401, detail="Неверный, отозванный или просроченный токен API", headers={"WWW-Authenticate": "Bearer"})


def _ip_allowed(ip: str, nets: list) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in ipaddress.ip_network(n) for n in nets)


async def token_user(request: Request, db: AsyncSession) -> SessionUser:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token or len(token) > 200:
        raise _denied()
    row = (await db.execute(select(ApiToken, User).join(User, User.id == ApiToken.user_id).where(ApiToken.token_hash == _digest(token.strip())))).first()
    if row is None:
        raise _denied()
    t, u = row
    now = utcnow()
    if not u.is_active or u.auth_source != "api" or u.role not in ROLES or (t.expires_at and t.expires_at <= now):
        raise _denied()
    ip = request.state.client_ip
    if t.allowed_ips and not _ip_allowed(ip, t.allowed_ips):
        raise HTTPException(status_code=403, detail="Токен не разрешён для этого адреса")
    # shortcut: счётчик в памяти процесса — backend один; при нескольких репликах предел станет на каждую.
    window = int(time.monotonic() // 60)
    hits = getattr(request.app.state, "api_hits", {})
    start, count = hits.get(t.id, (window, 0))
    count = count + 1 if start == window else 1
    hits[t.id] = (window, count)
    request.app.state.api_hits = hits
    if count > PER_MINUTE:
        raise HTTPException(status_code=429, detail=f"Больше {PER_MINUTE} запросов в минуту по одному токену", headers={"Retry-After": str(60 - int(time.monotonic() % 60))})
    if t.last_used_at is None or (now - t.last_used_at).total_seconds() > 60 or t.last_used_ip != ip:
        t.last_used_at, t.last_used_ip = now, ip[:64]
        await db.commit()
    from ..services.sources import visible_sources  # noqa: PLC0415

    su = SessionUser(f"api:{t.id}", u.id, u.username, u.display_name, u.role, "", False, False, u.all_sources,
                     frozenset(str(x) for x in (u.source_ids or [])), None, api=True)
    first = await visible_sources(db, su)                       # без X-Source-Id запрос идёт к первому доступному источнику
    return su if not first else SessionUser(**{**su.__dict__, "current_source_id": first[0].id})


router = APIRouter(tags=["api"])


@router.get("/public-openapi.json", include_in_schema=False)
async def public_openapi(request: Request, su: SessionUser = Depends(require_user)):
    full = request.app.openapi()
    paths = {}
    for path, methods in full["paths"].items():
        probe = path.replace("{", "0").replace("}", "0")
        keep = {}
        for method, spec in methods.items():
            # в шаблоне пути идентификатор задания заменён образцом: иначе `{job_id}` не пройдёт проверку формата
            sample = re.sub(r"\{[^}]+\}", "00000000000000000000000000000000", path)
            if internal_path(method.upper(), PUBLIC + sample[len(INTERNAL):]):
                keep[method] = spec
        if path == INTERNAL + "/auth/sources":
            paths["/sources"] = methods
        elif keep and probe:
            paths[path[len(INTERNAL):]] = keep
    components = {**full.get("components", {}), "securitySchemes": {"token": {"type": "http", "scheme": "bearer"}}}
    return {"openapi": full["openapi"], "info": {"title": "KAV Checker: публичный API", "version": full["info"]["version"]},
            "servers": [{"url": PUBLIC}], "security": [{"token": []}], "paths": paths, "components": components}


class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    role: Literal["viewer", "analyst", "security"] = "viewer"
    all_sources: bool = True
    source_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)
    expires_days: int = Field(default=365, ge=0, le=3650)          # 0 — без срока
    allowed_ips: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("allowed_ips")
    @classmethod
    def networks(cls, value: list[str]) -> list[str]:
        out = []
        for item in value:
            if item.strip():
                out.append(str(ipaddress.ip_network(item.strip(), strict=False)))
        return out


def _out(t: ApiToken, u: User) -> dict:
    return {"id": str(t.id), "name": t.name, "hint": t.hint, "role": u.role, "all_sources": u.all_sources, "source_ids": u.source_ids or [],
            "allowed_ips": t.allowed_ips or [], "expires_at": t.expires_at, "created_at": t.created_at, "created_by": t.created_by,
            "last_used_at": t.last_used_at, "last_used_ip": t.last_used_ip}


@router.get("/admin/api-tokens")
async def tokens(su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(ApiToken, User).join(User, User.id == ApiToken.user_id).order_by(ApiToken.created_at))).all()
    return {"items": [_out(t, u) for t, u in rows]}


@router.post("/admin/api-tokens", status_code=201)
async def create_token(body: TokenIn, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    secret = "kav_" + secrets.token_urlsafe(32)
    u = User(id=uuid.uuid4(), username=f"api:{uuid.uuid4().hex}", display_name=f"API: {body.name}", auth_source="api", role=body.role,
             all_sources=body.all_sources, source_ids=[] if body.all_sources else [str(x) for x in body.source_ids])
    t = ApiToken(id=uuid.uuid4(), user_id=u.id, name=body.name, token_hash=_digest(secret), hint=secret[-4:], allowed_ips=body.allowed_ips,
                 expires_at=utcnow() + timedelta(days=body.expires_days) if body.expires_days else None, created_by=su.display_name, created_at=utcnow())
    db.add(u)
    await db.flush()
    db.add(t)
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="api_token.create", target_type="api_token", target_id=str(t.id), details={"name": body.name, "role": body.role})
    await db.commit()
    return {**_out(t, u), "token": secret}


@router.delete("/admin/api-tokens/{token_id}")
async def revoke_token(token_id: uuid.UUID, su: SessionUser = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    t = await db.get(ApiToken, token_id)
    if t is None:
        raise HTTPException(status_code=404, detail="Токен не найден")
    u = await db.get(User, t.user_id)
    if u is not None:
        u.is_active = False            # запись остаётся: на неё ссылаются отчёты и журнал действий
    write_audit(db, actor_user_id=su.user_id, actor=su.display_name, action="api_token.revoke", target_type="api_token", target_id=str(t.id), details={"name": t.name})
    await db.delete(t)
    await db.commit()
    return {"ok": True}
