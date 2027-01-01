"""FastAPI-зависимости: сессия, роли, CSRF, IP клиента, доступ к источникам KSC."""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import re
import socket
import uuid
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import Settings, origin_allowed
from ..models import KscSource, Session, User

log = logging.getLogger("app.auth")
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_ALLOWED_WHILE_CHANGING = {"/api/v1/auth/me", "/api/v1/auth/logout", "/api/v1/auth/change-password"}
_IP_RE = re.compile(r"^[0-9a-fA-F:.]{2,45}$")
from ..roles import ROLE_RANK  # noqa: E402


@dataclass(frozen=True)
class SessionUser:
    session_id: str
    user_id: uuid.UUID
    username: str
    display_name: str
    role: str
    csrf: str
    local: bool
    must_change: bool
    all_sources: bool
    source_ids: frozenset[str]
    current_source_id: uuid.UUID | None
    must_totp: bool = False
    second_factor: str | None = None
    zone_ids: frozenset[str] = frozenset()                 # роль «zone»: зоны, к которым допущен (пересчитываются на каждом запросе)
    api: bool = False                                      # вход по токену публичного API: cookie и CSRF не участвуют

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def rank(self) -> int:
        return ROLE_RANK.get(self.role, 0)

    @property
    def is_analyst(self) -> bool:
        """Аналитик и выше: отчёты, решения, сведения BI."""
        return self.rank >= ROLE_RANK["analyst"]

    @property
    def is_security(self) -> bool:
        """Специалист по ИБ и выше: запуск активных проверок (Pentest, CVE Hunt)."""
        return self.rank >= ROLE_RANK["security"]

    @property
    def is_zone(self) -> bool:
        return self.role == "zone"

    def can_use_source(self, source_id: uuid.UUID) -> bool:
        return not self.is_zone and (self.is_admin or self.all_sources or str(source_id) in self.source_ids)       # ответственному за зону источники KSC не открываются

    @classmethod
    def build(cls, sid: str, s: Session, u: User) -> "SessionUser":
        return cls(sid, u.id, u.username, u.display_name, u.role, s.csrf, u.auth_source == "local", u.must_change_password, u.all_sources,
                   frozenset(str(x) for x in (u.source_ids or [])), s.current_source_id, bool(s.must_totp), s.second_factor)


async def get_db(request: Request):
    async with request.app.state.session_maker() as session:
        yield session


def pick_client_ip(xff: str, peer: str, settings: Settings) -> str:
    def address(value: str):
        if _IP_RE.fullmatch(value):
            try:
                return ipaddress.ip_address(value)
            except ValueError:
                pass
        return None

    current = address(peer)
    if current is None:
        return "unknown"
    for _ in range(settings.trusted_proxy_hops):
        if not xff or not any(current in net for net in settings.trusted_proxy_cidrs):
            break
        xff, _, item = xff.rpartition(",")
        previous = address(item.strip())
        if previous is None:
            break
        current = previous
    return str(current)


async def client_ip(request: Request) -> str:
    settings = request.app.state.settings
    transport = request.client.host if request.client else "unknown"
    peer = request.headers.get("x-kav-peer")
    if not peer or not settings.web_proxy_host:
        return transport

    async def web_addresses():
        try:
            records = await asyncio.get_running_loop().getaddrinfo(settings.web_proxy_host, None, type=socket.SOCK_STREAM)
        except OSError:
            return set()
        return {record[4][0] for record in records}

    # Заголовок с адресом соединения может устанавливать только наш контейнер web.
    trusted, _ = await request.app.state.cache.get(("web_proxy", settings.web_proxy_host), 10, web_addresses)
    if transport not in trusted:
        return transport
    return pick_client_ip(request.headers.get("x-forwarded-for", ""), peer, settings)


def _origin_ok(request: Request) -> bool:
    origin = request.headers.get("origin")
    if origin is None:
        return True
    if origin_allowed(origin, request.app.state.settings):
        return True
    log.warning("Origin отклонён", extra={"origin": origin[:200], "path": request.url.path})
    return False


async def current_session(request: Request, db: AsyncSession = Depends(get_db)) -> SessionUser | None:
    if request.scope.get("kav_public"):
        from ..api.public import token_user  # noqa: PLC0415

        return await token_user(request, db)
    settings: Settings = request.app.state.settings
    sid = request.cookies.get(settings.cookie_name)
    got = await request.app.state.sessions.get(db, sid)
    if got is None or sid is None:
        return None
    su = SessionUser.build(sid, got[0], got[1])
    if su.is_zone:                                         # доступ к зонам — по текущим назначениям: снятие доступа действует сразу
        from dataclasses import replace  # noqa: PLC0415

        from ..zones.portal import netbios_of, zones_for  # noqa: PLC0415

        u = got[1]
        su = replace(su, zone_ids=frozenset(await zones_for(db, username=u.username, email=u.email or "", upn=u.upn or "", groups=u.ldap_groups or [], netbios=await netbios_of(db, u.ldap_connection_id))))
    return su


async def require_user(request: Request, su: SessionUser | None = Depends(current_session)) -> SessionUser:
    if su is None:
        raise HTTPException(status_code=401, detail="Требуется вход")
    if su.must_change and request.url.path not in _ALLOWED_WHILE_CHANGING:
        raise HTTPException(status_code=403, detail={"code": "password_change_required", "message": "Сначала смените пароль."})
    if su.must_totp and request.url.path not in _ALLOWED_WHILE_CHANGING and not request.url.path.startswith("/api/v1/auth/totp/"):
        raise HTTPException(status_code=403, detail={"code": "totp_enrollment_required", "message": "Сначала настройте двухфакторную аутентификацию."})
    if su.is_zone:
        from ..zones.portal import path_allowed  # noqa: PLC0415

        if not path_allowed(request.url.path):
            raise HTTPException(status_code=403, detail={"code": "zone_portal", "message": "Раздел недоступен: ваша учётная запись имеет доступ только к своим зонам ответственности."})
        if not su.zone_ids and not request.url.path.startswith("/api/v1/auth/"):
            raise HTTPException(status_code=403, detail={"code": "zone_portal_empty", "message": "Доступ к зонам снят администратором."})
    if request.method not in _SAFE_METHODS and not su.api:
        if not _origin_ok(request):
            raise HTTPException(status_code=403, detail="Недопустимый Origin")
        token = request.headers.get("x-csrf-token", "")
        if not token or not token.isascii() or not hmac.compare_digest(token, su.csrf):
            raise HTTPException(status_code=403, detail="Неверный CSRF-токен")
    return su


async def require_analyst(su: SessionUser = Depends(require_user)) -> SessionUser:
    if ROLE_RANK.get(su.role, 0) < ROLE_RANK["analyst"]:
        raise HTTPException(status_code=403, detail="Нужны права аналитика")
    return su


async def require_security(su: SessionUser = Depends(require_user)) -> SessionUser:
    if not su.is_security:
        raise HTTPException(status_code=403, detail="Нужны права специалиста по ИБ")
    return su


async def require_admin(su: SessionUser = Depends(require_user)) -> SessionUser:
    if not su.is_admin:
        raise HTTPException(status_code=403, detail="Требуются права администратора")
    return su


async def current_source(request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)) -> KscSource:
    """Выбранный в сессии источник KSC (проверка права доступа — на каждом запросе). Заголовок X-Source-Id имеет приоритет над сессией."""
    raw = request.headers.get("x-source-id") or ""
    if raw == ALL_SOURCES:                          # раздел работает с одним источником: «Все источники» заменяются выбранным в сессии
        raw = ""
    raw = raw or (str(su.current_source_id) if su.current_source_id else "")
    try:
        sid = uuid.UUID(raw)
    except ValueError:
        raise HTTPException(status_code=409, detail={"code": "no_source", "message": "Источник KSC не выбран."}) from None
    src = await db.get(KscSource, sid)
    if src is None or not src.is_active:
        raise HTTPException(status_code=409, detail={"code": "no_source", "message": "Источник не найден или выключен."})
    if not su.can_use_source(src.id):
        raise HTTPException(status_code=403, detail="Нет доступа к этому источнику KSC")
    await db.commit()          # чтение сессии и источника закончено: соединение возвращается в пул и не стоит «в транзакции» все секунды, пока идёт запрос к KSC (источник остаётся загруженным)
    return src


ALL_SOURCES = "all"


async def source_scope(request: Request, su: SessionUser = Depends(require_user), db: AsyncSession = Depends(get_db)) -> list[KscSource]:
    """Источники запроса: выбранный источник либо все доступные пользователю активные (заголовок X-Source-Id: all — «Все источники»; новые источники попадают сюда сами).
    Права не обходятся: берутся только источники, разрешённые пользователю."""
    if (request.headers.get("x-source-id") or "") == ALL_SOURCES:
        from ..services.sources import visible_sources  # noqa: PLC0415

        out = await visible_sources(db, su)
        if not out:
            raise HTTPException(status_code=409, detail={"code": "no_source", "message": "Нет доступных источников KSC."})
        return out
    return [await current_source(request, su, db)]


def is_all(request: Request) -> bool:
    return (request.headers.get("x-source-id") or "") == ALL_SOURCES
