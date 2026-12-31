"""Каталог подключений к языковым моделям и назначения по задачам. Любая функция продукта обращается к модели через call(task, …) —
подключил модель один раз, и она действует везде. Ключ и секретные заголовки хранятся одним зашифрованным значением."""
from __future__ import annotations

import json
import re
import time
import uuid
from typing import Literal

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import llm
from .models import AppSetting, LlmCall, LlmProfile, utcnow
from .services.settings import SettingsError, SettingsService

TASKS = {"ask": "Чат «Спросить у KAV Checker»", "bulletin": "Разбор новости об уязвимости", "cve_explain": "Объяснение CVE",
         "pentest_finding": "Pentest: разбор находки", "pentest_plan": "Pentest: план устранения"}
MAX_PROFILES = 20


class Config(BaseModel):
    model_config = {"extra": "forbid"}
    type: Literal["openai_compatible", "openai", "anthropic"] = "openai_compatible"
    base_url: str = Field(default="", max_length=500)
    model: str = Field(min_length=1, max_length=120)
    temperature: float = Field(default=0.1, ge=0, le=2)
    send_temperature: bool = True
    supports_system: bool = True
    max_tokens: int = Field(default=2000, ge=100, le=64000)
    timeout_s: int = Field(default=120, ge=10, le=280)          # меньше proxy_read_timeout nginx (300 с)
    verify_tls: bool = True
    internal: bool = False                                       # модель внутри сети: чат не скрывает имена компьютеров и людей

    @field_validator("base_url")
    @classmethod
    def _base_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if value and not re.fullmatch(r"https?://[^\s@?#]+", value):
            raise ValueError("Адрес API: http(s)://сервер/путь, без логина, пароля и параметров")
        return value


DEFAULT_URL = {"openai": "https://api.openai.com/v1", "anthropic": "https://api.anthropic.com/v1"}


def validate(config: dict) -> Config:
    try:
        c = Config(**config)
    except ValueError as exc:
        raise SettingsError("; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg'].removeprefix('Value error, ')}" for e in exc.errors())) from None
    c.base_url = c.base_url or DEFAULT_URL.get(c.type, "")
    if not c.base_url:
        raise SettingsError("Укажите адрес API")
    return c


def secrets_of(svc: SettingsService, row: LlmProfile) -> dict:
    """{"key": …, "headers": {…}}"""
    plain = svc.decrypt(row.secret_enc, f"llm_profile.{row.id}") if row.secret_enc else ""
    data = json.loads(plain) if plain else {}
    return {"key": data.get("key", ""), "headers": data.get("headers", {})}


def set_secrets(svc: SettingsService, row: LlmProfile, key: str, headers: dict[str, str]) -> None:
    row.secret_enc = svc.encrypt(json.dumps({"key": key, "headers": headers}), f"llm_profile.{row.id}") if key or headers else ""


async def adopt(svc: SettingsService, db: AsyncSession) -> None:
    """Одно подключение из версии 0.84 переносится в каталог (один раз)."""
    row = await db.get(AppSetting, "llm")
    old = dict(row.value or {}) if row else {}
    if not old.get("base_url") or not old.get("model"):
        return
    p = LlmProfile(id=uuid.uuid4(), name="Подключение", is_default=True, config=validate({k: old[k] for k in ("base_url", "model", "verify_tls", "timeout_s") if k in old}).model_dump())
    set_secrets(svc, p, svc.decrypt(old.get("api_key_enc"), "llm.api_key"), {})
    db.add(p)
    row.value = {"enabled": bool(old.get("enabled"))}
    await db.commit()


async def profiles(svc: SettingsService, db: AsyncSession) -> list[LlmProfile]:
    await adopt(svc, db)
    return list((await db.execute(select(LlmProfile).order_by(LlmProfile.name))).scalars())


async def resolve(svc: SettingsService, db: AsyncSession, task: str) -> LlmProfile | None:
    """Модель задачи: назначенная, иначе «по умолчанию». None — задача выключена или подключений нет."""
    rows = await profiles(svc, db)
    cfg = await svc.get(db, "llm")
    pick = cfg.tasks.get(task, "default")
    if not cfg.enabled or pick == "off":
        return None
    return next((r for r in rows if str(r.id) == pick), None) or next((r for r in rows if r.is_default), None) or (rows[0] if rows else None)


def connection(svc: SettingsService, row: LlmProfile) -> llm.Conn:
    s = secrets_of(svc, row)
    return llm.Conn(**validate(row.config).model_dump(exclude={"internal"}), api_key=s["key"], headers=s["headers"])


async def send(db: AsyncSession, task: str, name: str, conn: llm.Conn, system: str, user: str, actor: str) -> str:
    """Вызов с записью в статистику (и при ошибке)."""
    started, out, error = time.monotonic(), "", ""
    await db.commit()                                              # не держим транзакцию, пока модель отвечает
    try:
        out = await llm.chat(conn, system, user)
        return out
    except llm.LlmError as exc:
        error = str(exc)
        raise
    finally:
        db.add(LlmCall(at=utcnow(), task=task, profile=name, model=conn.model, ok=not error, ms=int((time.monotonic() - started) * 1000),
                       chars_in=len(system) + len(user), chars_out=len(out), actor=actor[:300], error=error[:300]))
        await db.commit()


async def call(svc: SettingsService, db: AsyncSession, task: str, system: str, user: str, actor: str) -> tuple[str, str]:
    """(ответ, модель). LlmError — модель не настроена или не ответила."""
    row = await resolve(svc, db, task)
    if row is None:
        raise llm.LlmError("Языковая модель для этой задачи не настроена (Администрирование → Языковая модель)")
    conn = connection(svc, row)
    return await send(db, task, row.name, conn, system, user, actor), conn.model
