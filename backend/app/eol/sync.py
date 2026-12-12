"""Загрузка базы жизненного цикла ПО из API v1 endoflife.date (`/products/full`: все продукты и ветки одним документом) в локальные таблицы PostgreSQL.

Обновление инкрементальное: документ запрашивается условным запросом (ETag; без изменений — 304, ничего не читается), а при изменении каждый продукт сравнивается по хэшу содержимого —
переписываются только изменившиеся, исчезнувшие удаляются. Порции продуктов публикуются одной транзакцией с версией источника. Разбор терпим к пропускам: нет дат, неизвестные поля, значения `true/false`."""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import date, datetime, timezone
from pathlib import Path

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ..db import xact_lock
from ..models import EolProduct, EolRelease, utcnow

log = logging.getLogger("app.eol")
API = "https://endoflife.date/api/v1"
BATCH = 40
MAX_DOCUMENT = 16 << 20


class EolFormatError(ValueError):
    """Ответ не похож на документ API endoflife.date."""


def _date(v) -> date | None:
    """Дата из строки ISO; всё остальное (null, true/false, пустое) — нет даты."""
    if isinstance(v, str) and len(v) >= 10:
        try:
            return date.fromisoformat(v[:10])
        except ValueError:
            return None
    return None


def _flag(v) -> bool | None:
    return v if isinstance(v, bool) else None


def digest(p: dict) -> str:
    return hashlib.md5(json.dumps(p, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def search_text(p: dict) -> str:
    ids = " ".join(str(i.get("id", "")) for i in p.get("identifiers") or [] if isinstance(i, dict))
    return " ".join(x for x in [p.get("name", ""), p.get("label", ""), *(p.get("aliases") or []), p.get("category", ""), *(p.get("tags") or []), ids] if x).lower()[:4000]


def parse_product(p: dict) -> tuple[dict, list[dict]]:
    """Строка продукта и строки веток (в порядке API)."""
    if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not 1 <= len(p["name"].strip()) <= 120:
        raise EolFormatError("Отсутствует или некорректно имя продукта")
    name = p["name"].strip()
    if not isinstance(p.get("releases"), list) or not p["releases"]:
        raise EolFormatError("Отсутствуют ветки продукта в полном документе")
    links = p.get("links") if isinstance(p.get("links"), dict) else {}
    for link in links.values():
        if link and (not isinstance(link, str) or not link.startswith(("https://", "http://"))):
            raise EolFormatError("В документе есть недопустимая ссылка на продукт")
    rels, names = [], set()
    for i, r in enumerate(p["releases"]):
        if not isinstance(r, dict) or not isinstance(r.get("name"), str) or not 1 <= len(r["name"].strip()) <= 80:
            raise EolFormatError("Отсутствует или некорректно имя ветки продукта")
        rn = r["name"].strip()
        if rn in names:
            raise EolFormatError("В полном документе повторяется ветка продукта")
        names.add(rn)
        latest = r.get("latest") if isinstance(r.get("latest"), dict) else {}
        if latest.get("link") and not str(latest["link"]).startswith(("https://", "http://")):
            raise EolFormatError("В документе есть недопустимая ссылка на выпуск")
        rels.append({"name": rn, "position": i, "label": str(r.get("label") or rn)[:200], "codename": (r.get("codename") or None), "release_date": _date(r.get("releaseDate")),
                     "is_lts": bool(r.get("isLts")), "lts_from": _date(r.get("ltsFrom")), "eoas_from": _date(r.get("eoasFrom")), "eol_from": _date(r.get("eolFrom")), "eoes_from": _date(r.get("eoesFrom")),
                     "eol_flag": _flag(r.get("isEol")), "eoes_flag": _flag(r.get("isEoes")), "discontinued_from": _date(r.get("discontinuedFrom")),
                     "latest_name": (str(latest.get("name"))[:80] if latest.get("name") else None), "latest_date": _date(latest.get("date")), "latest_link": (str(latest.get("link"))[:400] if latest.get("link") else None),
                     "custom": r.get("custom") if isinstance(r.get("custom"), dict) else None})
    row = {"name": name, "label": str(p.get("label") or name)[:200], "category": str(p.get("category") or "")[:40], "tags": list(p.get("tags") or []), "aliases": list(p.get("aliases") or []),
           "identifiers": [i for i in (p.get("identifiers") or []) if isinstance(i, dict)], "labels": p.get("labels") if isinstance(p.get("labels"), dict) else {},
           "links": links, "search": search_text(p), "releases_n": len(rels), "digest": digest(p)}
    return row, rels


def load_document(path: Path) -> dict:
    if path.stat().st_size > MAX_DOCUMENT:
        raise EolFormatError("Файл базы жизненного цикла больше 16 МБ")
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (ValueError, RecursionError):
        raise EolFormatError("Ответ не является JSON") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("result"), list):
        raise EolFormatError("Ответ не похож на документ endoflife.date (нет списка result)")
    if "total" in doc and doc["total"] != len(doc["result"]):
        raise EolFormatError("Число продуктов в документе не совпадает с заявленным")
    return doc


async def apply_products(sm: async_sessionmaker[AsyncSession], products: list[dict], *, progress=None) -> dict:
    async with sm.begin() as db:
        return await write_products(db, products, progress=progress)


async def write_products(db: AsyncSession, products: list[dict], *, progress=None) -> dict:
    """Частично разобранный документ не публикуется. Аренду и фиксацию проверяет вызывающий worker."""
    parsed = []
    names = set()
    for p in products:
        try:
            row, rels = parse_product(p)
        except (TypeError, AttributeError):
            raise EolFormatError("Некорректные поля продукта в документе") from None
        if row["name"] in names:
            raise EolFormatError("В документе повторяется продукт")
        names.add(row["name"])
        parsed.append((row, rels))
    await xact_lock(db, "eol_products")
    have = await stored_products(db)
    if len(parsed) < 20 or len(parsed) * 2 < len(have):
        raise EolFormatError(f"В документе слишком мало продуктов ({len(parsed)}, было {len(have)}). Прежняя база сохранена")
    changed = added = 0
    now = utcnow()
    for i in range(0, len(parsed), BATCH):
        part = [(r, rels) for r, rels in parsed[i:i + BATCH] if have.get(r["name"]) != r["digest"]]
        if part:
            # Здесь нет внешних ссылок на продукт, кроме его веток. Решения администратора хранятся отдельно.
            keys = [r["name"] for r, _ in part]
            await db.execute(delete(EolRelease).where(EolRelease.product.in_(keys)))
            await db.execute(delete(EolProduct).where(EolProduct.name.in_(keys)))
            await db.execute(EolProduct.__table__.insert(), [dict(r, updated_at=now) for r, _ in part])
            await db.execute(EolRelease.__table__.insert(), [dict(product=r["name"], **branch) for r, rels in part for branch in rels])
            changed += len(part)
            added += sum(k not in have for k in keys)
        # В SQLite отдельный писатель прогресса блокируется до фиксации текущей транзакции.
        if progress and db.get_bind().dialect.name != "sqlite":
            await progress(f"продукты: {min(i + BATCH, len(parsed))} из {len(parsed)}, изменено {changed}")
    gone = sorted(set(have) - names)
    if gone:
        await db.execute(delete(EolRelease).where(EolRelease.product.in_(gone)))
        await db.execute(delete(EolProduct).where(EolProduct.name.in_(gone)))
    return {"total": len(parsed), "changed": changed, "added": added, "removed": len(gone)}


async def stored_products(db: AsyncSession) -> dict[str, str | None]:
    """После неполного восстановления резервной копии хэш продукта может остаться прежним при потере веток."""
    p, r = EolProduct, EolRelease
    query = (select(p.name, p.digest, p.releases_n, func.count(r.name)).outerjoin(r, r.product == p.name)
             .group_by(p.name, p.digest, p.releases_n))
    return {name: digest if expected == actual and actual else None for name, digest, expected, actual in await db.execute(query)}


async def intact(sm: async_sessionmaker[AsyncSession], expected: int | None) -> bool:
    async with sm() as db:
        products = await stored_products(db)
        return bool(products) and len(products) == expected and all(products.values())


def parse_time(v: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(v).astimezone(timezone.utc) if isinstance(v, str) and v else None
    except ValueError:
        return None
