"""Сверка готовых результатов по точной ссылке CVE в метаданных OVAL Definitions."""
from __future__ import annotations

from collections import Counter
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import iterparse
from sqlalchemy import delete, insert, select

from ..db import xact_lock
from ..models import VdbOvaldbCount, VdbSource
from ..search import cve_id
from .fetch import FetchError
from .normalize import parse_dt
from .stream import batches

MAX_BYTES = 128 << 20
NS = "{http://oval.mitre.org/XMLSchema/oval-definitions-5}"
COMMON = "{http://oval.mitre.org/XMLSchema/oval-common-5}"


def check_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        if (parts.scheme == "https" and parts.hostname and parts.username is None
                and parts.port != 0 and not any(c in url for c in "?#\\")
                and len(url) <= 400 and all(ord(c) > 32 for c in url)):
            return url
    except ValueError:
        pass
    raise FetchError("Укажите прямой HTTPS-адрес XML без учётных данных, параметров и фрагмента")


def _definitions(path: Path, header: dict):
    """Освобождаем узлы по мере чтения, включая разделы после definitions."""
    if path.stat().st_size > MAX_BYTES:
        raise FetchError("XML OVALdb больше 128 МБ")
    root = NS + "oval_definitions"
    definition = (root, NS + "definitions", NS + "definition")
    reference = (*definition, NS + "metadata", NS + "reference")
    stack, tags = [], []
    refs = set()
    try:
        with path.open("rb") as stream:
            for event, elem in iterparse(stream, events=("start", "end"), forbid_dtd=True):
                if event == "start":
                    if not stack and elem.tag != root:
                        raise FetchError("Ожидается XML OVAL Definitions 5")
                    if len(stack) >= 128:
                        raise FetchError("Слишком глубокая вложенность XML")
                    stack.append(elem)
                    tags.append(elem.tag)
                    continue
                here = tuple(tags)
                if here == (root, NS + "generator", COMMON + "timestamp"):
                    header["timestamp"] = parse_dt(elem.text)
                elif here == reference and elem.get("source", "").strip().upper() == "CVE":
                    key = cve_id(elem.get("ref_id"))
                    if not key:
                        raise FetchError("Некорректная ссылка CVE в XML OVALdb")
                    refs.add(key)
                elif here == definition:
                    if elem.get("deprecated", "").lower() not in ("true", "1") and elem.get("class") in ("patch", "vulnerability"):
                        yield elem.get("id", "").strip(), refs
                    refs = set()
                stack.pop()
                tags.pop()
                if stack:
                    stack[-1].remove(elem)
                elem.clear()
    except (DefusedXmlException, ParseError, LookupError) as exc:
        raise FetchError("Повреждённый или небезопасный XML OVALdb") from exc


async def load(ctx) -> None:
    path = ctx.file
    if path is None:
        url = check_url(ctx.settings.get("url") or "")
        path = ctx.tmp() / "catalog.xml"
        got = await ctx.http.download(url, path, max_bytes=MAX_BYTES, follow_redirects=False,
                                      headers={"Accept-Encoding": "identity"}, progress=ctx.dl_progress("OVALdb"))
        if got.not_modified:
            raise FetchError("Для сверки OVALdb требуется полная выгрузка")
    await ctx.progress("Проверка ссылок CVE в OVALdb")
    counts, ids, header = Counter(), set(), {}
    with closing(_definitions(path, header)) as definitions:
        async for chunk in batches(definitions):
            for identifier, refs in chunk:
                if not identifier or len(identifier) > 256 or identifier in ids:
                    raise FetchError("Пустой, повторный или слишком длинный идентификатор определения OVALdb")
                ids.add(identifier)
                counts.update(refs)
                if len(ids) > 500_000 or len(counts) > 500_000:
                    raise FetchError("Превышен предел OVALdb в 500 000 определений или CVE")
    if not counts:
        raise FetchError("В OVALdb нет ссылок CVE в актуальных определениях vulnerability или patch")
    stamp = header.get("timestamp")
    previous = parse_dt(ctx.cursor.get("timestamp"))
    if (previous and (not stamp or stamp < previous)) or (stamp and stamp > ctx.now + timedelta(days=1)):
        raise FetchError("Проверьте дату формирования OVALdb: выгрузка устарела или дата некорректна")
    if ctx.has_data and len(counts) * 2 < (ctx.cursor.get("cves") or 0):
        raise FetchError("В OVALdb осталось меньше половины CVE. Проверьте полноту выгрузки")
    del ids
    await ctx.progress("Публикация сводки OVALdb")
    db = ctx.publish_db
    await xact_lock(db, "vdb:ovaldb")
    await db.execute(delete(VdbOvaldbCount))
    rows = ({"cve": key, "definitions": n} for key, n in counts.items())
    async for chunk in batches(rows):
        await db.execute(insert(VdbOvaldbCount), chunk)
    ctx.fetched = ctx.changed = len(counts)
    ctx.new_cursor = {"timestamp": stamp.isoformat() if stamp else None, "cves": len(counts)}


async def lookup(db, keys) -> dict[str, dict]:
    """Не пересчитывает применимость. Одна выборка на пакет, без обращений к KSC."""
    normalized = {k: key for k in keys if (key := cve_id(k))}
    if not normalized:
        return {}
    source = await db.get(VdbSource, "ovaldb")
    updated = source.last_ok_at if source else None
    failed = bool(source and source.status == "error")
    hits = {}
    if updated:
        unique = list(set(normalized.values()))
        for i in range(0, len(unique), 900):
            stmt = select(VdbOvaldbCount.cve, VdbOvaldbCount.definitions).where(VdbOvaldbCount.cve.in_(unique[i:i + 900]))
            hits.update((await db.execute(stmt)).all())
    return {k: {"available": bool(updated), "matched": key in hits, "count": hits.get(key, 0),
                "updated_at": updated, "last_failed": failed} for k, key in normalized.items()}
