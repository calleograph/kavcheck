"""Постраничный просмотр готового JSONL. Кэшируем позиции, а не содержимое отчётов."""
from __future__ import annotations

import json
from array import array
from contextlib import ExitStack
from functools import lru_cache
from heapq import merge
from pathlib import Path
from tempfile import TemporaryFile

from ..ksc import versions
from ..search import any_field
from .quick import _sort_key

_SORT_CHUNK = 50_000


def _matches(path: Path, q: str, keys: frozenset[str], source: str, program: str, sort: str):
    hit = any_field(q)
    pos = 0
    with path.open("rb") as stream:
        for line in stream:
            start, pos = pos, pos + len(line)
            if not (hit or source or program or sort):
                yield start, None
                continue
            row = json.loads(line)
            if (source and row.get("source") != source) or (program and row.get("program") != program):
                continue
            if hit and not hit(*(v for k, v in row.items() if k in keys and isinstance(v, (str, int, float)))):
                continue
            yield start, row.get(sort)


@lru_cache(maxsize=3)
def _positions(path: Path, stamp: tuple[int, int, int], q: str, keys: frozenset[str], source: str, program: str,
               sort: str, desc: bool) -> array:
    matches = _matches(path, q, keys, source, program, sort)
    if not sort:
        return array("Q", (pos for pos, _ in matches))

    version = sort in ("app_version", "compared_version")

    def key(pair):
        return versions.sort_key(str(pair[1] or "0")) if version else _sort_key(pair[1])

    # Крупные отчёты сортируем порциями. Временный файл содержит лишь позицию и значение одного столбца.
    with ExitStack() as stack:
        runs, chunk = [], []
        for pair in matches:
            chunk.append(pair)
            if len(chunk) == _SORT_CHUNK:
                chunk.sort(key=key, reverse=desc)
                tmp = stack.enter_context(TemporaryFile("w+t", encoding="utf-8"))
                for item in chunk:
                    tmp.write(json.dumps(item, ensure_ascii=False) + "\n")
                tmp.seek(0)
                runs.append(map(json.loads, tmp))
                chunk.clear()
        chunk.sort(key=key, reverse=desc)
        ordered = merge(*runs, chunk, key=key, reverse=desc) if runs else chunk
        return array("Q", (pos for pos, _ in ordered))


def page(path: Path, *, offset: int, limit: int, q: str, keys: frozenset[str], source: str, program: str,
         sort: str, desc: bool) -> dict:
    stat = path.stat()
    positions = _positions(path, (stat.st_ino, stat.st_mtime_ns, stat.st_size), q, keys, source, program, sort, desc)
    items = []
    with path.open("rb") as stream:
        for pos in positions[offset:offset + limit]:
            stream.seek(pos)
            items.append(json.loads(stream.readline()))
    return {"items": items, "total": len(positions), "offset": offset, "limit": limit}
