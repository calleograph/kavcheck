"""Единый поиск по тексту со звёздочкой: `*` — любое число символов, включая ноль; без звёздочек — поиск по части строки (или по началу — режим prefix).
Регистр не учитывается. Маска со звёздочкой сопоставляется со всей строкой целиком: `SRV-*` — начинается с, `*-DB` — заканчивается на, `*2026*` — содержит, `SRV-*-DB*` — несколько звёздочек.
Все поля поиска строят условия только через этот модуль: экранирование спецсимволов LIKE, предел длины и числа звёздочек — в одном месте."""
from __future__ import annotations

import re
from typing import Callable

from sqlalchemy import func, or_

_CVE = re.compile(r"(CVE-)?((?:19|20)\d{2}-\d{4,19})", re.I)
MAX_LEN = 200
MAX_STARS = 6


class MaskError(ValueError):
    """Недопустимый поисковый запрос (слишком длинный или слишком много звёздочек): API отвечает 422."""


def clean(text: str | None) -> str:
    """Запрос без краевых пробелов; подряд идущие звёздочки сводятся к одной. Пустая строка и «*» — без отбора."""
    t = re.sub(r"\*{2,}", "*", (text or "").strip())
    if len(t) > MAX_LEN:
        raise MaskError(f"Запрос длиннее {MAX_LEN} символов")
    if t.count("*") > MAX_STARS:
        raise MaskError(f"В маске не больше {MAX_STARS} звёздочек")
    return "" if t == "*" else t


def is_mask(text: str | None) -> bool:
    return "*" in (text or "")


def cve_id(text: str | None) -> str | None:
    """Полный номер CVE, в том числе без приставки: «2026-14274» → «CVE-2026-14274». Такой номер ищется точно: CVE-2026-142748 — другая уязвимость. Начало номера — маской: CVE-2026-142*."""
    m = _CVE.fullmatch((text or "").strip())
    return f"CVE-{m[2]}" if m else None


def name_rx(mask: str) -> re.Pattern:
    """Правило имени компьютера: «WS-» и «WS-*» — начинается с WS-, «WS-#» — после приставки только цифры. Для fullmatch по имени строчными буквами."""
    t = re.sub(r"#+", "#", clean(mask).lower())
    wild = len(re.findall(r"[*#]", t))
    if not re.search(r"[^\W_]", t) or re.search(r"\s", t):
        raise MaskError("В имени нужны буквы или цифры, без пробелов")
    if wild > 3:
        raise MaskError("В правиле имени не больше трёх знаков * и #")
    return re.compile("".join({"*": ".*", "#": r"\d+"}.get(c) or re.escape(c) for c in (t if wild else t + "*")), re.S)


def mssql_like(text: str | None, mode: str = "contains") -> str | None:
    """Шаблон для `LIKE %(p)s` в SQL Server (базы KSC) или None, если отбор не нужен. `%`, `_` и `[` из запроса экранируются скобками, `*` становится `%`.
    Регистр определяет сортировка столбца в KSC (по умолчанию без учёта регистра)."""
    t = clean(text)
    if not t:
        return None
    body = re.sub(r"[%_\[*]", lambda m: "%" if m.group() == "*" else f"[{m.group()}]", t)
    if is_mask(t):
        return body
    return body + "%" if mode == "prefix" else f"%{body}%"


def local_like(text: str | None, mode: str = "contains") -> str | None:
    """Шаблон для внутренней базы (PostgreSQL, SQLite): строчные буквы, экранирование обратной косой чертой — используется вместе с `escape="\\\\"` и `func.lower(столбец)`."""
    t = clean(text).lower()
    if not t:
        return None
    body = re.sub(r"[\\%_*]", lambda m: "%" if m.group() == "*" else "\\" + m.group(), t)
    if is_mask(t):
        return body
    return body + "%" if mode == "prefix" else f"%{body}%"


def column_like(column, text: str | None, mode: str = "contains"):
    """Условие SQLAlchemy `lower(column) LIKE …` или None (отбор не нужен)."""
    p = local_like(text, mode)
    return None if p is None else func.lower(column).like(p, escape="\\")


def any_of(text: str | None, *columns, mode: str = "contains"):
    """Условие «любой из столбцов подходит» или None (отбор не нужен)."""
    p = local_like(text, mode)
    return None if p is None else or_(*(func.lower(c).like(p, escape="\\") for c in columns))


def matcher(text: str | None, mode: str = "contains") -> Callable[[str], bool] | None:
    """Проверка строки в памяти (для данных, уже загруженных порцией: сводки, строки отчёта) с теми же правилами; None — отбор не нужен."""
    t = clean(text).lower()
    if not t:
        return None
    if t.startswith("cve-") and cve_id(t):
        rx = re.compile(re.escape(t) + r"(?!\d)")
        return lambda s: rx.search((s or "").lower()) is not None
    if not is_mask(t):
        return (lambda s: (s or "").lower().startswith(t)) if mode == "prefix" else (lambda s: t in (s or "").lower())
    rx = re.compile("^" + ".*".join(re.escape(p) for p in t.split("*")) + "$", re.S)
    return lambda s: rx.match((s or "").lower()) is not None


def any_field(text: str | None, mode: str = "contains") -> Callable[..., bool] | None:
    """Проверка «подходит хотя бы одно из значений»: `f = any_field(q); f(a, b, c)`."""
    m = matcher(text, mode)
    return None if m is None else (lambda *vals: any(m(str(v)) for v in vals if v is not None))
