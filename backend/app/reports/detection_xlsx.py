"""Книга обнаружений: потоковые Details, рейтинг и две собственные сводные Excel по диапазону Details."""
from __future__ import annotations

import csv
import json
from collections import Counter
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path

from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.chart import DoughnutChart, Reference
from openpyxl.chart.series import DataPoint
from openpyxl.pivot import cache, table
from openpyxl.pivot.fields import Index, Text
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from ..services.jobs import touch_current
from .export import safe_text
from .xlsx import Book

FIELDS = (
    ("virtual_server", "Виртуальный сервер"), ("group", "Группа"), ("device_key", "Устройство"),
    ("threat", "Обнаруженный объект"), ("found_at", "Обнаружено в (UTC)"), ("object", "Путь к файлу"),
    ("type_name", "Тип объекта"), ("action", "Действие"), ("account", "Учётная запись"),
    ("product", "Приложение"), ("ip", "IP-адрес"), ("dns", "DNS-имя"), ("local", "На локальном диске"),
    ("category_label", "Категория"), ("source_name", "Источник"), ("host_id", "ID устройства"),
    ("device", "Имя устройства в KSC"), ("event_id", "ID обнаружения"), ("type_id", "Код типа KSC"),
    ("result_id", "ID результата"), ("result_event", "Событие обработки"), ("product_version", "Версия приложения"),
    ("source_id", "ID источника"),
)
PALETTE = {"links": "237B9A", "tools": "CA722E", "malware": "B74361", "ads": "7563A6", "other": "647789"}
HEADER = Font(bold=True, color="FFFFFF")
FILL = PatternFill("solid", fgColor="21364B")
MAX_DATA = 1_048_573   # место под заголовок и общий итог сводной, даже если все устройства различны


def _header(sheet, values):
    sheet.append(values, font=HEADER, fill=FILL)


def _rows(path):
    with path.open(encoding="utf-8") as file:
        for line in file:
            yield json.loads(line)


def _safe(value):
    if isinstance(value, str):
        return safe_text(ILLEGAL_CHARACTERS_RE.sub("", value).replace("\ufffe", "").replace("\uffff", ""))
    return value


def _labels(names):
    # Excel группирует текст без учёта регистра. Очищенные имена и буквальные имена с нашим суффиксом тоже могут совпадать.
    clean = {key: _safe(name).strip() or f"#{key[1]}" for key, name in names.items()}
    reserved = Counter(name.casefold() for name in clean.values())
    used = set()
    for key, name in clean.items():
        if reserved[name.casefold()] > 1:
            base = f"{name} [{key[0]}/{key[1]}]"
            name = base
            n = 1
            while name.casefold() in reserved or name.casefold() in used:
                n += 1
                name = f"{base} #{n}"
        clean[key] = name
        used.add(name.casefold())
    return clean


def _progress(index, cancelled):
    if index % 512 == 0:
        touch_current()
        if cancelled():
            raise RuntimeError("cancelled")


def _pivots(book, details, counts, number, names):
    suffix = "" if number == 1 else f" ({number})"
    ranked = book.sheet("Лист4" + suffix)
    ranked.widths(60, 18)
    ranked.freeze()
    _header(ranked, ["Устройство", "Количество"])
    # Порядок равных значений задаёт общий серверный рейтинг при подготовке Details.
    labels = sorted((v for v in names.values() if v in counts), key=lambda k: -counts[k])
    for label in labels:
        ranked.append([label, counts[label]])
    ranked.append(["Общий итог", sum(counts.values())])
    blank = book.sheet("Лист3" + suffix)
    blank.append(["Свободная сводная"])
    idx = 2  # поле «Устройство»
    names = [title for _, title in FIELDS]
    fields = [cache.CacheField(name=n, sharedItems=cache.SharedItems()) for n in names]
    fields[idx].sharedItems = cache.SharedItems(_fields=[Text(v=k) for k in labels])
    source = cache.WorksheetSource(sheet=details.ws.title, ref=f"A1:{get_column_letter(len(names))}{max(details.rows, 2)}")
    pc = cache.CacheDefinition(cacheSource=cache.CacheSource(type="worksheet", worksheetSource=source), cacheFields=fields,
                               saveData=False, refreshOnLoad=True, enableRefresh=True, recordCount=details.rows - 1,
                               createdVersion=6, refreshedVersion=6)
    def pivot(sheet, name, ref, pivot_fields, **layout):
        loc = table.Location(ref=ref, firstHeaderRow=1, firstDataRow=1, firstDataCol=1)
        p = table.TableDefinition(name=name + str(number), cacheId=number, dataCaption="Значения", location=loc,
                                  createdVersion=6, updatedVersion=6, pivotFields=pivot_fields,
                                  pivotTableStyleInfo=table.PivotTableStyle(name="PivotStyleMedium9", showRowHeaders=True,
                                                                           showColHeaders=True), **layout)
        # Связь с кэшем находится в .rels. CT_PivotTableDefinition допускает cacheId, но не атрибут r:id.
        p.__attrs__ = tuple(a for a in p.__attrs__ if a != "id")
        p.cache = pc
        Worksheet.add_pivot(sheet.ws, p)
    order = table.AutoSortScope(pivotArea=table.PivotArea(dataOnly=False, outline=False, fieldPosition=0,
                                 references=[table.Reference(field=4294967294, selected=False, x=[Index(v=0)])]))
    pf = [table.PivotField(showAll=False) for _ in names]
    pf[idx] = table.PivotField(axis="axisRow", dataField=True, sortType="descending", autoSortScope=order,
                               showAll=False, items=[table.FieldItem(x=i) for i in range(len(labels))] + [table.FieldItem(t="default")])
    pivot(ranked, "DeviceCount", f"A1:B{ranked.rows}", pf, rowFields=[table.RowColField(x=idx)],
          rowItems=[table.RowColItem(x=[Index(v=i)]) for i in range(len(labels))] + [table.RowColItem(t="grand", x=[Index()])],
          colItems=[table.RowColItem()], dataFields=[table.DataField(name="Количество", fld=idx, subtotal="count")])
    pivot(blank, "FreeAnalysis", "A3:C17", [table.PivotField(showAll=False) for _ in names])


def _details(book, number):
    sheet = book.sheet("Details" if number == 1 else f"Details ({number})")
    sheet.widths(22, 25, 55, 34, 29, 65, 29, 30, 22, 20, 20, 26, 18, 23, 25, 18, 32, 25, 20, 25, 32, 22, 40)
    sheet.freeze()
    _header(sheet, [title for _, title in FIELDS])
    return sheet


def render(path: Path, directory: Path, data: dict, period: str, csv_path: Path | None, cancelled):
    book = Book()
    try:
        _populate(book, directory, data, period, csv_path, cancelled)
        book.save(path)
    finally:
        # При отмене до save() write_only оставляет несжатые детали в системном tmp до выхода worker.
        for sheet in book.wb.worksheets:
            writer = sheet._writer
            if writer and Path(writer.out).exists():
                try:
                    if not sheet.closed:
                        sheet.close()
                finally:
                    writer.cleanup()


def _populate(book, directory, data, period, csv_path, cancelled):
    book.wb._fonts[0] = Font(sz=11)  # совместимый порядок элементов CT_Font в потоковой книге
    overview = book.sheet("Обзор")
    overview.widths(39, 25, 25, 35)
    overview.append(["Срабатывания защиты"], font=Font(size=19, bold=True))
    overview.append([period])
    overview.append(["Обнаружения", data["total"]])
    overview.append(["Устройства", data["devices"]])
    overview.append(["Источники дочитаны", "Да" if data["complete"] else "Неполный период"])
    _header(overview, ["Источник KSC", "Проверено с (UTC)", "Дочитано до (UTC)", "Состояние"])
    for c in data["coverage"]:
        bounds = [datetime.fromisoformat(c[k]).astimezone(timezone.utc).replace(tzinfo=None) if c.get(k) else None
                  for k in ("from_at", "until_at")]
        state = c.get("error") or ("Период дочитан" if c.get("complete") else "Неполный период")
        overview.append([_safe(c["source_name"]), *bounds, _safe(state)], formats={1: "dd.mm.yyyy hh:mm", 2: "dd.mm.yyyy hh:mm"})
    for label, value in data.get("selection", []):
        overview.append([label, _safe(value)])
    overview.append()
    _header(overview, ["Вид срабатывания", "Количество", "Доля"])
    start = overview.rows + 1
    categories = [c for c in data["categories"] if c["key"] != "other" or c["count"]]
    for c in categories:
        overview.append([c["label"], c["count"], c["count"] / (data["total"] or 1)], formats={2: "0.0%"})
    if data["total"]:
        chart = DoughnutChart()
        chart.title, chart.holeSize, chart.height, chart.width = "Виды срабатываний", 62, 8.5, 16
        chart.add_data(Reference(overview.ws, min_col=2, min_row=start, max_row=overview.rows))
        chart.set_categories(Reference(overview.ws, min_col=1, min_row=start, max_row=overview.rows))
        for i, c in enumerate(categories):
            point = DataPoint(idx=i)
            point.graphicalProperties.solidFill = PALETTE[c["key"]]
            chart.series[0].data_points.append(point)
        overview.ws.add_chart(chart, "F2")
    overview.append()
    _header(overview, ["Топ-10 ПК", "Источник", "Срабатывания"])
    for r in data["top"]:
        overview.append([_safe(r["device"]), _safe(r["source_name"]), r["count"]])
    rank = book.sheet("Рейтинг")
    rank.widths(40, 26, 20, 18)
    rank.freeze()
    _header(rank, ["Устройство", "Источник", "ID устройства", "Количество"])
    names = {}
    for index, r in enumerate(_rows(directory / "ranking")):
        _progress(index, cancelled)
        if rank.rows > MAX_DATA:
            rank.filter(4)
            rank = book.sheet(f"Рейтинг ({len(names) // MAX_DATA + 1})")
            rank.widths(40, 26, 20, 18)
            rank.freeze()
            _header(rank, ["Устройство", "Источник", "ID устройства", "Количество"])
        rank.append([_safe(r["device"]), _safe(r["source_name"]), str(r["host_id"]), r["count"]])
        names[(r["source_id"], r["host_id"])] = r["device"] or f'#{r["host_id"]}'
    names = _labels(names)
    rank.filter(4)
    summary = book.sheet("Summary")
    summary.widths(55, 35, 18)
    summary.freeze()
    _header(summary, ["Обнаруженный объект", "Тип объекта", "Количество"])
    for index, r in enumerate(_rows(directory / "objects")):
        _progress(index, cancelled)
        if index and index % MAX_DATA == 0:
            summary.filter(3)
            summary = book.sheet(f"Summary ({index // MAX_DATA + 1})")
            summary.widths(55, 35, 18)
            summary.freeze()
            _header(summary, ["Обнаруженный объект", "Тип объекта", "Количество"])
        summary.append([_safe(r["threat"]), _safe(r["type_name"]), r["count"]])
    summary.filter(3)
    part = 1
    details = _details(book, part)
    counts = Counter()
    detail_count = 0
    with csv_path.open("w", newline="", encoding="utf-8-sig") if csv_path else nullcontext() as csvfile:
        writer = csv.writer(csvfile, delimiter=";") if csvfile else None
        if writer:
            writer.writerow([title for _, title in FIELDS])
        for n, row in enumerate(_rows(directory / "details")):
            _progress(n, cancelled)
            if n and n % MAX_DATA == 0:
                details.filter(len(FIELDS))
                _pivots(book, details, counts, part, names)
                part += 1
                details, counts = _details(book, part), Counter()
            detail_count += 1
            label = names[(row["source_id"], row["host_id"])]
            counts[label] += 1
            row["device_key"] = label
            values = [_safe(row.get(k)) for k, _ in FIELDS]
            # Excel хранит только 15 значащих цифр у чисел. Идентификаторы KSC — BIGINT.
            for i, (k, _) in enumerate(FIELDS):
                if k in ("host_id", "event_id", "result_id") and values[i] is not None:
                    values[i] = str(values[i])
            details.append(values)
            if writer:
                writer.writerow(values)
    if detail_count != data["total"] or len(names) != data["devices"]:
        raise ValueError("Содержимое выгрузки расходится с итогами среза")
    details.filter(len(FIELDS))
    _pivots(book, details, counts, part, names)
