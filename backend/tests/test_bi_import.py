"""BI-выгрузки: разбор и проверка Excel, повторные импорты, история владельцев, отклонение некорректных снимков без порчи накопленной истории."""
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import openpyxl
import pytest
from sqlalchemy import select

from app.bi import importer as IM
from app.bi import profile as PR
from app.models import BiDevice, BiImport, BiOwner, BiPerson, BiRecord, BiSource

HDR = ["ФИО сотрудника", "Рабочая почта", "Департамент", "Дата создания УЗ", "Личная техника", "Версия ОС", "Процессор", "Имя рабочей станции", "Использует антивирус",
       "Сторонний антивирус", "Дата установления связи с хостом", "Из базы касперского", "Дата ручного исправления", "Из ручного справочника"]
T0 = datetime(2026, 10, 1, 9, 0, tzinfo=timezone.utc)


def row(fio, email, dept, host, os="Windows 10 Pro", personal="Нет", av="Да", other="", seen="15.09.2026", kav="Да", manual="", hand="Нет", cpu="Intel Core i5", created="01.02.2020"):
    return [fio, email, dept, created, personal, os, cpu, host, av, other, seen, kav, manual, hand]


BASE = [row("Иванов Иван Иванович", "i.ivanov@example.local", "Департамент ИТ", "WS-001"),
        row("Петрова Анна Сергеевна", "a.petrova@example.local", "Бухгалтерия", "WS-002"),
        row("Сидоров Пётр", "p.sidorov@example.local", "Департамент ИТ", "srv-app01", os="Astra Linux 1.7"),
        row("Кузнецова Мария", "m.kuz@example.local", "Маркетинг", "MAC-007", os="macOS 14"),
        row("Иванов Иван Иванович", "i.ivanov@example.local", "Департамент ИТ", "Личный ПК", personal="Да", os="Windows 11"),
        row("Петрова Анна Сергеевна", "a.petrova@example.local", "Бухгалтерия", "Личный ПК", personal="Да", os="macOS", seen="01.01.2037")]


def xlsx(path: Path, rows, headers=HDR, sheet="Table 1", bold=False, table=False):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = sheet
    ws.append(headers)
    if bold:
        for c in ws[1]:
            c.font = openpyxl.styles.Font(bold=True)
    for r in rows:
        ws.append(r)
    if table:                                                            # как в реальной выгрузке: лист оформлен «таблицей Excel», даты — ячейки-даты
        ws.add_table(openpyxl.worksheet.table.Table(displayName="Table1", ref=f"A1:{openpyxl.utils.get_column_letter(len(headers))}{len(rows) + 1}"))
        for r in ws.iter_rows(min_row=2):
            for c in r:
                if isinstance(c.value, datetime):
                    c.number_format = "dd.MM.yyyy"
    wb.save(path)
    return path


async def source(app, **opt) -> uuid.UUID:
    async with app.state.session_maker() as db:
        s = BiSource(name=f"BI {uuid.uuid4().hex[:6]}", smb_host="files.example.local", smb_share="bi", file_mode="fixed", file_name="computers.xlsx", timezone="Europe/Moscow",
                     profile=PR.validate_profile(PR.suggest(HDR)), options={"stable_s": 0, **opt})
        db.add(s)
        await db.commit()
        return s.id


async def run(app, sid, path, at=T0, **kw) -> BiImport:
    return await IM.import_file(app.state.session_maker, sid, path, file_name=path.name, file_size=path.stat().st_size, file_mtime=at, trigger="manual", by="test", **kw)


async def owners(app, sid) -> dict:
    """{(имя устройства, почта): (present связи, present устройства)}"""
    async with app.state.session_maker() as db:
        q = select(BiDevice.name, BiPerson.email, BiOwner.present, BiDevice.present, BiOwner.first_seen_at, BiOwner.last_seen_at, BiOwner.seen_n).join(BiDevice, BiDevice.id == BiOwner.device_id) \
            .join(BiPerson, BiPerson.id == BiOwner.person_id).where(BiOwner.source_id == sid)
        return {(n, e): (op, dp, f, l, s) for n, e, op, dp, f, l, s in (await db.execute(q)).all()}


def test_profile_suggest_maps_sample_columns():
    p = PR.validate_profile(PR.suggest(HDR))
    assert p["columns"]["device_name"] == "Имя рабочей станции" and p["columns"]["person_name"] == "ФИО сотрудника" and p["columns"]["email"] == "Рабочая почта"
    assert p["columns"]["av_uses"] == "Использует антивирус" and p["columns"]["av_other"] == "Сторонний антивирус" and p["columns"]["observed_at"].startswith("Дата установления")
    assert p["columns"]["account_created"] == "Дата создания УЗ" and "Процессор" not in p["columns"].values()
    assert p["origin"] == ["Из базы касперского", "Из ручного справочника"]
    with pytest.raises(PR.ProfileError):
        PR.validate_profile({"columns": {"person_name": "ФИО"}})


def test_row_normalization_dates_generic_and_families():
    p = PR.validate_profile(PR.suggest(HDR))
    tz = IM.ZoneInfo("Europe/Moscow")
    (r,), why, warns = PR.parse_row(dict(zip(HDR, BASE[5])), p, tz, T0)
    assert r["generic"] and r["dkey"].startswith("g:e:a.petrova@example.local:") and r["personal"] is True
    assert "future:observed_at" in r["flags"] and PR.trusted(r, "observed_at") is None and r["observed_at"].startswith("2036-12-31T21")    # дата сохранена как есть (в UTC), не подменена
    assert any(w["code"] == "future_date" for w in warns)
    (r2,), *_ = PR.parse_row(dict(zip(HDR, BASE[0])), p, tz, T0)
    assert r2["dkey"] == "n:ws-001" and r2["origin"] == ["Из базы касперского"] and r2["extra"] == {"Процессор": "Intel Core i5"} and PR.trusted(r2, "observed_at") is not None
    assert PR.os_family("Astra Linux 1.7") == "linux" and PR.os_family("macOS 14") == "mac" and PR.os_family("Windows 10 Pro") == "windows"
    assert PR.parse_row(dict(zip(HDR, ["Без компьютера", "x@example.local", "", "", "", "", "", "", "", "", "", "", "", ""])), p, tz, T0)[1].startswith("нет имени")
    assert PR.parse_row(dict(zip(HDR, ["", "", "", "", "", "", "", "Личный ПК", "", "", "", "", "", ""])), p, tz, T0)[1].startswith("условное имя")
    assert PR.parse_row(dict.fromkeys(HDR), p, tz, T0) == ([], "", [])
    assert PR.parse_date("Нет", tz) == (None, True) and PR.parse_date("—", tz) == (None, True)            # метка «нет даты» — пустое значение, не ошибка столбца
    assert PR.short_name("WS-001.example.local") == "ws-001" and PR.short_name("EXAMPLE\\WS-9") == "ws-9" and PR.short_name("192.0.2.7") == "192.0.2.7"


async def test_import_sample_and_repeat(app, tmp_path):
    sid = await source(app)
    f = xlsx(tmp_path / "computers.xlsx", BASE)
    imp = await run(app, sid, f)
    assert imp.status == "ok", imp.message
    assert (imp.rows_read, imp.rows_valid, imp.rows_new, imp.rows_rejected, imp.persons_n) == (6, 6, 6, 0, 4)
    assert any(w["code"] == "future_date" for w in imp.warnings) and any(w["code"] == "generic" for w in imp.warnings)
    async with app.state.session_maker() as db:
        devs = {d.name: d for d in (await db.execute(select(BiDevice).where(BiDevice.source_id == sid))).scalars()}
        assert {d.os_family for d in devs.values()} == {"windows", "linux", "mac"}
        n_generic = (await db.execute(select(BiDevice).where(BiDevice.source_id == sid, BiDevice.generic.is_(True)))).scalars().all()
        assert len(n_generic) == 2                                       # «Личный ПК» двух сотрудников — разные устройства
        fut = (await db.execute(select(BiOwner).join(BiDevice, BiDevice.id == BiOwner.device_id).where(BiDevice.generic.is_(True), BiOwner.src_seen_at.is_(None)))).scalars().all()
        assert len(fut) == 1                                             # дата 2037 года не стала датой наблюдения
        p = (await db.execute(select(BiPerson).where(BiPerson.email == "i.ivanov@example.local"))).scalar_one()
        assert p.account_created is not None                             # хранится как атрибут сотрудника, не как начало владения
    async with app.state.session_maker() as db:
        (await db.get(BiSource, sid)).last_error = "прежняя ошибка"
        await db.commit()
    again = await run(app, sid, f, at=T0 + timedelta(days=1))
    assert again.status == "unchanged" and "совпадает с уже импортированным" in again.message
    async with app.state.session_maker() as db:
        assert (await db.get(BiSource, sid)).last_error is None                 # получение успешно — прежняя ошибка снята
    async with app.state.session_maker() as db:
        assert len((await db.execute(select(BiRecord).where(BiRecord.source_id == sid))).scalars().all()) == 6


async def test_same_content_other_order_and_formatting_extends_observation(app, tmp_path):
    sid = await source(app)
    await run(app, sid, xlsx(tmp_path / "a.xlsx", BASE))
    imp = await run(app, sid, xlsx(tmp_path / "b.xlsx", list(reversed(BASE)), bold=True), at=T0 + timedelta(days=1))
    assert imp.status == "unchanged" and "оформление или порядок" in imp.message
    o = await owners(app, sid)
    assert o[("WS-001", "i.ivanov@example.local")][3] == T0 + timedelta(days=1)          # даты наблюдения продлены
    async with app.state.session_maker() as db:
        assert len((await db.execute(select(BiRecord).where(BiRecord.source_id == sid))).scalars().all()) == 6


async def test_owner_change_disappearance_and_return_keep_history(app, tmp_path):
    sid = await source(app)
    await run(app, sid, xlsx(tmp_path / "1.xlsx", BASE))
    changed = [row("Смирнов Олег", "o.smirnov@example.local", "Департамент ИТ", "WS-001"), *BASE[1:]]
    imp = await run(app, sid, xlsx(tmp_path / "2.xlsx", changed), at=T0 + timedelta(days=14))
    assert imp.status == "ok" and (imp.rows_new, imp.rows_same, imp.rows_gone) == (1, 5, 1)
    o = await owners(app, sid)
    assert o[("WS-001", "i.ivanov@example.local")][:2] == (False, True)        # прежний владелец сохранён
    assert o[("WS-001", "o.smirnov@example.local")][:2] == (True, True)
    assert o[("WS-001", "i.ivanov@example.local")][3] == T0 and o[("WS-001", "o.smirnov@example.local")][2] == T0 + timedelta(days=14)   # смена — между снимками, точная дата не выдумывается
    gone = [r for r in changed if r[7] != "WS-002"]
    await run(app, sid, xlsx(tmp_path / "3.xlsx", gone), at=T0 + timedelta(days=20))
    o = await owners(app, sid)
    assert o[("WS-002", "a.petrova@example.local")][:2] == (True, False)         # устройство исчезло: связь остаётся, текущий статус неизвестен
    await run(app, sid, xlsx(tmp_path / "4.xlsx", changed), at=T0 + timedelta(days=30))
    o = await owners(app, sid)
    back = o[("WS-002", "a.petrova@example.local")]
    assert back[:2] == (True, True) and back[2] == T0 and back[4] == 3           # вернулось с тем же сотрудником: история не прервана


async def test_rejected_snapshots_keep_published_data(app, tmp_path):
    sid = await source(app, drift_pct=40)
    await run(app, sid, xlsx(tmp_path / "ok.xlsx", BASE * 5 + [row(f"Сотрудник {i}", f"u{i}@example.local", "Отдел", f"WS-{100 + i}") for i in range(20)]))
    before = await owners(app, sid)
    no_col = xlsx(tmp_path / "nocol.xlsx", [r[:7] + r[8:] for r in BASE], headers=HDR[:7] + HDR[8:])
    r1 = await run(app, sid, no_col, at=T0 + timedelta(days=1))
    assert r1.status == "rejected" and "Нет обязательных столбцов" in r1.message and "Имя рабочей станции" in r1.message
    broken = tmp_path / "broken.xlsx"
    broken.write_bytes(xlsx(tmp_path / "full.xlsx", BASE).read_bytes()[:900])        # недокопированный файл
    r2 = await run(app, sid, broken, at=T0 + timedelta(days=1))
    assert r2.status == "rejected" and "XLSX" in r2.message
    r3 = await run(app, sid, xlsx(tmp_path / "small.xlsx", BASE[:3]), at=T0 + timedelta(days=1))
    assert r3.status == "rejected" and "изменилось слишком сильно" in r3.message
    old = await run(app, sid, xlsx(tmp_path / "old.xlsx", BASE * 5 + [row(f"Сотрудник {i}", f"u{i}@example.local", "Отдел", f"WS-{100 + i}") for i in range(21)]), at=T0 - timedelta(days=3))
    assert old.status == "rejected" and "старше" in old.message
    assert await owners(app, sid) == before                                   # отказы не тронули историю
    forced = await run(app, sid, xlsx(tmp_path / "small2.xlsx", BASE[:3]), at=T0 + timedelta(days=2), force=True)
    assert forced.status == "ok"


async def test_partial_import_reports_rows_and_does_not_mark_absence(app, tmp_path):
    sid = await source(app, max_reject_pct=50)
    await run(app, sid, xlsx(tmp_path / "1.xlsx", BASE))
    bad = [*BASE[:3], row("Без имени ПК", "x@example.local", "Отдел", ""), row("", "", "", "Личный ПК")]
    imp = await run(app, sid, xlsx(tmp_path / "2.xlsx", bad), at=T0 + timedelta(days=1))
    assert imp.status == "partial" and imp.rows_rejected == 2 and [e["row"] for e in imp.errors] == [5, 6]
    o = await owners(app, sid)
    assert o[("MAC-007", "m.kuz@example.local")][:2] == (True, True)          # неполный снимок не «удаляет» устройства
    strict = await source(app, partial=False)
    r = await run(app, strict, xlsx(tmp_path / "3.xlsx", bad))
    assert r.status == "rejected" and "частичный импорт выключен" in r.message


async def test_duplicates_and_multiple_owners_are_reported(app, tmp_path):
    sid = await source(app)
    rows = [*BASE, BASE[0], row("Орлов Илья", "i.orlov@example.local", "Отдел", "WS-001")]
    imp = await run(app, sid, xlsx(tmp_path / "d.xlsx", rows))
    codes = {w["code"]: w["n"] for w in imp.warnings}
    assert codes["dup"] == 1 and codes["multi_owner"] == 1
    async with app.state.session_maker() as db:
        d = (await db.execute(select(BiDevice).where(BiDevice.source_id == sid, BiDevice.name == "WS-001"))).scalar_one()
        assert d.owners_now == 2


async def test_device_uid_tracks_rename(app, tmp_path):
    hdr = [*HDR, "Серийный номер"]
    sid = await source(app)
    async with app.state.session_maker() as db:
        s = await db.get(BiSource, sid)
        s.profile = PR.validate_profile(PR.suggest(hdr))
        await db.commit()
    await run(app, sid, xlsx(tmp_path / "1.xlsx", [[*BASE[0], "SN-42"]], headers=hdr))
    await run(app, sid, xlsx(tmp_path / "2.xlsx", [[*row("Иванов Иван Иванович", "i.ivanov@example.local", "Департамент ИТ", "WS-NEW-01"), "SN-42"]], headers=hdr), at=T0 + timedelta(days=1), force=True)
    async with app.state.session_maker() as db:
        d = (await db.execute(select(BiDevice).where(BiDevice.source_id == sid))).scalar_one()
        assert d.name == "WS-NEW-01" and d.names[0]["name"] == "WS-001" and "ws-001" in d.search


def people(n, shift=0, **kw):
    return [row(f"Сотрудник {(i + shift) % n:03d}", f"u{(i + shift) % n:03d}@example.local", "Отдел", f"WS-{i:03d}", **kw) for i in range(n)]


async def test_real_export_shape_lists_placeholders_and_sentinel_dates(app, tmp_path):
    """Особенности реальной выгрузки «строка на сотрудника»: несколько компьютеров через запятую с ОС и процессорами в том же порядке, «Нет» вместо
    компьютера и ОС, одна и та же дата 2037 года вместо пустой, почта заглавными, неразрывные пробелы."""
    sentinel = datetime(2037, 2, 6)
    rows = [row("Орлов Илья ", "I.Orlov@Example.local", "Отдел", "WS-010, WS-011", os="Microsoft Windows 11 (Сборка 26200), Macos 15.6.1", cpu="Intel i5, Apple M2",
                seen=datetime(2026, 9, 15)),
            row("Ершова Ольга", "o.ershova@example.local", "Отдел", "WS-012, ws-012.example.local", seen=sentinel, kav="Нет"),
            row("Лебедев Кирилл", "k.lebedev@example.local", "Отдел", "WS-020; WS-021\nWS-022", os="Windows 11, Windows 10", seen=sentinel, kav="Нет"),
            row("Носов Пётр", "p.nosov@example.local", "Отдел", "Нет", os="Нет", cpu="Нет", seen=sentinel, kav="Нет"),
            row("Титова Вера", "v.titova@example.local", "Отдел", "WS-030\xa0", os="Macos\xa012.7.6", manual=sentinel, hand="Да")]
    (a, b), why, _w = PR.parse_row(dict(zip(HDR, rows[0])), PR.validate_profile(PR.suggest(HDR)), IM.ZoneInfo("Europe/Moscow"), T0)
    assert (a["device_name"], a["os"], a["extra"]["Процессор"]) == ("WS-010", "Microsoft Windows 11 (Сборка 26200)", "Intel i5")
    assert (b["device_name"], PR.os_family(b["os"]), b["extra"]["Процессор"]) == ("WS-011", "mac", "Apple M2") and a["pkey"] == b["pkey"] == "e:i.orlov@example.local"
    sid = await source(app)
    imp = await run(app, sid, xlsx(tmp_path / "real.xlsx", rows, table=True))
    assert imp.status == "ok" and imp.rows_rejected == 0, imp.message
    codes = {w["code"]: w for w in imp.warnings}
    assert codes["no_device"]["n"] == 1 and codes["split"]["n"] == 2 and "отдельных устройств: 5" in codes["split"]["text"]
    assert "06.02.2037" in codes["future_date"]["text"] and "условную отметку" in codes["future_date"]["text"]
    async with app.state.session_maker() as db:
        devs = {d.name: d for d in (await db.execute(select(BiDevice).where(BiDevice.source_id == sid))).scalars()}
        assert set(devs) == {"WS-010", "WS-011", "WS-012", "WS-020", "WS-021", "WS-022", "WS-030"}   # «Нет» — не устройство; FQDN того же ПК — не второе устройство
        assert devs["WS-020"].os == "Windows 11, Windows 10" and devs["WS-020"].os_family == "windows"   # списки разной длины — значение общее, не угадывается
        assert devs["WS-030"].os == "Macos 12.7.6" and not any(d.generic for d in devs.values())
        assert {p.email for p in (await db.execute(select(BiPerson).where(BiPerson.source_id == sid))).scalars()} >= {"i.orlov@example.local"}
        fut = (await db.execute(select(BiOwner).join(BiDevice, BiDevice.id == BiOwner.device_id).where(BiDevice.name == "WS-012"))).scalar_one()
        assert fut.src_seen_at is None                                         # условная дата 2037 года не стала датой наблюдения
    again = await run(app, sid, xlsx(tmp_path / "real2.xlsx", list(reversed(rows)), table=True), at=T0 + timedelta(days=1))
    assert again.status == "unchanged"                                         # разбиение списков устойчиво: повтор не плодит версий


async def test_shifted_or_garbled_columns_do_not_touch_history(app, tmp_path):
    """Кривые выгрузки с прежним числом строк: сдвиг столбцов, массовая «смена владельцев», ФИО в столбце компьютеров. История только дополняется,
    поэтому такие снимки не публикуются без подтверждения, а мелкие реальные изменения проходят."""
    sid = await source(app)
    assert (await run(app, sid, xlsx(tmp_path / "0.xlsx", people(30)))).status == "ok"
    before = await owners(app, sid)
    day = iter(range(1, 100))
    shifted = [[r[1], r[0], *r[2:]] for r in people(30)]                          # ФИО и почта поменялись местами
    r1 = await run(app, sid, xlsx(tmp_path / "1.xlsx", shifted), at=T0 + timedelta(days=next(day)))
    assert r1.status == "rejected" and "не похожи на почту" in r1.message and "подтвержден" in r1.message
    dates = [[*r[:10], "Отдел", *r[11:]] for r in people(30)]
    r2 = await run(app, sid, xlsx(tmp_path / "2.xlsx", dates), at=T0 + timedelta(days=next(day)))
    assert r2.status == "rejected" and "не распознаны как даты" in r2.message
    rotated = people(30, shift=1)                                                 # каждый компьютер «перешёл» к соседу: столбцы съехали на строку
    r3 = await run(app, sid, xlsx(tmp_path / "3.xlsx", rotated), at=T0 + timedelta(days=next(day)))
    assert r3.status == "rejected" and "Владелец сменился у 30 из 30" in r3.message
    names = [[*r[:7], r[0], *r[8:]] for r in people(30)]
    r4 = await run(app, sid, xlsx(tmp_path / "4.xlsx", names), at=T0 + timedelta(days=next(day)))
    assert r4.status == "rejected" and "Условных имён устройств 30 из 30" in r4.message
    assert await owners(app, sid) == before                                       # ни один отказ не дописал историю
    small = people(30)
    small[0], small[1] = row("Новиков Ян", "y.novikov@example.local", "Отдел", "WS-000"), row("Сотрудник 000", "u000@example.local", "Отдел", "WS-001")
    ok = await run(app, sid, xlsx(tmp_path / "5.xlsx", small), at=T0 + timedelta(days=next(day)))
    assert ok.status == "ok", ok.message                                          # 2 из 30 — обычная смена
    forced = await run(app, sid, xlsx(tmp_path / "6.xlsx", rotated), at=T0 + timedelta(days=next(day)), force=True)
    assert forced.status == "ok"                                                  # ожидаемая массовая смена — по подтверждению администратора


def test_shared_strings_bomb_is_rejected_before_parsing(tmp_path):
    """Небольшой файл с мегабайтами одинаковых строк (степень сжатия ≫ 200) отклоняется проверкой архива, а не разбирается секундами."""
    import zipfile  # noqa: PLC0415

    import pytest  # noqa: PLC0415

    from app.bi import xlsx as X  # noqa: PLC0415

    p = tmp_path / "bomb.xlsx"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/workbook.xml", "<workbook/>")
        z.writestr("xl/sharedStrings.xml", "<sst>" + "<si><t>A</t></si>" * 200_000 + "</sst>")
    with pytest.raises(X.XlsxError, match="архивную бомбу"):
        X.check_archive(p)
    assert X.check_archive(xlsx(tmp_path / "ok.xlsx", BASE)) == []


async def test_old_export_returning_is_warned_not_blocked(app, tmp_path):
    sid = await source(app)
    first = xlsx(tmp_path / "a.xlsx", BASE)
    assert (await run(app, sid, first)).status == "ok"
    assert (await run(app, sid, xlsx(tmp_path / "b.xlsx", BASE + [row("Сотрудник 9", "u9@example.local", "Отдел", "WS-900")]), at=T0 + timedelta(days=1))).status == "ok"
    back = await run(app, sid, first, at=T0 + timedelta(days=2))
    assert back.status == "ok" and any(w["code"] == "old_file" for w in back.warnings)
