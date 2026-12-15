"""PDF быстрых отчётов: слова не рвутся посередине, сумма ширин равна листу, в широкой таблице печатаются нужные столбцы."""
from app.reports import layout
from app.reports.quick_ext import EXT_COLS
from app.reports.quick_pdf import fit_widths, longest_word, pdf_columns, write_pdf


def test_columns_keep_the_longest_word_and_fill_the_page():
    got = fit_widths([1, 10, 10], [50, 20, 20], [10, 10, 10], 300)
    assert got[0] == 50 and abs(sum(got) - 300) < 1e-6 and got[1] == got[2]
    assert abs(sum(fit_widths([1, 1], [400, 400], [0, 0], 300)) - 300) < 1e-6           # не помещается — пропорционально, но в пределах листа
    assert fit_widths([1, 1], [10, 10], [5000, 10], 600)[0] < 400                          # сверхдлинное значение не забирает лист


def test_wide_table_prints_computer_name(tmp_path):
    row = {c["key"]: "" for c in EXT_COLS} | {"severity_ru": "Критическая", "name": "pc-01.example.local", "title": "Очень длинное название уязвимости " * 5}
    doc = {"kind": "quick_extvulns", "title": "Проверка", "conditions": [], "metrics": [], "notes": [], "severity": None, "tables": [{"id": "rows", "title": "Обнаружения", "columns": EXT_COLS, "rows": [row]}]}
    block = layout.resolve(doc)[0]
    keys = [c["key"] for c in pdf_columns(block)]
    assert len(keys) == 9 and {"vuln_key", "name", "ip", "installed_version", "status_ru"} <= set(keys)
    write_pdf(tmp_path / "r.pdf", doc)
    assert (tmp_path / "r.pdf").stat().st_size > 1000
    assert longest_word(["Критическая"], "DV") < 800 / 9                                     # такое слово помещается в столбец целиком
