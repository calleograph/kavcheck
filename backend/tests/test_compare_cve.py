import pytest

from app.tools.compare_cve import compare, read_ids


def test_compare_exports_only_exact_unique_ids(tmp_path):
    a, b, out = (tmp_path / name for name in ("red.csv", "kav.csv", "out.csv"))
    a.write_text('Узел,ID\nx,"CVE-2024-1234, cve-2024-12345"\nx,2024-1234\n', encoding="cp1251")
    b.write_text("CVE;Данные\nCVE-2024-1234;=1+1\nCVE-2024-2222;—\n", encoding="utf-8-sig")
    compare(read_ids(a, "ID", "cp1251"), read_ids(b, "CVE"), out)
    assert out.read_text("utf-8-sig").splitlines() == [
        "CVE;RedCheck;KAV Checker", "CVE-2024-1234;1;1", "CVE-2024-12345;1;0", "CVE-2024-2222;0;1",
    ]
    with pytest.raises(FileExistsError):
        compare(set(), set(), out)


@pytest.mark.parametrize("data", ["CVE;CVE", "Name", "CVE\nCVE-2024-1234x", "CVE;Name\nCVE-2024-1234"])
def test_reject_ambiguous_or_incomplete_rows(tmp_path, data):
    path = tmp_path / "input.csv"
    path.write_text(data, encoding="utf-8")
    with pytest.raises(ValueError):
        read_ids(path, "CVE")
