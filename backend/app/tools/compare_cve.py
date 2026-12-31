"""Локальная сверка уникальных CVE из двух готовых отчётов CSV."""
import argparse
import csv
import re
from pathlib import Path

from app.search import cve_id


def read_ids(path: Path, column: str, encoding: str = "utf-8-sig") -> set[str]:
    ids = set()
    with path.open(encoding=encoding, newline="") as stream:
        header = stream.readline()
        stream.seek(0)
        dialect = csv.Sniffer().sniff(header, delimiters=";,\t") if any(c in header for c in ";,\t") else "excel"
        rows = csv.reader(stream, dialect, strict=True)
        names = [name.strip().casefold() for name in next(rows, [])]
        if names.count(column.casefold()) != 1:
            raise ValueError(f"{path.name}: нужен один столбец «{column}»")
        index = names.index(column.casefold())
        for row in rows:
            if not row:
                continue
            if len(row) != len(names):
                raise ValueError(f"{path.name}, строка {rows.line_num}: число полей отличается от заголовка")
            for token in re.split(r"[,;|\s]+", row[index]):
                if token in ("", "-", "—"):
                    continue
                key = cve_id(token)
                if not key:
                    raise ValueError(f"{path.name}, строка {rows.line_num}: некорректный номер CVE")
                ids.add(key)
    return ids


def compare(redcheck: set[str], kav: set[str], output: Path) -> None:
    with output.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream, delimiter=";")
        writer.writerow(["CVE", "RedCheck", "KAV Checker"])
        for key in sorted(redcheck | kav):
            writer.writerow([key, int(key in redcheck), int(key in kav)])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("redcheck", type=Path)
    parser.add_argument("kav", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--redcheck-column", default="CVE")
    parser.add_argument("--redcheck-encoding", choices=["utf-8-sig", "cp1251", "utf-16"], default="utf-8-sig")
    parser.add_argument("--kav-column", default="CVE")
    args = parser.parse_args()
    try:
        red = read_ids(args.redcheck, args.redcheck_column, args.redcheck_encoding)
        kav = read_ids(args.kav, args.kav_column)
        compare(red, kav, args.output)
    except (OSError, ValueError, csv.Error) as exc:
        parser.error(str(exc))
    print(f"Общие CVE: {len(red & kav)}, только RedCheck: {len(red - kav)}, только KAV Checker: {len(kav - red)}")


if __name__ == "__main__":
    main()
