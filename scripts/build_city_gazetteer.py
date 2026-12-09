#!/usr/bin/env python3
"""Build the offline city index from official GeoNames dumps (CC BY 4.0)."""
import argparse
import gzip
import io
import json
from pathlib import Path
from zipfile import ZipFile


def rows(path):
    return [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cities", type=Path)
    parser.add_argument("regions", type=Path)
    parser.add_argument("countries", type=Path)
    parser.add_argument("output", type=Path)
    a = parser.parse_args()
    regions = {r[0]: [r[1], r[2]] for r in rows(a.regions)}
    countries = {r[0]: r[4] for r in rows(a.countries)}
    cities = []
    with ZipFile(a.cities) as archive, archive.open("cities5000.txt") as f:
        for line in io.TextIOWrapper(f, encoding="utf-8"):
            words = line.rstrip("\n").split("\t")
            _id, name, ascii_name, aliases, lat, lon, _, feature, cc, _, admin1, *_ = words
            if feature in ("PPLX", "PPLQ", "PPLH"):
                continue
            cyrillic = {v for v in aliases.split(",") if any("а" <= c.lower() <= "я" or c.lower() == "ё" for c in v)}
            names = list(dict.fromkeys([name, ascii_name, *sorted(cyrillic)]))
            cities.append([names, round(float(lat), 4), round(float(lon), 4), cc, admin1])
    payload = json.dumps([countries, regions, cities], ensure_ascii=False, separators=(",", ":")).encode()
    a.output.write_bytes(gzip.compress(payload, mtime=0))


if __name__ == "__main__":
    main()
