"""Нормализация названий из каталога, площадок и сетевых наблюдений."""
import re
from unicodedata import normalize


def city_key(value: str) -> str:
    value = normalize("NFKC", value).strip().casefold().replace("ё", "е")
    return " ".join(re.sub(r"^(?:г\.|г\s+|город\s+)", "", value).split())


# В учётных источниках город часто записан вместе с типом рабочего места.
_MOSCOW = re.compile(r"(москва|мск|moscow|moskva|msk)(?:(?:\s*[-–—,]\s*|\s+)(?:офис|office)(?:\s*\(очно\))?|\s*\((?:офис|очно)\))?")
_RUSSIA = {"ru", "rus", "russia", "russian federation", "рф", "россия", "российская федерация"}


def place_labels(name: str, country: str, region: str) -> tuple[str, str, str]:
    key = city_key(name)
    if country and city_key(country) not in _RUSSIA:
        return name, country, region
    if key in {"мо", "московская область", "московская обл.", "московская обл", "подмосковье"} or (key == "mo" and country):
        return "Московская область", "Россия", ""
    region_key = city_key(region)
    russian_context = country or region_key in {"москва", "moscow", "мо", "московская область", "moscow oblast"}
    if _MOSCOW.fullmatch(key) and (russian_context or (not region_key and key.startswith(("москва", "мск")))):
        return "Москва", "Россия", "Москва"
    return name, country, region
