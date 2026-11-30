"""Группы отчёта по типу KSC. Несопоставленные обнаружения входят в общий итог."""
import re

CATEGORIES = {"links": "Опасные ссылки", "tools": "Активаторы и кейгены", "malware": "Трояны и вирусы",
              "ads": "Реклама", "other": "Прочие и неизвестные"}
TYPES = {"0": "Неизвестный тип", "60": "Вирус", "61": "Троянская программа", "62": "Вредоносная программа",
         "63": "Бэкдор", "64": "Червь", "65": "Потенциально опасная программа", "66": "Рекламная программа",
         "67": "Pornware", "68": "Упакованный объект", "69": "Поведенческое обнаружение",
         "70": "Фишинговая ссылка", "71": "Вредоносная ссылка"}
_TYPE_GROUPS = {
    "links": ("70", "71", "фишинговая ссылка", "вредоносная ссылка", "phishing link", "malicious link"),
    "tools": ("вредоносные утилиты", "вредоносная утилита", "malicious tool", "hacktool"),
    "malware": ("60", "61", "62", "63", "64", "троянская программа", "троянское приложение", "вирус", "trojan", "virus"),
    "ads": ("66", "рекламная программа", "рекламное приложение", "другая программа", "другое приложение", "adware", "other application"),
}
_BY_TYPE = {value: key for key, values in _TYPE_GROUPS.items() for value in values}
_SIGNATURE = re.compile(r"^(?:(?:HEUR|UDS|PDM|not-a-virus):)*(HackTool|AdWare|Trojan(?:-[\w]+)?|Virus|Worm)(?:\.|:)", re.I)


def classify(type_id: str, threat: str) -> str:
    code = type_id.strip().casefold()
    category = _BY_TYPE.get(code, "other")
    if code in ("", "0", "62", "65"):
        match = _SIGNATURE.match(threat.strip())
        if match:
            prefix = match[1].casefold()
            if prefix == "hacktool":
                return "tools"
            if prefix == "adware":
                return "ads"
            if prefix.startswith("trojan") or prefix in ("virus", "worm"):
                return "malware"
    return category
