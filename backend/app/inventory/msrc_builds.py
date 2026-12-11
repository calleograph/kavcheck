"""Официальные критерии MSRC CVRF для исправлений Windows с FixedBuild.

Источник данных: https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{YYYY-Mmm}.
В записи используются только затронутые продукты, vendor fix и тег компонента.
Условия эксплуатации приложения и завершение перезагрузки снимок не проверяет.
"""
import re
from collections import defaultdict


CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
VERSION = re.compile(r"([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{4,6})\.([0-9]{1,8})")
CLIENT = re.compile(r"Windows (10|11)(?: Version [0-9]{4}| Version [0-9]{2}H[12])? for "
                    r"(32-bit|x64-based|ARM64-based) Systems", re.I)
SERVER = re.compile(r"Windows Server (2012(?: R2)?|2016|2019|2022|2025)( \(Server Core installation\))?", re.I)
CAPTION = re.compile(r"\bWindows\s+(?:(?:Server|сервер)\s+(2012(?: R2)?|2016|2019|2022|2025)|(10|11))\b", re.I)
ARCH = {"32-bit": "X86", "x64-based": "AMD64", "arm64-based": "ARM64"}
# Точные теги MSRC → имена, которые сообщает Windows. Состояние службы не является
# доказательством эксплуатации. По подстроке заголовка или по схожему имени не ищем.
FEATURES = {
    "Microsoft Internet Information Services": ("Web-Server", "IIS-WebServerRole"),
    "Windows Hyper-V": ("Hyper-V", "Microsoft-Hyper-V"),
    "Windows DNS Server": ("DNS",),
    "Windows Print and Document Services": ("Print-Server",),
}
SERVICES = {
    "Windows Management Instrumentation": "Winmgmt",
    "Windows CNG Key Isolation Service": "KeyIso",
    "Windows Encrypting File System (EFS)": "EFS",
    "Windows Routing and Remote Access Service (RRAS)": "RemoteAccess",
}


def _product(name):
    if match := CLIENT.fullmatch(name):
        return match[1], ARCH[match[2].lower()], "any"
    if match := SERVER.fullmatch(name):
        return match[1].upper(), "AMD64", "core" if match[2] else "full"
    return None


def parse_cvrf(document):
    """Плоский набор порогов за месяц. Необязательные записи без порога пропускаются.

    Некорректный формат документа — ошибка, его нельзя публиковать как пустой месяц.
    """
    if not isinstance(document, dict) or not isinstance(document.get("Vulnerability"), list):
        raise ValueError("В документе MSRC отсутствует перечень уязвимостей")
    tree = document.get("ProductTree")
    if not isinstance(tree, dict) or not isinstance(tree.get("FullProductName"), list):
        raise ValueError("В документе MSRC отсутствует справочник продуктов")
    products = {p["ProductID"]: p["Value"] for p in tree["FullProductName"]}
    result = {}
    for vuln in document["Vulnerability"]:
        cve = vuln.get("CVE", "")
        if not CVE.fullmatch(cve):
            continue
        affected = {pid for group in vuln.get("ProductStatuses") or [] if group.get("Type") == 3
                    for pid in group.get("ProductID") or []}
        tags = sorted({n["Value"] for n in vuln.get("Notes") or [] if n.get("Type") == 7 and n.get("Value")})
        component = ", ".join(tags)[:200]
        title = (vuln.get("Title") or {}).get("Value", "")[:300]
        for fix in vuln.get("Remediations") or []:
            kind = (fix.get("SubType") or "").casefold()
            if fix.get("Type") != 2 or kind not in {"security update", "security hotpatch update"}:
                continue
            fixed = fix.get("FixedBuild") or ""
            version = VERSION.fullmatch(fixed)
            if not version:
                continue
            kb = (fix.get("Description") or {}).get("Value", "")
            kb = "KB" + kb if re.fullmatch(r"[0-9]{4,10}", kb) else ""
            channel = "hotpatch" if kind == "security hotpatch update" else "standard"
            for pid in fix.get("ProductID") or []:
                product = products.get(pid, "")
                info = _product(product)
                if pid not in affected or not info:
                    continue
                family, arch, core = info
                # В том же бюллетене бывают пороги версий приложений или DLL.
                major_minor = {"2012": ("6", "2"), "2012 R2": ("6", "3")}.get(family, ("10", "0"))
                if (version[1], version[2]) != major_minor:
                    continue
                row = dict(cve=cve, title=title, family=family, build=int(version[3]), arch=arch, fixed=fixed,
                           product=product, kb=kb, component=component, core=core, channel=channel)
                result[(cve, product, fixed, kb, channel)] = row
    return list(result.values())


def _index(rows):
    return {(r["kind"], r["name"].casefold()): r for r in rows}


def _platform(index):
    os_row = index.get(("os", "windows"), {})
    arch_row = index.get(("os", "architecture"), {})
    match = CAPTION.search(os_row.get("status", ""))
    version = VERSION.fullmatch(os_row.get("version", ""))
    if not match or not version or os_row.get("state") != "present" or arch_row.get("state") != "present":
        return None
    family = (match[1] or match[2]).upper()
    arch = arch_row.get("status", "").upper()
    if arch not in ARCH.values():
        return None
    return (family, int(version[3]), arch), os_row["version"]


def platform_key(rows):
    """(family, build, arch) для предварительной выборки из локального каталога."""
    data = _platform(_index(rows))
    return data[0] if data else None


def _presence(index, component):
    if component == "Windows Kernel":
        return "present"
    if component in SERVICES:
        return index.get(("service", SERVICES[component].casefold()), {}).get("state", "unknown")
    names = FEATURES.get(component, ())
    states = {index["feature", n.casefold()]["state"] for n in names if ("feature", n.casefold()) in index}
    return next(iter(states)) if len(states) == 1 else "unknown"


def _assessment(index, cve, version, rows):
    installation = index.get(("os", "installationtype"), {})
    types = {"server": "full", "server core": "core", "client": "any"}
    core = types.get(installation.get("status", "").casefold()) if installation.get("state") == "present" else None
    rows = [r for r in rows if not core or r["core"] in {"any", core}]
    if not rows:
        return None
    revision = int(version.rsplit(".", 1)[1])
    standard = [r for r in rows if r["channel"] == "standard"]
    if not standard:
        return None
    fixed = max(standard, key=lambda r: int(r["fixed"].rsplit(".", 1)[1]))["fixed"]
    if revision >= int(fixed.rsplit(".", 1)[1]):
        return None
    # Если MSRC различает редакции или ветви обновления, уверенный сигнал возможен
    # только ниже всех подходящих границ. Простое отсутствие KB в Get-HotFix непоказательно.
    variants = {r["core"] for r in standard}
    edition_known = core is not None or "any" in variants or variants == {"core", "full"}
    below_all = all(revision < int(r["fixed"].rsplit(".", 1)[1]) for r in rows)
    tags = {r["component"] for r in rows}
    tag = next(iter(tags)) if len(tags) == 1 else ""
    state = _presence(index, tag)
    if state == "absent":
        return None
    possible = edition_known and below_all and state == "present"
    if not edition_known:
        why = "Уточните вариант установки Windows."
    elif not below_all:
        why = "Уточните применённую ветвь исправлений."
    elif state == "unknown":
        why = "Наличие компонента требует проверки."
    else:
        why = "Возможная подверженность."
    component = tag or rows[0]["title"] or "Компонент не указан"
    prefix = f"{why} Сборка ниже {fixed}. "
    return dict(kind="assessment", name=cve, state=state, version=version, possible=possible,
                status=prefix + component[:150 - len(prefix)], start_type="")


def evaluate(rows, rules):
    """Одна оценка на CVE по фактам одного компьютера, без сетевых обращений."""
    index = _index(rows)
    platform = _platform(index)
    if not platform:
        return []
    key, version = platform
    by_cve = defaultdict(list)
    for r in rules:
        if (r["family"], r["build"], r["arch"]) == key and r["fixed"].rsplit(".", 1)[0] == version.rsplit(".", 1)[0]:
            by_cve[r["cve"]].append(r)
    return [result for cve, candidates in sorted(by_cve.items())
            if (result := _assessment(index, cve, version, candidates)) is not None]
