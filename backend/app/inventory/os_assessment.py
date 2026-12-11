"""Локальная оценка по снимку. Источники Microsoft на 11.12.2026:
https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec
https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519
https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
"""
import re
from typing import Annotated

from pydantic import Field

PossibleCve = Annotated[str, Field(pattern=r"^(?:CVE-[0-9]{4}-[0-9]{4,}|)$", max_length=32)]


# (Семейство Windows, основная сборка) → минимальная исправленная ревизия IIS.
IIS_FIXED = {
    ("10", 14393): 9784, ("10", 17763): 9625, ("10", 19044): 7943, ("10", 19045): 7943,
    ("11", 26100): 10251, ("11", 26200): 10251, ("11", 28000): 3782, ("11", 26300): 10251,
    ("2016", 14393): 9784, ("2019", 17763): 9625, ("2022", 20348): 6019, ("2025", 26100): 34034,
}
# Номера обновлений .NET из Remediations. Наличие KB — свидетельство только об этом пакете.
NET_KBS = frozenset("KB" + n for n in (
    "5138063", "5134786", "5137290", "5137289", "5137288", "5137287",
    "5137285", "5137282", "5137299", "5137284", "5137295", "5137297",
))
IIS_KBS = frozenset("KB" + n for n in (
    "5143581", "5143582", "5143583", "5143579", "5143587", "5143578", "5143584", "5143580", "5143588",
))


def _patch(index, packages):
    found = [index["kb", k.lower()] for k in sorted(packages)
             if index.get(("kb", k.lower()), {}).get("state") == "present"]
    pending = next((r for r in found if r.get("status") == "Ожидает перезагрузки"), None)
    if pending:
        return f"{pending['name'].upper()} из бюллетеня Microsoft ожидает перезагрузки. Применение исправления требует проверки."
    if found:
        return f"Найден пакет из бюллетеня Microsoft ({found[0]['name'].upper()}). Сверьте охват компонентов и перезагрузку."
    return ""


def _platform(index):
    os_row = index.get(("os", "windows"), {})
    version = os_row.get("version", "") if os_row.get("state") == "present" else ""
    caption = os_row.get("status", "")
    edition = re.search(r"\bWindows\s+(?:(?:Server|сервер)\s+)?(10|11|2016|2019|2022|2025)\b", caption, re.I)
    build = re.fullmatch(r"10\.0\.([0-9]{4,6})\.([0-9]{1,8})", version)
    arch = index.get(("os", "architecture"), {})
    if not edition or not build or arch.get("state") != "present":
        return "", 0, 0, ""
    return edition[1], int(build[1]), int(build[2]), arch.get("status", "").upper()


def _feature(index, names):
    states = {index["feature", n]["state"] for n in names if ("feature", n) in index}
    if states == {"present"}:
        return "present"
    if states == {"absent"}:
        return "absent"
    return "unknown"


def _iis(index):
    state = _feature(index, ("web-server", "iis-webserverrole"))
    os = index.get(("os", "windows"), {})
    version = os.get("version", "") if os.get("state") == "present" else ""
    if state == "absent":
        return state, version, "Роль IIS отключена или удалена по данным Windows.", False
    patch = _patch(index, IIS_KBS)
    if state == "unknown":
        return state, version, patch or "Недостаточно данных о роли IIS.", False
    family, base, revision, arch = _platform(index)
    if not family:
        return state, version, "IIS установлен. Для сверки нужны выпуск, архитектура и полная сборка Windows.", False
    fixed = IIS_FIXED.get((family, base))
    arches = {"AMD64"}
    if family == "10":
        arches.add("X86")
    if family == "11" or (family == "10" and base in {19044, 19045}):
        arches.add("ARM64")
    if fixed is None or arch not in arches:
        return state, version, "IIS установлен. Для этого сочетания выпуска, архитектуры и сборки порог исправления не определён.", False
    limit = f"10.0.{base}.{fixed}"
    if revision < fixed:
        # В MSRC отдельно перечислены накопительные и горячие исправления.
        hotfix = None
        if family == "11" and base in {26100, 26200, 26300} and revision >= 10187:
            hotfix = "KB5143587"
        elif family == "2025" and base == 26100 and revision >= 33922:
            hotfix = "KB5143588"
        hot = index.get(("kb", hotfix.lower()), {}) if hotfix else {}
        if hot.get("state") == "present" and hot.get("status") in {"CBS/QFE", "Установлено"}:
            return state, version, f"Сборка ниже {limit}. Найдено горячее исправление {hotfix}. Проверьте его применение.", False
        detail = "Проверьте конфигурацию приложения ASP.NET."
        if patch:
            detail = "Данные о пакете и сборке расходятся. Проверьте перезагрузку."
        return state, version, f"Возможная подверженность. Сборка ниже {limit}. {detail}", True
    if patch:
        return state, version, patch, False
    return state, version, f"Достигнута исправленная сборка {limit}. После обновления Microsoft требуется перезагрузка.", False


# System.Web.dll из официальных файловых манифестов KB5137295, KB5137289,
# KB5137288, KB5137287, KB5137284, KB5137285, KB5137282, KB5137297.
# https://support.microsoft.com/help/5137287 → File information (CSV)
# https://learn.microsoft.com/dotnet/framework/install/how-to-determine-which-versions-are-installed
def _old_web_dll(index):
    family, base, _, arch = _platform(index)
    if arch != "AMD64" and (arch != "X86" or family != "10"):
        return None
    platform = family, base
    release = index["feature", ".net framework 4 full"].get("status")
    if release in {"Release 528040", "Release 528049", "Release 528372", "Release 528449"} and platform in {
            ("10", 14393), ("2016", 14393), ("10", 17763), ("2019", 17763),
            ("10", 19044), ("10", 19045), ("2022", 20348)}:
        fixed = 4813
    elif release in {"Release 533320", "Release 533325", "Release 533509"} and platform in {
            ("10", 19044), ("10", 19045), ("2022", 20348), ("11", 26100),
            ("2025", 26100), ("11", 26200), ("11", 28000)}:
        fixed = 9366
    else:
        return None
    for directory, gac in (("Framework", "GAC_32"), ("Framework64", "GAC_64")):
        if arch == "X86" and gac == "GAC_64":
            continue
        paths = {f"{directory}/v4.0.30319/System.Web.dll": directory,
                 f"assembly/{gac}/System.Web/v4.0_4.0.0.0__b03f5f7f11d50a3a/System.Web.dll": gac}
        for path, label in paths.items():
            row = index.get(("file", path.lower()), {})
            version = row.get("version", "")
            match = re.fullmatch(r"4\.8\.([0-9]{1,8})\.([0-9]{1,8})", version)
            if row.get("state") == "present" and match and int(match[1]) < fixed:
                return version, f"Возможная подверженность. {label}/System.Web.dll ниже 4.8.{fixed}.0. Проверьте конфигурацию приложения."
    return None


def _dotnet(index):
    net4 = _feature(index, (".net framework 4 full",))
    net3 = _feature(index, ("net-framework-core", "netfx3"))
    if net4 == net3 == "absent":
        return "absent", "", "Windows сообщает об отсутствии .NET Framework 3.5 и 4 Full.", False
    state = "present" if "present" in (net3, net4) else "unknown"
    if net4 == "present" and (old := _old_web_dll(index)):
        return state, old[0], old[1], True
    if patch := _patch(index, NET_KBS):
        return state, "", patch, False
    if state == "unknown":
        return state, "", "Недостаточно данных об установленных ветках .NET Framework.", False
    return "present", "", "Требует проверки веток .NET и пакетов Microsoft. Get-HotFix охватывает часть обновлений. Версия одной DLL не подтверждает исправление.", False


def assessments(rows):
    """На входе нормализованные строки одного снимка, на выходе две строки для отчёта."""
    index = {(r["kind"], r["name"].casefold()): r for r in rows}
    result = []
    for cve, check in (("CVE-2026-105519", _iis), ("CVE-2026-142748", _dotnet)):
        state, version, status, possible = check(index)
        result.append(dict(kind="assessment", name=cve, state=state, version=version, status=status, start_type="", possible=possible))
    return result
