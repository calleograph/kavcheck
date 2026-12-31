from __future__ import annotations

import re
import uuid
from datetime import date, datetime, timezone
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field, ValidationInfo, field_validator, model_validator

from ..ad.filters import SearchColumns
from ..adaudit.columns import AccountColumns, ChangeColumns, EventColumns, FindingColumns as AuditFindingColumns, GroupColumns, LogonColumns, MAX_EXCLUDED_OUS, OuPath, ParallelColumns
from ..adaudit.group_scope import GroupKey, MAX_EXCLUDED_GROUPS
from ..bi.filter_columns import BiDeviceColumns, BiMatchColumns, BiPeopleColumns
from ..employee_protection.filters import DiagnosticColumns
from ..employee_protection.filters import Filters as EmployeeProtectionFilters
from ..infra.filters import FindingColumns, IpColumns, ObjectColumns
from ..inventory.counting import CountItemFilters
from ..inventory.os_components import ComponentFilters
from ..inventory.windows_vulns import WindowsVulnFilters
from ..inventory.os_assessment import PossibleCve
from ..inventory.geography import GeoFilters, RulePreview
from ..inventory.query import AssetGroupFilters, CountColumns, LicenseColumns, PeopleColumns, Quality
from ..pentest.columns import CheckColumns, FindingColumns as PtFindingColumns, HostColumns as PtHostColumns, JobColumns as PtJobColumns
from ..pentest.service_inventory import ServiceFilters
from ..services.logq import OutboxColumns
from ..roles import ROLE_PATTERN
from ..services.components import ComponentColumns
from ..services.logq import AuditColumns as AdminAuditColumns, JournalColumns
from ..services.userq import UserColumns
from ..vdb.search import CatalogFilters as VdbCatalogFilters
from ..vdb.plan import PlanFilters as VdbPlanFilters

from ..eol.catalog import MappingFilters as EolMappingFilters, MatchFilters as EolMatchFilters, ProductFilters as EolProductFilters
from ..eol.read import FindingHostSort, HostBucket
from ..eol.catalog import CandidateSort as EolCandidateSort, MappingSort as EolMappingSort
from ..services.catalog_filters import CatalogFilters, CatalogSort, PublisherFilters, PublisherSort
from ..services.os_inventory import HostSort as OsHostSort, OsFilters, ReleaseSort as OsReleaseSort
from ..overview.calc import HostSort as OverviewHostSort
from ..reports.builder import InstallationHostSort
from ..ksc.protection import STATUS_MASK
from ..search import clean

MaskText = Annotated[str | None, Field(max_length=200), AfterValidator(lambda v: v if v is None else clean(v))]     # текст поиска со звёздочкой: число звёздочек проверяется при приёме запроса


def calendar_date(value: str) -> str:
    return date.fromisoformat(value).isoformat()


CalendarDate = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$"), AfterValidator(calendar_date)]
OnlineState = Literal["", "online", "offline", "unknown"]


def _validate_time_range(start: str, end: str, *, require_zone: bool = False) -> None:
    def bound(value: str) -> datetime | None:
        if not value:
            return None
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            if require_zone:
                raise ValueError("Укажите часовой пояс времени события")
            return stamp.replace(tzinfo=timezone.utc)
        try:
            return stamp.astimezone(timezone.utc)
        except OverflowError as exc:
            raise ValueError("Граница периода выходит за диапазон дат UTC") from exc

    lower, upper = bound(start), bound(end)
    if lower is not None and upper is not None and lower >= upper:
        raise ValueError("Начало периода должно быть раньше окончания")


class Params(BaseModel):
    """Основа параметров отчётов: необязательное поле, переданное как null, получает значение по умолчанию (зона не выбрана — «все компьютеры»), а не ошибку «Input should be a valid string».
    Поля, для которых null — допустимое значение (`int | None = None`), остаются как есть.

    Общие для всех отчётов настройки конструктора: `detail` — «summary» (краткий: показатели и сводные таблицы) или «full» (подробный: все записи, полные перечни CVE, устройств, пользователей);
    `columns` — какие столбцы основной таблицы включить и в каком порядке (пусто — все)."""
    detail: Literal["summary", "full"] = "full"
    columns: list[str] = Field(default_factory=list, max_length=60)
    sort: str = Field(default="", max_length=60)                 # ключ столбца основной таблицы, по которому сортировать (пусто — порядок отчёта)
    desc: bool = False
    group: str = Field(default="", max_length=60)                # ключ столбца: строки группируются по значению, добавляется сводка «число по группам»
    group_by: str | None = Field(default=None, max_length=60)

    @model_validator(mode="before")
    @classmethod
    def _null_means_default(cls, data):
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if v is not None or (k in cls.model_fields and cls.model_fields[k].default is None)}
        return data


class LoginIn(BaseModel):
    login: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=1, max_length=512)
    domain: str = Field(default="", max_length=64)        # подключение LDAPS, выбранное на странице входа; пусто — определить по имени


class TotpLoginIn(BaseModel):
    challenge: str = Field(min_length=10, max_length=200)
    code: str = Field(min_length=6, max_length=32)


class UserOut(BaseModel):
    id: uuid.UUID
    username: str
    display_name: str
    role: str
    is_admin: bool
    local: bool
    email: str = ""                      # адрес из каталога: куда уходит «Себе на почту» (пусто — кнопка недоступна)


class MeOut(BaseModel):
    user: UserOut
    csrf_token: str
    must_change_password: bool
    current_source_id: str | None
    site_name: str
    activity_days: int = 30
    must_enroll_totp: bool = False
    totp_enabled: bool = False
    second_factor: str | None = None
    secure_cookie: bool = False
    theme: str | None = None                                            # личный выбор; None — действует default_theme
    default_theme: str = "night"
    quick: dict | None = None                                           # личная панель «Быстрый доступ» (избранное, порядок, отчёты); None — стартовая конфигурация


class SourceIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    host: str = Field(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9._-]+$")
    port: int = Field(default=1433, ge=1, le=65535)
    database: str = Field(min_length=1, max_length=128, pattern=r"^[\w.$-]+$")
    auth_type: str = Field(default="sql", pattern=r"^(sql|windows)$")
    username: str = Field(min_length=1, max_length=256)
    password: str | None = None            # None — не менять; "" — очистить
    tls_mode: str = Field(default="require", pattern=r"^(require|request|off)$")
    trust_server_cert: bool = True
    connect_timeout_s: int = Field(default=10, ge=1, le=120)
    query_timeout_s: int = Field(default=60, ge=5, le=3600)
    is_active: bool = True


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    display_name: str = Field(default="", max_length=300)
    email: str | None = Field(default=None, max_length=320)
    role: str = Field(default="viewer", pattern=ROLE_PATTERN)
    password: str | None = None
    is_active: bool = True
    all_sources: bool = True
    source_ids: list[str] = []
    must_change_password: bool = True


class UserPatch(BaseModel):
    display_name: str | None = Field(default=None, max_length=300)
    email: str | None = Field(default=None, max_length=320)
    role: str | None = Field(default=None, pattern=ROLE_PATTERN)
    password: str | None = None
    is_active: bool | None = None
    all_sources: bool | None = None
    source_ids: list[str] | None = None
    must_change_password: bool | None = None


class RuleIn(BaseModel):
    key: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9_-]+$")
    name: str = Field(min_length=1, max_length=120)
    name_like: str = Field(min_length=1, max_length=200)
    name_regex: str = Field(min_length=1, max_length=2000)
    branch_regex: str | None = Field(default=None, max_length=2000)
    branch_parts: int = Field(default=2, ge=1, le=4)
    exclude_regex: str | None = Field(default=None, max_length=2000)
    description: str | None = Field(default=None, max_length=4000)
    enabled: bool = True


class ReportParams(Params):
    """Параметры отчёта: выбор программ (идентификаторы, правило + ветки, шаблон названия), диапазон версий, активность, платформа, группа."""
    install_host_sort: InstallationHostSort = ""
    install_host_desc: bool = False
    product_ids: list[int] = []
    product_sources: dict[str, list[int]] = Field(default_factory=dict, max_length=50)
    publisher_contains: MaskText = None
    version_prefix: str | None = Field(default=None, max_length=100)
    registry_q: MaskText = None
    registry_view: bool = False
    installed_only: bool = True
    first_from: CalendarDate | None = None
    first_to: CalendarDate | None = None
    installs_min: int | None = Field(default=None, ge=0, le=2**31 - 1)
    installs_max: int | None = Field(default=None, ge=0, le=2**31 - 1)
    computers_min: int | None = Field(default=None, ge=0, le=2**31 - 1)
    computers_max: int | None = Field(default=None, ge=0, le=2**31 - 1)

    @field_validator("product_sources")
    @classmethod
    def _product_sources(cls, values):
        if sum(map(len, values.values())) > 5000 or any(not v or any(x < 1 or x > 2**63 - 1 for x in v) for v in values.values()):
            raise ValueError("Некорректный выбор записей реестра")
        return {str(uuid.UUID(k)): v for k, v in values.items()}

    rule: str | None = Field(default=None, max_length=64)
    branches: list[str] = []
    name_like: str | None = Field(default=None, max_length=200)
    name_regex: str | None = Field(default=None, max_length=2000)
    min_version: str | None = Field(default=None, max_length=100)
    max_version: str | None = Field(default=None, max_length=100)
    below_version: str | None = Field(default=None, max_length=100)
    platform: str | None = Field(default=None, pattern=r"^(windows|linux)?$")
    group_contains: MaskText = None
    active_days: int | None = Field(default=None, ge=1, le=3650)
    include_inactive: bool = False
    inactive_only: bool = False
    q: MaskText = None
    os_contains: MaskText = None


class AuditItem(Params):
    """Пункт проверки версий: программа (ключ каталога) или, в дополнительных настройках, шаблон названия / правило группировки."""
    kind: Literal["product", "pattern", "rule"] = "product"
    product_key: str | None = Field(default=None, max_length=160)
    product_keys: list[str] = Field(default_factory=list, max_length=100)    # несколько продуктов каталога (семейство, компоненты) с одним условием
    catalog_version: str | None = Field(default=None, max_length=200)
    product_name: str | None = Field(default=None, max_length=300)
    op: Literal["lt", "le", "eq", "ge", "gt", "range", "any"] = "lt"
    value: str | None = Field(default=None, max_length=100)
    min: str | None = Field(default=None, max_length=100)
    max: str | None = Field(default=None, max_length=100)
    exclude: list[str] = Field(default_factory=list, max_length=50)
    branches: list[str] = Field(default_factory=list, max_length=100)
    target_version: str | None = Field(default=None, max_length=100)
    platform: Literal["windows", "linux", ""] | None = None
    name_like: str | None = Field(default=None, max_length=200)
    name_regex: str | None = Field(default=None, max_length=2000)
    publisher_like: str | None = Field(default=None, max_length=200)
    rule: str | None = Field(default=None, max_length=64)

    @field_validator("exclude", "branches")
    @classmethod
    def _short(cls, v: list[str]) -> list[str]:
        out = [x.strip()[:100] for x in v if isinstance(x, str)]
        return [x for x in out if x] if v is not None else []

    @model_validator(mode="after")
    def _check(self):
        for f in ("value", "min", "max", "target_version"):
            v = getattr(self, f)
            if v is not None:
                setattr(self, f, v.strip() or None)
        # поля, не относящиеся к выбранному оператору, отбрасываются: условие хранится ровно в том виде, в каком его выполняют
        if self.op == "range":
            self.value = None
        elif self.op == "any":
            self.value = self.min = self.max = None
        else:
            self.min = self.max = None
        if self.op == "range" and self.min and self.max:
            from ..ksc.versions import compare_numeric  # noqa: PLC0415

            if compare_numeric(self.min, self.max) > 0:
                raise ValueError(f"Диапазон задан неверно: нижняя граница {self.min} выше верхней {self.max}")
        if self.catalog_version is not None and (self.kind != "product" or self.op != "any"):
            raise ValueError("Для выбранной версии каталога используйте условие «любой номер версии»")
        if self.kind == "product" and not self.product_key:
            raise ValueError("Выберите программу из каталога")
        if self.kind == "pattern" and not (self.name_like or self.name_regex):
            raise ValueError("Укажите шаблон названия (SQL LIKE) или регулярное выражение")
        if self.kind == "rule" and not self.rule:
            raise ValueError("Укажите правило группировки")
        if self.op == "range" and not (self.min or self.max):
            raise ValueError("Для диапазона укажите хотя бы одну границу")
        if self.op not in ("range", "any") and not self.value:
            raise ValueError("Укажите версию для сравнения")
        if self.name_regex:
            try:
                re.compile(self.name_regex, re.I)
            except re.error as exc:
                raise ValueError(f"Регулярное выражение некорректно: {exc}") from None
        return self


class AuditParams(Params):
    """Параметры проверки версий (вид отчёта version_audit)."""
    install_host_sort: InstallationHostSort = ""
    install_host_desc: bool = False
    items: list[AuditItem] = Field(min_length=1, max_length=50)
    active_days: int | None = Field(default=None, ge=1, le=3650)
    include_inactive: bool = False
    online_only: bool = False                  # только устройства, которые KSC сейчас видит в сети (отдельно от «связывались за N суток»)
    group_contains: MaskText = None
    zone: str = Field(default="", max_length=40)   # зона ответственности («none» — без ответственного); пусто — все компьютеры


class QuickScope(Params):
    """Общая область быстрых отчётов: давность связи с KSC, отдельно — «в сети сейчас», группа и поиск по компьютеру."""
    active_days: int | None = Field(default=None, ge=1, le=3650)
    include_inactive: bool = False
    online_only: bool = False
    group_contains: MaskText = None
    q: MaskText = None
    zone: str = Field(default="", max_length=40)          # зона ответственности («none» — без ответственного); пусто — все компьютеры


class VulnDescriptionColumns(BaseModel):
    vuln_search: str = Field(default="", max_length=200)
    software: str = Field(default="", max_length=200)
    fix: Literal["", "available", "unavailable"] = ""
    hosts_min: int | None = Field(default=None, ge=0)
    hosts_max: int | None = Field(default=None, ge=0)
    detections_min: int | None = Field(default=None, ge=0)
    detections_max: int | None = Field(default=None, ge=0)


class VulnHostColumns(BaseModel):
    host_os: str = Field(default="", max_length=200)
    host_connected_from: str = Field(default="", max_length=45)
    host_connected_to: str = Field(default="", max_length=45)
    host_total_min: int | None = Field(default=None, ge=0)
    host_total_max: int | None = Field(default=None, ge=0)
    host_patch_min: int | None = Field(default=None, ge=0)
    host_patch_max: int | None = Field(default=None, ge=0)


class VulnProductColumns(BaseModel):
    product_hosts_min: int | None = Field(default=None, ge=0)
    product_hosts_max: int | None = Field(default=None, ge=0)
    product_vulns_min: int | None = Field(default=None, ge=0)
    product_vulns_max: int | None = Field(default=None, ge=0)
    product_total_min: int | None = Field(default=None, ge=0)
    product_total_max: int | None = Field(default=None, ge=0)
    product_patch_min: int | None = Field(default=None, ge=0)
    product_patch_max: int | None = Field(default=None, ge=0)


class QuickVulns(QuickScope, VulnDescriptionColumns, VulnHostColumns, VulnProductColumns):
    """Уязвимости, подтверждённые KSC: выбранные уязвимости (идентификаторы KSC или CVE), уязвимые программы и/или компьютеры."""
    descr_ids: list[int] = Field(default_factory=list, max_length=5000)
    cves: list[str] = Field(default_factory=list, max_length=200)
    vp_ids: list[int] = Field(default_factory=list, max_length=5000)
    product_names: list[str] = Field(default_factory=list, max_length=50)
    product_like: MaskText = None                          # поиск по названию программы (условие страницы «Компьютеры» раздела «Уязвимости»)
    host_ids: list[int] = Field(default_factory=list, max_length=500)
    source_refs: list[list[str]] = Field(default_factory=list, max_length=5000)
    severity: Literal["", "critical", "high", "warning"] = ""
    patchable: bool = False
    drawer_sort: Literal["", "name", "os", "group", "online", "last_connected"] = ""
    drawer_desc: bool = False
    describe_selection: bool = False
    describe_hosts: bool = False
    describe_products: bool = False
    cve_like: str = Field(default="", max_length=100)
    finding_search: MaskText = None

    @model_validator(mode="after")
    def _normalise(self):
        # без выбора — отчёт по условиям страницы (все действующие обнаружения с учётом опасности, поиска, группы, зоны); объём ограничен пределом отчёта
        if sum((self.describe_selection, self.describe_hosts, self.describe_products)) > 1:
            raise ValueError("Укажите один вид выборки уязвимостей")
        _validate_time_range(self.host_connected_from, self.host_connected_to)
        for ref in self.source_refs:
            if len(ref) != 3 or ref[1] not in ("descr_ids", "vp_ids", "host_ids", "product_names"):
                raise ValueError("Некорректная ссылка на запись источника")
            ref[0] = str(uuid.UUID(ref[0]))
            value = ref[2]
            if ref[1] == "product_names":
                if not value or len(value) > 300:
                    raise ValueError("Некорректное название программы")
            elif not value.isascii() or not value.isdigit() or len(value) > 19 or not 1 <= int(value) <= 2**63 - 1:
                raise ValueError("Некорректный идентификатор записи")
        self.cves = [c.strip().upper() for c in self.cves if c.strip()]
        return self


class QuickHostRef(BaseModel):
    source_id: uuid.UUID
    host_id: int = Field(ge=1, le=2**63 - 1)


class HostVulnFilters(BaseModel):
    q: MaskText = ""
    verdict: Literal["", "confirmed_ksc", "external_only"] = ""
    product: str | None = Field(default=None, max_length=300)
    version: str = Field(default="", max_length=200)
    severity: Literal["", "critical", "high", "warning"] = ""
    kev_only: bool = False


class QuickHosts(QuickScope):
    """Отчёт по компьютерам: по выбранным (до 500) либо — без выбора — по условиям страницы «Компьютеры» (поиск, группа, ОС, давность связи, зона)."""
    prepared: bool = False
    host_refs: list[QuickHostRef] = Field(default_factory=list, max_length=500)
    host_ids: list[int] = Field(default_factory=list, max_length=500)
    os_contains: MaskText = None
    ip: str = Field(default="", max_length=200)
    connected_from: CalendarDate | None = None
    connected_to: CalendarDate | None = None
    online_state: OnlineState = ""
    inactive_only: bool = False
    host_sort: Literal["", "name", "ip", "os", "group", "last_connected", "activity", "online"] = ""
    host_desc: bool = False
    sections: list[Literal["software", "vulns", "protection", "eol", "events", "hardware"]] = Field(default_factory=list)     # пусто: по выбранным — все разделы, по условиям страницы — только защита
    host_vuln_filters: HostVulnFilters | None = None
    bases_days: int = Field(default=3, ge=1, le=90)
    scan_days: int = Field(default=30, ge=1, le=365)


class ProtectionColumns(BaseModel):
    device_kind: Literal["", "server", "workstation", "mobile", "other"] = ""
    status_reason: str = Field(default="", pattern=r"^(|" + "|".join(map(str, STATUS_MASK)) + r")$")
    online_state: Literal["", "online", "offline", "unknown"] = ""
    rtp_text: str = Field(default="", max_length=200)
    product_text: str = Field(default="", max_length=200)
    bases_from: str = Field(default="", max_length=45)
    bases_to: str = Field(default="", max_length=45)
    scan_from: str = Field(default="", max_length=45)
    scan_to: str = Field(default="", max_length=45)
    connected_from: str = Field(default="", max_length=45)
    connected_to: str = Field(default="", max_length=45)


class QuickProtection(QuickScope, ProtectionColumns):
    protection_sort: Literal["", "risk", "name", "online", "av", "rtp", "last_connected", "bases", "scan"] = ""
    protection_desc: bool = True
    problem: str = Field(default="", pattern=r"^(|ok|unknown|hw|no_av|rtp_off|infected|bases_old|license|scan_old|reboot|hw_cpu|hw_ram)$")
    hw_level: Literal["", "critical", "warning"] = ""
    product: str = Field(default="", max_length=64)
    build: str = Field(default="", max_length=64)
    bases_days: int = Field(default=3, ge=1, le=90)
    scan_days: int = Field(default=30, ge=1, le=365)
    host_ids: list[int] = Field(default_factory=list, max_length=500)

    @model_validator(mode="after")
    def _time_ranges(self):
        for start, end in ((self.bases_from, self.bases_to), (self.scan_from, self.scan_to),
                           (self.connected_from, self.connected_to)):
            _validate_time_range(start, end)
        return self


class SecurityEventColumns(BaseModel):
    event_sort: Literal["at", "host", "type", "threat", "object", "user"] = "at"
    event_desc: bool = True
    event_from: str = Field(default="", max_length=45)
    event_to: str = Field(default="", max_length=45)
    computer: str = Field(default="", max_length=200)
    event_type: Literal["", "detected", "suspicious", "notcured", "deleted", "cured", "quarantined", "attack"] = ""
    threat_text: str = Field(default="", max_length=200)
    object_text: str = Field(default="", max_length=200)
    user_text: str = Field(default="", max_length=200)


class QuickEvents(Params, SecurityEventColumns):
    days: Literal[1, 7, 30] = 7
    group: Literal["", "detections", "notcured", "resolved", "attacks"] = ""
    types: list[str] = Field(default_factory=list, max_length=10)
    threat: str = Field(default="", max_length=300)
    q: MaskText = ""
    host_id: int | None = None
    event_ids: list[int] = Field(default_factory=list, max_length=5000)
    linked_only: bool = False

    @model_validator(mode="after")
    def _time_range(self):
        _validate_time_range(self.event_from, self.event_to, require_zone=True)
        return self


class QuickExtVulns(QuickScope):
    """Уязвимости из внешних баз (локальная база NVD, KEV, OSV, БДУ): выбранные уязвимости (CVE, БДУ…) и/или продукты каталога → компьютеры с потенциально затронутым ПО."""
    vuln_keys: list[str] = Field(default_factory=list, max_length=300)
    # область отчёта: компьютер входит, если подходит хотя бы под одну подсеть, зону или выбран сам; всё пусто — все компьютеры источника
    nets: list[str] = Field(default_factory=list, max_length=50)
    zones: list[str] = Field(default_factory=list, max_length=50)
    host_ids: list[int] = Field(default_factory=list, max_length=500)
    product_keys: list[str] = Field(default_factory=list, max_length=50)
    statuses: list[Literal["confirmed", "potential", "clarify", "fixed", "insufficient"]] = Field(default_factory=lambda: ["confirmed", "potential", "clarify", "insufficient"])
    min_severity: Literal["", "critical", "high", "medium", "low"] = ""
    exploited_only: bool = False
    search_filters: VdbCatalogFilters | None = None
    plan_filters: VdbPlanFilters | None = None
    source_keys: list[Literal["nvd", "kev", "osv", "bdu", "eol", "oval", "ovaldb"]] | None = Field(default=None, max_length=7)

    @field_validator("nets")
    @classmethod
    def _nets(cls, value: list[str]) -> list[str]:
        from ..netsearch import addresses  # noqa: PLC0415

        return list(dict.fromkeys(t.text for item in value for t in addresses(item)))

    @field_validator("zones")
    @classmethod
    def _zones(cls, value: list[str]) -> list[str]:
        for z in value:
            if z != "none":
                try:
                    uuid.UUID(z)
                except ValueError:
                    raise ValueError("Зона не найдена") from None
        return list(dict.fromkeys(value))

    @model_validator(mode="after")
    def _need_selection(self):
        if self.source_keys is not None:
            if self.vuln_keys or self.product_keys or self.search_filters is not None or self.plan_filters is not None:
                raise ValueError("Для отчёта об источниках выберите базы данных")
            return self
        if not (self.vuln_keys or self.product_keys or self.search_filters is not None or self.plan_filters is not None):
            raise ValueError("Выберите уязвимости или программы")
        if self.plan_filters is not None and (self.search_filters is not None or self.vuln_keys or self.product_keys):
            raise ValueError("Для отчёта плана используйте условия плана")
        self.vuln_keys = [v.strip().upper() for v in self.vuln_keys if v.strip()]
        if not self.statuses:
            raise ValueError("Выберите хотя бы один статус сопоставления")
        return self


class EolFindingColumns(BaseModel):
    title_text: str = Field(default="", max_length=200)
    product_text: str = Field(default="", max_length=200)
    eol_from: str = Field(default="", pattern=r"^(|[0-9]{4}-[0-9]{2}-[0-9]{2})$")
    eol_to: str = Field(default="", pattern=r"^(|[0-9]{4}-[0-9]{2}-[0-9]{2})$")
    hosts_min: int | None = Field(default=None, ge=0)
    hosts_max: int | None = Field(default=None, ge=0)


class QuickEol(Params, EolFindingColumns, EolProductFilters, EolMappingFilters, EolMatchFilters):
    """EOL в инфраструктуре: какие состояния поддержки, типы и производитель; список устройств включается отдельной таблицей (полный, без сокращений)."""
    catalog_view: Literal["", "products", "releases", "mappings", "unmatched", "ambiguous"] = ""
    category: str = Field("", max_length=40)
    vendor: str = Field("", max_length=80)
    state: Literal["", "supported", "eol", "installed"] = ""
    catalog_sort: Literal["name", "category", "releases", "supported", "installed"] = "name"
    catalog_desc: bool = False
    finding_sort: Literal["", "severity", "eol_from", "title", "release", "hosts", "source"] = ""
    finding_desc: bool = True
    mapping_sort: EolMappingSort = "created_at"
    mapping_desc: bool = True
    candidate_sort: EolCandidateSort = "hosts"
    candidate_desc: bool = True
    statuses: list[Literal["eol", "extended", "upcoming", "undetermined"]] = Field(default_factory=lambda: ["eol", "extended", "upcoming"], min_length=1)
    finding: dict | None = None                           # одна находка: {source_id, kind, subject, version} — отчёт по устройствам из боковой панели
    kinds: list[Literal["app", "os"]] = Field(default_factory=lambda: ["app", "os"], min_length=1)
    severity: Literal["", "critical", "high", "warning"] = ""
    product: str = Field(default="", max_length=120)
    publisher: MaskText = None
    q: MaskText = None
    host_q: MaskText = None
    host_sort: FindingHostSort = "name"
    host_desc: bool = False
    include_inactive: bool = False
    devices: bool = True
    active_days: int | None = Field(default=None, ge=1, le=3650)
    zone: str = Field(default="", max_length=40)

    host_id: int | None = Field(default=None, ge=1, le=2**31 - 1)
    host_bucket: HostBucket = ""
    product_hosts: bool = False
    release: str = Field("", max_length=120)
    release_sort: Literal["", "name", "status_ru", "eol_from", "eoes_from", "latest", "installed_hosts"] = ""
    release_desc: bool = False

    @model_validator(mode="after")
    def _host_search_for_finding(self):
        if self.product_hosts and not self.product:
            raise ValueError("Укажите продукт для списка устройств EOL")
        if self.host_q and not (self.finding or self.host_bucket or self.product_hosts):
            raise ValueError("Поиск по устройствам доступен для отчёта по находке EOL")
        return self


class TriageColumns(BaseModel):
    triage_sort: Literal["vuln", "scope", "status", "basis", "updated", "review"] = "updated"
    triage_desc: bool = True
    q: str = Field(default="", max_length=200)
    vuln: str = Field(default="", max_length=200)
    subject: str = Field(default="", max_length=200)
    basis: str = Field(default="", max_length=200)
    actor: str = Field(default="", max_length=200)
    status: Literal["", "review", "confirmed", "false_positive", "obsolete", "risk_accepted", "recheck", "expiring"] = ""
    scope: Literal["", "host", "product", "zone"] = ""
    origin: Literal["", "ksc", "ext"] = ""
    updated_from: CalendarDate | None = None
    updated_to: CalendarDate | None = None
    review_from: CalendarDate | None = None
    review_to: CalendarDate | None = None


class QuickTriage(Params, TriageColumns):
    pass


class ZoneHostFilters(BaseModel):
    q: str = Field(default="", max_length=200)
    ip: str = Field(default="", max_length=200)
    os: str = Field(default="", max_length=200)
    source_id: str = Field(default="", max_length=40)
    connected_from: CalendarDate | None = None
    connected_to: CalendarDate | None = None
    vulns_min: int | None = Field(default=None, ge=0, le=2**31 - 1)
    vulns_max: int | None = Field(default=None, ge=0, le=2**31 - 1)
    state: Literal["", "critical", "vulns", "protection", "potential", "ok"] = ""
    host_id: int | None = Field(default=None, ge=1, le=2**63 - 1)
    issues: Literal["", "protection", "any"] = ""
    eol_status: Literal["", "any", "eol", "extended", "upcoming"] = ""
    priority_product: str = Field(default="", max_length=400)
    severity: Literal["", "critical", "high", "warning", "none"] = ""
    problem: Literal["", "no_av", "rtp_off", "infected", "license", "bases_old", "scan_old", "reboot", "hw_cpu", "hw_ram"] = ""
    online: Literal["", "yes", "no", "unknown"] = ""
    activity: Literal["all", "active", "inactive"] = "active"
    triage: Literal["attention", "all", "review", "confirmed", "false_positive", "obsolete", "risk_accepted"] = "attention"
    cve: str = Field(default="", max_length=100)
    product: str = Field(default="", max_length=200)
    ext: bool = True

    @field_validator("source_id")
    @classmethod
    def empty_source(cls, value):
        return str(uuid.UUID(value)) if value else ""


class QuickZone(Params):
    """Состояние безопасности зон ответственности: зоны (или «none» — без ответственного), категории проблем, подробность, критичность и пороги."""
    zone_ids: list[str] = Field(min_length=1, max_length=100)
    categories: list[Literal["ksc_vulns", "ksc_critical", "ext_vulns", "no_av", "rtp_off", "bases_old", "infected", "license", "scan_old", "hw_cpu", "hw_ram", "reboot", "inactive"]] = Field(
        default_factory=lambda: ["ksc_vulns", "ext_vulns", "no_av", "rtp_off", "bases_old", "infected", "inactive"], min_length=1)
    level: Literal["management", "technical"] = "management"
    severity: Literal["", "critical", "high"] = ""
    include_inactive: bool = False
    online_only: bool = False
    show_excluded: bool = False
    bases_days: int = Field(default=3, ge=1, le=90)
    scan_days: int = Field(default=30, ge=1, le=365)
    refresh_data: bool = False                                             # обновить данные зоны из KSC перед формированием (иначе — подготовленные, с датой среза в отчёте)
    hosts: list[str] = Field(default_factory=list, max_length=500)          # выбранные компьютеры «источник:идентификатор» — отчёт только по ним
    host_filters: ZoneHostFilters | None = None

    @model_validator(mode="after")
    def _ids(self):
        if self.host_filters is not None and len(self.zone_ids) != 1:
            raise ValueError("Фильтры компьютеров применяются в отчёте одной зоны")
        for z in self.zone_ids:
            if z != "none":
                try:
                    uuid.UUID(z)
                except ValueError:
                    raise ValueError("Некорректный идентификатор зоны") from None
        return self


DeviceSort = Literal["name", "ip", "os", "group", "last_connected", "users", "week", "eol", "source"]
KscUserSort = Literal["login", "hosts", "host_names", "last_session_at", "bi"]


class QuickDevices(Params):
    """Устройства и пользователи: условия страницы «Устройства и пользователи» (поиск по имени, IP, сети CIDR и логину, зона, ОС, пользователь, состояние EOL, источник)."""
    host_id: int | None = Field(default=None, ge=1, le=2**63 - 1)
    ksc_login: str = Field(default="", max_length=200)
    ksc_domain: str = Field(default="", max_length=200)
    ksc_q: str = Field(default="", max_length=200)
    q: str = Field(default="", max_length=400)
    zone: str = Field(default="", max_length=40)
    os: str = Field(default="", max_length=120)
    user: str = Field(default="", max_length=120)
    ksc_group: str = Field(default="", max_length=200)
    ip: str = Field(default="", max_length=200)
    connected_from: CalendarDate | None = None
    connected_to: CalendarDate | None = None
    week_min: int | None = Field(default=None, ge=0, le=2**31 - 1)
    week_max: int | None = Field(default=None, ge=0, le=2**31 - 1)
    critical_min: int | None = Field(default=None, ge=0, le=2**31 - 1)
    critical_max: int | None = Field(default=None, ge=0, le=2**31 - 1)
    eol: Literal["", "any", "eol", "none"] = ""
    include_inactive: bool = False
    show_service: bool = False
    source_id: str = Field(default="", max_length=40)
    view: Literal["devices", "users"] = "devices"                       # users — вкладка «Пользователи KSC»
    host_q: str = Field(default="", max_length=200)
    person_q: str = Field(default="", max_length=200)
    hosts_min: int | None = Field(default=None, ge=0, le=2**31 - 1)
    hosts_max: int | None = Field(default=None, ge=0, le=2**31 - 1)
    session_from: CalendarDate | None = None
    session_to: CalendarDate | None = None
    in_session: bool | None = None
    all_os: bool = False
    pd: bool = True                                                     # сотрудник по BI в отчёте; для роли «Просмотр» сервер выставляет False
    table_sort: DeviceSort | KscUserSort | Literal[""] = ""
    table_desc: bool = False


class QuickCatalog(Params, CatalogFilters, PublisherFilters, OsFilters):
    view: Literal["products", "publishers", "os", "os_hosts"] = "products"
    publisher: str = Field("", max_length=160)
    roots: bool = False
    components: bool = False
    catalog_sort: CatalogSort = "hosts"
    catalog_desc: bool = True
    publisher_sort: PublisherSort = "max_hosts"
    publisher_desc: bool = True
    os_sort: OsReleaseSort | OsHostSort | Literal[""] = ""
    os_desc: bool | None = None
    connected_from: CalendarDate | None = None
    connected_to: CalendarDate | None = None

    @model_validator(mode="after")
    def _catalog_platform(self):
        if self.view in ("products", "publishers") and self.platform == "other":
            raise ValueError("Для каталога программ выберите Windows или Linux")
        return self


class QuickBi(Params, BiPeopleColumns, BiDeviceColumns, BiMatchColumns):
    bi_sort: str = Field(default="", max_length=20)
    bi_desc: bool = False
    """BI: вид отчёта и фильтры страницы (поиск, источник BI, отбор, ОС, личные, сотрудник, устройство)."""
    view: str = Field(default="owners", pattern=r"^(owners|people|matches|history|unknown|discrepancies|problems)$")
    q: str = Field(default="", max_length=200)
    source_id: str = Field(default="", max_length=40)
    filter: str = Field(default="", pattern=r"^(|unknown_owner|multi|no_ksc|candidates|issues|linked)$")
    os: str = Field(default="", pattern=r"^(|windows|linux|mac|unknown)$")
    personal: str = Field(default="", pattern=r"^(|yes|no)$")
    dept: str = Field(default="", max_length=200)
    state: Literal["", "current", "past"] = ""
    level: Literal["", "exact", "auto", "ambiguous", "unmatched", "stale", "confirmed", "rejected", "needs_manual"] = ""
    person_id: int | None = None
    device_id: int | None = None


class QuickHier(Params):
    """Иерархия: вид отчёта и условия страницы (поиск, подразделение, ветка выбранного сотрудника — его идентификатор из ссылки #p…)."""
    view: str = Field(default="people", pattern=r"^(people|tree|chain|depts|managers|roles|crossdept|dups|service|quality|changes|problems|pack)$")
    q: str = Field(default="", max_length=200)
    dept: str = Field(default="", max_length=300)
    branch: str = Field(default="", pattern=r"^[0-9a-f]{0,10}$")
    direct: bool = False                                          # с руководителем (branch): только непосредственные подчинённые
    direct_only: bool = False                                     # в непосредственной команде руководителя нет самого руководителя
    person_name: str = Field(default="", max_length=200)
    person_title: str = Field(default="", max_length=200)
    person_manager: str = Field(default="", max_length=200)
    include_reviewed: bool = False                                # в отчёте «Подразделения и подчинённость» показать и проверенные исключения
    base: str = Field(default="", max_length=40)                  # выгрузка для сравнения (по умолчанию — предыдущая)


class QuickAdAudit(Params, AccountColumns, AuditFindingColumns, EventColumns, GroupColumns, ChangeColumns, LogonColumns, ParallelColumns):
    """Аудит домена: вид отчёта, проверка (пусто — последняя), отбор по логину, имени или OU, категория, вид и важность замечания, подразделение (OU), состояние учётной записи."""
    view: str = Field(default="findings", pattern=r"^(accounts|active|pne|pwd_age|resets|events|logons|parallel|unused|privileged|findings|audit|summary|groups|changes|krbtgt|runs|policy_history)$")
    run: str = Field(default="", max_length=40)
    audit_sort: str = Field(default="", max_length=24)
    audit_desc: bool = False
    q: str = Field(default="", max_length=200)
    category: str = Field(default="", pattern=r"^(|user|admin|service|temp|contractor|undefined)$")
    code: str = Field(default="", max_length=24)
    severity: str = Field(default="", pattern=r"^(|critical|high|medium|low|high_or_critical)$")
    ou: str = Field(default="", max_length=200)
    ou_exact: bool = False
    exclude_group: list[GroupKey] = Field(default_factory=list, max_length=MAX_EXCLUDED_GROUPS)
    exclude_ou: list[OuPath] = Field(default_factory=list, max_length=MAX_EXCLUDED_OUS)
    state: str = Field(default="", pattern=r"^(|enabled|disabled)$")
    include_inactive: bool = False
    account_view: str = Field(default="", pattern=r"^(|enabled|disabled|locked|must_change|expired|new|pne|privileged|inactive|never|with_findings|with_unresolved|reset|no_logs_op)$")
    bucket: str = Field(default="", pattern=r"^(|le30|le90|le180|gt180|unknown)$")
    status: str = Field(default="", pattern=r"^(|violation|review)$")
    decision: str = Field(default="", pattern=r"^(|open|in_progress|fixed|exception|unresolved)$")
    carried: bool = False
    fresh: bool = False
    reopened: bool = False
    gone: bool = False
    event_kind: str = Field(default="", pattern=r"^(|reset|change)$")
    change_kind: str = Field(default="", pattern=r"^(|new|removed|disabled|enabled|category|moved|priv_add|priv_del)$")


class QuickInv(Params, AssetGroupFilters):
    """Инвентаризация: вид отчёта и отбор страницы (те же параметры, что у списка оборудования); scope_ids проставляет сервер (область учёта пользователя)."""
    view: str = Field(default="registry", pattern=r"^(overview|registry|computers|card|os_components|windows_vulns|by_person|by_resp|by_location|geography|geography_card|geography_rules|geography_preview|stock|repair|warranty|writtenoff|cost|owner_history|moves|hardware|software|licenses|license_usage|components|docs|people|duplicates|count|count_diff|count_registry|infra_registry|infra_objects|infra_hypervisors|infra_ips|infra_racks|infra_findings|infra_changes|infra_new_gone|infra_sync|infra_decom|infra_asof|infra_review|infra_netscan)$")
    q: str = Field(default="", max_length=300)
    os_component_filters: ComponentFilters | None = None
    windows_vuln_filters: WindowsVulnFilters | None = None
    asset_sort: str = Field(default="", max_length=42)
    asset_desc: bool = False
    registry_sort: str = Field(default="", max_length=20)
    registry_desc: bool = False
    inv_no_q: str = Field(default="", max_length=120)
    asset_name_q: str = Field(default="", max_length=200)
    serial_q: str = Field(default="", max_length=120)
    loc_detail_q: str = Field(default="", max_length=200)
    city_q: str = Field(default="", max_length=200)
    resp_q: str = Field(default="", max_length=200)
    installed_component: str = Field(default="", max_length=200)
    possible_cve: PossibleCve = ""
    cls: str = Field(default="", max_length=200)
    type_id: int | None = None
    model_id: int | None = None
    manufacturer_id: int | None = None
    status_id: int | None = None
    st: str = Field(default="", max_length=100)
    location: int | None = None
    no_location: bool = False
    person: int | None = None
    role: str = Field(default="", pattern=r"^(|user|owner|resp|mol|it)$")
    dept_id: int | None = None
    branch_id: int | None = None
    zone_id: str = Field(default="", pattern=r"^(|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$")
    supplier_id: int | None = None
    ksc: str = Field(default="", pattern=r"^(|linked|unlinked|lost|auto)$")
    ksc_source_id: uuid.UUID | None = None
    warranty: str = Field(default="", pattern=r"^(|soon|expired|none|valid)$")
    warranty_from: date | None = None
    warranty_to: date | None = None
    transit: bool = False
    no_owner: bool = False
    owner_missing: bool = False
    owner_confirmation: bool = False
    quality: Quality = ""
    no_resp: bool = False
    stale: bool = False
    parent: int | None = None
    ids: list[int] = Field(default_factory=list, max_length=5000)
    exclude_ids: list[Annotated[int, Field(ge=1, le=2**63 - 1)]] = Field(default_factory=list, max_length=5000)
    props: dict[str, str] = Field(default_factory=dict)
    asset_id: int | None = None
    date_from: str = Field(default="", max_length=10)
    date_to: str = Field(default="", max_length=10)
    doc_kind: str = Field(default="", max_length=100)
    doc_open_only: bool = False
    doc_no: str = Field(default="", max_length=120)
    doc_party: str = Field(default="", max_length=200)
    doc_items_min: int | None = Field(default=None, ge=0)
    doc_items_max: int | None = Field(default=None, ge=0)
    license_state: Literal["", "soon", "expired", "issues", "inactive"] = ""
    license_columns: LicenseColumns | None = None
    count_id: int | None = None
    count_columns: CountColumns | None = None
    count_items: CountItemFilters | None = None
    people_columns: PeopleColumns | None = None
    infra_findings_columns: FindingColumns | None = None
    infra_objects_columns: ObjectColumns | None = None
    infra_rack_id: int | None = Field(default=None, ge=1, le=2**63 - 1)
    infra_ips_columns: IpColumns | None = None
    netscan_job: str = Field(default="", max_length=40)                  # infra_netscan: задание обнаружения (пусто — последнее готовое)
    code: str = Field(default="", max_length=200)
    status: str = Field(default="", max_length=80)
    on: str = Field(default="", max_length=10)
    scope_ids: list[int] = Field(default_factory=list, max_length=200)
    geography: GeoFilters | None = None
    geo_rule_preview: RulePreview | None = None
    geo_source_ids: list[str] | None = None  # доступ к KSC проставляет сервер
    owner_source_ids: list[str] | None = None


class QuickAd(Params, SearchColumns):
    """Active Directory: вид отчёта, маска поиска пользователей, группа (идентификатор из карточки), срок для «истекающих» (сутки), вложенные участники группы."""
    view: str = Field(default="users", pattern=r"^(users|groups|disabled|locked|expiring|memberships|group_members|mismatch)$")
    q: str = Field(default="", max_length=200)
    group: str = Field(default="", max_length=300)
    days: int = Field(default=30, ge=1, le=365)
    nested: bool = False


class QuickAdmin(Params):
    """Таблицы администрирования: вид и фильтры страницы (журнал событий — текст, уровень, компонент, период; журнал действий — текст, действие, период; компоненты — статус; импорт BI — источник)."""
    view: str = Field(default="journal", pattern=r"^(licenses|journal|audit|users|access_rules|components|bi_imports|geoip|inv_auto_fill|inv_name_rules|mail_schedules|mail_outbox|pt_checks)$")
    q: str = Field(default="", max_length=200)
    role: Literal["", "admin", "non_admin"] = ""
    level: str = Field(default="", pattern=r"^(|debug|info|warn|error|warn_only)$")
    category: str = Field(default="", max_length=24)
    range: str = Field(default="", pattern=r"^(|1h|24h|7d|30d|all)$")
    action: str = Field(default="", max_length=80)
    status: str = Field(default="", max_length=24)
    source_id: str = Field(default="", max_length=40)
    since: str = Field(default="", max_length=40)                       # произвольный период журнала событий (ISO 8601)
    until: str = Field(default="", max_length=40)
    journal_columns: JournalColumns | None = None
    audit_columns: AdminAuditColumns | None = None
    user_columns: UserColumns | None = None
    component_columns: ComponentColumns | None = None

    outbox_columns: OutboxColumns | None = None
    check_columns: CheckColumns | None = None


class QuickHunt(Params):
    """Целевой поиск (CVE Hunt): задание, статусы (по умолчанию подтверждено и вероятно), поиск и зона; coverage — добавить журнал охвата."""
    job_id: str = Field(default="", max_length=40)
    view: Literal["results", "jobs"] = "results"                        # jobs — история заданий
    status: str = Field(default="", max_length=120)
    statuses: list[str] = Field(default_factory=lambda: ["confirmed", "probable"], max_length=3)
    q: str = Field(default="", max_length=200)
    zone: str = Field(default="", max_length=120)
    coverage: bool = False
    job_columns: PtJobColumns | None = None

    @field_validator("statuses")
    @classmethod
    def _st(cls, v: list[str]) -> list[str]:
        return [x for x in dict.fromkeys(v) if x in ("confirmed", "probable", "needs_check")] or ["confirmed", "probable"]


class QuickPentest(Params):
    """Результаты Pentest: задание и условия страницы результатов (выбранные адреса, поиск, адрес, порт, сервис, опасность, уверенность, CVE); view=jobs — список заданий."""
    job_id: str = Field(default="", max_length=40)
    view: Literal["results", "jobs", "services"] = "results"
    service_filters: ServiceFilters | None = None
    status: str = Field(default="", max_length=120)
    state: str = Field(default="", max_length=80)
    ips: list[str] = Field(default_factory=list, max_length=2000)
    q: str = Field(default="", max_length=200)
    ip: str = Field(default="", max_length=200)
    port: int | None = Field(default=None, ge=1, le=65535)
    service: str = Field(default="", max_length=100)
    severity: str = Field(default="", max_length=60)
    confidence: str = Field(default="", max_length=80)
    cve: str = Field(default="", max_length=100)
    exploited: bool = False
    hide_not_confirmed: bool = False
    category: str = Field(default="", max_length=80)
    engine: str = Field(default="", max_length=60)
    job_columns: PtJobColumns | None = None
    finding_columns: PtFindingColumns | None = None
    host_columns: PtHostColumns | None = None
    levels: list[str] = Field(default_factory=lambda: ["critical"], max_length=5)         # уровни критичности отчёта; по умолчанию только критические

    @field_validator("levels")
    @classmethod
    def _levels(cls, v: list[str]) -> list[str]:
        ok = [x for x in dict.fromkeys(v) if x in ("critical", "high", "medium", "low", "info")]
        return ok or ["critical"]


SessionSort = Literal["", "login", "host", "ip", "os", "group", "online", "last_connected", "source"]


class QuickSessions(Params):
    """Кто вошёл в систему сейчас: условия вкладки «Сейчас в системе» (пользователь, компьютер, только в сети, служебные учётные записи, источники)."""
    q: str = Field(default="", max_length=400)
    host: str = Field(default="", max_length=400)
    ip: str = Field(default="", max_length=200)
    os: str = Field(default="", max_length=200)
    ksc_group: str = Field(default="", max_length=200)
    online_state: OnlineState = ""
    connected_from: CalendarDate | None = None
    connected_to: CalendarDate | None = None
    online_only: bool = True
    show_service: bool = False
    table_sort: SessionSort = ""
    table_desc: bool = False


class QuickOverview(Params):
    """Сводка инфраструктуры: условия главной страницы (период активности, показатель, источник)."""
    days: int = Field(default=30, ge=1, le=365)
    host_sort: OverviewHostSort | Literal[""] = ""
    host_desc: bool = False
    q: MaskText = None
    metric: str = Field(default="", max_length=20, pattern=r"^[a-z_]*$")
    source_id: str = Field(default="", max_length=40)


class QuickEmployeeProtection(EmployeeProtectionFilters, DiagnosticColumns, Params):
    view: Literal["employees", "devices", "workplaces", "diagnostics"] = "employees"
    source_id: str = Field(default="", pattern=r"^(|[0-9a-fA-F-]{36})$")
    pairs: list[Annotated[str, Field(pattern=r"^[^|]{1,120}\|[^|]{1,120}$")]] = Field(default_factory=list, max_length=100)


class DetectionColumns(BaseModel):
    device_q: str = Field(default="", max_length=200)
    count_min: int | None = Field(default=None, ge=0, le=2**31 - 1)
    count_max: int | None = Field(default=None, ge=0, le=2**31 - 1)
    row_device: str = Field(default="", max_length=200)
    detection_q: str = Field(default="", max_length=200)
    action_q: str = Field(default="", max_length=200)
    event_from: CalendarDate | None = None
    event_to: CalendarDate | None = None
    detection_sort: Literal["at", "device", "threat", "action"] = "at"
    detection_desc: bool = True


class QuickDetections(Params, DetectionColumns):
    start: str = Field(max_length=45)
    end: str = Field(max_length=45)
    category: Literal["", "links", "tools", "malware", "ads", "other"] = ""
    ksc_group: str = Field(default="", max_length=512)
    snapshot: dict[str, Annotated[int, Field(ge=0)]] | None = Field(default=None, max_length=1000)

    host_id: int | None = Field(default=None, ge=1, le=2**63 - 1)
    top_only: bool = False

    @model_validator(mode="after")
    def valid_period(self):
        from ..detections.read import validate_period

        start, end = validate_period(datetime.fromisoformat(self.start), datetime.fromisoformat(self.end))
        self.start, self.end = start.isoformat(), end.isoformat()
        return self


QUICK_PARAMS = {"quick_catalog": QuickCatalog, "quick_triage": QuickTriage, "quick_detections": QuickDetections, "quick_employee_protection": QuickEmployeeProtection, "quick_sessions": QuickSessions, "quick_admin": QuickAdmin, "quick_pentest": QuickPentest, "quick_hunt": QuickHunt, "quick_bi": QuickBi, "quick_hier": QuickHier, "quick_ad": QuickAd, "quick_adaudit": QuickAdAudit, "quick_inv": QuickInv, "quick_overview": QuickOverview, "quick_zone": QuickZone, "quick_vulns": QuickVulns, "quick_hosts": QuickHosts, "quick_protection": QuickProtection, "quick_events": QuickEvents, "quick_extvulns": QuickExtVulns, "quick_eol": QuickEol, "quick_devices": QuickDevices}


def report_source_limit(ids, info: ValidationInfo):
    limit = 1000 if info.data.get("kind") == "quick_detections" else 50
    if len(ids) > limit:
        raise ValueError(f"В отчёте допускается до {limit} источников")
    return ids


class ReportIn(BaseModel):
    kind: str = Field(pattern=r"^(software_hosts|hosts|version_audit|quick_zone|quick_triage|quick_vulns|quick_hosts|quick_protection|quick_events|quick_extvulns|quick_eol|quick_devices|quick_overview|quick_pentest|quick_hunt|quick_bi|quick_hier|quick_ad|quick_adaudit|quick_admin|quick_sessions|quick_inv|quick_employee_protection|quick_detections|quick_catalog)$")
    title: str = Field(default="", max_length=300)
    params: dict
    source_ids: Annotated[list[uuid.UUID], AfterValidator(report_source_limit)] = Field(default_factory=list, max_length=1000)


class PreviewIn(BaseModel):
    params: AuditParams
    source_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    limit: int = Field(default=300, ge=1, le=20_000)     # интерфейс запрашивает все строки (в пределах max_rows) и показывает их непрерывным списком


class SavedCheckIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    params: AuditParams
    source_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    shared: bool = True


class OverrideIn(BaseModel):
    kind: Literal["merge", "split", "rename"]
    from_key: str | None = Field(default=None, max_length=160)
    match_names: list[str] = Field(default_factory=list, max_length=200)
    to_key: str | None = Field(default=None, max_length=160)
    to_name: str | None = Field(default=None, max_length=300)
    to_publisher: str | None = Field(default=None, max_length=300)
    note: str | None = Field(default=None, max_length=1000)


class TemplateIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: str = Field(pattern=r"^(software_hosts|hosts|version_audit|quick_zone|quick_triage|quick_vulns|quick_hosts|quick_protection|quick_events|quick_extvulns|quick_eol|quick_devices|quick_overview|quick_pentest|quick_hunt|quick_bi|quick_hier|quick_ad|quick_adaudit|quick_admin|quick_sessions|quick_inv|quick_employee_protection|quick_detections|quick_catalog)$")
    params: dict
    shared: bool = True


class CheckIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    selection: ReportParams
    cve: str | None = Field(default=None, max_length=300)
    severity: str = Field(default="medium", pattern=r"^(low|medium|high|critical)$")
    description: str | None = Field(default=None, max_length=4000)
    comment: str | None = Field(default=None, max_length=4000)
