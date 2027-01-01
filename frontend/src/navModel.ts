/** Единая модель навигации KAV Checker: меню, группы администрирования, указатель функций для поиска, каталог быстрых действий и готовых отчётов.
 *  Любой маршрут и любая вкладка администрирования обязаны быть здесь (проверяет backend/tests/test_nav_model.py): так функция не может «потеряться» при перестройке меню. */
import type { IconName } from "./components/Icons";
import type { QuickScopeOpts } from "./components/QuickReport";
import type { QuickKind } from "./api";

export type Role = "viewer" | "analyst" | "security" | "admin";
export interface NavItem { to: string; label: string; icon: IconName; end?: boolean; roles?: Role[]; hier?: boolean }
export interface NavGroup { id: string; label: string; icon: IconName; items: NavItem[] }

export const NAV_TOP: NavItem[] = [
  { to: "/", label: "Быстрый доступ", icon: "bolt", end: true },
  { to: "/ask", label: "Спросить", icon: "chat", roles: ["analyst", "security", "admin"] },
  { to: "/overview", label: "Обзор", icon: "home" },
  { to: "/inventory", label: "Инвентаризация", icon: "package" },
];
export const NAV_GROUPS: NavGroup[] = [
  { id: "infra", label: "Инфраструктура", icon: "monitor", items: [
    { to: "/hosts", label: "Компьютеры", icon: "monitor" }, { to: "/software", label: "Программы", icon: "layers" }, { to: "/devices", label: "Устройства и пользователи", icon: "users" }] },
  { id: "sec", label: "Защита и уязвимости", icon: "shieldPulse", items: [
    { to: "/protection", label: "Состояние защиты", icon: "shieldPulse" }, { to: "/employee-protection", label: "Антивирусная защита сотрудников", icon: "users", roles: ["security", "admin"] },
    { to: "/vulnerabilities", label: "Уязвимости", icon: "bug" }, { to: "/vdb", label: "База уязвимостей", icon: "vault" },
    { to: "/eol", label: "EOL", icon: "clock" }, { to: "/events", label: "События безопасности", icon: "bell" },
    { to: "/hunt", label: "CVE Hunt", icon: "search", roles: ["analyst", "security", "admin"] }, { to: "/pentest", label: "Pentest", icon: "target", roles: ["analyst", "security", "admin"] }, { to: "/adaudit", label: "Аудит домена", icon: "key", roles: ["security", "admin"] }] },
  { id: "org", label: "Организация", icon: "sitemap", items: [
    { to: "/zones", label: "Зоны ответственности", icon: "grid" }, { to: "/hierarchy", label: "Иерархия предприятия", icon: "sitemap", hier: true }] },
];
export const NAV_REPORTS: NavItem = { to: "/reports", label: "Отчёты", icon: "file" };
/** Маршруты, которые не попадают в меню: вложенные страницы, личные страницы, служебные. */
export const NAV_HIDDEN: Record<string, string> = {
  "/software/p/:key": "карточка программы (из «Программы», поиска, отчётов)", "/hosts/:hostId": "карточка компьютера (из «Компьютеры», поиска)", "/vulnerabilities/hosts/:hostId": "уязвимости компьютера (из «Уязвимости»)",
  "/zones/:zid": "карточка зоны (из «Зоны ответственности»)", "/reports/:jobId": "готовый отчёт (из «Отчёты»)", "/security": "личная страница: пароль и двухфакторная проверка (меню пользователя)",
  "/inventory/*": "подсистема «Инвентаризация»: вложенные страницы — INV_NAV ниже",
  "/appearance": "личная страница: тема оформления (меню пользователя)", "/password": "перенаправление на /security", "/admin": "администрирование (группа меню «Администрирование»)",
};

/** Навигация инвентаризации. Пункты с group открываются в списке разделов. */
export interface InvNavItem { to: string; label: string; icon: IconName; end?: boolean; perm?: "import" | "refs"; admin?: boolean; group?: string }
export const INV_NAV: InvNavItem[] = [
  { to: "/inventory", label: "Обзор", icon: "home", end: true },
  { to: "/inventory/assets", label: "Оборудование", icon: "monitor" },
  { to: "/inventory/workplaces", label: "Рабочие места", icon: "users" },
  { to: "/inventory/docs", label: "Документы", icon: "file" },
  { to: "/inventory/counts", label: "Сверки", icon: "checkCircle" },
  { to: "/inventory/geography", label: "Карта оборудования", icon: "target" },
  { to: "/inventory/reports", label: "Отчёты", icon: "download" },
  { to: "/inventory/stock", label: "Склад", icon: "package", group: "Учёт" },
  { to: "/inventory/people", label: "Сотрудники", icon: "users", group: "Учёт" },
  { to: "/inventory/locations", label: "Местоположения", icon: "sitemap", group: "Учёт" },
  { to: "/inventory/licenses", label: "Лицензии", icon: "key", group: "Учёт" },
  { to: "/inventory/infra", label: "Инфраструктура", icon: "server", group: "Проверки" },
  { to: "/inventory/scan", label: "Сканирование", icon: "target", group: "Проверки" },
  { to: "/inventory/refs", label: "Справочники", icon: "layers", group: "Справочники и настройки" },
  { to: "/inventory/import", label: "Импорт", icon: "upload", perm: "import", group: "Справочники и настройки" },
  { to: "/inventory/settings", label: "Настройки", icon: "sliders", admin: true, group: "Справочники и настройки" },
];

export const ADMIN_TABS: { id: string; label: string }[] = [
  { id: "system", label: "Техническое состояние" }, { id: "sources", label: "Источники данных" }, { id: "licenses", label: "Лицензии" }, { id: "llm", label: "Языковая модель (LLM)" }, { id: "api", label: "API и интеграции" }, { id: "users", label: "Пользователи и роли" }, { id: "admins", label: "Администраторы" }, { id: "hier", label: "Иерархия предприятия" },
  { id: "general", label: "Общие настройки" }, { id: "zones", label: "Зоны ответственности" }, { id: "zcache", label: "Расчёт данных зон" }, { id: "eolcfg", label: "EOL и пользователи" }, { id: "mail", label: "Рассылки отчётов" }, { id: "org", label: "Организация и отчёты" },
  { id: "catalog", label: "Каталог программ" }, { id: "pentest", label: "Pentest" }, { id: "ptchecks", label: "Pentest: шаблоны и проверки" }, { id: "updates", label: "Обновления" }, { id: "components", label: "Компоненты" },
  { id: "journal", label: "Журнал событий" }, { id: "audit", label: "Журнал действий" }, { id: "logs", label: "Журналы и хранение" }, { id: "adaudit", label: "Аудит домена" },
];
export const ADMIN_SOURCE_TABS = [
  { id: "ksc", label: "Kaspersky Security Center" }, { id: "bi", label: "BI и Excel" },
  { id: "ldap", label: "Каталог LDAPS" }, { id: "infra", label: "Инфраструктура" },
  { id: "vdb", label: "Уязвимости и EOL" }, { id: "geoip", label: "Географические базы" }, { id: "smtp", label: "Почта SMTP" },
] as const;
export const ADMIN_SOURCE_ALIASES: Record<string, string> = {
  "/admin?tab=ldap": "/admin?tab=sources&kind=ldap",
  "/admin?tab=vdb": "/admin?tab=sources&kind=vdb",
  "/inventory/infra?tab=sources": "/admin?tab=sources&kind=infra",
  "/inventory/settings?tab=geoip": "/admin?tab=sources&kind=geoip",
};
export const ADMIN_GROUPS: { id: string; label: string; tabs: string[] }[] = [
  { id: "conn", label: "Подключения и источники", tabs: ["sources", "licenses", "llm", "api"] },
  { id: "access", label: "Пользователи и доступ", tabs: ["users", "admins"] },
  { id: "org", label: "Организация", tabs: ["hier", "zones", "zcache", "org"] },
  { id: "rules", label: "Правила анализа", tabs: ["eolcfg", "catalog", "pentest", "ptchecks", "adaudit"] },
  { id: "system", label: "Система и обслуживание", tabs: ["system", "general", "updates", "components"] },
  { id: "logs", label: "Журналы и уведомления", tabs: ["journal", "audit", "logs", "mail"] },
];
export const ADMIN_ICONS: Record<string, IconName> = { system: "gauge", sources: "database", licenses: "key", llm: "sliders", api: "branch", users: "users", admins: "key", hier: "sitemap", general: "sliders", zones: "grid", zcache: "clock", eolcfg: "users", mail: "mail", org: "file",
  catalog: "package", pentest: "target", ptchecks: "shieldPulse", updates: "upload", components: "package", journal: "journal", audit: "history", logs: "database", adaudit: "key" };

// ------------------------------------------------------------------------------------------------ указатель функций (поиск по названию и ключевым словам)
export interface Fn { title: string; to: string; kw: string; icon: IconName; roles?: Role[]; hier?: boolean; group: string }
const ADMIN_KW: Record<string, string> = {
  system: "состояние здоровье контейнеры задания очереди postgres диагностика ресурсы память диск ошибки сервер", sources: "подключение ksc sql bi smb excel выгрузка импорт bi источник данных сопоставление структура файла интеграции zabbix мониторинг vmware vsphere hyper-v scvmm proxmox ovirt zvirt netbox ldap ad geoip smtp nvd osv", licenses: "лицензия ключ срок kaspersky",
  users: "пользователь роль права доступ учётная запись пароль двухфакторная 2fa правила каталога ldap", admins: "администраторы назначить администратора доменная группа active directory правило доступа", hier: "иерархия адресная книга exchange подразделения руководитель очистка правила роли отчётов порог большая группа",
  general: "общие настройки активность период хранение ограничения отчётов название сайта", zones: "зоны ответственные csv импорт спорные компьютеры исключения", zcache: "расчёт зон расписание ресурсы кэш ночной", eolcfg: "eol окончание поддержки исключения опрос пользователей устройств пороги cpu озу",
  mail: "рассылка отчётов почта smtp расписание", org: "организация шапка подвал логотип отчёты оформление", catalog: "каталог программ продукты ветки группировка исправления",
  api: "api апи токен интеграция внешняя система siem доступ к данным openapi", pentest: "pentest профили сканирование nmap", llm: "llm ии искусственный интеллект языковая модель нейросеть deepseek openai anthropic api ключ подключение назначения статистика", ptchecks: "nuclei шаблоны проверки nse политика безопасности", updates: "обновление версия релиз откат резервная копия", components: "компоненты версии зависимости обновление решения",
  journal: "журнал событий ошибки входы запросы", audit: "журнал действий кто что сделал аудит", logs: "журналы хранение ротация квота архивы сроки", adaudit: "аудит домена расписание сроки паролей категории правила классификации сервисные административные привилегированные группы protected users",
};
const NAV_KW: Record<string, string> = {
  "/ask": "чат спросить вопрос помощник искусственный интеллект llm найти компьютер пользователя cve что делать",
  "/": "быстрый доступ старт избранное главная панель", "/overview": "обзор главная сводка показатели лицензии динамика", "/hosts": "компьютеры устройства рабочие станции серверы состояние найти компьютер", "/software": "программы версии установленное по реестр найти программу",
  "/devices": "устройства пользователи владелец bi сопоставление сотрудники владельцы принадлежность", "/protection": "защита антивирус базы постоянная защита проблемные компьютеры состояние защиты", "/vulnerabilities": "уязвимости cve kla исправления обнаружения отчёт по уязвимостям игнорировать исключения",
  "/employee-protection": "сотрудники использование антивируса kaspersky защищённость департаменты личная техника корпоративные компьютеры охват отчёт",
  "/vdb": "база уязвимостей cve nvd kev osv бду поиск план устранения", "/eol": "eol окончание поддержки операционные системы устаревшие исключения", "/events": "события безопасности угрозы обнаружения атаки", "/hunt": "cve hunt целевой поиск уязвимости задание",
  "/pentest": "pentest сканирование находки результаты задания nmap nuclei порты сервисы продукты версии cpe", "/zones": "зоны ответственности ответственные контакты компьютеры зоны", "/hierarchy": "иерархия предприятия структура организации руководители подразделения граф", "/reports": "отчёты сформированные проверка версий шаблоны сохранённые центр отчётов",
  "/inventory": "инвентаризация учёт имущества itam активы оборудование инвентарный номер карточка имущества владелец ответственный мол местоположение помещение склад выдача возврат перемещение акт ремонт списание этикетка qr штрихкод лицензии",
  "/adaudit": "аудит домена active directory ad подразделение ou политика группы участники изменения каталог учётные записи пароли password never expires бессрочный пароль срок смены сброс пароля reset change 4723 4724 неиспользуемые неактивные последний вход заблокированные административные сервисные временные подрядчики protected users ежемесячная квартальная проверка",
};
const ROLE_ADMIN: Role[] = ["admin"];
const GROUP_OF = (p: string) => NAV_GROUPS.find((g) => g.items.some((i) => i.to === p))?.label ?? (p === "/" || p === "/overview" ? "Главное" : "Отчёты");
export const FUNCTIONS: Fn[] = [
  ...[...NAV_TOP, ...NAV_GROUPS.flatMap((g) => g.items), NAV_REPORTS].map((n): Fn => ({ title: n.label, to: n.to, kw: NAV_KW[n.to] ?? "", icon: n.icon, roles: n.roles, hier: n.hier, group: GROUP_OF(n.to) })),
  ...ADMIN_TABS.map((t): Fn => ({ title: t.label, to: `/admin?tab=${t.id}`, kw: ADMIN_KW[t.id] ?? "", icon: ADMIN_ICONS[t.id], roles: ROLE_ADMIN, group: `Администрирование · ${ADMIN_GROUPS.find((g) => g.tabs.includes(t.id))?.label ?? ""}` })),
  { title: "Топ-10 ПК по срабатываниям", to: "/events?tab=detections", kw: "аналитика недельный отчёт угрозы обнаружения опасные ссылки трояны реклама кейгены диаграмма рейтинг за период", icon: "bell", group: "Защита и уязвимости" },
  { title: "Операционные системы", to: "/software?tab=os", kw: "ос windows linux сборка версия перечень где установлено", icon: "monitor", group: "Инфраструктура" },
  { title: "Владельцы устройств (BI)", to: "/devices?tab=bi", kw: "владелец сотрудник bi принадлежность история устройства", icon: "users", group: "Инфраструктура" },
  { title: "Сопоставление BI и KSC", to: "/devices?tab=match", kw: "сопоставление bi ksc совпадения подтвердить расхождения владелец", icon: "branch", group: "Инфраструктура" },
  { title: "Сейчас в системе", to: "/devices?tab=now", kw: "кто залогинен вошёл сейчас сеанс текущий пользователь где работает онлайн", icon: "users", group: "Инфраструктура" },
  { title: "Пользователи KSC", to: "/devices?tab=ksc", kw: "пользователи ksc вход последний пользователь логин", icon: "users", group: "Инфраструктура" },
  { title: "Диагностика источников рабочих мест", to: "/employee-protection?view=diagnostics", kw: "сотрудники ksc опрос защита рабочие места нет данных совпадения", icon: "database", roles: ["security", "admin"], group: "Защита и уязвимости" },
  { title: "Active Directory: пользователи и группы", to: "/hierarchy?tab=ad", kw: "active directory ad домен учётная запись группы членство memberof участники группы пользователь домена логин upn dn", icon: "users", roles: ["analyst", "security", "admin"], hier: true, group: "Организация" },
  { title: "Сброс пароля (Reset Password)", to: "/adaudit?tab=resets", kw: "сброс пароля reset 4724 смена пароля change 4723 журналы контроллеров домена", icon: "key", roles: ["security", "admin"], group: "Защита и уязвимости" },
  { title: "Параллельные сеансы", to: "/adaudit?tab=parallel", kw: "сеансы несколько компьютеров одновременные входы ksc ad", icon: "users", roles: ["security", "admin"], group: "Защита и уязвимости" },
  { title: "История входов", to: "/adaudit?tab=logons", kw: "кто входил вход в систему логон logon 4624 журнал windows ksc ad wef", icon: "history", roles: ["security", "admin"], group: "Защита и уязвимости" },
  { title: "Пароль без срока действия", to: "/adaudit?tab=passwords", kw: "password never expires бессрочный пароль давность смены пароля", icon: "key", roles: ["security", "admin"], group: "Защита и уязвимости" },
  { title: "Политика аудита домена: сроки паролей", to: "/adaudit?tab=policy", kw: "политика сроки смены пароля администраторы 30 90 дней пороги основание приказ", icon: "key", roles: ["security", "admin"], group: "Защита и уязвимости" },
  { title: "Привилегированные группы домена", to: "/adaudit?tab=groups", kw: "domain admins enterprise admins schema admins администраторы домена состав группы кто добавлен исключён", icon: "key", roles: ["security", "admin"], group: "Защита и уязвимости" },
  { title: "Изменения учётных записей домена", to: "/adaudit?tab=changes", kw: "новые удалённые отключённые включённые перемещённые ou подразделение изменения с прошлой проверки", icon: "key", roles: ["security", "admin"], group: "Защита и уязвимости" },
  { title: "Каталог AD: группы и их участники", to: "/adaudit?tab=catalog", kw: "поиск группы участники членство состав группы пользователь каталог active directory ldap", icon: "users", roles: ["security", "admin"], group: "Защита и уязвимости" },
  { title: "Неиспользуемые учётные записи домена", to: "/adaudit?tab=activity", kw: "неиспользуемые неактивные давно не входили последний вход lastlogon заблокированные", icon: "key", roles: ["security", "admin"], group: "Защита и уязвимости" },
  { title: "Инвентаризация: оборудование", to: "/inventory/assets", kw: "реестр оборудования учётные единицы инвентарный номер серийный номер карточка имущества", icon: "monitor", group: "Инвентаризация" },
  { title: "Инвентаризация: автозаполнение", to: "/inventory/settings?tab=automation", kw: "автозаполнение пустые поля пользователь сотрудник расположение ответственный правила", icon: "sliders", roles: ROLE_ADMIN, group: "Инвентаризация" },
  { title: "Инвентаризация: имена компьютеров", to: "/inventory/settings?tab=names", kw: "префикс маска имя компьютера рабочие станции серверы регион город тип разделить правила", icon: "sliders", roles: ROLE_ADMIN, group: "Инвентаризация" },
  { title: "Инвентаризация: документы и акты", to: "/inventory/docs", kw: "акт выдачи возврата приёма-передачи перемещение накладная ремонт списание работы печатная форма", icon: "file", group: "Инвентаризация" },
  { title: "Инвентаризация: местоположения", to: "/inventory/locations", kw: "регион город адрес здание этаж помещение кабинет рабочее место стойка серверная склад", icon: "sitemap", group: "Инвентаризация" },
  { title: "Инвентаризация: сотрудники и закреплённое", to: "/inventory/people", kw: "сотрудник пользователь владелец ответственный мол оборудование сотрудника увольнение", icon: "users", group: "Инвентаризация" },
  { title: "Инвентаризация: лицензии ПО", to: "/inventory/licenses", kw: "лицензии программ ключ активации срок действия назначение установки нехватка", icon: "key", group: "Инвентаризация" },
  { title: "Инвентаризация: отчёты", to: "/inventory/reports", kw: "реестр отчёт по сотрудникам ответственным местоположениям склад ремонт гарантия списание стоимость история перемещений дубли", icon: "download", group: "Инвентаризация" },
  { title: "Инфраструктура: серверы, ВМ, сеть, сверка источников", to: "/inventory/infra", kw: "инфраструктура серверы виртуальные машины гипервизор кластер zabbix мониторинг vsphere proxmox ovirt zvirt hyper-v netbox ip-адреса подсети vlan стойки резервное копирование расхождения сверка источников вывод из эксплуатации", icon: "server", group: "Инвентаризация" },
  { title: "Инвентаризация: склад и поступления", to: "/inventory/stock", kw: "склад поступление приёмка заказ резерв свободное оборудование комплектующие", icon: "package", group: "Инвентаризация" },
  { title: "Инвентаризация: сверка наличия со сканированием", to: "/inventory/counts", kw: "инвентаризация сверка наличия сканирование помещения не найдено расхождения опись автономный режим без связи", icon: "checkCircle", group: "Инвентаризация" },
  { title: "Инвентаризация: сканирование QR и штрихкодов", to: "/inventory/scan", kw: "сканер qr штрихкод этикетка камера телефон найти по коду", icon: "target", group: "Инвентаризация" },
  { title: "Инвентаризация: справочники и свойства", to: "/inventory/refs", kw: "типы оборудования производители модели статусы поставщики сервисные организации подразделения филиалы дополнительные свойства поля", icon: "layers", group: "Инвентаризация" },
  { title: "Сетевое обнаружение: найти устройства в подсетях", to: "/inventory/infra?tab=netscan", kw: "сетевая инвентаризация сканирование сети подсети обнаружение устройств принтеры компьютеры серверы неучтённые узлы", icon: "search", group: "Инвентаризация" },
  { title: "Инвентаризация: импорт Excel/CSV", to: "/inventory/import", kw: "импорт excel csv загрузка таблицы сопоставление столбцов шаблон пример", icon: "upload", group: "Инвентаризация" },
  { title: "Подключения LDAPS", to: "/admin?tab=sources&kind=ldap", kw: "ldap active directory домен вход сертификаты ca", icon: "key", roles: ROLE_ADMIN, group: "Администрирование · Подключения и источники" },
  { title: "Источники инфраструктуры", to: "/admin?tab=sources&kind=infra", kw: "zabbix vmware vcenter vsphere hyper-v vmm scvmm proxmox ovirt zvirt netbox интеграции api", icon: "server", roles: ROLE_ADMIN, group: "Администрирование · Подключения и источники" },
  { title: "Источники базы уязвимостей", to: "/admin?tab=sources&kind=vdb", kw: "nvd osv kev бду фстэк endoflife eol обновление", icon: "vault", roles: ROLE_ADMIN, group: "Администрирование · Подключения и источники" },
  { title: "Географические базы", to: "/admin?tab=sources&kind=geoip", kw: "GeoIP GeoLite DB-IP City ASN карта обновление", icon: "target", roles: ROLE_ADMIN, group: "Администрирование · Подключения и источники" },
  { title: "Подключение SMTP", to: "/admin?tab=sources&kind=smtp", kw: "почта smtp подключение сервер отправка отчётов", icon: "mail", roles: ROLE_ADMIN, group: "Администрирование · Подключения и источники" },
  { title: "Правила доступа каталога", to: "/admin?tab=users&view=directory", kw: "назначение роли пользователям и группам AD LDAP вход", icon: "users", roles: ROLE_ADMIN, group: "Администрирование · Пользователи и доступ" },
  { title: "Импорт BI-выгрузки", to: "/admin?tab=sources&kind=bi", kw: "импорт bi выгрузка excel smb структура проверить запустить", icon: "upload", roles: ROLE_ADMIN, group: "Администрирование · Подключения и источники" },
  { title: "Уязвимости компонентов Windows", to: "/vulnerabilities?tab=windows", kw: "серверы службы роли оценка бюллетени Microsoft MSRC CVE IIS .NET KB", icon: "bug", group: "Уязвимости" },
  { title: "Новая проверка версий программ", to: "/reports", kw: "проверка версий устаревшие версии программ отчёт аудит", icon: "file", group: "Отчёты" },
  { title: "Моя тема оформления", to: "/appearance", kw: "тема оформления night glass grove aurora цвет", icon: "sun", group: "Личное" },
  { title: "Безопасность учётной записи", to: "/security", kw: "пароль смена пароля двухфакторная 2fa totp резервные коды", icon: "key", group: "Личное" },
];

// ------------------------------------------------------------------------------------------------ быстрый доступ
export interface QuickAction { id: string; title: string; hint: string; icon: IconName; to?: string; search?: "hosts" | "software" | "users" | "vuln"; roles?: Role[]; hier?: boolean }
export const QUICK_ACTIONS: QuickAction[] = [
  { id: "find-host", title: "Найти компьютер", hint: "по имени, IP или группе", icon: "monitor", search: "hosts" },
  { id: "find-software", title: "Найти программу", hint: "версии и где установлена", icon: "layers", search: "software" },
  { id: "find-user", title: "Найти пользователя", hint: "владелец и устройства", icon: "users", search: "users" },
  { id: "find-vuln", title: "Найти уязвимость или CVE", hint: "CVE, KLA, БДУ", icon: "bug", search: "vuln" },
  { id: "protection", title: "Состояние защиты", hint: "проблемы Kaspersky по компьютерам", icon: "shieldPulse", to: "/protection" },
  { id: "employee-protection", title: "Антивирусная защита сотрудников", hint: "охват защиты и сотрудники, по которым требуется проверка", icon: "users", to: "/employee-protection", roles: ["security", "admin"] },
  { id: "problem-hosts", title: "Проблемные компьютеры", hint: "защита не работает", icon: "alert", to: "/protection?problem=rtp_off" },
  { id: "devices", title: "Устройства и владельцы", hint: "кто чем пользуется", icon: "users", to: "/devices" },
  { id: "zones", title: "Зоны ответственности", hint: "ответственные и состояние зон", icon: "grid", to: "/zones" },
  { id: "pentest", title: "Результаты Pentest", hint: "задания и находки", icon: "target", to: "/pentest", roles: ["analyst", "security", "admin"] },
  { id: "bi-match", title: "Сопоставление BI и KSC", hint: "расхождения и решения", icon: "branch", to: "/devices?tab=match" },
  { id: "vulns", title: "Уязвимости", hint: "найденные KSC и их исправления", icon: "bug", to: "/vulnerabilities" },
  { id: "hunt", title: "CVE Hunt", hint: "целевой поиск уязвимости", icon: "search", to: "/hunt", roles: ["analyst", "security", "admin"] },
  { id: "events", title: "События безопасности", hint: "угрозы и обнаружения", icon: "bell", to: "/events" },
  { id: "eol", title: "EOL", hint: "ПО и ОС без поддержки", icon: "clock", to: "/eol" },
  { id: "hier", title: "Иерархия предприятия", hint: "структура и отчёты", icon: "sitemap", to: "/hierarchy", hier: true },
  { id: "reports", title: "Отчёты", hint: "готовые и новые", icon: "file", to: "/reports" },
  { id: "inventory", title: "Инвентаризация", hint: "учёт оборудования и документы", icon: "package", to: "/inventory" },
  { id: "inv-scan", title: "Найти по QR или номеру", hint: "сканирование этикетки", icon: "target", to: "/inventory/scan" },
  { id: "overview", title: "Обзор инфраструктуры", hint: "сводные показатели", icon: "home", to: "/overview" },
  { id: "admin-sources", title: "Источники данных", hint: "KSC, AD, мониторинг и другие подключения", icon: "database", to: "/admin?tab=sources", roles: ["admin"] },
  { id: "admin-system", title: "Техническое состояние", hint: "службы, задания, ошибки", icon: "gauge", to: "/admin?tab=system", roles: ["admin"] },
  { id: "admin-audit", title: "Журнал действий", hint: "кто и что сделал", icon: "history", to: "/admin?tab=audit", roles: ["admin"] },
];
/** Стартовые наборы: что видит пользователь до персональной настройки (с учётом ролей). */
export const DEFAULT_ITEMS: Record<Role, string[]> = {
  viewer: ["find-host", "find-software", "find-vuln", "protection", "problem-hosts", "vulns", "devices", "zones"],
  analyst: ["find-host", "find-software", "find-user", "find-vuln", "protection", "problem-hosts", "devices", "bi-match", "zones", "pentest"],
  security: ["find-host", "find-software", "find-user", "find-vuln", "protection", "problem-hosts", "devices", "bi-match", "zones", "pentest", "hunt"],
  admin: ["find-host", "find-software", "find-user", "find-vuln", "protection", "problem-hosts", "devices", "bi-match", "zones", "pentest", "admin-sources", "admin-system"],
};

export interface QuickReportDef { id: string; title: string; hint: string; icon: IconName; kind?: QuickKind; params: Record<string, unknown>; options: QuickScopeOpts; section: string; roles?: Role[]; needsSource?: boolean }
/** Готовые отчёты — только реально существующие виды. С `kind` — «Настроить» открывает тот же конструктор с фильтрами; без `kind` отчёт строится в самом разделе (нужен выбор программы, зоны или подразделения), карточка ведёт туда. */
export const QUICK_REPORTS: QuickReportDef[] = [
  { id: "r-employee-protection", title: "Антивирусная защита сотрудников", hint: "охват защиты по сотрудникам, подразделениям и устройствам", icon: "users", kind: "quick_employee_protection", params: { view: "employees" }, options: { scope: false }, section: "/employee-protection", roles: ["security", "admin"] },
  { id: "r-rtp", title: "Компьютеры без работающей защиты", hint: "постоянная защита остановлена", icon: "shieldPulse", kind: "quick_protection", params: { problem: "rtp_off" }, options: { scope: true, zoneFilter: true }, section: "/protection?problem=rtp_off", needsSource: true },
  { id: "r-noav", title: "Компьютеры без антивируса", hint: "нет продукта Kaspersky", icon: "alert", kind: "quick_protection", params: { problem: "no_av" }, options: { scope: true, zoneFilter: true }, section: "/protection?problem=no_av", needsSource: true },
  { id: "r-bases", title: "Компьютеры с устаревшими базами", hint: "базы старше порога", icon: "clock", kind: "quick_protection", params: { problem: "bases_old" }, options: { scope: true, zoneFilter: true }, section: "/protection?problem=bases_old", needsSource: true },
  { id: "r-vulns", title: "Компьютеры с выявленными уязвимостями", hint: "критические по данным KSC", icon: "bug", kind: "quick_vulns", params: { severity: "critical" }, options: { scope: true, severity: true, patchable: true }, section: "/vulnerabilities", needsSource: true },
  { id: "r-cve-list", title: "Проверить уязвимости", hint: "по номерам CVE, БДУ: в подсетях, зонах, на компьютерах", icon: "vault", kind: "quick_extvulns", params: {}, options: { scope: true, ext: true, vulns: true, area: true }, section: "/vdb", roles: ["analyst", "security", "admin"], needsSource: true },
  { id: "r-hosts", title: "Компьютеры: состояние, ПО, уязвимости", hint: "все компьютеры источника", icon: "monitor", kind: "quick_hosts", params: {}, options: { sections: true, scope: true }, section: "/hosts", needsSource: true },
  { id: "r-soft", title: "Программы и их версии", hint: "где установлено, какие версии", icon: "layers", params: {}, options: {}, section: "/software", needsSource: true },
  { id: "r-os", title: "Операционные системы и сборки", hint: "версии ОС и компьютеры по данным KSC", icon: "monitor", kind: "quick_catalog", params: { view: "os" }, options: { scope: false }, section: "/software?tab=os", needsSource: true },
  { id: "r-devices", title: "Устройства и пользователи", hint: "кто и где работал", icon: "users", kind: "quick_devices", params: {}, options: { scope: false }, section: "/devices" },
  { id: "r-sessions", title: "Кто сейчас в системе", hint: "текущие входы по данным KSC", icon: "users", kind: "quick_sessions", params: { online_only: true }, options: { scope: false }, section: "/devices?tab=now" },
  { id: "r-owners", title: "Устройства и владельцы (BI)", hint: "владельцы по выгрузке BI", icon: "users", kind: "quick_bi", params: { view: "owners" }, options: { scope: false, bi: true }, section: "/devices?tab=bi", roles: ["analyst", "security", "admin"] },
  { id: "r-bi-disc", title: "Расхождения BI и KSC", hint: "противоречия и неоднозначные", icon: "branch", kind: "quick_bi", params: { view: "discrepancies" }, options: { scope: false, bi: true }, section: "/devices?tab=match", roles: ["analyst", "security", "admin"] },
  { id: "r-eol", title: "EOL в инфраструктуре", hint: "ПО и ОС без поддержки", icon: "clock", kind: "quick_eol", params: {}, options: { scope: false, eol: true, zoneFilter: true }, section: "/eol" },
  { id: "r-detections", title: "Топ-10 ПК по срабатываниям", hint: "рейтинг устройств и виды срабатываний за выбранный период", icon: "bell", params: {}, options: {}, section: "/events?tab=detections", roles: ["analyst", "security", "admin"] },
  { id: "r-events", title: "События безопасности", hint: "за 7 суток", icon: "bell", kind: "quick_events", params: { days: 7 }, options: { period: true, scope: false }, section: "/events", needsSource: true },
  { id: "r-overview", title: "Сводка инфраструктуры", hint: "показатели главной страницы", icon: "home", kind: "quick_overview", params: {}, options: { scope: false }, section: "/overview", needsSource: true },
  { id: "r-kes-patch", title: "Ошибки обновления KES", hint: "устройства с ошибками несовместимости за выбранный период", icon: "alert", kind: "quick_overview", params: { metric: "kes_patch", days: 30 }, options: { period: true, scope: false }, section: "/overview", needsSource: true },
  { id: "r-hunt", title: "Результаты CVE Hunt", hint: "история заданий", icon: "search", kind: "quick_hunt", params: { view: "jobs" }, options: { scope: false }, section: "/hunt", roles: ["analyst", "security", "admin"] },
  { id: "r-pentest", title: "Результаты Pentest", hint: "задания и находки", icon: "target", kind: "quick_pentest", params: { view: "jobs" }, options: { scope: false }, section: "/pentest", roles: ["analyst", "security", "admin"] },
  { id: "r-zones", title: "Зоны ответственности", hint: "состояние безопасности зон", icon: "grid", params: {}, options: {}, section: "/zones" },
  { id: "r-adaudit", title: "Аудит домена: сводка для руководства", hint: "последняя проверка учётных записей AD", icon: "key", kind: "quick_adaudit", params: { view: "summary" }, options: { scope: false }, section: "/adaudit", roles: ["security", "admin"] },
  { id: "r-inv", title: "Реестр ИТ-оборудования", hint: "учётные карточки инвентаризации", icon: "package", kind: "quick_inv", params: { view: "registry" }, options: { scope: false }, section: "/inventory/assets", roles: ["analyst", "security", "admin"] },
  { id: "r-inv-warranty", title: "Истекающая гарантия", hint: "оборудование с гарантией на исходе", icon: "clock", kind: "quick_inv", params: { view: "warranty" }, options: { scope: false }, section: "/inventory/assets?warranty=soon", roles: ["analyst", "security", "admin"] },
  { id: "r-hier", title: "Структура организации", hint: "готовые отчёты по иерархии", icon: "sitemap", params: {}, options: {}, section: "/hierarchy", roles: ["analyst", "security", "admin"] },
];
export const DEFAULT_REPORTS: Record<Role, string[]> = {
  viewer: ["r-rtp", "r-bases", "r-vulns", "r-hosts", "r-devices", "r-eol"],
  analyst: ["r-rtp", "r-bases", "r-vulns", "r-soft", "r-owners", "r-bi-disc", "r-zones", "r-hunt", "r-pentest"],
  security: ["r-rtp", "r-bases", "r-vulns", "r-soft", "r-owners", "r-bi-disc", "r-zones", "r-hunt", "r-pentest", "r-adaudit"],
  admin: ["r-rtp", "r-bases", "r-vulns", "r-soft", "r-owners", "r-bi-disc", "r-zones", "r-hunt", "r-pentest", "r-adaudit"],
};

export const roleOk = (roles: Role[] | undefined, role: string) => !roles || (roles as string[]).includes(role);
