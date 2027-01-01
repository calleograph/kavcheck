import { Suspense, lazy } from "react";
import { Navigate, useSearchParams } from "react-router-dom";
import type { Ctx } from "../App";
import { ADMIN_TABS } from "../navModel";
import { PageHead, SkelRows } from "../components/ui";
import { AuditAdmin, JournalAdmin } from "./admin/JournalAdmin";
const SourcesAdmin = lazy(() => import("./admin/SourcesAdmin"));
const LicensesAdmin = lazy(() => import("./admin/LicensesAdmin"));
const PentestAdmin = lazy(() => import("./admin/PentestAdmin"));
const ApiAdmin = lazy(() => import("./admin/ApiAdmin"));
const LlmAdmin = lazy(() => import("./admin/LlmAdmin"));
const ChecksAdmin = lazy(() => import("./admin/ChecksAdmin"));
const UsersAdmin = lazy(() => import("./admin/UsersAdmin"));
const GeneralAdmin = lazy(() => import("./admin/GeneralAdmin"));
const CatalogAdmin = lazy(() => import("./admin/CatalogAdmin"));
const UpdatesAdmin = lazy(() => import("./admin/UpdatesAdmin"));
const TechAdmin = lazy(() => import("./admin/TechAdmin"));
const ZonesAdmin = lazy(() => import("./admin/ZonesAdmin"));
const MailAdmin = lazy(() => import("./admin/MailAdmin"));
const OrgAdmin = lazy(() => import("./admin/OrgAdmin"));
const CacheAdmin = lazy(() => import("./admin/CacheAdmin"));
const EolAdmin = lazy(() => import("./admin/EolAdmin"));
const LogsAdmin = lazy(() => import("./admin/LogsAdmin"));
const ComponentsAdmin = lazy(() => import("./admin/ComponentsAdmin"));
const HierarchyAdmin = lazy(() => import("./admin/HierarchyAdmin"));
const AdAuditAdmin = lazy(() => import("./admin/AdAuditAdmin"));

const LEDE: Record<string, string> = {
  system: "Исправна ли сама система: сервер, контейнеры, фоновые задания и очереди, PostgreSQL, источники KSC и BI, Pentest, версии компонентов и ошибки — что происходит внутри и где искать причину.",
  sources: "Подключения к KSC, BI, каталогам и инфраструктуре, внешние базы данных и почта. Рабочие разделы используют сохранённые источники.",
  users: "Учётные записи, доступ к источникам KSC и правила назначения ролей для пользователей каталога.",
  admins: "Локальные администраторы и правила назначения роли администратора пользователям и группам Active Directory.",
  hier: "Раздел «Иерархия. Предприятие»: источник адресной книги (подключение LDAPS), расписание сбора, доступ по ролям, правила очистки и названия подразделений, история снимков.",
  general: "Какие компьютеры показывать в рабочих разделах, сроки хранения и ограничения отчётов.",
  zones: "Группы компьютеров по сетям и группам KSC с ответственными: создание, импорт из CSV, спорные компьютеры. Анализ зон — в разделе «Зоны ответственности».",
  zcache: "Ночной расчёт данных зон: расписание, ограничения ресурсов, состояние по источникам KSC, очередь заданий.",
  eolcfg: "Окончание поддержки ПО и ОС (EOL): что считать проблемой; опрос пользователей устройств: интервал, хранение, служебные учётные записи; пороги ядер CPU и ОЗУ для Linux-серверов.",
  mail: "Автоматическая отправка отчётов ответственным: расписания, история отправок, подключение к серверу почты.",
  org: "Название организации, подразделение, логотип и примечания для шапок и подвалов отчётов.",
  catalog: "Как записи реестра KSC объединяются в продукты и ветки: состояние каталога, ручные исправления, правила для опытных.",
  llm: "Подключения к языковым моделям, назначение модели по задачам, статистика запросов и диагностика.",
  ptchecks: "Pentest: движок Nuclei и шаблоны (версия, контрольная сумма, обновление), каталог проверок Nmap NSE и Nuclei с политикой безопасности и решениями администратора.",
  updates: "Версия KAV Checker, релизы GitHub, обновление, откат и резервные копии.",
  journal: "Входы, проверки и запросы к источникам, формирование отчётов, ошибки.",
  audit: "Кто, что и когда сделал в KAV Checker.",
  api: "Доступ внешних систем к данным KAV Checker: выдача и отзыв токенов публичного API.",
  adaudit: "Аудит домена: подключение (существующее LDAPS), расписание ежемесячной и квартальной проверки, сроки паролей по категориям, пороги активности и правила классификации учётных записей.",
  components: "Что установлено в KAV Checker, какие версии доступны у разработчиков и какие решения приняты по обновлению. Обновление приложения — только проверенным выпуском.",
  logs: "Сроки, объём, архивы и квота всех журналов: событий приложения, действий, выполнения заданий Pentest. Результаты сканирований этими настройками не затрагиваются.",
};

export default function AdminPage({ ctx }: { ctx: Ctx; version: string }) {
  const [sp, setSp] = useSearchParams();
  const previous = sp.get("tab");
  if (previous === "ldap" || previous === "vdb") {
    const next = new URLSearchParams(sp);
    next.set("tab", "sources");
    next.set("kind", previous);
    return <Navigate to={`/admin?${next}`} replace />;
  }
  if (previous === "mail" && sp.get("view") === "smtp") return <Navigate to="/admin?tab=sources&kind=smtp" replace />;
  const raw = sp.get("tab") === "rules" ? "catalog" : sp.get("tab");
  const tab = ADMIN_TABS.some((t) => t.id === raw) ? raw! : "system";
  const go = (id: string) => setSp({ tab: id });
  const label = ADMIN_TABS.find((t) => t.id === tab)!.label;
  return (
    <section>
      <PageHead title={label} lede={LEDE[tab]} />
      <Suspense fallback={<SkelRows rows={4} cols={4} />}>
      {tab === "system" && <TechAdmin onOpen={go} />}
      {tab === "sources" && <SourcesAdmin ctx={ctx} />}
      {tab === "licenses" && <LicensesAdmin sources={ctx.sources} />}
      {tab === "pentest" && <PentestAdmin />}
      {tab === "ptchecks" && <ChecksAdmin />}
      {tab === "llm" && <LlmAdmin />}
      {tab === "api" && <ApiAdmin ctx={ctx} />}
      {tab === "users" && <UsersAdmin ctx={ctx} />}
      {tab === "admins" && <UsersAdmin ctx={ctx} administrators />}
      {tab === "hier" && <HierarchyAdmin />}
      {tab === "adaudit" && <AdAuditAdmin />}
      {tab === "general" && <GeneralAdmin />}
      {tab === "zones" && <ZonesAdmin />}
      {tab === "zcache" && <CacheAdmin />}
      {tab === "eolcfg" && <EolAdmin />}
      {tab === "logs" && <LogsAdmin />}
      {tab === "components" && <ComponentsAdmin />}
      {tab === "mail" && <MailAdmin sources={ctx.sources} />}
      {tab === "org" && <OrgAdmin />}
      {tab === "catalog" && <CatalogAdmin />}
      {tab === "updates" && <UpdatesAdmin />}
      {tab === "journal" && <JournalAdmin />}
      {tab === "audit" && <AuditAdmin />}
      </Suspense>
    </section>
  );
}
