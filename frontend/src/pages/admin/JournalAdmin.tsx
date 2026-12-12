import { AdminReportButton } from "../../components/QuickReport";
import { Link, useSearchParams } from "react-router-dom";
import { useEffect, useState } from "react";
import { api, type AuditRow, type JournalRow } from "../../api";
import { useColumnFilters, type ColumnFilter } from "../../components/ColumnFilters";
import { FilterBar } from "../../components/FilterBar";
import { ConfirmDialog } from "../../components/Dialogs";
import { Icon } from "../../components/Icons";
import { ListFoot, VirtualRows, useInfinite, type Chunk } from "../../components/Infinite";
import { useTableOrder } from "../../components/TableSort";
import { useToast } from "../../components/Toast";
import { Empty, SkelRows, SortTh } from "../../components/ui";
import { fmt } from "../../util";

const LEVEL: Record<string, [string, string]> = { debug: ["отладка", "outline"], info: ["сведения", ""], warn: ["предупреждение", "warn"], error: ["ошибка", "err"] };
const CATEGORY: Record<string, string> = { auth: "Вход", ksc: "Источники KSC", report: "Отчёты", catalog: "Каталог программ", worker: "Фоновые задачи", admin: "Администрирование", system: "Система", bi: "BI-выгрузки", hier: "Иерархия предприятия", adaudit: "Аудит домена" };
const RANGES: [string, string][] = [["1h", "За час"], ["24h", "За сутки"], ["7d", "За 7 дней"], ["30d", "За 30 дней"], ["all", "За всё время"]];
const JOURNAL_HEADERS = [["at", "Время"], ["level", "Уровень"], ["category", "Категория"], ["event", "Событие"],
  ["user", "Пользователь"], ["source", "Источник"], ["message", "Сообщение"], ["duration_ms", "мс"]];
const AUDIT_HEADERS = [["at", "Время"], ["actor", "Кто"], ["action", "Действие"], ["target", "Объект"],
  ["details", "Подробности"], ["result", "Результат"], ["ip", "IP"], ["duration_ms", "мс"]];

const LOG_COLUMNS: ColumnFilter[] = [
  { key: "ip", label: "IP-адрес" }, { key: "ms_min", end: "ms_max", label: "Длительность, мс", type: "number" },
];
const JOURNAL_COLUMNS: ColumnFilter[] = [
  { key: "event_q", label: "Код события" }, { key: "user_q", label: "Пользователь" }, { key: "source_q", label: "Источник" },
  { key: "message_q", label: "Сообщение" }, ...LOG_COLUMNS,
];
const AUDIT_COLUMNS: ColumnFilter[] = [
  { key: "actor_q", label: "Кто" }, { key: "target_q", label: "Тип или идентификатор объекта" }, { key: "details_q", label: "Подробности" },
  { key: "result", label: "Результат", options: [["success", "Успех"], ["denied", "Отказ"], ["error", "Ошибка"]] }, ...LOG_COLUMNS,
];
const isoTime = (value: string) => {
  const time = new Date(value);
  return value && Number.isFinite(time.getTime()) ? time.toISOString() : undefined;
};

/** Журнал событий: входы, подключения к SQL Server, формирование отчётов, ошибки. Секреты и полные SQL-строки в журнал не попадают. */
// журнал действий: код «объект.действие» → понятная подпись; код остаётся второй строкой (по нему ищут и фильтруют)
const AUDIT_OBJ: Record<string, string> = { auth: "Вход", bi: "BI", catalog: "Каталог", check: "Сохранённая проверка", components: "Компоненты", devices: "Устройства", eol: "EOL", hunt: "CVE Hunt",
  journal: "Журнал", ldap: "LDAPS", license: "Лицензии", logs: "Журналы", mail: "Рассылка", pentest: "Pentest", report: "Отчёт", rule: "Правило группировки", source: "Источник KSC", template: "Шаблон отчёта",
  triage: "Решение по уязвимости", user: "Пользователь", vdb: "База уязвимостей", zone: "Зона" };
const AUDIT_VERB: Record<string, string> = { login: "вход", logout: "выход", create: "создание", update: "изменение", delete: "удаление", test: "проверка подключения", download: "скачивание", cancel: "отмена",
  run: "запуск", start: "запуск", request: "запуск импорта", upload: "загрузка файла", rebuild: "пересборка", recalc: "пересчёт", check: "проверка", poll: "опрос", purge: "очистка", settings: "настройки",
  set: "изменение", sync: "обновление", restore: "восстановление", retry: "повтор", pin: "закрепление", unpin: "открепление", refresh: "обновление", repeat: "повтор", export: "выгрузка", import: "загрузка",
  confirm: "подтверждение", reject: "отклонение", link: "связь с устройством", oval: "проверка OVAL", pool: "объединение в пул", manual_add: "ручной ввод", password_reset: "сброс пароля",
  totp_enable: "включение 2FA", totp_disable: "отключение 2FA", totp_reset: "сброс 2FA", totp_failed: "неверный код 2FA", mapping: "соответствие", mapping_delete: "удаление соответствия",
  reset_builtin: "сброс встроенных", cert_add: "добавление сертификата", cert_delete: "удаление сертификата", check_login: "проверка входа", rule_create: "создание правила", rule_update: "изменение правила",
  rule_delete: "удаление правила", secret_delete: "удаление секрета" };
const AUDIT_EXACT: Record<string, string> = { "auth.login": "Вход в систему", "auth.logout": "Выход из системы", "auth.totp_enable": "2FA: включение", "auth.totp_disable": "2FA: отключение",
  "auth.totp_reset": "2FA: сброс", "auth.totp_failed": "2FA: неверный код" };
const actionRu = (code: string) => { if (AUDIT_EXACT[code]) return AUDIT_EXACT[code]; const p = code.split("."); const verb = AUDIT_VERB[p[p.length - 1]]; return AUDIT_OBJ[p[0]] && verb ? `${AUDIT_OBJ[p[0]]}: ${verb}` : code; };
const detailsText = (d: unknown) => (d && typeof d === "object" ? Object.entries(d as Record<string, unknown>).filter(([, v]) => v !== null && v !== "" && v !== undefined)
  .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`).join(" · ").slice(0, 220) : "");

export function JournalAdmin() {
  const [q, setQ] = useState(""); const [level, setLevel] = useState(""); const [category, setCategory] = useState(""); const [range, setRange] = useState("24h");
  const [since, setSince] = useState(""); const [until, setUntil] = useState("");
  const [applied, setApplied] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const [purge, setPurge] = useState(false);
  const [toast, show] = useToast();
  const columns = useColumnFilters("journal", JOURNAL_COLUMNS);
  const [, setParams] = useSearchParams();
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 300); return () => window.clearTimeout(t); }, [q]);
  const filters = { q: applied, level, category, range: range === "custom" ? "all" : range,
    since: range === "custom" ? isoTime(since) : undefined, until: range === "custom" ? isoTime(until) : undefined };
  const { sort, desc, onSort } = useTableOrder("at", true);
  const selection = { ...columns.values, table_sort: sort, table_desc: Number(desc) };
  const list = useInfinite<JournalRow>("journal", [filters, selection], (offset, limit) => api.admin.journal({ ...filters, ...selection, offset, limit }) as unknown as Promise<Chunk<JournalRow>>);
  const data = list.extra as { errors_24h?: number } | null;
  const chips = [...columns.chips,
    ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []),
    ...(level ? [{ id: "level", label: level === "warn" ? "Предупреждения и ошибки" : LEVEL[level === "warn_only" ? "warn" : level][0], onRemove: () => setLevel("") }] : []),
    ...(category ? [{ id: "category", label: CATEGORY[category] ?? category, onRemove: () => setCategory("") }] : []),
    ...(range !== "24h" ? [{ id: "range", label: RANGES.find(([key]) => key === range)?.[1] ?? "Свой период", onRemove: () => setRange("24h") }] : [])];
  const reset = () => {
    setQ(""); setLevel(""); setCategory(""); setRange("24h"); setSince(""); setUntil("");
    setParams((p) => { columns.clear(p); return p; }, { replace: true });
  };
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Сообщение, событие, пользователь, источник или код запроса", label: "Поиск по журналу" }}
        primary={<>
          <select value={range} onChange={(e) => setRange(e.target.value)} aria-label="Период" className="w-auto">{RANGES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}<option value="custom">Свой период…</option></select>
          {range === "custom" && <><input type="datetime-local" className="w-auto" value={since} max={until || undefined} onChange={(e) => setSince(e.target.value)} aria-label="С" />
            <input type="datetime-local" className="w-auto" value={until} min={since || undefined} onChange={(e) => setUntil(e.target.value)} aria-label="По" /></>}
          <select value={level} onChange={(e) => setLevel(e.target.value)} aria-label="Уровень" className="w-auto"><option value="">Все уровни</option><option value="warn">Предупреждения и ошибки</option><option value="warn_only">Только предупреждения</option><option value="error">Только ошибки</option><option value="info">Сведения</option><option value="debug">Отладка</option></select>
          <label className="field inline"><span className="sr-only">Код компонента</span><input list="journal-categories" value={category}
            onChange={(e) => setCategory(e.target.value)} maxLength={24} placeholder="Все компоненты" />
            <datalist id="journal-categories">{Object.entries(CATEGORY).map(([k, v]) => <option key={k} value={k} label={v} />)}</datalist>
          </label>
        </>} more={columns.controls} moreActive={columns.chips.length} chips={chips} onReset={reset}
        count={{ n: list.initial ? null : list.total, noun: ["событие", "события", "событий"] }} onRefresh={list.reload} refreshing={list.refreshing}
        extra={<><Link className="link-btn small" to="/admin?tab=logs&type=journal">Настройки хранения</Link>
          <AdminReportButton view="journal" title="журнал событий" className="btn primary mini report-btn"
            disabled={q !== applied || columns.editing || list.refreshing} params={{ ...filters, journal_columns: selection }} /></>} />
      {data && (data.errors_24h ? <div className="alert error"><Icon name="alert" /><div className="alert-body">За последние сутки ошибок: <b>{data.errors_24h}</b>. <button className="link-btn" onClick={() => { setLevel("error"); setRange("24h"); }}>Показать только их</button></div></div>
        : <div className="alert ok"><Icon name="checkCircle" /><div className="alert-body">За последние сутки ошибок нет.</div></div>)}
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={6} /> : (
          <table className="table compact virt">
            <thead><tr>{JOURNAL_HEADERS.map(([key, label]) => <SortTh key={key} k={key} label={label} sort={sort} desc={desc} onSort={onSort} className={key === "duration_ms" ? "num" : ""} />)}</tr></thead>
            <tbody>
              <VirtualRows list={list} colSpan={8} estimate={34} row={(r) => { const [l, c] = LEVEL[r.level] ?? [r.level, ""]; return (
                <tr onClick={(e) => { if (!(e.target as HTMLElement).closest("pre")) setOpen(open === r.id ? null : r.id); }} className="clickable" aria-expanded={open === r.id}>
                  <td className="nowrap">{fmt(r.at)}</td><td><span className={`badge ${c}`}>{l}</span></td><td>{CATEGORY[r.category] ?? r.category}</td><td className="mono nowrap">{r.event}</td><td>{r.user ?? "—"}</td><td>{r.source ?? "—"}</td>
                  <td>{r.message ?? ""}{open === r.id && <div className="row-detail"><div className="small muted">Запись {r.id}{r.ip ? `, IP ${r.ip}` : ""}{r.request_id ? `, запрос ${r.request_id}` : ""}</div>{r.data ? <pre className="debug">{JSON.stringify(r.data, null, 2)}</pre> : null}</div>}</td>
                  <td className="num">{r.duration_ms ?? ""}</td></tr>); }} />
              {!list.items.length && !list.loading && <tr><td colSpan={8}><Empty icon="journal" title="Записей нет">За выбранный период по этим условиям событий не было.</Empty></td></tr>}
            </tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
      <p className="muted small mt-sm">Редкое действие: <button className="link-btn" onClick={() => setPurge(true)}>удалить записи старше срока хранения</button> (срок — в разделе «Общие настройки»).</p>
      {purge && <ConfirmDialog title="Применить срок хранения?" confirmLabel="Удалить старые записи" danger={false} body={<p>Записи старше срока хранения из раздела «Общие настройки» будут удалены сейчас.</p>} onClose={() => setPurge(false)} onConfirm={async () => { const r = await api.admin.journalPurge(); show(`Удалено записей: ${r.deleted}`); list.reload(); }} />}
      {toast}
    </>
  );
}

/** Журнал действий пользователей: кто, что, когда, с каким результатом. */
export function AuditAdmin() {
  const [q, setQ] = useState(""); const [action, setAction] = useState(""); const [applied, setApplied] = useState({ q: "", action: "" });
  const [since, setSince] = useState(""); const [until, setUntil] = useState("");
  const columns = useColumnFilters("audit", AUDIT_COLUMNS);
  const [, setParams] = useSearchParams();
  useEffect(() => { const t = window.setTimeout(() => setApplied({ q, action }), 300); return () => window.clearTimeout(t); }, [q, action]);
  const filters = { ...applied, since: isoTime(since), until: isoTime(until) };
  const { sort, desc, onSort } = useTableOrder("at", true);
  const selection = { ...columns.values, table_sort: sort, table_desc: Number(desc) };
  const list = useInfinite<AuditRow>("audit", [filters, selection], (offset, limit) => api.admin.audit({ ...filters, ...selection, offset, limit }) as unknown as Promise<Chunk<AuditRow>>);
  const periodChips = [since && { id: "since", label: `Время с ${fmt(isoTime(since))}`, onRemove: () => setSince("") }, until && { id: "until", label: `Время по ${fmt(isoTime(until))}`, onRemove: () => setUntil("") }].filter((x) => !!x);
  const reset = () => {
    setQ(""); setAction(""); setSince(""); setUntil("");
    setParams((p) => { columns.clear(p); return p; }, { replace: true });
  };
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Кто, действие, объект или код запроса", label: "Поиск по действиям" }}
        primary={<input className="mono w-md" value={action} onChange={(e) => setAction(e.target.value)} maxLength={80} placeholder="Код действия, например report." aria-label="Код действия начинается с" />}
        more={<>{columns.controls}
          <label className="field">Время с<input type="datetime-local" value={since} max={until || undefined} onChange={(e) => setSince(e.target.value)} /></label>
          <label className="field">Время по<input type="datetime-local" value={until} min={since || undefined} onChange={(e) => setUntil(e.target.value)} /></label></>}
        moreActive={columns.chips.length + periodChips.length} chips={[...columns.chips, ...periodChips,
          ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(action ? [{ id: "action", label: `Действие: ${action}`, onRemove: () => setAction("") }] : [])]}
        onReset={reset} count={{ n: list.initial ? null : list.total, noun: ["действие", "действия", "действий"] }} onRefresh={list.reload} refreshing={list.refreshing}
        extra={<><Link className="link-btn small" to="/admin?tab=logs&type=audit">Настройки хранения</Link>
          <AdminReportButton view="audit" title="журнал действий" className="btn primary mini report-btn"
            disabled={q !== applied.q || action !== applied.action || columns.editing || list.refreshing} params={{ ...filters, audit_columns: selection }} /></>} />
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={6} /> : (
          <table className="table compact virt">
            <thead><tr>{AUDIT_HEADERS.map(([key, label]) => <SortTh key={key} k={key} label={label} sort={sort} desc={desc} onSort={onSort} className={key === "duration_ms" ? "num" : ""} />)}</tr></thead>
            <tbody>
              <VirtualRows list={list} colSpan={8} estimate={36} row={(r) => <tr><td className="nowrap">{fmt(r.at)}</td><td>{r.actor}</td><td><span className="nowrap">{actionRu(r.action)}</span><span className="sub mono">{r.action}</span></td><td>{r.target_type}<span className="sub mono nowrap" title={r.target_id}>{r.target_id.slice(0, 12)}</span></td><td className="small audit-details" title={r.details ? JSON.stringify(r.details) : undefined}>{detailsText(r.details)}{r.request_id && <span className="sub mono" title="Код запроса">{r.request_id}</span>}</td>
                <td>{r.result === "success" ? <span className="badge ok">успех</span> : <span className="badge warn">{r.result === "denied" ? "отказ" : "ошибка"}</span>}</td><td className="mono small nowrap">{r.ip ?? ""}</td><td className="num">{r.duration_ms ?? ""}</td></tr>} />
              {!list.items.length && !list.loading && <tr><td colSpan={8}><Empty icon="history" title="Записей нет">Измените условия поиска.</Empty></td></tr>}
            </tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
    </>
  );
}
