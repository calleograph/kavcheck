import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, type ApiError, type QuickCol, type QuickKind, type QuickPreview, type Template } from "../api";
import { fmt, num, plural } from "../util";
import { CompactList } from "./CompactList";
import { geoCreditProvider, GeoIpAttribution } from "./DbIpAttribution";
import { Modal } from "./Dialogs";
import { Icon } from "./Icons";
import { DetectionDonut } from "./Charts";
import { Dock, Segmented } from "./ui";
import { AreaFields, VulnList, type Area } from "./ReportScope";
import { ZoneField } from "./ZoneBits";
import { ZONE_CATEGORIES } from "../pages/zoneCats";

/** Выбор строк флажками: идентификаторы живут, пока открыта страница (между вкладками одного раздела — отдельные наборы). */
export function useRowSel<K extends string | number>() {
  const [ids, setIds] = useState<K[]>([]);
  const set = useMemo(() => new Set(ids), [ids]);
  return {
    ids, count: ids.length, has: (k: K) => set.has(k),
    toggle: (k: K) => setIds((cur) => (cur.includes(k) ? cur.filter((x) => x !== k) : [...cur, k])),
    // «выбрать все загруженные»: если все уже выбраны — снять их
    toggleMany: (keys: K[]) => setIds((cur) => { const s = new Set(cur); const all = keys.length > 0 && keys.every((k) => s.has(k)); return all ? cur.filter((k) => !keys.includes(k)) : [...cur, ...keys.filter((k) => !s.has(k))]; }),
    allOf: (keys: K[]) => keys.length > 0 && keys.every((k) => set.has(k)),
    someOf: (keys: K[]) => keys.some((k) => set.has(k)),
    clear: () => setIds([]),
  };
}

/** Панель над выбранными строками: количество, «Сформировать отчёт», снять выбор. */
export function ReportDock({ label, count, noun, canReport, onReport, onClear, disabled }: { label: string; count: number; noun: [string, string, string]; canReport: boolean; onReport: () => void; onClear: () => void; disabled?: boolean }) {
  if (!count) return null;
  return (
    <Dock label={label}>
      <span><b>{num(count)}</b> <span className="muted">{plural(count, ...noun)}</span></span>
      <button className="btn mini primary" onClick={onReport} disabled={disabled}><Icon name="file" size={15} />Сформировать отчёт</button>
      <button className="btn mini icon" onClick={onClear} aria-label="Снять выбор"><Icon name="close" size={15} /></button>
      {!canReport && <span className="muted small">Просмотр доступен, выгрузка — аналитику и администратору</span>}
    </Dock>
  );
}

/** Флажок «выбрать все загруженные» для заголовка таблицы. */
export function CheckAll({ all, some, onToggle, label = "Выбрать все загруженные", disabled }: { all: boolean; some: boolean; onToggle: () => void; label?: string; disabled?: boolean }) {
  return <th className="check"><input type="checkbox" aria-label={label} checked={all} disabled={disabled} ref={(el) => { if (el) el.indeterminate = !all && some; }} onChange={onToggle} /></th>;
}

const SEV_CLASS: Record<string, string> = { "Критическая": "crit", "Высокая": "high", "Предупреждение": "warn" };
function cell(c: QuickCol, v: string | number | null | undefined) {
  if (v === null || v === undefined || v === "") return <span className="muted">—</span>;
  if (c.type === "sev") return <span className={`sev ${SEV_CLASS[String(v)] ?? "warn"}`}>{v}</span>;
  if (c.type === "date") return <span className="nowrap">{fmt(String(v))}</span>;
  if (c.type === "num") return <span className="num">{typeof v === "number" ? num(v) : v}</span>;
  if (typeof v === "string" && v.includes("; ")) return <CompactList items={v.split("; ")} sep="; " />;       // списки значений в ячейке: три значения и «+N»; в файлах — полностью
  return c.type === "mono" ? <span className="mono small nowrap">{v}</span> : <>{v}</>;
}

export type QuickScopeOpts = { vulns?: boolean; area?: boolean; bi?: boolean; hunt?: boolean; levels?: boolean; period?: boolean; severity?: boolean; patchable?: boolean; scope?: boolean; sections?: boolean; ext?: boolean; zone?: boolean; zoneFilter?: boolean; eol?: boolean; hier?: boolean; ad?: boolean; hierDepts?: string[]; aside?: ReactNode };
const EXT_STATUSES: [string, string][] = [["confirmed", "Подтверждено источником"], ["potential", "Потенциально затронуто"], ["clarify", "Требуется уточнение"], ["insufficient", "Данных недостаточно"], ["fixed", "Исправлено (показать отдельно)"]];
const EOL_STATUSES: [string, string][] = [["eol", "Стандартная поддержка закончилась (EOL)"], ["extended", "Только расширенная (платная) поддержка"], ["upcoming", "Окончание поддержки приближается"], ["undetermined", "ОС: не удалось определить EOL (причина указана)"]];
export const BI_VIEWS: [string, string][] = [["owners", "Устройства и владельцы"], ["people", "Сотрудники BI"], ["matches", "Сопоставления BI и KSC"], ["history", "История принадлежности устройств"], ["unknown", "Неопределённые владельцы"], ["discrepancies", "Расхождения BI и KSC"], ["problems", "Проблемы защиты и контактные лица"]];
const SECTIONS: [string, string][] = [["protection", "Состояние защиты"], ["software", "Установленное ПО"], ["vulns", "Уязвимости"], ["eol", "EOL"], ["events", "События безопасности (30 суток)"], ["hardware", "Аппаратная часть"]];
const FORMATS: [string, string][] = [["xlsx", "Excel (XLSX)"], ["csv", "CSV"], ["pdf", "PDF"], ["html", "HTML для руководства"]];
const PREVIEW_SHOWN = 60;
const MAIN_COLS = ["name", "ip", "vuln_key", "found_by", "status_ru", "program", "fix"];      // кто, чем затронут, откуда известно, что делать
export const LEVELS: [string, string][] = [["critical", "Критические"], ["high", "Высокие"], ["medium", "Средние"], ["low", "Низкие"], ["info", "Информационные"]];
const SEV_NAMES = LEVELS.map((l) => l[0]);
/** Начальный выбор из условий страницы. Если уровни не заданы, остаются критические. */
export const defaultLevels = (base: Record<string, unknown>): string[] => {
  const selected = Array.isArray(base.levels) ? base.levels : String(base.severity ?? "").split(",");
  const fromPage = selected.map((x) => String(x).trim()).filter((x) => SEV_NAMES.includes(x));
  return fromPage.length ? fromPage : ["critical"];
};

/** Выбор уровней критичности отчёта: независимые галочки, «Выбрать все» и «Сбросить» (возврат к критическим). Общий для отчётов, данные которых имеют уровень критичности; на результаты в базе не влияет. */
export function SeverityLevels({ value, onChange, levels = LEVELS, def = ["critical"] }: { value: string[]; onChange: (v: string[]) => void; levels?: [string, string][]; def?: string[] }) {
  const toggle = (k: string, on: boolean) => onChange(on ? levels.map((l) => l[0]).filter((x) => value.includes(x) || x === k) : value.filter((x) => x !== k));
  return (
    <fieldset className="qr-levels" aria-label="Уровни критичности">
      <legend>Уровни критичности</legend>
      <div className="qr-levels-row">
        {levels.map(([k, l]) => <label key={k} className="check"><input type="checkbox" checked={value.includes(k)} disabled={value.length === 1 && value.includes(k)} onChange={(e) => toggle(k, e.target.checked)} /><span className={`dot-sev lv-${k}`} />{l}</label>)}
        <span className="qr-levels-btns"><button type="button" className="link-btn" onClick={() => onChange(levels.map((l) => l[0]))}>Выбрать все</button><button type="button" className="link-btn" onClick={() => onChange(def)}>Сбросить</button></span>
      </div>
      <p className="muted small">В отчёт, все его таблицы и показатели войдут только выбранные уровни. По умолчанию — критические. Общее число находок всех уровней показывается отдельно.</p>
    </fieldset>
  );
}

/** Затронутые компьютеры одной строкой (имена-ссылки на карточки); длинный список сворачивается. Список строится по строкам предпросмотра (до 1 000), полный — в файле. */
function AffectedHosts({ rows, total, expected, link, onClose }: { rows: Record<string, unknown>[]; total: number; expected: number | null; link: boolean; onClose: () => void }) {
  const [all, setAll] = useState(false);
  const hosts = useMemo(() => { const m = new Map<number, string>(); for (const r of rows) if (typeof r.host_id === "number" && typeof r.name === "string" && !m.has(r.host_id)) m.set(r.host_id, r.name); return [...m]; }, [rows]);
  if (!hosts.length) return null;
  const shown = all ? hosts : hosts.slice(0, 12);
  return (
    <div className="qr-hosts">
      <b>Затронутые компьютеры ({num(hosts.length)}):</b>{" "}
      {shown.map(([id, name], i) => <span key={id}>{link ? <Link to={`/hosts/${id}`} onClick={onClose} className="strong-link">{name}</Link> : name}{i < shown.length - 1 ? ", " : ""}</span>)}
      {hosts.length > shown.length && <> <button type="button" className="link-btn" onClick={() => setAll(true)}>Показать все</button></>}
      {all && hosts.length > 12 && <> <button type="button" className="link-btn" onClick={() => setAll(false)}>Свернуть</button></>}
      {rows.length < total && hosts.length !== expected && <span className="muted small"> · по первым {num(rows.length)} строкам предпросмотра; полный список — в файле</span>}
    </div>
  );
}

export const HIER_VIEWS: [string, [string, string][]][] = [
  ["Структура", [["tree", "Структура подчинения (с нарисованной схемой)"], ["people", "Сотрудники и руководители"], ["chain", "Карточка и цепочка руководителей"]]],
  ["Подразделения и руководители", [["depts", "Подразделения (и различные написания названий)"], ["managers", "Руководители: группы, ветки, глубина"]]],
  ["Проверки: требует проверки", [["roles", "Должности и роль в иерархии"], ["crossdept", "Подразделения и подчинённость"], ["dups", "Дубликаты и подозрительные карточки"], ["service", "Служебные и неполные карточки (что исключено)"], ["quality", "Качество данных иерархии"], ["problems", "Руководитель не указан или не найден"]]],
  ["История и книга", [["changes", "Изменения между выгрузками"], ["pack", "Все отчёты одной книгой Excel (вкладка на отчёт)"]]]];
const HIER_FILTERS: [string, string][] = [["branch", "Только выбранный руководитель"], ["q", "Только найденные по поиску"]];
const BUILDABLE = ["quick_vulns", "quick_hosts", "quick_protection", "quick_events", "quick_extvulns", "quick_eol", "quick_devices", "quick_overview", "quick_hunt", "quick_bi", "quick_hier", "quick_ad"];
// выбор строк и фильтры страницы в шаблон не попадают: они берутся с той страницы, откуда открыт конструктор
const TEMPLATE_KEYS = new Set(["detail", "columns", "sort", "desc", "group_by", "statuses", "kinds", "severity", "sections", "levels", "devices",
  "categories", "level", "show_excluded", "active_days", "include_inactive", "online_only", "days", "bases_days", "scan_days", "patchable", "ext"]);
const PRESENTATION_KEYS = new Set(["detail", "columns", "sort", "desc", "group_by"]);

/** Конструктор отчёта: подробность (краткий — показатели и сводные таблицы, подробный — все записи, полные перечни CVE, устройств и пользователей), столбцы основной таблицы и шаблоны. */
function Builder({ kind, base, params, columnsAll, onChange, canSave }: { kind: string; base: Record<string, unknown>; params: Record<string, unknown>; columnsAll: { key: string; title: string }[]; onChange: (patch: Record<string, unknown>) => void; canSave: boolean }) {
  const detail = (params.detail as string) ?? "full";
  const picked = (params.columns as string[] | undefined) ?? [];
  const [tpls, setTpls] = useState<Template[]>([]); const [name, setName] = useState(""); const [saving, setSaving] = useState(false); const [note, setNote] = useState("");
  const load = useCallback(() => { api.reports.templates().then((r) => setTpls(r.items.filter((t) => t.kind === kind))).catch(() => setTpls([])); }, [kind]);
  useEffect(load, [load]);
  const templateKey = (k: string) => TEMPLATE_KEYS.has(k) && (PRESENTATION_KEYS.has(k) || base[k] == null);
  const legacyGroup = (p: Record<string, unknown>) => kind === "quick_ad" || kind === "quick_events" ? "" : p.group ?? "";
  const apply = (id: string) => {
    const t = tpls.find((x) => x.id === id);
    if (!t) return;
    const settings = t.params as Record<string, unknown>;
    const keep = Object.fromEntries(Object.entries(settings).filter(([k]) => templateKey(k)));
    onChange({ detail: "full", columns: [], sort: "", desc: false, group_by: legacyGroup(settings), ...keep });
    setNote(`Применён шаблон «${t.name}»`);
  };
  const save = async () => {
    setSaving(true); setNote("");
    try { const settings = Object.fromEntries(Object.entries(params).filter(([k]) => templateKey(k))); await api.reports.saveTemplate(name.trim(), kind as QuickKind, settings); setName(""); setNote("Шаблон сохранён: он хранит настройки отчёта, а фильтры берутся со страницы."); load(); }
    catch (e) { setNote((e as ApiError).message); } finally { setSaving(false); }
  };
  const toggle = (k: string) => { const cur = picked.length ? picked : columnsAll.map((c) => c.key); onChange({ columns: cur.includes(k) ? cur.filter((x) => x !== k) : [...cur, k] }); };
  return (
    <div className="qr-build">
      <div className="qr-build-row">
        <span className="qr-build-l" id="qr-detail">Подробность</span>
        <Segmented label="Подробность отчёта" value={detail} onChange={(v) => onChange({ detail: v })} options={[["full", "Подробный"], ["summary", "Краткий"]]} />
        <span className="muted small">{detail === "summary" ? "Показатели и сводные таблицы." : "Все соответствующие записи: полные списки CVE, устройств и пользователей, без сокращений «+N»."}</span>
      </div>
      {detail === "full" && columnsAll.length > 0 && (
        <details className="disclosure qr-cols">
          <summary>Столбцы основной таблицы{picked.length ? ` · выбрано ${picked.length} из ${columnsAll.length}` : ` · все ${columnsAll.length}`}</summary>
          <div className="qr-cols-grid">{columnsAll.map((c) => <label key={c.key} className="check"><input type="checkbox" checked={picked.length === 0 || picked.includes(c.key)} onChange={() => toggle(c.key)} />{c.title}</label>)}</div>
          {picked.length > 0 && <button type="button" className="link-btn" onClick={() => onChange({ columns: [] })}>Включить все столбцы</button>}
        </details>)}
      {detail === "full" && columnsAll.length > 0 && (
        <div className="qr-build-row">
          <label className="inline">Сортировка<select value={String(params.sort ?? "")} onChange={(e) => onChange({ sort: e.target.value })} aria-label="Сортировка по столбцу">
            <option value="">как в отчёте</option>{columnsAll.map((c) => <option key={c.key} value={c.key}>{c.title}</option>)}</select></label>
          {!!params.sort && <label className="check"><input type="checkbox" checked={!!params.desc} onChange={(e) => onChange({ desc: e.target.checked })} />по убыванию</label>}
          <label className="inline">Группировка<select value={String(params.group_by ?? legacyGroup(params))} onChange={(e) => onChange({ group_by: e.target.value })} aria-label="Группировка по столбцу">
            <option value="">нет</option>{columnsAll.map((c) => <option key={c.key} value={c.key}>{c.title}</option>)}</select></label>
        </div>)}
      <div className="qr-build-row qr-tpl">
        <label className="inline">Шаблон
          <select value="" onChange={(e) => apply(e.target.value)} aria-label="Применить шаблон отчёта"><option value="">{tpls.length ? "Выбрать…" : "Нет сохранённых"}</option>{tpls.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label>
        {canSave && <span className="qr-tpl-save"><input value={name} onChange={(e) => setName(e.target.value)} placeholder="Название шаблона" aria-label="Название нового шаблона" maxLength={200} />
          <button type="button" className="btn mini" disabled={!name.trim() || saving} onClick={save}>{saving ? <span className="spin" /> : null}Сохранить шаблон</button></span>}
        {note && <span className="muted small" role="status">{note}</span>}
      </div>
    </div>
  );
}

/** Боковая панель быстрого отчёта: предпросмотр (число компьютеров, условия, замечания, первые строки) и выгрузка в Excel/HTML/CSV.
 *  Просмотр и выгрузка строятся на сервере из одного документа — числа совпадают. Дополнительные условия — в «Дополнительно». */
const AD_VIEWS: [string, string][] = [["users", "Пользователи Active Directory"], ["groups", "Группы Active Directory"], ["disabled", "Отключённые учётные записи"], ["locked", "Заблокированные учётные записи"], ["expiring", "Учётные записи с истекающим сроком"],
  ["memberships", "Членство пользователей в группах"], ["group_members", "Состав выбранной группы"], ["mismatch", "Расхождения Exchange и AD"]];
/** Отчёты по Active Directory: вид, маска поиска пользователей, срок для истекающих, вложенные участники группы. */
function AdOptions({ params, onChange }: { params: Record<string, unknown>; onChange: (p: Record<string, unknown>) => void }) {
  const view = String(params.view ?? "users");
  const userViews = ["users", "disabled", "locked", "expiring", "memberships"];
  return (
    <div className="qr-hier">
      <label className="field">Отчёт<select value={view} onChange={(e) => onChange({ view: e.target.value })}>{AD_VIEWS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
      {userViews.includes(view) && <label className="field">Отбор пользователей<input value={String(params.q ?? "")} onChange={(e) => onChange({ q: e.target.value })} placeholder="пусто — все; например *support* или ivan*" />
        <span className="help">Маска с *: ФИО, CN, логин, UPN, почта, подразделение, должность. Минимум 3 символа без звёздочки.</span></label>}
      {view === "groups" && <label className="field">Отбор групп<input value={String(params.q ?? "")} maxLength={200} onChange={(e) => onChange({ q: e.target.value })} placeholder="Название, CN или DN группы" /></label>}
      {view === "expiring" && <label className="field">Срок истекает<select value={String(params.days ?? 30)} onChange={(e) => onChange({ days: Number(e.target.value) })}>{[7, 14, 30, 60, 90, 180].map((d) => <option key={d} value={d}>в ближайшие {d} суток</option>)}</select></label>}
      {view === "group_members" && <>
        <p className="muted small">{params.group ? "Группа выбрана в карточке на вкладке «Active Directory»." : "Откройте группу на вкладке «Active Directory» и нажмите «Отчёт» в списке участников."}</p>
        <label className="check"><input type="checkbox" checked={!!params.nested} onChange={(e) => onChange({ nested: e.target.checked })} />С вложенными участниками (через группы; только Active Directory)</label></>}
      {view === "memberships" && <p className="muted small">Непосредственное членство (memberOf). Первичная группа и вложенное членство в отчёт не входят.</p>}
    </div>
  );
}

/** Готовые отчёты по иерархии, охват (вся организация / подразделение / руководитель) и условия сравнения выгрузок. */
function HierOptions({ base, params, depts, onChange, aside }: { base: Record<string, unknown>; params: Record<string, unknown>; depts: string[]; onChange: (p: Record<string, unknown>) => void; aside?: ReactNode }) {
  const view = String(params.view ?? "tree");
  const [snaps, setSnaps] = useState<{ id: string; at: string }[]>([]);
  useEffect(() => { if (view === "changes" || view === "pack") api.hier.snapshots().then((r) => setSnaps(r.items)).catch(() => setSnaps([])); }, [view]);
  const mode = params.branch ? "branch" : params.dept ? "dept" : "all";
  return (
    <div className="qr-hier">
      <label className="field">Готовый отчёт<select value={view} onChange={(e) => onChange({ view: e.target.value })}>
        {HIER_VIEWS.map(([g, items]) => <optgroup key={g} label={g}>{items.filter(([k]) => k !== "chain" || !!base.branch).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</optgroup>)}</select></label>
      {view !== "chain" && <fieldset className="qr-sections"><legend>Охват</legend>
        <label className="check"><input type="radio" name="hier-mode" checked={mode === "all"} onChange={() => onChange({ dept: "", branch: "", direct: false })} />Вся организация</label>
        <label className="check"><input type="radio" name="hier-mode" checked={mode === "dept"} onChange={() => onChange({ dept: String(base.dept || depts[0] || ""), branch: "" })} />Подразделение</label>
        {mode === "dept" && <select aria-label="Подразделение" value={String(params.dept ?? "")} onChange={(e) => onChange({ dept: e.target.value })}>{depts.map((d) => <option key={d} value={d}>{d}</option>)}</select>}
        {!!base.branch && <label className="check"><input type="radio" name="hier-mode" checked={mode === "branch"} onChange={() => onChange({ branch: base.branch, dept: "" })} />Выбранный руководитель</label>}
        {mode === "branch" && <label className="check sub"><input type="checkbox" checked={!!params.direct} onChange={(e) => onChange({ direct: e.target.checked })} />только непосредственные подчинённые (иначе — вся ветка)</label>}
        {HIER_FILTERS.filter(([k]) => k === "q" && base.q).map(([k, l]) => <label key={k} className="check"><input type="checkbox" checked={!!params[k]} onChange={(e) => onChange({ [k]: e.target.checked ? base[k] : "" })} />{l}</label>)}
        <span className="muted small">Вложенных подразделений в выгрузке нет: подразделение берётся целиком.</span></fieldset>}
      {view === "crossdept" && <label className="check"><input type="checkbox" checked={!!params.include_reviewed} onChange={(e) => onChange({ include_reviewed: e.target.checked })} />Показать и проверенные исключения</label>}
      {view === "changes" && <label className="field">Сравнить с выгрузкой<select value={String(params.base ?? "")} onChange={(e) => onChange({ base: e.target.value })}>
        <option value="">Предыдущая выгрузка</option>{snaps.slice(1).map((s) => <option key={s.id} value={s.id}>{fmt(s.at)}</option>)}</select></label>}
      {view === "tree" && aside}
    </div>
  );
}

export async function buildQuickReport(kind: QuickKind | "version_audit", params: Record<string, unknown>, sourceIds: string[], progress: (message: string) => void) {
  let job = await api.reports.create(kind, "", params, sourceIds);
  while (job.status === "queued" || job.status === "running") {
    progress(job.status === "queued" ? "Отчёт в очереди…" : `Формируется: ${job.progress ?? "чтение данных"}`);
    await new Promise((resolve) => setTimeout(resolve, 1000));
    job = await api.reports.get(job.id);
  }
  if (job.status !== "done") throw new Error(job.error || "Отчёт не сформирован");
  return job.id;
}

export function downloadReport(id: string, format: string) {
  const link = document.createElement("a");
  link.href = api.reports.downloadUrl(id, format as "xlsx");
  link.download = "";
  document.body.appendChild(link);
  link.click();
  link.remove();
}

export function QuickReportPanel({ kind, params: base, title, lede, options = { scope: true }, activityDays, canReport, sourceIds = [], onVulns, onClose }: {
  kind: QuickKind | "version_audit"; params: Record<string, unknown>; title: string; lede?: string; options?: QuickScopeOpts; activityDays: number; canReport: boolean; sourceIds?: string[]; onVulns?: (ids: string[]) => void; onClose: () => void;
}) {
  const [extra, setExtra] = useState<Record<string, unknown>>(() => (options.levels ? { levels: defaultLevels(base) } : options.hunt ? { columns: ["host", "user", "zone", "ip", "product", "version", "status_ru", "evidence"] } : {}));
  const params = useMemo(() => ({ ...base, ...extra }), [base, extra]);
  const key = JSON.stringify([kind, sourceIds, params]);
  const [hostNames, setHostNames] = useState<Record<number, string>>({});
  const vulns = (params.vuln_keys as string[] | undefined) ?? [];
  const idle = !!options.vulns && !vulns.length;                     // список уязвимостей пуст: считать нечего
  const [revision, retry] = useState(0);
  const [howOpen, setHowOpen] = useState(false);                     // не сворачивается при пересчёте после смены столбцов
  const [data, setData] = useState<QuickPreview | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState<string>("");
  const [jobId, setJobId] = useState<{ key: string; id: string } | null>(null);
  const [msg, setMsg] = useState("");
  const seq = useRef(0);
  useEffect(() => {
    const n = ++seq.current; setData(null); setErr(""); setMsg("");
    if (idle) return;
    const t = window.setTimeout(() => {
      api.quick.preview(kind, params, false, sourceIds).then((r) => { if (n === seq.current) setData(r); }).catch((e) => { if (n === seq.current) setErr((e as ApiError).message); });
    }, options.vulns || options.area ? 600 : 150);      // область и список набирают по частям: не запускаем проверку на каждое добавление
    return () => window.clearTimeout(t);
  }, [key, revision]); // eslint-disable-line react-hooks/exhaustive-deps

  // Один отчёт формирует все три файла, поэтому после первого скачивания остальные форматы берутся без повторного чтения KSC.
  const make = async (fmtKey: string, mail = false) => {
    setMsg(""); setErr(""); setBusy(mail ? "mail" : fmtKey);
    try {
      let id = jobId && jobId.key === key ? jobId.id : "";
      if (!id) {
        id = await buildQuickReport(kind, params, sourceIds, setMsg);
        setJobId({ key, id });
      }
      if (mail) { const r = await api.reports.mail(id, ["xlsx", "pdf"]); setMsg(`Отчёт (Excel и PDF) отправлен на ${r.to}.`); }
      else { downloadReport(id, fmtKey); setMsg("Файл сформирован и скачан."); }
    } catch (e) { setMsg(""); setErr((e as Error).message); } finally { setBusy(""); }
  };

  const doc = data?.doc ?? null;
  const notes = doc?.notes.filter((note) => !geoCreditProvider(note)) ?? [];
  const credits = doc?.notes.map(geoCreditProvider).filter(Boolean) ?? [];
  const previewRows = data?.items.slice(0, PREVIEW_SHOWN) ?? [];
  const hosts = doc?.metrics.find((m) => m.key === "hosts");
  const kesPatch = kind === "quick_overview" && params.metric === "kes_patch";
  const hostsUnavailable = hosts?.value === "нет данных";
  const osComponents = kind === "quick_inv" && params.view === "os_components";
  const windowsVulns = kind === "quick_inv" && params.view === "windows_vulns";
  const canDownload = !!data && !data.unsupported && (data.total > 0 || !!doc?.checked?.length || kind === "quick_detections" || kesPatch || osComponents || windowsVulns);
  const employeeTotal = kind === "quick_employee_protection" && data ? (params.view === "diagnostics" ?
    plural(data.total, "источник", "источника", "источников") : params.view === "workplaces" ?
    plural(data.total, "связь", "связи", "связей") : params.view === "devices" ?
    plural(data.total, "устройство", "устройства", "устройств") : plural(data.total, "сотрудник", "сотрудника", "сотрудников")) : null;
  const main = kind === "quick_extvulns" && !extra.columns ? MAIN_COLS.flatMap((k) => data?.columns.find((c) => c.key === k) ?? []) : [];
  const cols = main.length === MAIN_COLS.length ? main : (data?.columns ?? []).slice(0, 7);
  const showScope = options.scope !== false && !options.zone;
  const zoneCats = (params.categories as string[] | undefined) ?? [];
  const days = Number(params.active_days ?? activityDays);
  const builder = doc && BUILDABLE.includes(kind) ? <Builder kind={kind} base={base} params={params} columnsAll={doc.columns_all ?? []} onChange={(patch) => setExtra({ ...extra, ...patch })} canSave={canReport} /> : null;
  const how = doc && <>
    <dl className="qr-cond">{doc.conditions.map((c) => <div key={c.label}><dt>{c.label}</dt><dd>{c.text}</dd></div>)}</dl>
    <div className="qr-metrics">{doc.metrics.filter((m) => m !== hosts).map((m) => (
      <div key={m.key} className="qr-metric" title={m.hint}><b className={m.tone === "danger" ? "bad-text" : ""}>{typeof m.value === "number" ? num(m.value) : m.value}</b><span>{m.label}</span></div>))}</div>
    {doc.detection_categories && <div className="detection-breakdown"><h3>Виды срабатываний</h3><DetectionDonut categories={doc.detection_categories} /></div>}
    {doc.severity && doc.severity.levels.some((l) => l.value > 0) && (
      <div className="qr-sev" aria-label={doc.severity.title}>
        <div className="qr-sev-bar">{doc.severity.levels.filter((l) => l.value > 0).map((l) => <span key={l.key} className={`qs-${l.key}`} style={{ flexGrow: l.value }} title={`${l.label}: ${l.value} (${l.hint})`} />)}</div>
        <ul className="qr-sev-legend">{doc.severity.levels.map((l) => <li key={l.key} className={l.value ? "" : "zero"}><span className={`dot-sev qs-${l.key}`} />{l.label}: <b>{num(l.value)}</b></li>)}</ul>
        <p className="muted small">{doc.severity.title}</p>
      </div>)}
    {notes.length > 0 && <div className="alert warn qr-notes"><Icon name="info" /><div className="alert-body"><ul>{notes.map((n) => <li key={n}>{n}</li>)}</ul></div></div>}
  </>;
  return (
    <Modal side wide title={title} lede={lede} onClose={onClose}
      footer={canReport ? <div className="qr-actions">
        {FORMATS.map(([k, l], i) => <button key={k} className={`btn ${i === 0 ? "primary" : ""}`} disabled={!!busy || !canDownload} onClick={() => make(k)}>
          {busy === k ? <span className="spin" /> : <Icon name="download" />}{l}</button>)}
        <button className="btn" disabled={!!busy || !canDownload} onClick={() => make("xlsx", true)} title="Excel и PDF — на адрес вашей учётной записи">
          {busy === "mail" ? <span className="spin" /> : <Icon name="mail" />}Себе на почту</button>
        {jobId && jobId.key === key && <Link className="btn ghost" to={`/reports/${jobId.id}`} onClick={onClose}>Открыть в «Отчётах»</Link>}
      </div> : <span className="muted small">Выгрузка доступна аналитику и администратору.</span>}>
      <div className="qr">
        {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div>
          {!data && <button className="btn mini" onClick={() => retry(n => n + 1)}>Повторить просмотр</button>}</div>}
        {msg && <div className="alert info" role="status">{busy ? <span className="spin accent" /> : <Icon name="check" />}<div className="alert-body">{msg}</div></div>}
        {options.vulns && <VulnList value={vulns} checked={doc?.checked} busy={!data && !err} onChange={(ids) => { setExtra({ ...extra, vuln_keys: ids, search_filters: undefined, product_keys: undefined }); onVulns?.(ids); }} />}
        {options.area && <AreaFields value={{ nets: [], zones: [], host_ids: [], ...(extra as Partial<Area>) }} hostNames={hostNames} result={doc?.area} step={!!options.vulns} sourceId={sourceIds[0]}
          onChange={(patch, names) => { if (names) setHostNames({ ...hostNames, ...names }); setExtra({ ...extra, ...patch }); }} />}
        {!data && !err && !idle && <div className="qr-loading" role="status"><span className="spin accent" />{kind === "quick_employee_protection" || kind === "quick_detections" || osComponents || windowsVulns ? "Готовим предпросмотр…" : "Считаем затронутые компьютеры…"}</div>}
        {data?.unsupported && <div className="alert warn"><Icon name="alert" /><div className="alert-body">В базе источника нет нужных объектов KSC ({data.unsupported.join(", ")}): отчёт недоступен.</div></div>}
        {options.hunt && <fieldset className="qr-sections"><legend>Результаты в отчёте</legend>
          {([["confirmed", "Подтверждено"], ["probable", "Вероятно"], ["needs_check", "Требует проверки"]] as [string, string][]).map(([k, l]) => {
            const cur = (params.statuses as string[] | undefined) ?? ["confirmed", "probable"];
            return <label key={k} className="check"><input type="checkbox" checked={cur.includes(k)} disabled={cur.length === 1 && cur.includes(k)} onChange={(e) => setExtra({ ...extra, statuses: e.target.checked ? [...cur, k] : cur.filter((x) => x !== k) })} />{l}</label>; })}
          <label className="check"><input type="checkbox" checked={!!params.coverage} onChange={(e) => setExtra({ ...extra, coverage: e.target.checked })} />Добавить журнал охвата (все проверенные адреса, включая не затронутые)</label></fieldset>}
        {options.bi && <label className="field">Вид отчёта<select value={String(params.view ?? "owners")} onChange={(e) => setExtra({ ...extra, view: e.target.value })}>
          {BI_VIEWS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>}
        {options.ad && <AdOptions params={params} onChange={(patch) => setExtra({ ...extra, ...patch })} />}
        {options.hier && <HierOptions base={base} params={params} depts={options.hierDepts ?? []} onChange={(patch) => setExtra({ ...extra, ...patch })} aside={options.aside} />}
        {options.levels && <SeverityLevels value={(params.levels as string[] | undefined) ?? ["critical"]} onChange={(v) => setExtra({ ...extra, levels: v })} />}
        {doc && (<>
          {options.vulns && <h3 className="qr-h">3. Результат</h3>}
          <div className="qr-hero">
            <span className="qr-big">{hostsUnavailable ? "Нет данных" : hosts && !employeeTotal ? num(Number(hosts.value)) : num(data!.total)}</span>
            <span className="qr-cap">{hostsUnavailable ? "по выбранным источникам" : employeeTotal ?? (hosts ? (kind === "quick_eol" ? plural(Number(hosts.value), "устройство с проблемой поддержки", "устройства с проблемой поддержки", "устройств с проблемой поддержки") : kind === "quick_vulns" || kind === "quick_extvulns" || kind === "version_audit" ? plural(Number(hosts.value), "затронутый компьютер", "затронутых компьютера", "затронутых компьютеров") : kind === "quick_devices" ? plural(Number(hosts.value), "устройство", "устройства", "устройств") : kind === "quick_overview" ? plural(Number(hosts.value), "компьютер в списке", "компьютера в списке", "компьютеров в списке") : plural(Number(hosts.value), "компьютер", "компьютера", "компьютеров")) : plural(data!.total, "строка", "строки", "строк"))}
              {hosts?.hint && <span className="muted small"> · {hosts.hint}</span>}</span>
          </div>
          {!options.vulns && builder}
          {data && (kind === "quick_extvulns" || kind === "quick_vulns" || kind === "version_audit" || kind === "quick_eol") && <AffectedHosts rows={data.items} total={data.total} expected={hosts ? Number(hosts.value) : null} link={sourceIds.length <= 1 && kind !== "quick_eol"} onClose={onClose} />}
          {options.vulns ? <details className="disclosure" open={howOpen} onToggle={(e) => setHowOpen(e.currentTarget.open)}><summary>Как посчитано, столбцы и шаблон файла</summary><div className="qr-how">{builder}{how}</div></details> : how}
          {credits.map((provider) => <p key={provider} className="muted small"><GeoIpAttribution provider={provider} /></p>)}
        </>)}
        {data && !data.unsupported && data.total === 0 && <div className="alert info"><Icon name="info" /><div className="alert-body">{windowsVulns ? "По выбранным условиям записей нет. В отчёт войдут показатели оценки." : osComponents ? "В отчёт войдут условия отбора и сведения о полноте сбора." : kesPatch ? "В отчёт войдут выбранный период, источники и результат проверки." : kind === "quick_detections" ? "За выбранный период и область сохранённых срабатываний нет." : doc?.checked?.length ? "Затронутых компьютеров в выбранной области не найдено. В отчёт войдёт результат по каждой уязвимости." : "По этим условиям данных нет. Измените условия в «Дополнительно» или выбор в таблице."}</div></div>}
        {data && data.total > 0 && (<>
          <h3 className="qr-h">Предпросмотр{data.total > previewRows.length ? `: первые ${previewRows.length} из ${num(data.total)}` : `: ${num(data.total)}`}</h3>
          <div className="table-scroll"><table className="table compact">
            <thead><tr>{cols.map((c) => <th key={c.key} className={c.type === "num" ? "num" : ""}>{c.title}</th>)}</tr></thead>
            <tbody>{previewRows.map((r, i) => <tr key={i}>{cols.map((c) => <td key={c.key} className={c.type === "num" ? "num" : ""}>{cell(c, r[c.key])}</td>)}</tr>)}</tbody>
          </table></div>
          <p className="muted small">{kind === "quick_detections" ? "Диаграмма и рейтинг входят в Excel, HTML и PDF. Полный список срабатываний доступен в Excel и CSV." : "В файле — полный набор столбцов и дополнительные листы со сводкой."}</p>
        </>)}
        {kind !== "quick_detections" && <details className="disclosure qr-more">
          <summary>Дополнительно</summary>
          <div className="qr-fields">
            {options.period && <label className="field">Период<select value={String(params.days ?? 7)} onChange={(e) => setExtra({ ...extra, days: Number(e.target.value) })}>
              <option value="1">Сутки</option><option value="7">7 суток</option><option value="30">30 суток</option></select></label>}
            {showScope && <>
              <label className="field">Связь с KSC не старше, суток<input type="number" min={1} max={3650} value={days} disabled={!!params.include_inactive}
                onChange={(e) => setExtra({ ...extra, active_days: Math.max(1, Number(e.target.value) || activityDays) })} /></label>
              <label className="check"><input type="checkbox" checked={!!params.include_inactive} onChange={(e) => setExtra({ ...extra, include_inactive: e.target.checked })} />Включить давно не подключавшиеся</label>
              <label className="check"><input type="checkbox" checked={!!params.online_only} onChange={(e) => setExtra({ ...extra, online_only: e.target.checked })} />Только в сети сейчас (флаг KSC «видимо в сети»)</label>
              <p className="muted small">«Связь за {days} сут» и «в сети сейчас» — разные условия: устройство могло выйти на связь вчера и быть выключенным сейчас.</p>
            </>}
            {options.zone && <>
              <fieldset className="qr-sections"><legend>Что включить в отчёт</legend>{ZONE_CATEGORIES.map(([k, l]) => (
                <label key={k} className="check"><input type="checkbox" checked={zoneCats.includes(k)} disabled={zoneCats.length === 1 && zoneCats.includes(k)}
                  onChange={(e) => setExtra({ ...extra, categories: e.target.checked ? [...zoneCats, k] : zoneCats.filter((x) => x !== k) })} />{l}</label>))}</fieldset>
              <div className="field">Подробность<Segmented label="Подробность отчёта" value={String(params.level ?? "management")} onChange={(v) => setExtra({ ...extra, level: v })} options={[["management", "Для руководства"], ["technical", "Для администраторов"]]} /></div>
              <label className="field">Критичность уязвимостей<select value={String(params.severity ?? "")} onChange={(e) => setExtra({ ...extra, severity: e.target.value })}><option value="">Все уровни</option><option value="high">Высокие и критические</option><option value="critical">Только критические</option></select></label>
              <label className="check"><input type="checkbox" checked={!!params.include_inactive} onChange={(e) => setExtra({ ...extra, include_inactive: e.target.checked })} />Включить давно не подключавшиеся к KSC</label>
              <label className="check"><input type="checkbox" checked={!!params.online_only} onChange={(e) => setExtra({ ...extra, online_only: e.target.checked })} />Только в сети сейчас</label>
              <label className="check"><input type="checkbox" checked={!!params.refresh_data} onChange={(e) => setExtra({ ...extra, refresh_data: e.target.checked })} />Обновить данные зоны из KSC перед формированием (дольше; иначе — подготовленные, дата среза указана в отчёте)</label>
              <label className="check"><input type="checkbox" checked={!!params.show_excluded} onChange={(e) => setExtra({ ...extra, show_excluded: e.target.checked })} />Перечислить исключённые обнаружения с обоснованиями</label>
              <p className="muted small">Ложные срабатывания не входят в показатели; их число и правила исключения указываются в конце отчёта. Принятые риски учитываются отдельно.</p>
            </>}
            {options.eol && <>
              <fieldset className="qr-sections"><legend>Состояние поддержки</legend>{EOL_STATUSES.map(([k, l]) => {
                const cur = (params.statuses as string[] | undefined) ?? ["eol", "extended", "upcoming"];
                return <label key={k} className="check"><input type="checkbox" checked={cur.includes(k)} disabled={cur.length === 1 && cur.includes(k)}
                  onChange={(e) => setExtra({ ...extra, statuses: e.target.checked ? [...cur, k] : cur.filter((x) => x !== k) })} />{l}</label>; })}</fieldset>
              <fieldset className="qr-sections"><legend>Что включить</legend>{([["app", "Программы"], ["os", "Операционные системы"]] as [string, string][]).map(([k, l]) => {
                const cur = (params.kinds as string[] | undefined) ?? ["app", "os"];
                return <label key={k} className="check"><input type="checkbox" checked={cur.includes(k)} disabled={cur.length === 1 && cur.includes(k)}
                  onChange={(e) => setExtra({ ...extra, kinds: e.target.checked ? [...cur, k] : cur.filter((x) => x !== k) })} />{l}</label>; })}</fieldset>
              <label className="field">Критичность<select value={String(params.severity ?? "")} onChange={(e) => setExtra({ ...extra, severity: e.target.value })}>
                <option value="">Все уровни</option><option value="critical">Только критические</option><option value="high">Только высокие</option><option value="warning">Только предупреждения</option></select></label>
              <label className="check"><input type="checkbox" checked={params.devices !== false} onChange={(e) => setExtra({ ...extra, devices: e.target.checked })} />Таблица устройств (полный список, без сокращений)</label>
              <label className="check"><input type="checkbox" checked={!!params.include_inactive} onChange={(e) => setExtra({ ...extra, include_inactive: e.target.checked })} />Включить давно не подключавшиеся к KSC</label>
            </>}
            {options.zoneFilter && <ZoneField value={String(params.zone ?? "")} onChange={(v) => setExtra({ ...extra, zone: v })} />}
            {options.sections && <fieldset className="qr-sections"><legend>Что включить</legend>{SECTIONS.map(([k, l]) => {
              const cur = (params.sections as string[] | undefined) ?? SECTIONS.map(([x]) => x);
              return <label key={k} className="check"><input type="checkbox" checked={cur.includes(k)} disabled={cur.length === 1 && cur.includes(k)}
                onChange={(e) => setExtra({ ...extra, sections: e.target.checked ? [...cur, k] : cur.filter((x) => x !== k) })} />{l}</label>; })}</fieldset>}
            {options.ext && <>
              <fieldset className="qr-sections"><legend>Результат сопоставления</legend>{EXT_STATUSES.map(([k, l]) => {
                const cur = (params.statuses as string[] | undefined) ?? ["confirmed", "potential", "clarify", "insufficient"];
                return <label key={k} className="check"><input type="checkbox" checked={cur.includes(k)} disabled={cur.length === 1 && cur.includes(k)}
                  onChange={(e) => setExtra({ ...extra, statuses: e.target.checked ? [...cur, k] : cur.filter((x) => x !== k) })} />{l}</label>; })}</fieldset>
              <label className="field">Опасность не ниже<select value={String(params.min_severity ?? "")} onChange={(e) => setExtra({ ...extra, min_severity: e.target.value })}>
                <option value="">Любая</option><option value="critical">Критическая</option><option value="high">Высокая</option><option value="medium">Средняя</option></select></label>
              <label className="check"><input type="checkbox" checked={!!params.exploited_only} onChange={(e) => setExtra({ ...extra, exploited_only: e.target.checked })} />Только уязвимости из каталога CISA KEV</label>
            </>}
            {options.severity && <label className="field">Опасность<select value={String(params.severity ?? "")} onChange={(e) => setExtra({ ...extra, severity: e.target.value })}>
              <option value="">Все уровни</option><option value="critical">Только критические</option><option value="high">Только высокие</option><option value="warning">Только предупреждения</option></select></label>}
            {options.patchable && <label className="check"><input type="checkbox" checked={!!params.patchable} onChange={(e) => setExtra({ ...extra, patchable: e.target.checked })} />Только с доступным исправлением</label>}
          </div>
        </details>}
        {kind !== "quick_detections" && data && data.html_row_limit && data.doc && data.doc.tables.some((t) => t.n > data.html_row_limit!) && (
          <div className="alert warn"><Icon name="info" /><div className="alert-body">В HTML войдут только первые {num(data.html_row_limit)} строк каждой таблицы (сокращённая выборка), показатели в сводке — по полному результату. Полный список — в Excel и CSV.</div></div>)}
        {data?.fetched_at && <p className="muted small">{kind === "quick_employee_protection" ? "Срез аналитики" : "Данные отчёта на"} {fmt(data.fetched_at)}.</p>}
      </div>
    </Modal>
  );
}

/** «Сформировать отчёт» для таблиц администрирования: вид quick_admin с условиями текущей вкладки (журналы, пользователи, лицензии, компоненты, импорт BI). */
export function AdminReportButton({ view, params = {}, title, className = "btn", disabled }: { view: string; params?: Record<string, unknown>; title: string; className?: string; disabled?: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" className={className} onClick={() => setOpen(true)} disabled={disabled}><Icon name="file" size={15} />Сформировать отчёт</button>
      {open && <QuickReportPanel kind="quick_admin" title={`Отчёт: ${title}`} lede="Отчёт строится по условиям этой страницы, по всем подходящим записям" options={{ scope: false }}
        params={{ view, ...params }} activityDays={0} canReport onClose={() => setOpen(false)} />}
    </>
  );
}
