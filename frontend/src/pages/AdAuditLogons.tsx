import { useEffect, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type AdLogon, type AdLogonCoverage, type ApiError } from "../api";
import type { Ctx } from "../App";
import { useAuditColumns, type AuditColumn } from "../components/AdAuditColumnFilters";
import { FilterBar } from "../components/FilterBar";
import { Icon } from "../components/Icons";
import { ListFoot, useInfinite, VirtualRows } from "../components/Infinite";
import { Empty, SkelRows, SortTh } from "../components/ui";
import { fmt, num } from "../util";

const KINDS: Record<AdLogon["kind"], string> = {
  windows: "Журнал Windows", ksc: "Наблюдение KSC", ad_dc: "Последний вход в AD", ad_llt: "Репликация AD",
};
const TYPES: Record<number, string> = {
  2: "Интерактивный", 3: "Сетевой", 4: "Пакетный", 5: "Служба", 7: "Разблокировка", 8: "Сетевой с открытыми учётными данными",
  9: "Другие учётные данные", 10: "Удалённый интерактивный", 11: "Кэшированный интерактивный", 12: "Кэшированный удалённый", 13: "Кэшированная разблокировка",
};
const PRECISION: Record<AdLogon["precision"], string> = {
  event: "Время события", compacted: "Сохранённая отметка", interval: "Между опросами", observed: "Замечен в опросе",
  attribute: "Время из атрибута", replicated: "Примерное время",
};
const logonTime = new Intl.DateTimeFormat("ru-RU", { dateStyle: "short", timeStyle: "medium" });
const HEADERS = [["at", "Время"], ["login", "Учётная запись"], ["computer", "Компьютер"], ["domain", "Домен"],
  ["source", "Данные и источник"], ["logon_type", "Тип входа Windows"], ["ip", "IP входа"]] as const;
const COLS: AuditColumn[] = [
  { key: "history_from", end: "history_to", label: "Дата записи", type: "date" },
  { key: "history_login", label: "Логин" }, { key: "history_name", label: "ФИО" },
  { key: "history_computer", label: "Компьютер" }, { key: "history_domain", label: "Домен" },
  { key: "history_source", label: "Источник" }, { key: "history_ip", label: "IP входа" },
  { key: "history_precision", label: "Основание времени", options: Object.entries(PRECISION) },
  { key: "history_logon_type", label: "Тип входа Windows", options: Object.entries(TYPES).map(([k, v]) => [k, `${v} (${k})`]) },
];

export default function AdAuditLogons({ ctx, run, include, exclude, excludeOus, onOpen, report, scopeFields, scopeChips }: {
  ctx: Ctx; run: string; include: boolean; exclude: readonly string[]; excludeOus: readonly string[];
  onOpen: (guid: string) => void; report: (r: { title: string; params: Record<string, unknown> }) => void;
  scopeFields: ReactNode; scopeChips: ComponentProps<typeof FilterBar>["chips"];
}) {
  const [sp, setSp] = useSearchParams();
  const q = sp.get("history_q")?.slice(0, 200) ?? "";
  const rawKind = sp.get("history_kind") ?? "";
  const kind = Object.hasOwn(KINDS, rawKind) ? rawKind as AdLogon["kind"] : "";
  const query = q.trim();
  const [applied, setApplied] = useState(query);
  useEffect(() => { const t = window.setTimeout(() => setApplied(query), 250); return () => window.clearTimeout(t); }, [query]);
  const columns = useAuditColumns("logons", COLS);
  const change = (key: string, value: string) => setSp((p) => {
    if (value) p.set(key, value); else p.delete(key);
    return p;
  }, { replace: true });
  const manualDates = !!(columns.values.history_from || columns.values.history_to);
  const storedPeriod = sp.get("history_period") ?? "7";
  const period = manualDates ? "custom" : ["1", "7", "30", "all"].includes(storedPeriod) ? storedPeriod : "7";
  const [openedAt] = useState(Date.now);
  const from = period !== "all" && period !== "custom"
    ? new Date(openedAt - Number(period) * 86_400_000).toISOString()
    : undefined;
  const filters = { account_guid: sp.get("account_guid") || undefined, history_from: from, ...columns.values, q: applied, history_kind: kind || undefined };
  const setPeriod = (value: string) => setSp((p) => {
    p.set("history_period", value);
    p.delete("ada_logons_history_from");
    p.delete("ada_logons_history_to");
    return p;
  }, { replace: true });
  const sourceScope = ctx.all ? "all" : ctx.current?.id ?? "";
  const [{ sort, desc }, setOrder] = useState({ sort: "at", desc: true });
  const onSort = (key: string) => setOrder(({ sort, desc }) => ({ sort: key, desc: sort === key && !desc }));
  const list = useInfinite<AdLogon>("ada-logons", [run, include, exclude, excludeOus, sourceScope, filters, sort, desc], (offset, limit) =>
    api.adaudit.logons({ ...filters, run: run || undefined, include_inactive: include, exclude_group: exclude, exclude_ou: excludeOus, sort, desc, offset, limit }));
  const coverage = list.extra?.coverage as AdLogonCoverage | undefined;
  const refreshing = list.initial || list.refreshing || query !== applied || columns.editing;
  const chips = [
    ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => change("history_q", "") }] : []),
    ...(kind ? [{ id: "kind", label: KINDS[kind], onRemove: () => change("history_kind", "") }] : []),
    ...(scopeChips ?? []), ...columns.chips,
  ];
  const reset = () => setSp((p) => {
    p.delete("history_q"); p.delete("history_kind"); p.delete("history_period"); p.delete("exclude_ou"); columns.clear(p);
    return p;
  }, { replace: true });
  return <>
    <FilterBar search={{ value: q, onChange: (v) => change("history_q", v.slice(0, 200)), label: "Поиск по истории входов", placeholder: "Логин, ФИО, компьютер, домен или IP" }}
      primary={<><label className="field">Период<select value={period} onChange={(e) => setPeriod(e.target.value)}>
        <option value="1">Последние сутки</option><option value="7">Последние 7 суток</option>
        <option value="30">Последние 30 суток</option><option value="all">Вся история</option>
        {manualDates && <option value="custom">Выбранные даты</option>}
      </select></label><label className="field">Данные<select value={kind} onChange={(e) => change("history_kind", e.target.value)}>
        <option value="">Все виды</option>{Object.entries(KINDS).map(([key, label]) => <option value={key} key={key}>{label}</option>)}
      </select></label></>} more={<>{scopeFields}{columns.controls}</>} moreActive={columns.chips.length + (scopeChips?.length ?? 0)}
      chips={chips} onReset={reset} count={{ n: refreshing || list.error ? null : list.total, noun: ["запись", "записи", "записей"] }}
      onRefresh={list.reload} refreshing={refreshing} report={{ disabled: refreshing || !!list.error, onClick: () => report({ title: "История входов", params: { ...filters, view: "logons", audit_sort: sort, audit_desc: desc } }) }} />
    <LogonCoverage ctx={ctx} coverage={coverage} onImported={list.reload} />
    <div className={`table-scroll${list.refreshing && !list.initial ? " is-busy" : ""}`} role="region" aria-label="Записи истории входов" tabIndex={0} aria-busy={list.initial || list.refreshing}>
      {list.initial ? <SkelRows cols={7} /> : list.items.length ? <table className="table compact virt ada-logon-table">
        <thead><tr>{HEADERS.map(([key, label]) => <SortTh key={key} k={key} label={label} sort={sort} desc={desc} onSort={onSort} />)}</tr></thead>
        <tbody><VirtualRows list={list} colSpan={7} estimate={54} row={(row) => <tr>
          <td className="small"><time className="nowrap" dateTime={row.at}>{logonTime.format(new Date(row.at))}</time><span className="sub muted">{PRECISION[row.precision]}</span>
            {row.since && <span className="sub nowrap muted">после <time dateTime={row.since}>{logonTime.format(new Date(row.since))}</time></span>}</td>
          <td>{row.guid && run ? <button type="button" className="link-btn strong-link" onClick={() => onOpen(row.guid)}>{row.login}</button> : <strong>{row.login || "—"}</strong>}
            {row.name && <span className="sub">{row.name}</span>}</td>
          <td>{row.computer || "—"}</td><td>{row.domain || "—"}</td>
          <td>{KINDS[row.kind]}{row.source && <span className="sub muted">{row.source}</span>}</td>
          <td>{row.logon_type === null ? "—" : <>{TYPES[row.logon_type] ?? "Код Windows"} <span className="muted small">({row.logon_type})</span></>}</td>
          <td className="mono small">{row.ip || "—"}</td>
        </tr>} /></tbody>
      </table> : !list.error && <Empty icon="history" title="Записей нет">{chips.length ? "Измените фильтры или расширьте период." : "Наблюдения появятся после опроса KSC, проверки AD или загрузки журналов Windows."}</Empty>}
    </div>
    <ListFoot list={list} />
  </>;
}

function LogonCoverage({ ctx, coverage, onImported }: { ctx: Ctx; coverage?: AdLogonCoverage; onImported: () => void }) {
  const [source, setSource] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState("");
  const sources = ctx.sources.filter((s) => s.is_active);
  const selected = sources.some((s) => s.id === source) ? source : (!ctx.all ? ctx.current?.id : null) || (sources.length === 1 ? sources[0].id : "");
  const upload = async () => {
    if (busy || !selected || !file) return;
    setBusy(true); setError(""); setResult("");
    try {
      const { added, events } = await api.adaudit.uploadLogons(selected, file);
      setResult(`Новых записей: ${num(added)} из ${num(events)} событий.`);
      setFile(null);
      if (fileInput.current) fileInput.current.value = "";
      onImported();
    } catch (e) { setError((e as ApiError).message); } finally { setBusy(false); }
  };
  const windows = coverage?.windows;
  return <details className="card ada-logon-coverage">
    <summary className="small"><strong>Охват источников</strong>{coverage && <span className="muted"> · KSC — {num(coverage.ksc_sources.length)} · AD — {num(coverage.ad.length)} · Windows — {windows?.exact ? "есть события" : windows?.compacted ? "есть сводные отметки" : "событий нет"}</span>}</summary>
    <p className="small muted">Журнал Windows даёт время события. KSC показывает учётную запись в опросах. В AD хранится отметка о последнем входе, а реплицируемая отметка может отставать. Компьютер указан, когда его сообщает источник. Данные разных источников могут относиться к одному входу.</p>
    <p className="small muted">Отбор по состоянию, группам и OU опирается на выбранную проверку AD. Записи без сопоставленной учётной записи остаются в истории.</p>
    {coverage && <ul className="ada-dcs small">
      {coverage.ksc_sources.length > 0 && <li><strong>Источники KSC</strong><span>{coverage.ksc_sources.map((s) => s.name).join(", ")}</span></li>}
      {windows?.sources.filter((s) => s.first_event_at && s.last_event_at).map((s) => <li key={s.id}><strong>Windows · {s.name}</strong>
        <span>События с {fmt(s.first_event_at)} по {fmt(s.last_event_at)}</span>
        {s.last_received_at && <span className="muted">Последняя загрузка {fmt(s.last_received_at)}</span>}
      </li>)}
      {coverage.ad.map((ad) => <li key={ad.domain}><strong>{ad.domain}</strong>
        <span>Контроллеры с данными: {num(ad.ok.length)} из {num(ad.dcs.length)}</span>
        {ad.last_success_at && <span className="muted">Успешный опрос {fmt(ad.last_success_at)}</span>}
        {ad.last_attempt_at && ad.last_attempt_at !== ad.last_success_at && <span className="muted">Последняя попытка {fmt(ad.last_attempt_at)}</span>}
      </li>)}
    </ul>}
    {ctx.me.user.is_admin && (sources.length ? <form onSubmit={(e) => { e.preventDefault(); void upload(); }}>
      <p className="small">Для ручной загрузки выгрузите события входа (4624) из журнала Security Windows в XML (UTF‑8), до 8 МБ. Регулярный сбор через WEF настраивается на сервере.</p>
      <fieldset className="row" disabled={busy}>
        <label className="field">Источник журнала<select value={selected} onChange={(e) => setSource(e.target.value)} required>
          <option value="">Выберите источник KSC</option>{sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
        </select></label>
        <div className="field"><span>Файл журнала Windows</span>
          <input ref={fileInput} type="file" hidden aria-label="Файл журнала Windows" accept=".xml,application/xml,text/xml" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          <button type="button" className="btn" onClick={() => fileInput.current?.click()}><Icon name="file" size={15} />{file?.name ?? "Выбрать XML"}</button>
        </div>
        <button type="submit" className="btn" disabled={!selected || !file || busy}><Icon name="upload" size={15} />{busy ? "Загрузка…" : "Загрузить журнал"}</button>
      </fieldset>
      {result && <p className="small" role="status">{result}</p>}
      {error && <p className="small bad-text" role="alert">{error}</p>}
    </form> : <p className="small muted">Для загрузки журнала нужен доступный активный источник KSC.</p>)}
  </details>;
}
