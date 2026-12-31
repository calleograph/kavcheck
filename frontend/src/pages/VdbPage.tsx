import { StaticTable, useTableOrder } from "../components/TableSort";
import { Bulletin, Explain, useLlmTasks } from "./vdb/Llm";
import { useEffect, useState } from "react";
import { CompactList } from "../components/CompactList";
import { Link, useSearchParams } from "react-router-dom";
import { api, isAnalyst, isSecurity, type ApiError, type VdbAffectedRow, type VdbCard, type VdbCategory, type VdbPlanRow, type VdbScore, type VdbCounts, type VdbSourceInfo, type VdbVulnRow, type VdbLookup, type VdbMatchOut, type VulnDescr } from "../api";
import { NoSource, type Ctx } from "../App";
import { EolList } from "../components/EolList";
import { Modal } from "../components/Dialogs";
import { Icon } from "../components/Icons";
import { ExpandCell, ExpandTh, ExpandedRow, XGrid, XItem, useExpanded } from "../components/ExpandRow";
import { ListFoot, VirtualRows, useInfinite, useKept, type Chunk } from "../components/Infinite";
import { CheckFromSearch, useVulnCheck, type VulnCheck } from "../components/VulnCheck";
import { CheckAll, QuickReportPanel, ReportDock, useRowSel } from "../components/QuickReport";
import { useToast } from "../components/Toast";
import { catalogProductHref, CVSS_RANGES, Kev, LevelBadge, StatusBadge, VdbAssessment } from "../components/VdbBits";
import { FilterBar, FilterRange, ReportButton } from "../components/FilterBar";
import { useColumnFilters, type ColumnFilter } from "../components/ColumnFilters";
import { Empty, PageHead, Segmented, SkelRows, SortTh, Tabs } from "../components/ui";
import { fmt, fmtDate, num, plural, vulnId } from "../util";

type Tab = "search" | "mine" | "news" | "sources";
type Sev = "" | "critical" | "high" | "medium";
const SEV_OPTS: [Sev, string][] = [["", "Все"], ["critical", "Критические"], ["high", "Высокие и выше"], ["medium", "Средние и выше"]];
type Cat = "" | VdbCategory;
type Stat = "" | "confirmed" | "potential" | "clarify" | "insufficient";
const CAT_TITLE: Record<VdbCategory, string> = { os: "Операционные системы", system: "Системные компоненты", application: "Прикладное ПО", unclassified: "Не классифицировано" };
const CAT_HINT: Record<VdbCategory, string> = { os: "Windows, ядро и дистрибутивы Linux", system: "Bash, OpenSSL, OpenSSH, библиотеки, пакеты ОС, среды выполнения, драйверы", application: "Браузеры, офис, серверное ПО, базы данных, средства разработки", unclassified: "Категорию нельзя определить уверенно: назначьте вручную" };
const STAT_OPTS: [Stat, string][] = [["", "Любая"], ["confirmed", "Подтверждено"], ["potential", "Потенциально"], ["clarify", "Требует уточнения"], ["insufficient", "Данных недостаточно"]];
const SRC_TITLE: Record<string, string> = { nvd: "NVD", kev: "CISA KEV", osv: "OSV", bdu: "БДУ ФСТЭК", cve: "CVE.org" };

function OvalReference({ data, compact = false }: { data: VdbVulnRow["ovaldb"]; compact?: boolean }) {
  if (!data) return null;
  const result = !data.available ? "база не загружена" : data.matched
    ? `${num(data.count)} ${plural(data.count, "определение", "определения", "определений")} с этим CVE`
    : "совпадений по CVE нет";
  if (compact) return data.available || data.last_failed
    ? <span className="sub small">OVALdb · {result}{data.matched && " · справочно"}{data.last_failed && " · ошибка обновления"}</span>
    : null;
  return <div className={`alert ${data.last_failed ? "warn" : "info"}`}>
    <Icon name={data.last_failed ? "alert" : "info"} />
    <div className="alert-body"><b>OVALdb · {result}</b>
      {data.last_failed && <div>Последняя загрузка завершилась ошибкой.</div>}
      {data.available && <div>Сверка по номеру CVE не подтверждает наличие уязвимости на устройстве.{data.updated_at && ` Данные загружены ${fmt(data.updated_at)}.`}</div>}
    </div>
  </div>;
}

/** Параметры сервера для выбранного диапазона CVSS: готовый уровень или свои границы (свои важнее). */
function scoreParams(range: string, lo: string, hi: string): { score_min?: number; score_max?: number; no_score?: boolean } {
  const num = (s: string) => { const n = Number(s.replace(",", ".")); return s.trim() !== "" && Number.isFinite(n) ? Math.min(10, Math.max(0, n)) : undefined; };
  if (num(lo) !== undefined || num(hi) !== undefined) return { score_min: num(lo), score_max: num(hi) };
  const r = CVSS_RANGES.find((x) => x.id === range);
  return r?.none ? { no_score: true } : { score_min: r?.min, score_max: r?.max };
}

const rangeText = (a: VdbAffectedRow) => {
  if (a.exact) return `версия ${a.exact}`;
  if (a.from || a.to) return [a.from && `${a.from_incl ? "≥" : ">"} ${a.from}`, a.to && `${a.to_incl ? "≤" : "<"} ${a.to}`].filter(Boolean).join(" и ");
  return a.version_text || (a.all_versions ? "все версии (источник не ограничивает)" : "версии не указаны");
};

/** Раздел «База уязвимостей»: поиск по внешним базам, проверка применимости к установленному ПО, находки для специалиста ИБ, состояние источников. */
export default function VdbPage({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const tab = (["search", "mine", "news", "sources"].includes(sp.get("tab") ?? "") ? sp.get("tab") : "search") as Tab;
  const linkedSource = ctx.sources.find(s => s.id === sp.get("source_id") && s.is_active);
  const searchContext = linkedSource ? { ...ctx, current: linkedSource } : ctx;
  const [counts, setCounts] = useState<VdbCounts | null>(null);
  useEffect(() => { if (ctx.current) api.vdb.summary().then(setCounts).catch(() => setCounts(null)); }, [ctx.current, tab]);
  const check = useVulnCheck(searchContext);
  if (!ctx.current) return <NoSource ctx={ctx} />;
  return (
    <section>
      <PageHead title="База уязвимостей" lede="Справочник уязвимостей из независимых баз: NVD, CISA KEV, OSV, БДУ ФСТЭК. Кого затрагивают конкретные номера, покажет «Проверить уязвимости».">{isAnalyst(ctx.me.user.role) && check.button}</PageHead>
      <Tabs scrollable label="Вид" value={tab} onChange={(t) => setSp((p) => { p.set("tab", t); p.delete("v"); p.delete("source_id"); return p; })}
        items={[{ id: "search", label: "Поиск" }, { id: "mine", label: "Затрагивают нашу инфраструктуру", count: counts?.new || undefined }, ...(isAnalyst(ctx.me.user.role) ? [{ id: "news", label: "Разбор новости" }] : []), { id: "sources", label: "Источники и обновление" }]} />
      {tab === "news" ? <NewsView ctx={ctx} /> : tab === "search" ? <SearchView ctx={searchContext} check={check} /> : tab === "mine" ? <MineView ctx={ctx} onCounts={setCounts} counts={counts} /> : <SourcesView ctx={ctx} />}
      {check.panel}
    </section>
  );
}

type Report = { title: string; keys: string[]; products?: string[]; criteria?: Record<string, unknown>; plan?: Record<string, unknown> };
const OVALDB_FILTER: ColumnFilter = { key: "ovaldb_match", label: "Сверка с OVALdb",
  options: [["yes", "CVE есть в выгрузке"], ["no", "CVE нет в выгрузке"]] };
const CATALOG_COLUMNS: ColumnFilter[] = [
  OVALDB_FILTER,
  { key: "software", label: "Продукты" },
  { key: "finding", label: "Наша инфраструктура", options: [["not_found", "Не найдено"], ["confirmed", "Подтверждено источником"],
    ["potential", "Потенциально затронуто"], ["clarify", "Требуется уточнение"], ["fixed", "Исправлено"], ["insufficient", "Недостаточно данных"]] },
  { key: "installs_min", end: "installs_max", label: "Установок", type: "number" },
];
const FINDING_COLUMNS: ColumnFilter[] = [
  OVALDB_FILTER,
  { key: "affected_software", label: "Затронутое ПО" },
  { key: "installs_min", end: "installs_max", label: "Установок", type: "number" },
];
const PLAN_COLUMNS: ColumnFilter[] = [
  { key: "version", label: "Затронутая версия" },
  { key: "vulns_min", end: "vulns_max", label: "Уязвимостей", type: "number" },
  { key: "kev_min", end: "kev_max", label: "В CISA KEV", type: "number" },
  { key: "hosts_min", end: "hosts_max", label: "Компьютеров по каталогу", type: "number" },
  { key: "eol_status", label: "EOL", options: [["eol", "Поддержка закончилась"], ["extended", "Расширенная поддержка"], ["upcoming", "Скоро EOL"], ["none", "Нет сведений EOL"]] },
];
function ReportHost({ ctx, report, onClose }: { ctx: Ctx; report: Report | null; onClose: () => void }) {
  if (!report) return null;
  return <QuickReportPanel kind="quick_extvulns" title={report.title} lede={report.plan ? "Приоритеты обновления по каталогу установленного ПО" : report.keys.length ? "Затронутые компьютеры: данные Kaspersky, внешних баз и снимков Windows" : "Потенциально затронутые компьютеры по внешним базам и каталогу установленного ПО"}
    sourceIds={ctx.current ? [ctx.current.id] : []} options={report.plan ? { scope: false } : { scope: true, ext: true, area: true, vulns: report.keys.length > 0 }}
    params={{ vuln_keys: report.keys, product_keys: report.products, search_filters: report.criteria, plan_filters: report.plan }} activityDays={ctx.me.activity_days} canReport={isAnalyst(ctx.me.user.role)} onClose={onClose} />;
}

function NewsView({ ctx }: { ctx: Ctx }) {
  const [report, setReport] = useState<Report | null>(null);
  return <><Bulletin sourceId={ctx.current?.id} sourceName={ctx.current?.name ?? ""} onReport={(keys) => setReport({ title: "Уязвимости из новости", keys })} /><ReportHost ctx={ctx} report={report} onClose={() => setReport(null)} /></>;
}

function SearchView({ ctx, check }: { ctx: Ctx; check: VulnCheck }) {
  const [sp, setSp] = useSearchParams();
  const sid = ctx.current?.id ?? "";
  const [q, setQ] = useKept("vdb.q", sp.get("q") ?? ""); const [applied, setApplied] = useState(q);
  const urlQ = sp.get("q");
  useEffect(() => { if (urlQ !== null) { setQ(urlQ); setApplied(urlQ); } }, [urlQ]); // eslint-disable-line react-hooks/exhaustive-deps
  const [sev, setSev] = useKept<Sev>("vdb.sev", ""); const [kev, setKev] = useKept("vdb.kev", false); const [fix, setFix] = useKept("vdb.fix", false);
  const [mine, setMine] = useKept("vdb.mine", false); const [source, setSource] = useKept("vdb.source", "");
  const [pf, setPf] = useKept("vdb.pf", ""); const [pt, setPt] = useKept("vdb.pt", ""); const [mf, setMf] = useKept("vdb.mf", "");
  const [mt, setMt] = useKept("vdb.mt", "");
  const [version, setVersion] = useKept("vdb.version", ""); const [appliedV, setAppliedV] = useState(version);
  const [range, setRange] = useKept("vdb.range", ""); const [lo, setLo] = useKept("vdb.lo", ""); const [hi, setHi] = useKept("vdb.hi", "");
  const [sort, setSort] = useKept("vdb.sort", "priority"); const [desc, setDesc] = useKept("vdb.desc", true);
  const sel = useRowSel<string>(); const [report, setReport] = useState<Report | null>(null); const ex = useExpanded<string>();
  const columns = useColumnFilters("vdbcatalog", CATALOG_COLUMNS);
  const canReport = isAnalyst(ctx.me.user.role);
  useEffect(() => { const t = window.setTimeout(() => { setApplied(q); setAppliedV(version); }, 350); return () => window.clearTimeout(t); }, [q, version]);
  const criteria = { ...columns.values, q: applied, version: appliedV.trim() || undefined, min_severity: sev, ...scoreParams(range, lo, hi), exploited: kev || undefined,
    has_fix: fix || undefined, affects: (mine && columns.values.finding !== "not_found") || undefined, source, published_from: pf, published_to: pt, modified_from: mf, modified_to: mt, sort, desc };
  const selectionKey = JSON.stringify(criteria);
  useEffect(() => { sel.clear(); setReport(null); }, [sid, selectionKey]);
  const list = useInfinite<VdbVulnRow>(`vdb:${sid}`, [selectionKey],
    (offset, limit) => api.vdb.list({ ...criteria, offset, limit }, sid) as unknown as Promise<Chunk<VdbVulnRow>>);
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(true); } };
  const open = sp.get("v");
  const keys = list.items.map((v) => v.key);
  const one = vulnId(applied);
  const reportView = () => {
    const title = sel.count ? `Отчёт по выбранным уязвимостям (${num(sel.count)})` : "Уязвимости по условиям страницы";
    setReport({ keys: sel.ids, title, criteria });
  };
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "CVE-2024-…, CVE-2026-*, BDU:…, программа, производитель или текст описания", label: "Поиск уязвимости" }}
        primary={<>
          <Segmented<Sev> label="Уровень опасности" value={sev} onChange={setSev} options={SEV_OPTS} />
          <label className="check inline-check"><input type="checkbox" className="switch" checked={kev} onChange={(e) => setKev(e.target.checked)} />Эксплуатируется (KEV)</label>
          <label className="check inline-check"><input type="checkbox" className="switch" disabled={columns.values.finding === "not_found"} checked={!!criteria.affects}
            onChange={(e) => setMine(e.target.checked)} />Затрагивает нашу инфраструктуру</label>
        </>}
        more={<>
          <label className="field">Версия программы<input value={version} onChange={(e) => setVersion(e.target.value)} placeholder="Название — в поиске, версия — здесь" title="Введите название программы в поле поиска и версию здесь: найдутся уязвимости, затрагивающие эту версию" /></label>
          <label className="field">CVSS<select value={range} onChange={(e) => { setRange(e.target.value); setLo(""); setHi(""); }}>{CVSS_RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}</select></label>
          <label className="field">CVSS от<input type="number" inputMode="decimal" min={0} max={10} step={0.1} value={lo} onChange={(e) => setLo(e.target.value)} placeholder="0.0" /></label>
          <label className="field">до<input type="number" inputMode="decimal" min={0} max={10} step={0.1} value={hi} onChange={(e) => setHi(e.target.value)} placeholder="10.0" /></label>
          <label className="field">Источник<select value={source} onChange={(e) => setSource(e.target.value)}><option value="">Любой</option>{Object.entries(SRC_TITLE).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
          <label className="field">Опубликована с<input type="date" value={pf} onChange={(e) => setPf(e.target.value)} /></label>
          <label className="field">по<input type="date" value={pt} onChange={(e) => setPt(e.target.value)} /></label>
          <label className="field">Изменена с<input type="date" value={mf} onChange={(e) => setMf(e.target.value)} /></label>
          <label className="field">Изменена по<input type="date" value={mt} onChange={(e) => setMt(e.target.value)} /></label>
          <label className="check"><input type="checkbox" className="switch" checked={fix} onChange={(e) => setFix(e.target.checked)} />Есть исправление</label>
          {columns.controls}
        </>}
        moreActive={[version, range, lo, hi, source, pf, pt, mf, mt, fix ? "1" : ""].filter(Boolean).length + columns.chips.length}
        chips={[...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(sev ? [{ id: "sev", label: `Опасность: ${SEV_OPTS.find((o) => o[0] === sev)?.[1]}`, onRemove: () => setSev("") }] : []),
          ...(kev ? [{ id: "kev", label: "Эксплуатируется (KEV)", onRemove: () => setKev(false) }] : []), ...(criteria.affects ? [{ id: "mine", label: "Затрагивает нашу инфраструктуру", onRemove: () => setMine(false) }] : []),
          ...(version ? [{ id: "ver", label: `Версия: ${version}`, onRemove: () => setVersion("") }] : []), ...(range ? [{ id: "rng", label: `CVSS: ${CVSS_RANGES.find((r) => r.id === range)?.label ?? range}`, onRemove: () => { setRange(""); setLo(""); setHi(""); } }] : []),
          ...(lo || hi ? [{ id: "lohi", label: `CVSS ${lo || "0"}–${hi || "10"}`, onRemove: () => { setLo(""); setHi(""); } }] : []), ...(fix ? [{ id: "fix", label: "Есть исправление", onRemove: () => setFix(false) }] : []),
          ...(source ? [{ id: "src", label: `Источник: ${SRC_TITLE[source] ?? source}`, onRemove: () => setSource("") }] : []), ...(pf || pt ? [{ id: "pub", label: `Опубликована ${pf || "…"} — ${pt || "…"}`, onRemove: () => { setPf(""); setPt(""); } }] : []),
          ...(mf || mt ? [{ id: "mod", label: `Изменена ${mf || "…"} — ${mt || "…"}`, onRemove: () => { setMf(""); setMt(""); } }] : []),
          ...columns.chips]}
        onReset={() => { setQ(""); setSev(""); setKev(false); setMine(false); setVersion(""); setRange(""); setLo(""); setHi(""); setFix(false); setSource(""); setPf(""); setPt(""); setMf(""); setMt(""); setSp((p) => { columns.clear(p); return p; }); }}
        count={{ n: list.initial ? null : list.total, noun: ["уязвимость", "уязвимости", "уязвимостей"] }} onRefresh={() => list.reload()} refreshing={list.refreshing}
        report={canReport ? { onClick: reportView, disabled: list.initial || list.refreshing || !!list.error || columns.editing || q !== applied || version !== appliedV || !list.total,
          title: sel.count ? "Отчёт по отмеченным уязвимостям" : "Отчёт по найденным уязвимостям: потенциально затронутые компьютеры" } : null} />
      {canReport && <CheckFromSearch text={applied} min={2} check={check} />}
      {one && <IdLookup ctx={ctx} id={one} onOpen={(k) => setSp((p) => { p.set("v", k); return p; })} onReport={canReport ? (k) => setReport({ title: `Проверка инфраструктуры: ${k}`, keys: [k] }) : null} inBag={check.has} onBag={canReport ? check.toggle : null} />}
      {applied.trim().length >= 2 && !appliedV.trim() && <KscHits ctx={ctx} q={applied.trim()} />}
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      {!(one && !list.initial && list.total <= 1) && <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={7} /> : (
          <table className="table virt">
            <thead><tr><CheckAll all={sel.allOf(keys)} some={sel.someOf(keys)} onToggle={() => sel.toggleMany(keys)} /><ExpandTh /><SortTh k="key" label="Уязвимость" sort={sort} desc={desc} onSort={onSort} />
              <SortTh k="score" label="CVSS" sort={sort} desc={desc} onSort={onSort} /><SortTh k="priority" label="Критичность" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><SortTh k="products" label="Продукты" sort={sort} desc={desc} onSort={onSort} className="hide-sm hide-lg" /><SortTh k="sources" label="Источники" sort={sort} desc={desc} onSort={onSort} className="hide-md" />
              <SortTh k="published" label="Опубликована" sort={sort} desc={desc} onSort={onSort} className="hide-md" /><SortTh k="finding" label="Наша инфраструктура" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><th className="hide-sm"><span className="sr-only">Действия</span></th></tr></thead>
            <VirtualRows group list={list} colSpan={10} estimate={64} row={(v) => (
              <>
                <tr className={`clickable ${sel.has(v.key) ? "sel" : ""}`} onClick={(e) => { if (!(e.target as HTMLElement).closest("input, button, a")) setSp((p) => { p.set("v", v.key); return p; }); }}>
                  <td className="check"><input type="checkbox" aria-label={`Выбрать ${v.key}`} checked={sel.has(v.key)} onChange={() => sel.toggle(v.key)} /></td>
                  <ExpandCell id={`vd${v.key}`} open={ex.has(v.key)} onToggle={() => ex.toggle(v.key)} label={v.key} />
                  <td><button type="button" className="link-btn strong-link mono" onClick={() => setSp((p) => { p.set("v", v.key); return p; })}>{v.key}</button>{v.version_match && <span className={`badge ${v.version_match === "yes" ? "err" : "warn"} new-dot`}>{v.version_match === "yes" ? "затрагивает версию" : "версия требует уточнения"}</span>}
                    <span className="sub vdb-title">{v.title || v.description}</span><OvalReference data={v.ovaldb} compact />{v.ids.length > 1 && <span className="sub mono small"><CompactList items={v.ids.filter((i) => i !== v.key)} label="идентификаторы" /></span>}</td>
                  <td className="nowrap"><VdbAssessment v={v} onOpen={() => setSp(p => { p.set("v", v.key); return p; })} /><span className="sm-stack"><VdbAssessment v={v} level onOpen={() => setSp(p => { p.set("v", v.key); return p; })} />{v.exploited && <Kev />}</span></td>
                  <td className="hide-sm"><VdbAssessment v={v} level onOpen={() => setSp(p => { p.set("v", v.key); return p; })} />{v.exploited && <span className="block kev-line"><Kev /></span>}</td>
                  <td className="small hide-sm hide-lg vdb-prods"><CompactList items={v.products} sep="; " label="продукты" /></td>
                  <td className="hide-md">{v.sources.map((s) => <span key={s} className="chip tiny">{SRC_TITLE[s] ?? s}</span>)}</td>
                  <td className="nowrap small hide-md">{fmtDate(v.published)}</td>
                  <td className="hide-sm">{v.finding ? <><StatusBadge s={v.finding.status} label={v.finding.status_ru} /><span className="sub"><button type="button" className="link-btn" onClick={() => setReport({ title: `Проверка инфраструктуры · ${v.key}`, keys: [v.key] })}>{num(v.finding.installs)} уст.</button>{v.finding.new ? " · новая" : ""}</span></> : <span className="muted small">не найдено</span>}</td>
                  <td className="actions hide-sm">{canReport && <><button type="button" className="btn mini ghost row-act" onClick={() => setReport({ title: `Проверка инфраструктуры: ${v.key}`, keys: [v.key] })}><Icon name="target" size={15} />Проверить</button>
                    <BagButton id={v.key} on={check.has(v.key)} onClick={() => check.toggle(v.key)} /></>}</td>
                </tr>
                <ExpandedRow id={`vd${v.key}`} open={ex.has(v.key)} colSpan={10}>
                  <XGrid>
                    <XItem label="Идентификаторы" wide>{v.ids.join(", ")}</XItem><XItem label="Критичность">{v.severity_ru}</XItem>
                    <XItem label="CVSS">{v.score !== null ? `${v.score}${v.score_version ? ` · v${v.score_version}` : ""}${v.score_source ? ` · ${SRC_TITLE[v.score_source] ?? v.score_source}` : ""}` : "оценки нет"}</XItem>
                    <XItem label="Эксплуатация">{v.exploited ? <b className="bad-text">известна (CISA KEV)</b> : "не отмечена"}</XItem><XItem label="Исправление">{v.has_fix === null ? "" : v.has_fix ? "есть" : "нет"}</XItem>
                    <XItem label="Опубликована">{fmtDate(v.published)}</XItem><XItem label="Изменена">{fmtDate(v.modified)}</XItem><XItem label="Источники">{v.sources.map((x) => SRC_TITLE[x] ?? x).join(", ")}</XItem>
                    <XItem label="Описание" wide>{v.description}</XItem><XItem label="Продукты" wide>{v.products.slice(0, 20).join("; ")}{v.products.length > 20 ? `; ещё ${v.products.length - 20}` : ""}</XItem>
                  </XGrid>
                  <div><button type="button" className="btn mini" onClick={() => setSp((p) => { p.set("v", v.key); return p; })}>Полная карточка</button></div>
                </ExpandedRow>
              </>)} />
            {!list.items.length && !list.loading && <tbody><tr><td colSpan={10}><Empty icon="search" title="Уязвимости не найдены">{applied || sev || kev || mine || range || lo || hi ? "Измените запрос или фильтры." : "Локальная база пуста: включите и загрузите источники в разделе «Источники и обновление»."}</Empty></td></tr></tbody>}
          </table>)}
      </div>}
      {!(one && !list.initial && list.total <= 1) && <ListFoot list={list} />}
      <ReportDock label="Выбранные уязвимости" count={sel.count} noun={["уязвимость выбрана", "уязвимости выбраны", "уязвимостей выбрано"]} canReport={canReport} onClear={sel.clear}
        onReport={reportView} />
      {open && <VdbCardPanel ctx={ctx} id={open} onClose={() => setSp((p) => { p.delete("v"); return p; })} onReport={(r) => setReport(r)} />}
      <ReportHost ctx={ctx} report={report} onClose={() => setReport(null)} />
    </>
  );
}

function BagButton({ id, on, onClick }: { id: string; on: boolean; onClick: () => void }) {
  return <button type="button" className="btn mini ghost icon" aria-pressed={on} aria-label={`${on ? "Убрать из списка для отчёта" : "Добавить в список для отчёта"}: ${id}`} title={on ? "Убрать из списка для отчёта" : "Добавить в список для отчёта"} onClick={onClick}><Icon name={on ? "check" : "plus"} size={15} /></button>;
}

/** Сопоставление с установленным ПО выбранного источника: программа, версия, результат, компьютеры (общая часть карточки и поиска по идентификатору). */
function InfraTable({ ctx, infra }: { ctx: Ctx; infra: { catalog: boolean; matches: VdbMatchOut[] } | null }) {
  const m = infra?.matches ?? [];
  if (!infra) return <p className="muted small">Источник KSC не выбран.</p>;
  if (!infra.catalog) return <p className="muted small">Каталог программ «{ctx.current?.name}» ещё не построен: сопоставление невозможно.</p>;
  if (!m.length) return <p className="muted small">Совпадений с установленным ПО не найдено: продукты из описания не встречаются в каталоге «{ctx.current?.name}» или их версии вне затронутых.</p>;
  return (
    <div className="table-scroll"><StaticTable className="table compact">
      <thead><tr><th>Программа</th><th>Версия</th><th>Результат</th><th className="num">Компьютеров</th></tr></thead>
      <tbody>{m.map((x, i) => {
        const product = catalogProductHref(x.product_key, ctx.current?.id);
        const installed = catalogProductHref(x.product_key, ctx.current?.id, x.version);
        return <tr key={i}>
          <td><Link to={product}>{x.product}</Link></td>
          <td className="mono nowrap"><Link to={installed} title="Показать компьютеры с этой версией">{x.version || "Без версии"}</Link></td>
          <td data-sort={x.status_ru}><StatusBadge s={x.status} label={x.status_ru} /><span className="sub small">{x.basis}</span></td>
          <td className="num" data-sort={x.hosts}>{x.hosts > 0 ? <Link className="count-btn" to={installed} title="Показать компьютеры с этой версией"
            aria-label={`${num(x.hosts)} · Компьютеры с ${x.product} ${x.version}`}>{num(x.hosts)}</Link> : <span className="muted">0</span>}</td>
        </tr>;
      })}</tbody></StaticTable></div>);
}

/** Одна уязвимость по идентификатору — везде сразу: локальная база, первоисточники (CVE.org, NVD, OSV) «здесь и сейчас» и применимость к нашему контуру.
 *  Если в локальной базе записи нет (свежая или старая CVE), внешние базы опрашиваются сразу; если есть — по кнопке. */
function IdLookup({ ctx, id, inBag, onBag, onOpen, onReport }: { ctx: Ctx; id: string; inBag: (key: string) => boolean; onBag: ((key: string) => void) | null; onOpen: (key: string) => void; onReport: ((key: string) => void) | null }) {
  const [r, setR] = useState<VdbLookup | null>(null); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const llmTasks = useLlmTasks();
  const run = (live: boolean) => { setBusy(true); setErr(""); api.vdb.lookup(id, live, ctx.current?.id).then(setR).catch((e) => setErr((e as ApiError).message)).finally(() => setBusy(false)); };
  useEffect(() => { setR(null); run(false); }, [id, ctx.current?.id]); // eslint-disable-line react-hooks/exhaustive-deps
  const lv = r?.live; const key = r?.local?.key ?? lv?.key ?? id.toUpperCase();
  const aff = lv?.records.find((x) => x.affected.length);
  const p = lv?.cvss?.primary;
  const title = lv?.title || r?.local?.title || ""; const desc = lv?.description || r?.local?.description || "";      // у NVD заголовок — начало описания: второй раз не показываем
  return (
    <section className="card lookup" aria-label={`Уязвимость ${key}`} aria-busy={busy}>
      <div className="lookup-head">
        <h2 className="mono">{key}</h2>
        {r && (r.local ? <span className="badge ok">есть в локальной базе</span> : <span className="badge warn">в локальной базе пока нет</span>)}
        {(r?.local?.exploited || lv?.exploited) && <Kev />}
        {p ? <span className="badge">CVSS {p.score.toFixed(1)} · {p.severity_ru}</span> : r?.local ? <>{r.local.score !== null && <span className="badge">CVSS {r.local.score.toFixed(1)}</span>}<LevelBadge v={r.local} /></> : null}
        <div className="spacer" />
        {r?.local && <button type="button" className="btn mini" onClick={() => onOpen(r.local!.key)}>Карточка</button>}
        {r?.local && onReport && r.local.products.length > 0 && <button type="button" className="btn mini" onClick={() => onReport(r.local!.key)}><Icon name="target" size={15} />Проверить инфраструктуру</button>}
        {r?.local && onBag && <button type="button" className="btn mini" aria-pressed={inBag(r.local.key)} onClick={() => onBag(r.local!.key)}><Icon name={inBag(r.local.key) ? "check" : "plus"} size={15} />{inBag(r.local.key) ? "В списке для отчёта" : "В список для отчёта"}</button>}
        {r && <button type="button" className="btn mini ghost" disabled={busy} onClick={() => run(true)} title="Запросить запись в CVE.org, NVD и OSV прямо сейчас"><Icon name="refresh" size={15} />{lv ? "Обновить из внешних баз" : "Свежие данные из внешних баз"}</button>}
      </div>
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {!r && !err && <p className="muted small"><span className="spin sm" /> Ищем в локальной базе{vulnId(id) ? " и во внешних базах (CVE.org, NVD, OSV)…" : "…"}</p>}
      {r && <>
        {title && !desc.startsWith(title.replace(/…$/, "")) && <p className="lookup-title">{title}</p>}
        {desc && <p className="vdb-desc lookup-desc">{desc}</p>}
        {lv && <>
          <ul className="lookup-src" aria-label="Внешние базы">{lv.sources.map((s) => <li key={s.source}>
            <span className={`dot ${s.found ? "ok" : s.error ? "bad" : "off"}`} aria-hidden /><a href={s.url} target="_blank" rel="noopener noreferrer">{s.title}<Icon name="external" size={12} className="ext" /></a>
            <span className="muted small">{s.found ? `найдено${s.status ? `, статус «${s.status}»` : ""}` : s.error ? `недоступно: ${s.error}` : "записи нет"}</span></li>)}
            {!lv.sources.length && <li className="muted small">Для идентификаторов БДУ внешнего запроса нет: база БДУ загружается целиком по расписанию.</li>}</ul>
          <p className="muted small">{r.local ? "" : "Запись ещё не загружена в локальную базу (она обновляется по расписанию; NVD — за выбранное число лет). "}Сведения получены из первоисточников {fmt(lv.checked_at)}, в локальную базу не записываются.
            {lv.sources.some((s) => s.source === "nvd" && s.status && /received|awaiting|undergoing/i.test(s.status)) && " NVD ещё не проанализировал запись (нет CPE и своей оценки): продукты и версии взяты из записи поставщика в CVE.org."}</p>
          {aff && <details className="disclosure" open={!r.local}><summary>Затронутые продукты по данным {aff.title} ({aff.affected_total})</summary>
            <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Производитель и продукт</th><th>Версии</th></tr></thead>
              <tbody>{aff.affected.map((a, i) => <tr key={i}><td>{[a.vendor, a.product].filter(Boolean).join(" ")}{a.ecosystem && <span className="sub mono small">{a.ecosystem}</span>}</td>
                <td className="mono small">{rangeText(a)}{a.fixed && <span className="sub">исправлено в {a.fixed}</span>}</td></tr>)}</tbody></StaticTable></div></details>}
        </>}
        {!lv && !r.local && <p className="muted small">Уязвимость не найдена ни в локальной базе, ни во внешних.</p>}
        {isAnalyst(ctx.me.user.role) && llmTasks.cve_explain && <Explain id={key} />}
        <h3 className="vdb-h">Применимость к нашему контуру («{ctx.current?.name}»)</h3>
        <InfraTable ctx={ctx} infra={r.infrastructure} />
        {isSecurity(ctx.me.user.role) && /^CVE-\d{4}-\d{4,7}$/i.test(key) && <p className="small"><Link to={`/hunt?tab=new&cve=${encodeURIComponent(key)}`}>Найти на компьютерах (CVE Hunt): данные KSC и сетевая проверка</Link></p>}
      </>}
    </section>
  );
}

/** Уязвимости, которые обнаружил сам Kaspersky Security Center на компьютерах выбранного источника: совпадения по KLA, CVE и программе — те же данные, что в разделе «Уязвимости». */
function KscHits({ ctx, q }: { ctx: Ctx; q: string }) {
  const [report, setReport] = useState(false);
  const [r, setR] = useState<{ items: VulnDescr[]; total: number } | null>(null); const [err, setErr] = useState(false);
  const [{ sort, desc }, setOrder] = useState({ sort: "risk", desc: true });
  const sortBy = (key: string) => setOrder({ sort: key, desc: key === sort ? !desc : key === "hosts" });
  useEffect(() => { let alive = true; setR(null); setErr(false);
    api.vulns.list({ q, limit: 5, sort, desc }, ctx.current?.id).then((x) => { if (alive) setR(x.unsupported ? null : { items: x.items, total: x.total }); }).catch(() => { if (alive) setErr(true); });
    return () => { alive = false; }; }, [q, sort, desc, ctx.current?.id]);
  const to = `/vulnerabilities?tab=list&type=cve&q=${encodeURIComponent(q)}`;
  const findingLink = (v: VulnDescr) => `/vulnerabilities?tab=list&type=cve&descr_id=${v.descr_id}&source_id=${encodeURIComponent(v.source_id ?? ctx.current?.id ?? "")}`;
  if (err) return <p className="muted small ksc-hits-line">Kaspersky Security Center: уязвимости, обнаруженные на компьютерах, сейчас недоступны (источник KSC не ответил).</p>;
  if (!r) return null;
  if (!r.total) return <p className="muted small ksc-hits-line"><Icon name="bug" size={15} />Kaspersky Security Center: среди уязвимостей, обнаруженных на компьютерах, совпадений нет.</p>;
  return (
    <section className="card ksc-hits" aria-label="Обнаружено Kaspersky">
      <div className="lookup-head"><h2>Обнаружено Kaspersky на компьютерах</h2><span className="badge accent">{num(r.total)}</span><div className="spacer" /><Link className="btn mini" to={to}>Все в разделе «Уязвимости»</Link>{isAnalyst(ctx.me.user.role) && <ReportButton onClick={() => setReport(true)} />}</div>
      <div className="table-scroll"><table className="table compact">
        <thead><tr><SortTh k="name" label="Уязвимость (KSC)" sort={sort} desc={desc} onSort={sortBy} /><SortTh k="cve" label="CVE" sort={sort} desc={desc} onSort={sortBy} />
          <SortTh k="products" label="Программы" sort={sort} desc={desc} onSort={sortBy} /><SortTh k="hosts" label="Компьютеров" className="num" sort={sort} desc={desc} onSort={sortBy} /></tr></thead>
        <tbody>{r.items.map((v) => <tr key={v.descr_id}>
          <td><Link className="mono strong-link" to={findingLink(v)}>{v.kla_id || v.cve[0] || `#${v.descr_id}`}</Link><span className="sub"><Link to={findingLink(v)} className={`badge ${v.severity === "critical" ? "err" : v.severity === "high" ? "warn" : ""}`}>{v.severity_label || v.severity}</Link></span></td>
          <td className="mono small"><CompactList items={v.cve} label="CVE" render={cve => <Link key={cve} to={`/vdb?tab=search&q=${encodeURIComponent(cve)}&v=${encodeURIComponent(cve)}`}>{cve}</Link>} /></td><td className="small"><CompactList items={v.products} sep="; " label="программы" render={name => <Link key={name} to={findingLink(v)}>{name}</Link>} /></td><td className="num">{v.hosts > 0 ? <Link className="count-btn" aria-label={`${num(v.hosts)} · Компьютеры с ${v.kla_id || v.cve[0] || v.descr_id}`} to={findingLink(v)}>{num(v.hosts)}</Link> : <span className="muted">0</span>}</td></tr>)}</tbody></table></div>
      {report && <QuickReportPanel kind="quick_vulns" title="Обнаружено Kaspersky на компьютерах" options={{ scope: false }}
        params={{ describe_selection: true, finding_search: q }} sourceIds={ctx.current ? [ctx.current.id] : []}
        activityDays={ctx.me.activity_days} canReport onClose={() => setReport(false)} />}
    </section>
  );
}

const KIND_RU: Record<string, string> = { primary: "оценка NVD", secondary: "оценка поставщика (CNA)", calculated: "вычислена по вектору" };
/** Оценка CVSS в карточке: балл, уровень, методика, источник и первоисточник; остальные оценки — под раскрывающимся списком. Нет оценки — «Нет данных». */
function CvssBlock({ c }: { c: VdbCard }) {
  const p = c.cvss?.primary;
  if (!p) return (
    <div className="cvss-box"><div className="cvss-main"><span className="cvss-big muted">—</span><span className="cvss na">Нет данных</span>{c.severity_basis === "source" && <LevelBadge v={c} />}</div>
      <p className="muted small">{c.severity_basis === "source" ? "Числовой оценки CVSS в источниках нет; уровень назван самим источником. " : "Достоверной оценки CVSS в NVD, БДУ и OSV пока нет. "}
        Оценку не вычисляют по названию CVE: она появится после загрузки данных, когда источник её выставит.</p></div>);
  const others = (c.cvss?.all ?? []).filter((s) => !s.primary);
  return (
    <div className="cvss-box">
      <div className="cvss-main"><span className="cvss-big">{p.score.toFixed(1)}</span><LevelBadge v={{ severity: p.severity, severity_ru: p.severity_ru }} /><span className="small">CVSS {p.version}</span></div>
      <dl className="cvss-facts">
        <dt>Источник оценки</dt><dd>{p.source_title} — {p.origin_label}</dd>
        <dt>Вектор</dt><dd className="mono small">{p.vector || "—"}</dd>
        <dt>Обновлено</dt><dd>{fmtDate(p.updated)}</dd>
        {p.url && <><dt>Первоисточник</dt><dd><a href={p.url} target="_blank" rel="noopener noreferrer">{p.url.replace(/^https?:\/\//, "")}<Icon name="external" size={12} className="ext" /></a></dd></>}
      </dl>
      <p className="muted small">Основная оценка выбирается так: CVSS 3.x и 4.0 важнее 2.0; оценка аналитиков NVD или БДУ важнее оценки поставщика (CNA) и вычисленной по вектору; из равных — более новая методика, затем источник (NVD, БДУ, OSV).</p>
      {others.length > 0 && <details className="disclosure"><summary>Другие оценки ({others.length})</summary>
        <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>CVSS</th><th>Балл</th><th>Уровень</th><th>Кто выставил</th><th>Обновлено</th></tr></thead>
          <tbody>{others.map((s: VdbScore, i) => <tr key={i}><td className="mono">{s.version}</td><td className="mono" data-sort={s.score}><b>{s.score.toFixed(1)}</b></td><td data-sort={s.score}>{s.severity_ru}</td>
            <td className="small">{s.source_title} — {s.origin_label}{KIND_RU[s.kind] && s.source !== "osv" ? <span className="sub">{KIND_RU[s.kind]}</span> : null}{s.url && <a className="sub" href={s.url} target="_blank" rel="noopener noreferrer">первоисточник</a>}</td>
            <td className="nowrap small" data-sort={s.updated}>{fmtDate(s.updated)}</td></tr>)}</tbody></StaticTable></div></details>}
    </div>
  );
}

/** Карточка уязвимости: общие сведения, различия между источниками, сопоставление с установленным ПО и сведения каждого источника отдельно. */
export function VdbCardPanel({ ctx, id, onClose, onReport }: { ctx: Ctx; id: string; onClose: () => void; onReport: (r: Report) => void }) {
  const [c, setC] = useState<VdbCard | null>(null); const [err, setErr] = useState("");
  const llmTasks = useLlmTasks();
  useEffect(() => {
    let active = true;
    setC(null); setErr("");
    api.vdb.card(id, ctx.current?.id).then(card => { if (active) setC(card); })
      .catch((e: ApiError) => { if (active) setErr(e.message); });
    return () => { active = false; };
  }, [id, ctx.current?.id]);
  const canReport = isAnalyst(ctx.me.user.role);
  const m = c?.infrastructure?.matches ?? [];
  const affected = m.filter((x) => x.status !== "fixed");
  return (
    <Modal side wide title={c?.key ?? id} lede={c?.title} onClose={onClose}
      footer={c && canReport ? <><ReportButton title="Уязвимость, источники и компьютеры с затронутым ПО" onClick={() => { onReport({ title: `Проверка инфраструктуры · ${c.key}`, keys: [c.key] }); onClose(); }} />
        {isSecurity(ctx.me.user.role) && /^CVE-\d{4}-\d{4,7}$/i.test(c.key) && <Link className="btn" to={`/hunt?tab=new&cve=${encodeURIComponent(c.key)}`} title="Целевой поиск этой CVE на компьютерах: данные KSC и сетевая проверка"><Icon name="search" />Найти в инфраструктуре</Link>}</> : undefined}>
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {!c && !err && <SkelRows rows={6} cols={2} />}
      {c && <div className="vdb-card">
        {canReport && llmTasks.cve_explain && <Explain id={c.key} />}
        <CvssBlock c={c} />
        <OvalReference data={c.ovaldb} />
        <div className="vdb-badges">{c.exploited && <Kev />}{c.has_fix === true && <span className="badge ok">есть исправление</span>}{c.has_fix === false && <span className="badge">исправления нет</span>}
          {c.sources.map((s) => <span key={s} className="chip tiny">{SRC_TITLE[s] ?? s}</span>)}</div>
        <p className="vdb-dates muted small">Опубликована {fmtDate(c.published)} · изменена {fmtDate(c.modified)} · идентификаторы: <span className="mono">{c.ids.join(", ")}</span></p>
        {c.description && <p className="vdb-desc">{c.description}</p>}
        {c.differences.length > 0 && <div className="alert warn"><Icon name="info" /><div className="alert-body"><b>Источники расходятся:</b><ul>{c.differences.map((d) => <li key={d.field}>{d.field}: {Object.entries(d.values).map(([s, v]) => `${SRC_TITLE[s] ?? s} — ${v}`).join("; ")}</li>)}</ul></div></div>}
        <h3 className="vdb-h">Установленное ПО в «{ctx.current?.name}»</h3>
        <InfraTable ctx={ctx} infra={c.infrastructure} />
        {c.infrastructure?.catalog && m.length > 0 && <p className="muted small">«Подтверждено источником» — продукт сопоставлен надёжно и версия входит в диапазон источника; «потенциально» и «требуется уточнение» требуют проверки специалистом.
          {affected.length === 0 && " Все найденные версии исправлены."} Нажмите число в столбце «Компьютеров», чтобы открыть устройства с выбранной версией.</p>}
        <h3 className="vdb-h">Данные источников</h3>
        {c.records.map((r) => (
          <details key={r.source} className="disclosure vdb-src" open={c.records.length === 1}>
            <summary><b>{r.title}</b> <span className="mono small">{r.ext_id}</span>{r.scores[0] ? <> · CVSS {r.scores[0].version}: {r.scores[0].score.toFixed(1)} ({r.scores[0].severity_ru})</> : r.severity ? <> · уровень по данным источника: {r.severity_ru}</> : null}</summary>
            <div className="vdb-src-body">
              <p className="muted small">Опубликована {fmtDate(r.published)} · изменена {fmtDate(r.modified)}{r.status ? ` · статус: ${r.status}` : ""}{r.vector ? ` · ${r.vector}` : ""}</p>
              {r.description && <p>{r.description}</p>}
              {r.fix_text && <p><b>Устранение:</b> {r.fix_text}</p>}
              {r.affected.length > 0 && <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Производитель и продукт</th><th>Версии</th><th>Среда</th></tr></thead>
                <tbody>{r.affected.map((a, i) => <tr key={i}><td>{[a.vendor, a.product].filter(Boolean).join(" ")}{a.ecosystem && <span className="sub mono small">{a.ecosystem}</span>}</td><td className="mono small">{rangeText(a)}{a.fixed && <span className="sub">исправлено в {a.fixed}</span>}</td>
                  <td className="small">{a.conditional ? "зависит от среды" : a.platform || "—"}</td></tr>)}</tbody></StaticTable></div>}
              {r.affected_total > r.affected.length && <p className="muted small">Показано {r.affected.length} из {r.affected_total} записей.</p>}
              {r.refs.length > 0 && <p className="small vdb-refs">{r.refs.slice(0, 8).map((x) => <a key={x.url} href={x.url} target="_blank" rel="noopener noreferrer">{x.url.replace(/^https?:\/\//, "").slice(0, 60)}<Icon name="external" size={12} className="ext" /></a>)}</p>}
            </div>
          </details>))}
      </div>}
    </Modal>
  );
}

function MineView({ ctx, counts, onCounts }: { ctx: Ctx; counts: VdbCounts | null; onCounts: (c: VdbCounts) => void }) {
  const [sp, setSp] = useSearchParams();
  const sid = ctx.current?.id ?? "";
  const [newOnly, setNewOnly] = useKept("vdbm.new", true); const [sev, setSev] = useKept<Sev>("vdbm.sev", ""); const [kev, setKev] = useKept("vdbm.kev", false);
  const [range, setRange] = useKept("vdbm.range", ""); const [sort, setSort] = useKept("vdbm.sort", "priority"); const [desc, setDesc] = useKept("vdbm.desc", true);
  const [q, setQ] = useKept("vdbm.q", ""); const [applied, setApplied] = useState(q);
  const [seenFrom, setSeenFrom] = useKept("vdbm.seen.from", ""); const [seenTo, setSeenTo] = useKept("vdbm.seen.to", "");
  const columns = useColumnFilters("vdbmine", FINDING_COLUMNS);
  const [view, setView] = useKept<"plan" | "list">("vdbm.view", "plan"); const [cat, setCat] = useKept<Cat>("vdbm.cat", ""); const [stat, setStat] = useKept<Stat>("vdbm.stat", ""); const [eolF, setEolF] = useKept("vdbm.eolf", false);
  const [pkey, setPkey] = useState(""); const [pname, setPname] = useState("");
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(true); } };
  const sel = useRowSel<string>(); const [report, setReport] = useState<Report | null>(null); const [toast, show] = useToast();
  const canReport = isAnalyst(ctx.me.user.role);
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 300); return () => window.clearTimeout(t); }, [q]);
  const [type, setType] = useKept<"all" | "cve" | "eol">("vdbm.type", "all");
  const [eol, setEol] = useState<Awaited<ReturnType<typeof api.eol.summary>> | null>(null);
  useEffect(() => { api.eol.summary("", ctx.current?.id ?? "").then(setEol).catch(() => setEol(null)); }, [ctx.current?.id]);
  const eolOn = !!eol?.base.include_in_analytics;             // EOL включён в аналитику: в общем списке есть тип «EOL»
  const kind: "all" | "cve" | "eol" = eolOn ? type : "cve";
  const eolN = eol ? eol.findings.eol + eol.findings.extended + eol.findings.upcoming + (eol.os_undetermined?.items ?? 0) : 0;
  const criteria = { ...columns.values, q: applied, new_only: newOnly, affects: true, findings_order: true, min_severity: sev, ...scoreParams(range, "", ""), sort, desc,
    exploited: kev, category: cat, finding: stat, eol: eolF, product_key: pkey, first_seen_from: seenFrom, first_seen_to: seenTo };
  const selectionKey = JSON.stringify(criteria);
  useEffect(() => { sel.clear(); setReport(null); }, [sid, selectionKey]);
  const list = useInfinite<VdbVulnRow>(`vdb-mine:${sid}`, [selectionKey], (offset, limit) =>
    api.vdb.findings({ ...criteria, offset, limit }) as unknown as Promise<Chunk<VdbVulnRow>>);
  const extra = list.extra as { summary?: VdbCounts } | null;
  useEffect(() => { if (extra?.summary) onCounts(extra.summary); }, [extra?.summary]); // eslint-disable-line react-hooks/exhaustive-deps
  const s = extra?.summary ?? counts;
  const keys = list.items.map((v) => v.key);
  const reportView = () => setReport({ keys: sel.ids, criteria, title: sel.count ? `Отчёт по выбранным уязвимостям (${num(sel.count)})` : "Уязвимости инфраструктуры по условиям страницы" });
  const openProduct = (key: string, name: string, part?: "critical" | "kev") => {
    setPkey(key);
    setPname(name);
    setView("list");
    setQ(""); setApplied(""); setRange(""); setSeenFrom(""); setSeenTo("");
    setSp(p => { columns.clear(p); return p; }, { replace: true });
    if (part === "critical") setSev("critical");
    if (part === "kev") setKev(true);
  };
  const mark = async (all: boolean) => { try { const c = await api.vdb.seen(sel.ids, all); onCounts(c); sel.clear(); list.reload(); show("Отмечено как просмотренное"); } catch (e) { show((e as ApiError).message, "error"); } };
  return (
    <>
      {eolOn && <div className="toolbar"><Segmented<"all" | "cve" | "eol"> label="Тип записей" value={type} onChange={setType} options={[["all", "Все"], ["cve", "CVE"], ["eol", `EOL${eolN ? ` · ${eolN}` : ""}`]]} />
        <span className="muted small">CVE и EOL — разные типы проблем: они считаются отдельно и не складываются. EOL выключается в Администрирование → Источники данных → Уязвимости и EOL.</span></div>}
      {kind === "all" && <p className="vdb-eol-line"><Icon name="clock" size={15} /><span>Состояние поддержки ПО и ОС · <b>{eolN}</b>.</span> <button type="button" className="link-btn" onClick={() => setType("eol")}>Показать список EOL</button></p>}
      {kind === "eol" && <div className="vdb-eol"><h3 className="h3">Поддержка программ и ОС</h3><EolList key={sid} ctx={ctx} sourceId={sid} /></div>}
      {kind !== "eol" && <>
      <div className="meters">
        <div className="meter" title="Единица — уникальная уязвимость (один идентификатор считается один раз, независимо от числа продуктов и компьютеров)"><span className="l">Уникальных уязвимостей</span><span className="v">{s ? num(s.total) : "…"}</span><span className="t">{s?.products != null ? `в ${num(s.products)} ${plural(s.products, "продукте", "продуктах", "продуктах")} каталога «${ctx.current?.name}»` : `по каталогу «${ctx.current?.name}»`}</span></div>
        <div className="meter"><span className="l">Из них новых</span><span className={`v ${s?.new ? "warn-text" : ""}`}>{s ? num(s.new) : "…"}</span><span className="t">не просмотрены специалистом</span></div>
        <div className="meter"><span className="l">Новых в каталоге CISA KEV</span><span className={`v ${s?.new_exploited ? "bad-text" : ""}`}>{s ? num(s.new_exploited) : "…"}</span><span className="t">эксплуатируются в атаках</span></div>
        <div className="meter"><span className="l">Новых критических</span><span className={`v ${s?.new_critical ? "bad-text" : ""}`}>{s ? num(s.new_critical) : "…"}</span>{s && <span className="t">критических, высоких и эксплуатируемых — {num(s.new_serious)}, как в меню</span>}</div>
      </div>
      {s?.by_status && <p className="muted small vdb-conf">Достоверность сопоставления с установленным ПО: {(["confirmed", "potential", "clarify", "insufficient"] as const).filter((k) => s.by_status![k]).map((k) => `${STAT_OPTS.find(([id]) => id === k)![1].toLowerCase()} — ${num(s.by_status![k])}`).join(", ") || "нет данных"}. Для Linux-пакетов совпадение по версии часто требует уточнения: исправление могло быть перенесено в версию дистрибутива.</p>}
      {s && s.plan_ready === false && <div className="alert info calc-progress"><span className="spin sm" /><div className="alert-body">Идёт подготовка плана устранения после обновления: фоновая служба раскладывает находки по продуктам и категориям. Список уязвимостей доступен сразу.</div></div>}
      <div className="toolbar">
        <Segmented<"plan" | "list"> label="Вид" value={view} onChange={(v) => { setView(v); if (v === "plan") { setPkey(""); setPname(""); } }} options={[["plan", "План устранения: по продуктам"], ["list", "Уязвимости"]]} />
        <label className="field">Категория<select value={cat} onChange={(e) => setCat(e.target.value as Cat)} aria-label="Категория продукта"><option value="">Все категории{s?.by_category ? ` · ${num(s.total)}` : ""}</option>
          {(Object.keys(CAT_TITLE) as VdbCategory[]).map((k) => <option key={k} value={k} title={CAT_HINT[k]}>{CAT_TITLE[k]}{s?.by_category ? ` · ${num(s.by_category[k] ?? 0)}` : ""}</option>)}</select></label>
        <label className="field">Достоверность<select value={stat} onChange={(e) => setStat(e.target.value as Stat)}>{STAT_OPTS.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</select></label>
        <label className="check inline-check"><input type="checkbox" className="switch" checked={eolF} onChange={(e) => setEolF(e.target.checked)} />Только продукты с EOL</label>
      </div>
      {pkey && <div className="alert info"><Icon name="info" /><div className="alert-body">Уязвимости продукта «{pname || pkey}». <button type="button" className="link-btn" onClick={() => { setPkey(""); setPname(""); }}>Показать все</button></div></div>}
      <FilterBar search={view === "list" ? { value: q, onChange: setQ, placeholder: "Идентификатор или название уязвимости", label: "Найти уязвимость" } : undefined} primary={<>
          <Segmented<Sev> label="Уровень опасности" value={sev} onChange={setSev} options={SEV_OPTS} />
          <label className="check inline-check"><input type="checkbox" className="switch" checked={newOnly} onChange={(e) => setNewOnly(e.target.checked)} />Только новые</label>
          <label className="check inline-check"><input type="checkbox" className="switch" checked={kev} onChange={(e) => setKev(e.target.checked)} />Только из каталога CISA KEV</label>
        </>}
        more={view === "list" ? <>
          <label className="field">CVSS<select value={range} onChange={(e) => setRange(e.target.value)}>{CVSS_RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}</select></label>
          <FilterRange type="date" label="Найдена" from={seenFrom} to={seenTo} onFrom={setSeenFrom} onTo={setSeenTo} />
          {columns.controls}
        </> : undefined}
        moreActive={view === "list" ? [range, seenFrom, seenTo].filter(Boolean).length + columns.chips.length : 0}
        chips={[...(newOnly ? [{ id: "new", label: "Только новые", onRemove: () => setNewOnly(false) }] : []), ...(sev ? [{ id: "sev", label: `Опасность: ${SEV_OPTS.find((o) => o[0] === sev)?.[1]}`, onRemove: () => setSev("") }] : []),
          ...(kev ? [{ id: "kev", label: "Только KEV", onRemove: () => setKev(false) }] : []), ...(range && view === "list" ? [{ id: "rng", label: `CVSS: ${CVSS_RANGES.find((r) => r.id === range)?.label ?? range}`, onRemove: () => setRange("") }] : []),
          ...(pkey ? [{ id: "pk", label: `Программа: ${pname || pkey}`, onRemove: () => { setPkey(""); setPname(""); } }] : []),
          ...(cat ? [{ id: "cat", label: CAT_TITLE[cat], onRemove: () => setCat("") }] : []),
          ...(stat ? [{ id: "stat", label: STAT_OPTS.find(([id]) => id === stat)?.[1], onRemove: () => setStat("") }] : []),
          ...(eolF ? [{ id: "eol", label: "Только продукты с EOL", onRemove: () => setEolF(false) }] : []),
          ...(view === "list" ? [...columns.chips, ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []),
            ...(seenFrom || seenTo ? [{ id: "seen", label: `Найдена ${seenFrom || "…"} — ${seenTo || "…"}`, onRemove: () => { setSeenFrom(""); setSeenTo(""); } }] : [])] : [])]}
        onReset={() => { setNewOnly(false); setSev(""); setKev(false); setCat(""); setStat(""); setEolF(false); setRange(""); setPkey(""); setPname("");
          setQ(""); setSeenFrom(""); setSeenTo(""); setSp((p) => { columns.clear(p); return p; }); }}
        count={view === "list" ? { n: list.initial ? null : list.total, noun: ["уязвимость", "уязвимости", "уязвимостей"] } : undefined}
        report={canReport && view === "list" ? { onClick: reportView,
          disabled: list.initial || list.refreshing || !!list.error || columns.editing || q !== applied || !list.total,
          title: "Потенциально затронутые компьютеры по найденным уязвимостям" } : null}
        extra={canReport && (s?.new ?? 0) > 0 ? <button type="button" className="btn ghost mini" onClick={() => mark(true)} title="Оценка по каталогу установленного ПО, без запросов к KSC">Отметить все просмотренными</button> : undefined} />
      {view === "plan" && <PlanView ctx={ctx} filters={{ newOnly, sev, kev, cat, stat, eolF }} canEdit={canReport} onReport={setReport}
        onOpen={openProduct} />}
      {view === "list" && <>
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={6} /> : (
          <table className="table virt">
            <thead><tr><CheckAll all={sel.allOf(keys)} some={sel.someOf(keys)} onToggle={() => sel.toggleMany(keys)} /><SortTh k="key" label="Уязвимость" sort={sort} desc={desc} onSort={onSort} /><SortTh k="score" label="CVSS" sort={sort} desc={desc} onSort={onSort} /><SortTh k="priority" label="Критичность" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><SortTh k="finding" label="Результат" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><SortTh k="affected" label="Затронутое ПО" sort={sort} desc={desc} onSort={onSort} className="hide-sm hide-lg" /><th className="hide-sm"><span className="sr-only">Действия</span></th></tr></thead>
            <tbody>
              <VirtualRows list={list} colSpan={7} estimate={64} row={(v) => (
                <tr className={`clickable ${sel.has(v.key) ? "sel" : ""}`} onClick={(e) => { if (!(e.target as HTMLElement).closest("input, button, a")) setSp((p) => { p.set("v", v.key); return p; }); }}>
                  <td className="check"><input type="checkbox" aria-label={`Выбрать ${v.key}`} checked={sel.has(v.key)} onChange={() => sel.toggle(v.key)} /></td>
                  <td><button type="button" className="link-btn strong-link mono" onClick={() => setSp((p) => { p.set("v", v.key); return p; })}>{v.key}</button>{v.finding?.new && <span className="badge accent new-dot">новая</span>}<span className="sub vdb-title">{v.title || v.description}</span><OvalReference data={v.ovaldb} compact /><span className="sub small">найдена {fmtDate(v.finding?.first_seen_at)}</span>{v.finding && <span className="sm-stack"><StatusBadge s={v.finding.status} label={v.finding.status_ru} /></span>}</td>
                  <td className="nowrap"><VdbAssessment v={v} onOpen={() => setSp(p => { p.set("v", v.key); return p; })} /><span className="sm-stack"><VdbAssessment v={v} level onOpen={() => setSp(p => { p.set("v", v.key); return p; })} />{v.exploited && <Kev />}</span></td>
                  <td className="hide-sm"><VdbAssessment v={v} level onOpen={() => setSp(p => { p.set("v", v.key); return p; })} />{v.exploited && <span className="block kev-line"><Kev /></span>}</td>
                  <td className="hide-sm">{v.finding && <StatusBadge s={v.finding.status} label={v.finding.status_ru} />}</td>
                  <td className="small hide-sm hide-lg vdb-prods">{v.finding && <CompactList items={v.finding.products} sep=" " label="продукты" render={(p) => <span key={p.key} className="block"><Link to={catalogProductHref(p.key, sid)}>{p.name}</Link> <span className="mono nowrap"><CompactList items={p.versions} max={2} render={version => <Link key={version} to={catalogProductHref(p.key, sid, version)} title="Показать компьютеры с этой версией">{version || "Без версии"}</Link>} /></span></span>} />}
                    {v.finding && v.finding.hosts_max > 0 && <span className="sub"><button type="button" className="link-btn" aria-label={`Показать компьютеры · ${v.key}`} onClick={() => setReport({ title: `Проверка инфраструктуры · ${v.key}`, keys: [v.key], products: pkey ? [pkey] : undefined })}>
                      до {num(v.finding.hosts_max)} комп., {num(v.finding.installs)} уст.</button></span>}</td>
                  <td className="actions hide-sm">{canReport && <button type="button" className="btn mini ghost row-act" onClick={() => setReport({ title: `Проверка инфраструктуры: ${v.key}`, keys: [v.key], products: pkey ? [pkey] : undefined })}><Icon name="target" size={15} />Проверить</button>}</td>
                </tr>)} />
              {!list.items.length && !list.loading && <tr><td colSpan={7}><Empty icon="checkCircle" title="Ничего не найдено">{newOnly ? "Новых уязвимостей, затрагивающих установленное ПО, нет. Выключите «Только новые», чтобы увидеть все." : "По этим условиям уязвимостей, затрагивающих установленное ПО, не найдено."}</Empty></td></tr>}
            </tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
      </>}
      </>}
      <ReportDock label="Выбранные уязвимости" count={sel.count} noun={["уязвимость выбрана", "уязвимости выбраны", "уязвимостей выбрано"]} canReport={canReport} onClear={sel.clear}
        onReport={reportView} />
      {sel.count > 0 && canReport && <button className="btn mini seen-btn" onClick={() => mark(false)}><Icon name="check" size={15} />Отметить просмотренными</button>}
      {sp.get("v") && <VdbCardPanel ctx={ctx} id={sp.get("v")!} onClose={() => setSp((p) => { p.delete("v"); return p; })} onReport={(r) => setReport(r)} />}
      <ReportHost ctx={ctx} report={report} onClose={() => setReport(null)} />
      {toast}
    </>
  );
}

function PlanVersions({ row, ctx, plan, onClose, onReport }: { row: VdbPlanRow; ctx: Ctx; plan: Record<string, string | number | boolean | undefined>;
  onClose: () => void; onReport: () => void }) {
  const [detail, setDetail] = useState<VdbPlanRow | null>(row.versions_total > row.versions.length ? null : row);
  const [error, setError] = useState("");
  useEffect(() => {
    if (row.versions_total <= row.versions.length) return;
    let active = true;
    api.vdb.plan({ ...plan, product_key: row.product_key, limit: 1 }).then(result => {
      if (active) setDetail(result.items[0] ?? { ...row, versions: [], versions_total: 0 });
    }).catch((e: ApiError) => { if (active) setError(e.message); });
    return () => { active = false; };
  }, [row, plan]);
  return <Modal title={row.name} side wide onClose={onClose} lede={`Затронутые версии по данным каталога · ${ctx.current?.name ?? ""}`}
    footer={isAnalyst(ctx.me.user.role) ? <ReportButton onClick={onReport} /> : undefined}>
    <p className="muted small">Устройство с несколькими затронутыми версиями учтено в каждой из них. Нажмите число напротив версии, чтобы увидеть её компьютеры.</p>
    {row.eol && <p className="small">{row.eol.status_ru} · ветка {row.eol.release}{row.eol.eol_from ? ` · стандартная поддержка до ${fmtDate(row.eol.eol_from)}` : ""}</p>}
    {error ? <div className="alert error" role="alert"><div className="alert-body">{error}</div></div> : !detail ? <SkelRows cols={2} rows={3} /> :
      <div className="table-scroll"><StaticTable className="table compact">
        <thead><tr><th>Затронутая версия</th><th className="num">Компьютеров по каталогу</th></tr></thead>
        <tbody>{detail.versions.map(v => {
          const href = catalogProductHref(row.product_key, ctx.current?.id, v.version);
          return <tr key={v.version}><td><Link to={href} className="mono">{v.version || "Без версии"}</Link></td>
            <td className="num" data-sort={v.hosts}><Link className="count-btn" to={href} aria-label={`${num(v.hosts)} · Компьютеры, версия ${v.version}`}>{num(v.hosts)}</Link></td></tr>;
        })}</tbody></StaticTable></div>}
  </Modal>;
}

function PlanView({ ctx, filters, canEdit, onOpen, onReport }: { ctx: Ctx; filters: { newOnly: boolean; sev: Sev; kev: boolean; cat: Cat; stat: Stat; eolF: boolean };
  canEdit: boolean; onOpen: (key: string, name: string, part?: "critical" | "kev") => void; onReport: (report: Report) => void }) {
  const [q, setQ] = useState(""); const [applied, setApplied] = useState(""); const [sort, setSort] = useKept("vdbp.sort", "risk"); const [desc, setDesc] = useKept("vdbp.desc", true); const [toast, show] = useToast();
  const [, setSp] = useSearchParams();
  const columns = useColumnFilters("vdbplan", PLAN_COLUMNS);
  const [opened, setOpened] = useState<{ row: VdbPlanRow; plan: Record<string, string | number | boolean | undefined> } | null>(null);
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 350); return () => window.clearTimeout(t); }, [q]);
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(true); } };
  const f = filters;
  const plan = { ...columns.values, new_only: f.newOnly, min_severity: f.sev, exploited: f.kev, category: f.cat, status: f.stat,
    eol: f.eolF && columns.values.eol_status !== "none", q: applied, sort, desc };
  const list = useInfinite<VdbPlanRow>(`vdb-plan:${ctx.current?.id}`, [plan], (offset, limit) =>
    api.vdb.plan({ ...plan, offset, limit }) as unknown as Promise<Chunk<VdbPlanRow>>, 50);
  const extra = list.extra as { summary?: { products: number; vulns: number } } | null;
  const setClass = async (r: VdbPlanRow, c: VdbCategory | "") => { try { await api.vdb.setClass(r.product_key, c); show(c ? "Категория назначена" : "Возвращено автоматическое определение"); list.reload(); } catch (e) { show((e as ApiError).message, "error"); } };
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Продукт в плане (можно с *)", label: "Поиск продукта" }}
        more={columns.controls} moreActive={columns.chips.length}
        chips={[...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...columns.chips]}
        onReset={() => { setQ(""); setSp((p) => { columns.clear(p); return p; }); }}
        count={extra?.summary ? { n: extra.summary.products, noun: ["продукт", "продукта", "продуктов"], hint: <span className="muted"> · {num(extra.summary.vulns)} уникальных уязвимостей</span> } : undefined}
        onRefresh={list.reload} refreshing={list.refreshing}
        report={canEdit ? { onClick: () => onReport({ keys: [], title: "План устранения уязвимостей", plan }),
          disabled: !list.total || list.refreshing || !!list.error || columns.editing || q !== applied } : null} />
      <p className="muted small">Что обновить в первую очередь: одна строка — один продукт каталога. «Компьютеров» — по каталогу, до проверки: компьютер с несколькими затронутыми версиями считается по каждой. Точный список компьютеров — «Проверить» у уязвимости.</p>
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={6} /> : (
          <table className="table virt vdb-plan">
            <thead><tr><SortTh k="name" label="Продукт" sort={sort} desc={desc} onSort={onSort} /><SortTh k="category" label="Категория" sort={sort} desc={desc} onSort={onSort} /><SortTh k="risk" label="Критичность" sort={sort} desc={desc} onSort={onSort} /><SortTh k="vulns" label="Уязвимостей" sort={sort} desc={desc} onSort={onSort} className="num" /><SortTh k="kev" label="KEV" sort={sort} desc={desc} onSort={onSort} className="num" />
              <SortTh k="versions" label="Затронутые версии" sort={sort} desc={desc} onSort={onSort} /><SortTh k="hosts" label="Компьютеров" sort={sort} desc={desc} onSort={onSort} className="num" /><SortTh k="eol" label="EOL" sort={sort} desc={desc} onSort={onSort} /></tr></thead>
            <tbody>
              <VirtualRows list={list} colSpan={8} estimate={64} row={(r) => (
                <tr>
                  <td><button type="button" className="link-btn strong-link" onClick={() => onOpen(r.product_key, r.name)} title="Показать уязвимости продукта">{r.name}</button>{r.latest && <span className="sub small">последняя в каталоге: <span className="mono">{r.latest}</span></span>}</td>
                  <td className="small">{canEdit ? <select className="mini-select" aria-label={`Категория: ${r.name}`} value={r.category} onChange={(e) => setClass(r, e.target.value as VdbCategory)}>{(Object.keys(CAT_TITLE) as VdbCategory[]).map((k) => <option key={k} value={k}>{CAT_TITLE[k]}</option>)}</select> : r.category_ru}
                    {r.manual && <span className="sub small">назначено вручную {canEdit && <button type="button" className="link-btn" onClick={() => setClass(r, "")}>сбросить</button>}</span>}</td>
                  <td className="nowrap"><button className="link-btn" type="button" onClick={() => onOpen(r.product_key, r.name, r.critical ? "critical" : undefined)} title="Показать уязвимости продукта"><span className={`sev ${r.max_sev >= 4 ? "crit" : r.max_sev === 3 ? "high" : "warn"}`}>{r.severity_ru}</span></button>{r.critical > 0 && <span className="sub small"><button className="link-btn" type="button" onClick={() => onOpen(r.product_key, r.name, "critical")}>Критических · {num(r.critical)}</button></span>}</td>
                  <td className="num"><button className="count-btn" type="button" onClick={() => onOpen(r.product_key, r.name)} aria-label={`${num(r.vulns)} · Уязвимости продукта ${r.name}`}>{num(r.vulns)}</button></td>
                  <td className="num">{r.kev ? <><Kev /><span className="sub small"><button className="count-btn" type="button" onClick={() => onOpen(r.product_key, r.name, "kev")} aria-label={`${num(r.kev)} · Уязвимости CISA KEV для ${r.name}`}>{num(r.kev)}</button></span></> : <span className="muted">0</span>}</td>
                  <td className="small"><CompactList items={r.versions} label="версии" render={(v) => <Link key={v.version} className="mono nowrap" to={catalogProductHref(r.product_key, ctx.current?.id, v.version)} title="Показать компьютеры с этой версией">{v.version || "Без версии"} ({num(v.hosts)})</Link>} />{r.versions_total > r.versions.length && <span className="sub small"><button className="link-btn" type="button" onClick={() => setOpened({ row: r, plan })}>Все {num(r.versions_total)} версий</button></span>}</td>
                  <td className="num">{r.hosts > 0 ? <button className="count-btn" type="button" onClick={() => setOpened({ row: r, plan })} aria-label={`Компьютеры по затронутым версиям · ${r.name}`}>≈ {num(r.hosts)}</button> : <span className="muted">0</span>}</td>
                  <td>{r.eol ? <span className={`badge ${r.eol.status === "eol" ? "err" : "warn"}`} title={`ветка ${r.eol.release}${r.eol.eol_from ? `, поддержка до ${fmtDate(r.eol.eol_from)}` : ""}`}>{r.eol.status_ru}</span> : <span className="muted">—</span>}</td>
                </tr>)} />
              {!list.items.length && !list.loading && <tr><td colSpan={8}><Empty icon="checkCircle" title="В плане ничего нет">По этим условиям уязвимостей, затрагивающих установленное ПО, нет. Измените категорию, достоверность или другие фильтры.</Empty></td></tr>}
            </tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
      {opened && <PlanVersions row={opened.row} ctx={ctx} plan={opened.plan} onClose={() => setOpened(null)}
        onReport={() => {
          onReport({ keys: [], title: `План устранения · ${opened.row.name}`, plan: { ...opened.plan, product_key: opened.row.product_key } });
          setOpened(null);
        }} />}
      {toast}
    </>
  );
}

const SOURCE_STATES: Record<string, [string, string]> = {
  ok: ["Загружен", "ok"], error: ["Ошибка", "err"], running: ["Идёт загрузка", "accent"], never: ["Не загружался", "warn"], disabled: ["Выключен", ""],
};
const SOURCE_COLUMNS: ColumnFilter[] = [
  { key: "status", label: "Состояние", options: Object.entries(SOURCE_STATES).map(([k, [title]]) => [k, title]) },
  { key: "from", end: "to", label: "Последняя успешная загрузка", type: "date" },
  { key: "records_min", end: "records_max", label: "Записей", type: "number" },
  { key: "duration_min", end: "duration_max", label: "Длительность, с", type: "number" },
];
const sourceState = (s: VdbSourceInfo) => s.enabled || s.key === "ovaldb" ? s.status : "disabled";

function SourcesView({ ctx }: { ctx: Ctx }) {
  const [d, setD] = useState<{ items: VdbSourceInfo[]; vulns: number } | null>(null);
  const [search, setSearch] = useState("");
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<VdbSourceInfo | null>(null);
  const [report, setReport] = useState<string[] | null>(null);
  const [, setSp] = useSearchParams();
  const order = useTableOrder("title");
  const columns = useColumnFilters("vdbsource", SOURCE_COLUMNS);
  useEffect(() => { api.vdb.sources().then(setD).catch((e: ApiError) => setError(e.message)); }, []);
  const stale = (d?.items ?? []).filter(s => s.enabled && s.last_ok_at && Date.now() - new Date(s.last_ok_at).getTime() > s.interval_hours * 3600_000 * 3);
  const f = columns.values;
  const within = (n: number | null, lo: keyof typeof f, hi: keyof typeof f) =>
    (f[lo] === undefined || n !== null && n >= Number(f[lo])) && (f[hi] === undefined || n !== null && n <= Number(f[hi]));
  const rows = (d?.items ?? []).filter(s =>
    [s.title, s.key, s.url].some(v => v.toLowerCase().includes(search.trim().toLowerCase())) &&
    (!f.status || sourceState(s) === f.status) &&
    within(s.records, "records_min", "records_max") &&
    within(s.last_duration_ms == null ? null : s.last_duration_ms / 1000, "duration_min", "duration_max") &&
    (!f.from || s.last_ok_at != null && Date.parse(s.last_ok_at) >= Date.parse(String(f.from))) &&
    (!f.to || s.last_ok_at != null && Date.parse(s.last_ok_at) < Date.parse(String(f.to))));
  const sortValue = (s: VdbSourceInfo) => {
    switch (order.sort) {
      case "records": return s.records;
      case "last_ok_at": return s.last_ok_at ? Date.parse(s.last_ok_at) : -1;
      case "duration": return s.last_duration_ms ?? -1;
      case "status": return SOURCE_STATES[sourceState(s)][0];
      default: return s.title;
    }
  };
  rows.sort((a, b) => {
    const x = sortValue(a), y = sortValue(b);
    const cmp = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), "ru");
    return (order.desc ? -cmp : cmp) || a.key.localeCompare(b.key);
  });
  const canReport = isAnalyst(ctx.me.user.role);
  return (
    <>
      <div className="alert info"><Icon name="info" /><div className="alert-body">Локальная база работает без интернета. Поиск и проверка идут по последней успешно загруженной копии.
        {ctx.me.user.is_admin && <> <Link to="/admin?tab=sources&kind=vdb">Настроить источники</Link></>}</div></div>
      {stale.length > 0 && <div className="alert warn"><Icon name="info" /><div className="alert-body">Данные давно не обновлялись. {stale.map(s => s.title).join(", ")}.</div></div>}
      <FilterBar search={{ value: search, onChange: setSearch, label: "Источник", placeholder: "Название источника", mask: false }}
        more={columns.controls} moreActive={columns.chips.length} chips={[...columns.chips, ...(search ? [{ id: "q", label: search, onRemove: () => setSearch("") }] : [])]}
        onReset={() => { setSearch(""); setSp(p => { columns.clear(p); return p; }); }}
        count={{ n: d ? rows.length : null, noun: ["источник", "источника", "источников"] }}
        report={canReport ? { onClick: () => setReport(rows.map(s => s.key)), disabled: !rows.length || columns.editing } : null} />
      {error ? <div className="alert error" role="alert"><div className="alert-body">{error}</div></div> : !d ? <SkelRows rows={4} cols={5} /> :
        <div className="table-scroll"><table className="table"><thead><tr>
          <SortTh k="title" label="Источник" {...order} /><SortTh k="status" label="Состояние" {...order} />
          <SortTh k="last_ok_at" label="Последняя загрузка" {...order} /><SortTh k="records" label="Записей" {...order} className="num" />
          <SortTh k="duration" label="Длительность" {...order} className="num hide-sm" /></tr></thead>
          <tbody>{rows.map(s => {
            const [status, tone] = SOURCE_STATES[sourceState(s)];
            const open = () => setSelected(s);
            return <tr key={s.key}><td><button className="link-btn strong-link" type="button" onClick={open}>{s.title}</button><span className="sub small"><a href={s.url} target="_blank" rel="noopener noreferrer">{s.url.replace("https://", "")}</a></span></td>
              <td><button type="button" className="link-btn" onClick={open}><span className={`badge ${tone}`}>{s.progress && s.status === "running" ? s.progress : status}</span></button></td>
              <td className="small">{s.last_ok_at ? <button className="link-btn nowrap" type="button" onClick={open}>{fmt(s.last_ok_at)}</button> : "—"}</td>
              <td className="num">{s.records ? <button className="count-btn" type="button" onClick={open} aria-label={`${num(s.records)} · Записи ${s.title}`}>{num(s.records)}</button> : <span className="muted">0</span>}</td>
              <td className="num small hide-sm">{s.last_duration_ms != null ? <button type="button" className="link-btn" onClick={open}>{(s.last_duration_ms / 1000).toFixed(1)} с</button> : "—"}</td></tr>;
          })}
          {!rows.length && <tr><td colSpan={5}><Empty icon="database" title="По этим условиям источников нет">Измените отбор или проверьте настройки базы уязвимостей.</Empty></td></tr>}</tbody></table></div>}
      {d && <p className="muted small mt-sm"><Link to="/vdb?tab=search&q=&vdbcatalog_finding=">Уязвимости в локальной базе</Link> · {num(d.vulns)}</p>}
      {selected && <Modal side title={selected.title} onClose={() => setSelected(null)}
        footer={canReport ? <ReportButton onClick={() => { setReport([selected.key]); setSelected(null); }} /> : undefined}>
        <XGrid>
          <XItem label="Состояние">{SOURCE_STATES[sourceState(selected)][0]}</XItem>
          <XItem label="Записей в источнике">{num(selected.records)}</XItem>
          <XItem label="Последняя успешная загрузка">{fmt(selected.last_ok_at)}</XItem>
          <XItem label="Длительность">{selected.last_duration_ms != null ? `${(selected.last_duration_ms / 1000).toFixed(1)} с` : "—"}</XItem>
          <XItem label="Канал">{selected.channel}</XItem>
          {selected.last_error && <XItem label="Ошибка загрузки" wide>{selected.last_error}</XItem>}
        </XGrid>
      </Modal>}
      {report && <QuickReportPanel kind="quick_extvulns" title="Источники базы уязвимостей" options={{ scope: false }} canReport
        params={{ source_keys: report }} activityDays={ctx.me.activity_days} onClose={() => setReport(null)} />}
    </>
  );
}
