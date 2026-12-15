import { sortLocalRows, StaticTable } from "../components/TableSort";
import { ZoneSelect, HostZones } from "../components/ZoneBits";
import { CompactList } from "../components/CompactList";
import { EolList } from "../components/EolList";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, type ApiError, type ScopedSourceError, type HostVuln, type QuickKind, type SavedCheck, type VulnDescr, type VulnHost, type VulnProduct, type VulnSummary } from "../api";
import { NoSource, type Ctx } from "../App";
import { Fetched } from "../components/Common";
import { SeverityButton, VulnId } from "../components/VulnDetail";
import { CountButton, FilterBar, FilterRange } from "../components/FilterBar";
import { useColumnFilters, type ColumnFilter } from "../components/ColumnFilters";
import { HostsDrawer, type DrawerHost, type PanelQuery } from "../components/HostsDrawer";
import { OwnerSub } from "../components/OwnerBlock";
import { CheckAll, QuickReportPanel, ReportDock, useRowSel, type QuickScopeOpts } from "../components/QuickReport";
import { ExpandCell, ExpandTh, ExpandedRow, XGrid, XItem, useExpanded } from "../components/ExpandRow";
import { ListFoot, VirtualRows, useInfinite, useKept, usePanel, useStaticList, type Chunk } from "../components/Infinite";
import { Icon } from "../components/Icons";
import { useToast } from "../components/Toast";
import { maskMatcher } from "../mask";
import { Empty, HiddenNote, PageHead, Segmented, SevCounts, SkelRows, SortTh, Tabs, BackLink } from "../components/ui";
import { fmt, fmtDate, num } from "../util";
import { CheckFromSearch, useVulnCheck, type VulnCheck } from "../components/VulnCheck";
import WindowsVulns from "./WindowsVulns";
import { itemSummary } from "./AuditBuilder";

type Tab = "list" | "hosts" | "products" | "checks" | "windows";
type Report = { kind: QuickKind; title: string; lede?: string; params: Record<string, unknown>; options?: QuickScopeOpts; sourceIds?: string[] };
type Sev = "" | "critical" | "high" | "warning";
const SEV_OPTS: [Sev, string][] = [["", "Все"], ["critical", "Критические"], ["high", "Высокие"], ["warning", "Предупреждения"]];
const VULN_FIX: Record<string, string> = { available: "Доступно", unavailable: "Сведений нет" };
const VULN_COLUMNS: Record<string, string> = { software: "Затронутая программа", fix: "Исправление", hosts_min: "Затронуто компьютеров от", hosts_max: "Затронуто компьютеров до",
  detections_min: "Обнаружений от", detections_max: "Обнаружений до" };
const HOST_COLUMNS: ColumnFilter[] = [
  { key: "host_os", label: "Операционная система" },
  { key: "host_connected_from", end: "host_connected_to", label: "Подключение к KSC", type: "date" },
  { key: "host_total_min", end: "host_total_max", label: "Всего уязвимостей", type: "number" },
  { key: "host_patch_min", end: "host_patch_max", label: "С исправлением", type: "number" },
];
const PRODUCT_COLUMNS: ColumnFilter[] = [
  { key: "product_hosts_min", end: "product_hosts_max", label: "Компьютеров", type: "number" },
  { key: "product_vulns_min", end: "product_vulns_max", label: "Уязвимостей", type: "number" },
  { key: "product_total_min", end: "product_total_max", label: "Обнаружений", type: "number" },
  { key: "product_patch_min", end: "product_patch_max", label: "С исправлением", type: "number" },
];

type RefKind = "host_ids" | "descr_ids" | "vp_ids" | "product_names";
const ref = (sourceId: string, value: string | number) => `${sourceId}|${String(value)}`;
const scopedFilters = (keys: string[], kind: RefKind) => {
  const tuples = keys.map((key) => { const i = key.indexOf("|"); return [key.slice(0, i), kind, key.slice(i + 1)]; });
  if (new Set(tuples.map(([source_id]) => source_id)).size === 1) {
    return { sourceIds: [tuples[0][0]], params: { [kind]: tuples.map((t) => kind === "product_names" ? t[2] : Number(t[2])) } };
  }
  return { sourceIds: [...new Set(tuples.map(([source_id]) => source_id))], params: { source_refs: tuples } };
};
function PartialVulns({ errors }: { errors?: ScopedSourceError[] }) {
  return errors?.length ? <div className="alert warn" role="status"><Icon name="alert" /><div className="alert-body">
    Данные неполные. Не ответили или несовместимы источники: {errors.map((e) => e.source).join(", ")}.
  </div></div> : null;
}

const FINDING_CONTEXT = ["descr_id", "product_id", "product_name", "product", "cve"] as const;
function findingHref(hostId: number, sourceId: string, context: Record<string, string | number | boolean | null | undefined>, severity: Sev = "", patchable = false) {
  const params = new URLSearchParams({ source_id: sourceId });
  for (const key of FINDING_CONTEXT) {
    const value = context[key];
    if (value) params.set(key, String(value));
  }
  if (severity) params.set("severity", severity);
  if (patchable) params.set("patchable", "1");
  return `/vulnerabilities/hosts/${hostId}?${params}`;
}
const vulnSeverities = [["critical", "Критические"], ["high", "Высокие"], ["warning", "Предупреждения"]] as const;

/** Раздел «Уязвимости»: сначала самые проблемные компьютеры и программы (данные KSC), отдельно — проверки версий (условия пользователей). */
export default function VulnsPage({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const tab = (["list", "hosts", "products", "checks", "windows"].includes(sp.get("tab") ?? "") ? sp.get("tab") : "list") as Tab;
  const [type, setType] = useKept<"all" | "cve" | "eol">("vulns.type", "all");
  const [eol, setEol] = useState<Awaited<ReturnType<typeof api.eol.summary>> | null>(null);
  const needsEol = tab !== "windows";
  useEffect(() => { if (needsEol && ctx.current) api.eol.summary("", ctx.all ? "" : ctx.current.id).then(setEol).catch(() => setEol(null)); }, [ctx.current?.id, ctx.all, needsEol]);
  const eolOn = !!eol?.base.include_in_analytics;                 // EOL включён в аналитику — отдельный тип записей рядом с CVE, без двойного подсчёта
  const eolN = eol ? eol.findings.eol + eol.findings.extended + eol.findings.upcoming + (eol.os_undetermined?.items ?? 0) : 0;
  const check = useVulnCheck(ctx);
  const kind: "all" | "cve" | "eol" = eolOn && sp.get("type") !== "cve" && !sp.get("descr_id") ? type : "cve";
  return (
    <section>
      <PageHead title="Уязвимости" lede="Что Kaspersky нашёл на компьютерах. Чтобы узнать, кого затрагивают конкретные CVE, и выбрать подсети или зоны, нажмите «Проверить уязвимости».">{check.button}</PageHead>
      <Tabs scrollable label="Вид" value={tab} onChange={(t) => setSp((p) => { p.set("tab", t); return p; })}
        items={[{ id: "list", label: "Уязвимости" }, { id: "products", label: "Уязвимые программы" }, { id: "hosts", label: "Компьютеры" }, { id: "windows", label: "Компоненты Windows" }, { id: "checks", label: "Проверки версий" }]} />
      {tab === "windows" ? (ctx.sourcesReady ? <WindowsVulns key={ctx.all ? "all" : ctx.current?.id} ctx={ctx} /> : <SkelRows rows={5} cols={7} />) : !ctx.current ? <NoSource ctx={ctx} /> : <>
      {eolOn && <div className="toolbar"><Segmented<"all" | "cve" | "eol"> label="Тип записей" value={kind} onChange={(v) => { setType(v); if (sp.get("type")) setSp((p) => { p.delete("type"); return p; }); }} options={[["all", "Все"], ["cve", "CVE"], ["eol", `EOL${eolN ? ` · ${eolN}` : ""}`]]} />
        <span className="muted small">EOL — окончание поддержки программы или ОС; это отдельный тип проблем, он не входит в число CVE.</span></div>}
      {kind === "eol" && <div className="vdb-eol"><h3 className="h3">Поддержка программ и ОС</h3><EolList key={ctx.all ? "all" : ctx.current.id} ctx={ctx} sourceId={ctx.all ? "" : ctx.current.id} /></div>}
      {kind !== "eol" && <>
      {tab === "list" ? <ListView key={ctx.all ? "all" : ctx.current?.id} ctx={ctx} check={check} /> : tab === "hosts" ? <HostsView key={sp.get("source_id") ?? (ctx.all ? "all" : ctx.current?.id)} ctx={ctx} /> : tab === "products" ? <ProductsView key={ctx.all ? "all" : ctx.current?.id} ctx={ctx} /> : <ChecksView ctx={ctx} />}
      </>}
      </>}
      {check.panel}
    </section>
  );
}

function Unsupported({ missing }: { missing: string[] }) {
  return <div className="alert warn"><Icon name="alert" /><div className="alert-body">В базе источника нет объектов уязвимостей KSC ({missing.join(", ")}). Раздел недоступен для этого источника.</div></div>;
}

function HostsView({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const navigate = useNavigate();
  const sid = ctx.current?.id ?? "";
  const fixedSource = sp.get("source_id");
  const scope = fixedSource || (ctx.all ? "all" : sid);
  const recSource = (h: VulnHost) => h.source_id ?? fixedSource ?? sid;
  const recKey = (h: VulnHost) => ref(recSource(h), h.host_id);
  const sourceIds = scope === "all" ? ctx.sources.map((v) => v.id) : [scope];
  const productId = sp.get("product_id"); const productName = sp.get("product_name"); const productTitle = sp.get("product_title");
  const [q, setQ] = useKept("vulns.q", ""); const [group, setGroup] = useKept("vulns.group", ""); const [product, setProduct] = useKept("vulns.product", ""); const [cve, setCve] = useKept("vulns.cve", "");
  const [applied, setApplied] = useState({ q, group, product, cve });
  const [severity, setSeverity] = useKept<Sev>("vulns.severity", SEV_OPTS.some(([k]) => k === sp.get("severity")) ? sp.get("severity") as Sev : ""); const [patchable, setPatchable] = useKept("vulns.patchable", false);
  const [all, setAll] = useKept("vulns.all", false); const [zone, setZone] = useKept("vulns.zone", sp.get("zone") ?? "");
  const detailHref = (h: VulnHost, level: Sev = "", fix = false) => findingHref(h.host_id, recSource(h), {
    product_id: productId, product_name: productName, product: applied.product, cve: applied.cve,
  }, level, fix);
  const [sort, setSort] = useKept("vulns.sort", "risk"); const [desc, setDesc] = useKept("vulns.desc", true);
  const sel = useRowSel<string>(); const [report, setReport] = useState<Report | null>(null);
  const canReport = ctx.me.user.role !== "viewer";
  const urlSeverity = sp.get("severity");
  useEffect(() => { if (urlSeverity && SEV_OPTS.some(([k]) => k === urlSeverity)) setSeverity(urlSeverity as Sev); }, [urlSeverity]); // eslint-disable-line react-hooks/exhaustive-deps
  const force = useRef(false);   // «Обновить» перечитывает данные KSC один раз, а не при каждой следующей порции
  const columns = useColumnFilters("vulnhost", HOST_COLUMNS);
  useEffect(() => { const t = window.setTimeout(() => setApplied({ q, group, product, cve }), 350); return () => window.clearTimeout(t); }, [q, group, product, cve]);
  const list = useInfinite<VulnHost>(`vulns-hosts:${scope}`, [applied, columns.key, productId, productName, severity, patchable, all, sort, desc, zone], (offset, limit) => {
    const refresh = (force.current && offset === 0) || undefined; force.current = false;
    return api.vulns.hosts({ ...applied, ...columns.values, product_id: productId, product_name: productName, severity, patchable, all_hosts: all, zone, sort, desc, offset, limit, refresh }, scope) as unknown as Promise<Chunk<VulnHost>>;
  });
  const extra = list.extra as { summary?: VulnSummary | null; unsupported?: string[]; source_errors?: ScopedSourceError[] } | null;
  const s = extra?.summary ?? null;
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(!["name", "os", "group", "products"].includes(k)); } };
  useEffect(() => { sel.clear(); setReport(null); }, [scope, applied, columns.key, productId, productName, severity, patchable, all, zone]);
  const openReport = (picked: boolean) => {
    const selection = picked ? scopedFilters(sel.ids, "host_ids") : { sourceIds, params: {} };
    setReport({ kind: "quick_vulns", title: picked ? `Уязвимости выбранных компьютеров (${sel.count})` : "Уязвимости по условиям страницы",
      options: { scope: true, severity: true, patchable: true }, sourceIds: selection.sourceIds,
      params: { ...selection.params, ...columns.values, describe_hosts: true, q: applied.q || undefined, group_contains: applied.group || undefined,
        product_like: applied.product || undefined, cve_like: applied.cve || undefined, vp_ids: productId ? [Number(productId)] : [],
        product_names: productName ? [productName] : [], severity, patchable, zone: zone || undefined, include_inactive: all } });
  };
  if (extra?.unsupported) return <Unsupported missing={extra.unsupported} />;
  return (
    <>
      <PartialVulns errors={extra?.source_errors} />
      <div className="meters">
        <div className="meter"><span className="l">Компьютеров с уязвимостями</span><span className="v">{s ? <CountButton n={s.hosts} label="Показать список компьютеров" onClick={() => { setSeverity(""); setPatchable(false); document.getElementById("vuln-host-table")?.scrollIntoView(); }} /> : "…"}</span><span className="t">{all ? "все устройства" : `активные за ${ctx.me.activity_days} сут`}</span></div>
        <div className="meter"><span className="l">С критическими</span><span className="v bad-text">{s ? <CountButton n={s.critical_hosts} label="Показать компьютеры с критическими уязвимостями" onClick={() => { setPatchable(false); setSeverity("critical"); }} /> : "…"}</span><span className="t">{s ? `${num(s.critical)} обнаружений` : ""}</span></div>
        <div className="meter"><span className="l">С высокими</span><span className="v warn-text">{s ? <CountButton n={s.high_hosts} label="Показать компьютеры с высокими уязвимостями" onClick={() => { setPatchable(false); setSeverity("high"); }} /> : "…"}</span><span className="t">{s ? `${num(s.high)} обнаружений` : ""}</span></div>
        <div className="meter"><span className="l">Можно исправить сейчас</span><span className="v">{s ? <CountButton n={s.patchable} label="Показать компьютеры с доступными исправлениями" onClick={() => { setSeverity(""); setPatchable(true); }} /> : "…"}</span><span className="t">{s ? `из ${num(s.total)} обнаружений` : ""}</span></div>
      </div>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Компьютер или IP-адрес", label: "Компьютер" }}
        primary={<><Segmented<Sev> label="Уровень опасности" value={severity} onChange={setSeverity} options={SEV_OPTS} /><ZoneSelect value={zone} onChange={setZone} /></>}
        more={<>
          <label className="field">Программа<input value={product} onChange={(e) => setProduct(e.target.value)} placeholder="Например, *Chrome*" /></label>
          <label className="field">CVE<input value={cve} onChange={(e) => setCve(e.target.value)} placeholder="CVE-2024-…" className="mono" /></label>
          <label className="field">Группа администрирования<input value={group} onChange={(e) => setGroup(e.target.value)} placeholder="Например, *Серверы*" /></label>
          {columns.controls}
          <label className="check"><input type="checkbox" className="switch" checked={patchable} onChange={(e) => setPatchable(e.target.checked)} />Есть исправление</label>
          <label className="check"><input type="checkbox" className="switch" checked={all} onChange={(e) => setAll(e.target.checked)} />Учитывать давно не подключавшиеся устройства</label>
        </>}
        moreActive={[product, cve, group, patchable ? "1" : "", all ? "1" : ""].filter(Boolean).length + columns.chips.length}
        chips={[...(q ? [{ id: "q", label: `Компьютер: ${q}`, onRemove: () => setQ("") }] : []), ...(severity ? [{ id: "sev", label: `Опасность: ${SEV_OPTS.find((o) => o[0] === severity)?.[1]}`, onRemove: () => { setSeverity(""); setSp((p) => { p.delete("severity"); return p; }); } }] : []),
          ...(zone ? [{ id: "zone", label: "Зона ответственности", onRemove: () => setZone("") }] : []), ...(product ? [{ id: "prod", label: `Программа: ${product}`, onRemove: () => setProduct("") }] : []),
          ...(cve ? [{ id: "cve", label: `CVE: ${cve}`, onRemove: () => setCve("") }] : []), ...(group ? [{ id: "grp", label: `Группа: ${group}`, onRemove: () => setGroup("") }] : []),
          ...(patchable ? [{ id: "fix", label: "Есть исправление", onRemove: () => setPatchable(false) }] : []), ...(all ? [{ id: "all", label: "Включая неактивные устройства", onRemove: () => setAll(false) }] : []),
          ...(productId || productName ? [{ id: "pid", label: `Программа: ${productTitle ?? productName ?? productId}`, onRemove: () => setSp((p) => { p.delete("product_id"); p.delete("product_name"); p.delete("product_title"); p.delete("source_id"); return p; }) }] : []),
          ...columns.chips]}
        onReset={() => { setQ(""); setSeverity(""); setZone(""); setProduct(""); setCve(""); setGroup(""); setPatchable(false); setAll(false); setSp((p) => { columns.clear(p); p.delete("severity"); p.delete("product_id"); p.delete("product_name"); p.delete("product_title"); p.delete("source_id"); return p; }); }}
        count={{ n: list.initial || (extra?.source_errors?.length && list.total === 0) ? null : list.total, noun: ["компьютер", "компьютера", "компьютеров"], hint: s ? <> · <Fetched at={s.fetched_at} /></> : undefined }}
        onRefresh={() => { force.current = true; list.reload(); }} refreshing={list.loading}
        report={canReport ? { onClick: () => openReport(!!sel.count), disabled: columns.editing || list.refreshing || !!list.error || !list.total,
          title: sel.count ? "Отчёт по отмеченным компьютерам" : "Отчёт по всем уязвимостям, подходящим под фильтры страницы" } : null} />
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={6} /> : (
          <table className="table virt">
            <thead><tr><CheckAll all={sel.allOf(list.items.map(recKey))} some={sel.someOf(list.items.map(recKey))} onToggle={() => sel.toggleMany(list.items.map(recKey))} />
              <SortTh k="name" label="Компьютер" sort={sort} desc={desc} onSort={onSort} /><SortTh k="os" label="ОС" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><SortTh k="group" label="Группа" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><SortTh k="last_connected" label="Подключение к KSC" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />
              <SortTh k="risk" label="Уязвимости" sort={sort} desc={desc} onSort={onSort} /><SortTh k="total" label="Всего" sort={sort} desc={desc} onSort={onSort} className="num" /><SortTh k="patchable" label="С исправлением" sort={sort} desc={desc} onSort={onSort} className="num hide-sm" /></tr></thead>
            <tbody>
              <VirtualRows list={list} colSpan={8} estimate={46} row={(h) => (
                <tr className={`clickable ${sel.has(recKey(h)) ? "sel" : ""}`} onClick={(e) => { if (!(e.target as HTMLElement).closest("a, input")) navigate(detailHref(h)); }}>
                  <td className="check"><input type="checkbox" aria-label={`Выбрать ${h.name}`} checked={sel.has(recKey(h))} onChange={() => sel.toggle(recKey(h))} /></td>
                  <td><Link to={detailHref(h)} className="strong-link">{h.name}</Link><span className="sub mono nowrap">{h.ip}</span>{h.source && <span className="sub">{h.source}</span>}{h.zone && <span className="sub zone-sub" title="Зона ответственности">{h.zone}</span>}<OwnerSub o={h.owner} compact /></td>
                  <td className="small hide-sm">{h.os}</td><td className="small hide-sm">{h.group}</td><td className="nowrap small hide-sm">{fmt(h.last_connected)}</td>
                  <td><span className="sev-row">{vulnSeverities.map(([level, label]) => h[level]
                    ? <Link className={`sev sev-link ${level === "critical" ? "crit" : level === "high" ? "high" : "warn"}`} to={detailHref(h, level)} key={level}
                      aria-label={`${label}: ${num(h[level])}, ${h.name}`}>{num(h[level])}</Link>
                    : <span className="sev zero" key={level} title={label}>0</span>)}</span></td>
                  <td className="num"><Link className="count-btn" aria-label={`${num(h.total)} обнаружений на ${h.name}`} to={detailHref(h)}>{num(h.total)}</Link><span className="sub">{num(h.products)} прогр.</span></td>
                  <td className="num hide-sm">{h.patchable ? <Link className="count-btn" aria-label={`${num(h.patchable)} обнаружений с исправлением на ${h.name}`} to={detailHref(h, "", true)}>{num(h.patchable)}</Link> : <span className="muted">0</span>}</td>
                </tr>)} />
              {!list.items.length && !list.loading && <tr><td colSpan={8}><Empty icon="checkCircle" title="Компьютеров с уязвимостями нет">{applied.q || applied.product || applied.cve || applied.group || severity || patchable || columns.chips.length ? "По этим условиям ничего не найдено." : "KSC не нашёл неисправленных уязвимостей на учтённых компьютерах."}</Empty></td></tr>}
            </tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
      {s && <HiddenNote hidden={s.hidden_hosts} days={s.activity_days} all={all} onToggle={() => setAll(!all)} />}
      <ReportDock label="Выбранные компьютеры" count={sel.count} noun={["компьютер выбран", "компьютера выбрано", "компьютеров выбрано"]} canReport={canReport} onClear={sel.clear}
        onReport={() => openReport(true)} />
      {report && <QuickReportPanel {...report} activityDays={ctx.me.activity_days} canReport={canReport} onClose={() => setReport(null)} />}
      <p className="muted small mt-sm">Действующие обнаружения: не исправлены и не игнорируются. KSC оценивает только программы из своего справочника; пакеты Linux и, например, PHP он не проверяет — для них используйте проверку версий.</p>
    </>
  );
}

/** Боковая панель компьютеров уязвимости или программы: серверные поиск, сортировка и страницы; имя ведёт в карточку, отчёт — по этим же компьютерам. */
function VulnHostsPanel({ title, lede, filters, all, ctx, sourceId, onClose, report }: { title: string; lede: string; filters: Record<string, string | number | boolean | undefined>; all: boolean; ctx: Ctx; sourceId?: string; onClose: () => void; report?: (query: PanelQuery) => void }) {
  return (
    <HostsDrawer title={title} lede={lede} listKey={`vuln-panel:${sourceId ?? ctx.current?.id}:${JSON.stringify(filters)}:${all}`} deps={[filters, all, sourceId]} search="Компьютер или IP-адрес" sortKeys={{ name: "name", os: "os", group: "group", online: "online", last_connected: "last_connected" }}
      activityDays={ctx.me.activity_days} defaultSort="name"
      fetchPage={async (offset, limit, qy) => {
        const r = await api.vulns.hosts({ ...filters, q: qy.q, all_hosts: all, sort: qy.sort, desc: qy.desc, offset, limit }, sourceId) as unknown as Chunk<VulnHost>;
        return { items: r.items.map((h) => ({ ...h, source_id: sourceId ?? h.source_id,
          href: findingHref(h.host_id, sourceId ?? h.source_id ?? ctx.current?.id ?? "", filters, (filters.severity || "") as Sev, !!filters.patchable), note: <span className="sub"><SevCounts critical={h.critical} high={h.high} warning={h.warning} compact /></span> })), total: r.total } as unknown as Chunk<DrawerHost>;
      }}
      report={report ? { onClick: report } : null} onClose={onClose} />
  );
}

function drawerReport(filters: Record<string, string | number | boolean | undefined>, query: PanelQuery, sourceId: string, all: boolean, title: string): Report {
  return { kind: "quick_vulns", title, options: { scope: false }, sourceIds: [sourceId],
    params: { descr_ids: filters.descr_id ? [filters.descr_id] : [], vp_ids: filters.product_id ? [filters.product_id] : [],
      product_names: filters.product_name ? [filters.product_name] : [], cve_like: filters.cve, severity: filters.severity,
      patchable: filters.patchable, include_inactive: all, q: query.q, drawer_sort: query.sort, drawer_desc: query.desc } };
}

/** Список уязвимостей KSC (KLA/CVE): найти новую CVE, выбрать одну или несколько записей и сразу получить отчёт о затронутых компьютерах. */
function ListView({ ctx, check }: { ctx: Ctx; check: VulnCheck }) {
  const sid = ctx.current?.id ?? "";
  const scope = ctx.all ? "all" : sid;
  const vkey = (v: VulnDescr) => ref(v.source_id ?? sid, v.descr_id);
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useKept("vlist.q", sp.get("q") ?? ""); const [applied, setApplied] = useState(q);
  const urlQ = sp.get("q");
  useEffect(() => { if (urlQ !== null) { setQ(urlQ); setApplied(urlQ); } }, [urlQ]); // eslint-disable-line react-hooks/exhaustive-deps     // переход из верхнего поиска и из «Базы уязвимостей»
  const [severity, setSeverity] = useKept<Sev>("vlist.severity", ""); const [all, setAll] = useKept("vlist.all", false);
  const [values, setValues] = useKept<Record<string, string>>("vlist.columns", {});
  const [columns, setColumns] = useState(values);
  const setColumn = (id: string, value: string) => setValues((prev) => ({ ...prev, [id]: value }));
  const selectedColumns = Object.entries(VULN_COLUMNS).filter(([id]) => values[id]);
  const [sort, setSort] = useKept("vlist.sort", "risk"); const [desc, setDesc] = useKept("vlist.desc", true);
  const sel = useRowSel<string>(); const [report, setReport] = useState<Report | null>(null); const ex = useExpanded<string>();
  const canReport = ctx.me.user.role !== "viewer";
  useEffect(() => {
    const timer = window.setTimeout(() => { setApplied(q); setColumns(values); }, 350);
    return () => window.clearTimeout(timer);
  }, [q, values]);
  useEffect(() => { sel.clear(); setReport(null); }, [scope, applied, severity, columns, all]);
  const list = useInfinite<VulnDescr>(`vulns-list:${scope}`, [applied, severity, columns, all, sort, desc],
    (offset, limit) => api.vulns.list({ ...columns, q: applied, severity, all_hosts: all, sort, desc, offset, limit }, scope) as unknown as Promise<Chunk<VulnDescr>>);
  const extra = list.extra as { summary?: { vulns: number; critical: number; high: number; warning: number; patchable: number; fetched_at: string }; unsupported?: string[]; source_errors?: ScopedSourceError[] } | null;
  const s = extra?.summary;
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(!["name", "os", "group", "products"].includes(k)); } };
  const ids = list.items.map(vkey);
  const scopeIds = ctx.all ? ctx.sources.filter((source) => source.is_active).map((source) => source.id) : [sid];
  const reportFor = (list_: string[], title: string): Report => {
    const picked = list_.length ? scopedFilters(list_, "descr_ids") : { sourceIds: scopeIds, params: {} };
    const ranges = Object.fromEntries(["hosts_min", "hosts_max", "detections_min", "detections_max"].map((key) => [key, columns[key] || undefined]));
    return { kind: "quick_vulns", title, options: { scope: true, severity: false, patchable: true }, sourceIds: picked.sourceIds,
      params: { ...picked.params, ...columns, ...ranges, describe_selection: true, vuln_search: applied, severity, include_inactive: all } };
  };
  const [panel, setPanel] = usePanel<{ row: VulnDescr; patchable?: boolean }>("vuln");
  const directId = Number(sp.get("descr_id"));
  const directSource = sp.get("source_id") ?? sid;
  const direct = Number.isSafeInteger(directId) && directId > 0 && ctx.sources.some((source) => source.id === directSource && source.is_active);
  const panelSource = panel?.row.source_id ?? (direct ? directSource : sid);
  const panelFilters = { descr_id: panel?.row.descr_id ?? directId, patchable: panel?.patchable };
  const panelLabel = panel ? panel.row.cve[0] ?? panel.row.kla_id : sp.get("q") || "Уязвимость KSC";
  const panelAll = direct && !panel ? sp.get("include_inactive") === "1" : all;
  const filtered = !!(applied || severity || Object.values(columns).some(Boolean));
  if (extra?.unsupported) return <Unsupported missing={extra.unsupported} />;
  return (
    <>
      <PartialVulns errors={extra?.source_errors} />
      <div className="meters">
        <div className="meter"><span className="l">Уязвимостей в KSC</span><span className="v">{s ? <CountButton n={s.vulns} label="Показать список уязвимостей" onClick={() => document.getElementById("vuln-list-table")?.scrollIntoView()} /> : "…"}</span><span className="t">{all ? "по всем устройствам" : `по компьютерам, активным за ${ctx.me.activity_days} сут`}</span></div>
        <div className="meter"><span className="l">Критических</span><span className="v bad-text">{s ? <CountButton n={s.critical} label="Показать критические уязвимости KSC" onClick={() => setSeverity("critical")} /> : "…"}</span></div>
        <div className="meter"><span className="l">Высоких</span><span className="v warn-text">{s ? <CountButton n={s.high} label="Показать высокие уязвимости KSC" onClick={() => setSeverity("high")} /> : "…"}</span></div>
        <div className="meter"><span className="l">С исправлением</span><span className="v">{s ? <CountButton n={s.patchable} label="Показать уязвимости с доступными исправлениями" onClick={() => setColumn("fix", "available")} /> : "…"}</span></div>
      </div>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "CVE-2024-…, KLA или программа", label: "Поиск уязвимости" }}
        primary={<Segmented<Sev> label="Уровень опасности" value={severity} onChange={setSeverity} options={SEV_OPTS} />}
        more={<>
          <label className="field">{VULN_COLUMNS.software}<input maxLength={200} value={values.software ?? ""} onChange={(e) => setColumn("software", e.target.value)} /></label>
          <label className="field">Исправление<select value={values.fix ?? ""} onChange={(e) => setColumn("fix", e.target.value)}>
            <option value="">Все</option>{Object.entries(VULN_FIX).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </select></label>
          <FilterRange label="Затронуто компьютеров" type="number" min={0} from={values.hosts_min ?? ""} to={values.hosts_max ?? ""}
            onFrom={(v) => setColumn("hosts_min", v)} onTo={(v) => setColumn("hosts_max", v)} />
          <FilterRange label="Обнаружений (компьютер × программа)" type="number" min={0} from={values.detections_min ?? ""} to={values.detections_max ?? ""}
            onFrom={(v) => setColumn("detections_min", v)} onTo={(v) => setColumn("detections_max", v)} />
          <label className="check"><input type="checkbox" className="switch" checked={all} onChange={(e) => setAll(e.target.checked)} />Учитывать давно не подключавшиеся устройства</label>
        </>}
        moreActive={Number(all) + selectedColumns.length}
        chips={[...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(severity ? [{ id: "sev", label: `Опасность: ${SEV_OPTS.find((o) => o[0] === severity)?.[1]}`, onRemove: () => setSeverity("") }] : []),
          ...(all ? [{ id: "all", label: "Включая неактивные устройства", onRemove: () => setAll(false) }] : []),
          ...selectedColumns.map(([id, label]) => ({ id, label: `${label}: ${id === "fix" ? VULN_FIX[values[id]] : values[id]}`, onRemove: () => setColumn(id, "") }))]}
        onReset={() => { setQ(""); setSeverity(""); setValues({}); setAll(false); }}
        count={{ n: list.initial || (extra?.source_errors?.length && list.total === 0) ? null : list.total, noun: ctx.all ? ["запись KSC", "записи KSC", "записей KSC"] : ["уязвимость", "уязвимости", "уязвимостей"], hint: s ? <> · <Fetched at={s.fetched_at} /></> : undefined }} onRefresh={() => list.reload()} refreshing={list.loading}
        report={canReport ? { onClick: () => setReport(reportFor(sel.ids, sel.count ? `Отчёт по выбранным уязвимостям (${sel.count})` : "Уязвимости по условиям страницы")),
          disabled: !list.total || list.refreshing || !!list.error || values !== columns || q !== applied,
          title: sel.count ? "Отчёт по отмеченным уязвимостям" : "Отчёт по всем найденным уязвимостям: затронутые компьютеры без повторов" } : null} />
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <CheckFromSearch text={applied} min={1} check={check} />
      <p className="muted small table-note">Одна строка — запись Kaspersky (KLA). Под одним кодом бывает несколько CVE, поэтому «Затронуто компьютеров» относится ко всей записи.</p>
      <div id="vuln-list-table" className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={6} /> : (
          <table className="table virt">
            <thead><tr><CheckAll all={sel.allOf(ids)} some={sel.someOf(ids)} onToggle={() => sel.toggleMany(ids)} /><ExpandTh />
              <SortTh k="name" label="Уязвимость" sort={sort} desc={desc} onSort={onSort} /><SortTh k="risk" label="Опасность" sort={sort} desc={desc} onSort={onSort} /><SortTh k="products" label="Программы" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />
              <SortTh k="hosts" label="Затронуто компьютеров" sort={sort} desc={desc} onSort={onSort} className="num" /><SortTh k="total" label="Обнаружений" sort={sort} desc={desc} onSort={onSort} className="num hide-sm" /><SortTh k="patchable" label="Исправление" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><th><span className="sr-only">Действия</span></th></tr></thead>
            <VirtualRows group list={list} colSpan={9} estimate={58} row={(v) => (
              <>
                <tr className={sel.has(vkey(v)) ? "sel" : ""}>
                  <td className="check"><input type="checkbox" aria-label={`Выбрать ${v.kla_id}`} checked={sel.has(vkey(v))} onChange={() => sel.toggle(vkey(v))} /></td>
                  <ExpandCell id={`v${vkey(v)}`} open={ex.has(vkey(v))} onToggle={() => ex.toggle(vkey(v))} label={v.kla_id} />
                  <td>{v.url ? <a href={v.url} target="_blank" rel="noopener noreferrer" className="mono strong-link">{v.kla_id}<Icon name="external" size={13} className="ext" /></a> : <span className="mono">{v.kla_id}</span>}
                    {v.source && <span className="sub">{v.source}</span>}<span className="sub mono">{v.cve.length ? <CompactList items={v.cve} label="CVE" render={(id) => <VulnId value={id} sourceId={v.source_id ?? sid} />} /> : "без CVE"}</span></td>
                  <td><SeverityButton severity={v.severity} label={`Основание критичности ${v.kla_id}`} open={ex.has(vkey(v))} onClick={() => ex.toggle(vkey(v))}>{v.severity_label}</SeverityButton></td>
                  <td className="small hide-sm"><CompactList items={v.products} label="программы" render={(name) => <button type="button" className="link-btn" onClick={() => ex.toggle(vkey(v))} title="Подробности об уязвимости и затронутых версиях">{name}</button>} /></td>
                  <td className="num"><CountButton n={v.hosts} onClick={() => setPanel({ row: v })} label="Показать компьютеры с этой уязвимостью" />{v.cve.length > 1 && <span className="sub">на все {num(v.cve.length)} CVE</span>}</td><td className="num hide-sm"><CountButton n={v.total} label="Показать компьютеры и обнаружения" onClick={() => setPanel({ row: v })} /></td>
                  <td className="hide-sm">{v.patchable ? <button className="link-btn" type="button" onClick={() => setPanel({ row: v, patchable: true })}>доступно</button> : <span className="muted small">нет</span>}</td>
                  <td className="actions">{canReport && <button type="button" className="btn mini ghost row-act" title="Отчёт по этой уязвимости: затронутые компьютеры" onClick={() => setReport(reportFor([vkey(v)], `Отчёт по уязвимости ${v.cve[0] ?? v.kla_id}`))}><Icon name="file" size={15} />Отчёт</button>}</td>
                </tr>
                <ExpandedRow id={`v${vkey(v)}`} open={ex.has(vkey(v))} colSpan={9}>
                  <XGrid>
                    <XItem label="Идентификатор KSC">{v.kla_id}</XItem><XItem label="Критичность по данным Kaspersky Security Center">{v.severity_label}</XItem>
                    <XItem label="Затронутые компьютеры"><CountButton n={v.hosts} label="Показать устройства и установленные версии" onClick={() => setPanel({ row: v })} /> · обнаружений {num(v.total)}</XItem><XItem label="Исправление">{v.patchable ? `доступно для ${num(v.patchable)} обнаружений` : "нет"}</XItem>
                    <XItem label="Последнее обнаружение">{fmt(v.last_detected)}</XItem>
                    <XItem label="CVE" wide>{v.cve.length ? <CompactList items={v.cve} label="CVE" render={(id) => <VulnId value={id} sourceId={v.source_id ?? sid} />} /> : "без CVE"}</XItem>
                    <XItem label="Компоненты Windows" wide><CompactList items={v.cve.filter((id) => /^CVE-[0-9]{4}-[0-9]{4,}$/i.test(id) && id.length <= 32)} label="оценки CVE"
                      render={(id) => <Link to={`/vulnerabilities?tab=windows&cve=${encodeURIComponent(id.toUpperCase())}`}>{id}</Link>} /></XItem>
                    <XItem label="Бюллетени и обновления">{v.kb.length ? v.kb.join(", ") : ""}</XItem>
                    <XItem label="Описание в первоисточнике">{v.url ? <a href={v.url} target="_blank" rel="noopener noreferrer">{v.url.replace(/^https?:\/\//, "").slice(0, 70)}</a> : ""}</XItem>
                    <XItem label="Затронутые программы" wide>{v.products.join("; ")}</XItem>
                  </XGrid>
                </ExpandedRow>
              </>)} />
            {!list.items.length && !list.loading && <tbody><tr><td colSpan={9}><Empty icon="checkCircle" title={extra?.source_errors?.length ? "Нет данных для полного списка" : "Уязвимостей не найдено"}>{filtered ? "Измените поиск или фильтры." : "KSC не нашёл неисправленных уязвимостей."}</Empty></td></tr></tbody>}
          </table>)}
      </div>
      <ListFoot list={list} />
      {s && <p className="hidden-note"><Icon name={all ? "eye" : "eyeOff"} size={15} /><span>{all ? "Счётчики учитывают все устройства." : `Счётчики учитывают компьютеры, подключавшиеся к KSC за ${ctx.me.activity_days} сут.`}</span>
        <button type="button" className="link-btn" onClick={() => setAll(!all)}>{all ? "Только активные" : "Учитывать все"}</button></p>}
      <ReportDock label="Выбранные уязвимости" count={sel.count} noun={["уязвимость выбрана", "уязвимости выбраны", "уязвимостей выбрано"]} canReport={canReport} onClear={sel.clear}
        onReport={() => setReport(reportFor(sel.ids, sel.count === 1 ? "Отчёт по выбранной уязвимости" : `Отчёт по выбранным уязвимостям (${sel.count})`))} />
      {(panel || direct) && <VulnHostsPanel key={`${panelSource}:${panelFilters.descr_id}:${panelFilters.patchable}`} title={panelLabel}
        lede={panel?.patchable ? "KSC сообщает о доступном исправлении. Откройте компьютер, чтобы посмотреть версии и KB." : "Откройте компьютер, чтобы посмотреть обнаружение KSC, программу и версию."}
        filters={panelFilters} all={panelAll} ctx={ctx} sourceId={panelSource}
        onClose={() => {
          if (panel) setPanel(null);
          else setSp((p) => { p.delete("descr_id"); p.delete("source_id"); p.delete("include_inactive"); return p; }, { replace: true });
        }} report={canReport ? (query) => setReport(drawerReport(panelFilters, query, panelSource, panelAll, `Отчёт по уязвимости ${panelLabel}`)) : undefined} />}
      {report && <QuickReportPanel {...report} activityDays={ctx.me.activity_days} canReport={canReport} onClose={() => setReport(null)} />}
    </>
  );
}

function ProductsView({ ctx }: { ctx: Ctx }) {
  const [, setSp] = useSearchParams();
  const sid = ctx.current?.id ?? "";
  const scope = ctx.all ? "all" : sid;
  const [q, setQ] = useKept("vprod.q", ""); const [cve, setCve] = useKept("vprod.cve", ""); const [applied, setApplied] = useState({ q, cve });
  const [severity, setSeverity] = useKept<Sev>("vprod.severity", ""); const [all, setAll] = useKept("vprod.all", false);
  const [sort, setSort] = useKept("vprod.sort", "risk"); const [desc, setDesc] = useKept("vprod.desc", true);
  const columns = useColumnFilters("vulnprod", PRODUCT_COLUMNS);
  useEffect(() => { const t = window.setTimeout(() => setApplied({ q, cve }), 350); return () => window.clearTimeout(t); }, [q, cve]);
  const list = useInfinite<VulnProduct>(`vulns-products:${scope}`, [applied, columns.key, severity, all, sort, desc],
    (offset, limit) => api.vulns.products({ ...applied, ...columns.values, severity, all_hosts: all, sort, desc, offset, limit }, scope) as unknown as Promise<Chunk<VulnProduct>>);
  const extra = list.extra as { fetched_at?: string; unsupported?: string[]; source_errors?: ScopedSourceError[] } | null;
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(!["name", "os", "group", "products"].includes(k)); } };
  const sel = useRowSel<string>(); const [report, setReport] = useState<Report | null>(null); const [panel, setPanel] = usePanel<{ row: VulnProduct; severity?: Sev; patchable?: boolean }>("vuln-product");
  useEffect(() => { sel.clear(); setReport(null); }, [scope, applied, columns.key, severity, all]);
  const canReport = ctx.me.user.role !== "viewer";
  const pk = (p: VulnProduct) => ref(p.source_id ?? sid, p.product_id ? `id:${p.product_id}` : `name:${p.name}`);
  const reportFor = (keys: string[], title: string): Report => {
    const ids = keys.filter((k) => k.slice(k.indexOf("|") + 1).startsWith("id:")).map((k) => k.replace("|id:", "|"));
    const names = keys.filter((k) => k.slice(k.indexOf("|") + 1).startsWith("name:")).map((k) => k.replace("|name:", "|"));
    const sourceRefs = [...ids.map((k) => { const [source, id] = k.split("|", 2); return [source, "vp_ids", id]; }),
      ...names.map((k) => { const i = k.indexOf("|"); return [k.slice(0, i), "product_names", k.slice(i + 1)]; })];
    const sourceIds = sourceRefs.length ? [...new Set(sourceRefs.map(([source]) => source))] :
      ctx.all ? ctx.sources.filter((s) => s.is_active).map((s) => s.id) : [sid];
    return { kind: "quick_vulns", title, options: { scope: true, severity: true, patchable: true }, sourceIds,
      params: { source_refs: sourceRefs, describe_products: true, ...columns.values, product_like: applied.q || undefined,
        cve_like: applied.cve || undefined, severity, include_inactive: all } };
  };
  const open = (p: VulnProduct, level?: Sev, fix?: boolean) => setPanel({ row: p, severity: level, patchable: fix });
  const panelFilters = panel ? {
    ...(panel.row.product_id ? { product_id: panel.row.product_id } : { product_name: panel.row.name }),
    severity: panel.patchable ? "" : panel.severity ?? "", patchable: panel.patchable, cve: applied.cve,
  } : null;
  if (extra?.unsupported) return <Unsupported missing={extra.unsupported} />;
  return (
    <>
      <PartialVulns errors={extra?.source_errors} />
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Программа, например Google Chrome", label: "Программа" }}
        primary={<Segmented<Sev> label="Уровень опасности" value={severity} onChange={setSeverity} options={SEV_OPTS} />}
        more={<>
          <label className="field">CVE<input value={cve} onChange={(e) => setCve(e.target.value)} placeholder="CVE-2024-…" className="mono" /></label>
          {columns.controls}
          <label className="check"><input type="checkbox" className="switch" checked={all} onChange={(e) => setAll(e.target.checked)} />Учитывать давно не подключавшиеся устройства</label>
        </>}
        moreActive={[cve, all ? "1" : ""].filter(Boolean).length + columns.chips.length}
        chips={[...(q ? [{ id: "q", label: `Программа: ${q}`, onRemove: () => setQ("") }] : []), ...(severity ? [{ id: "sev", label: `Опасность: ${SEV_OPTS.find((o) => o[0] === severity)?.[1]}`, onRemove: () => setSeverity("") }] : []),
          ...(cve ? [{ id: "cve", label: `CVE: ${cve}`, onRemove: () => setCve("") }] : []), ...(all ? [{ id: "all", label: "Включая неактивные устройства", onRemove: () => setAll(false) }] : []),
          ...columns.chips]}
        onReset={() => { setQ(""); setSeverity(""); setCve(""); setAll(false); setSp((p) => { columns.clear(p); return p; }); }}
        count={{ n: list.initial || (extra?.source_errors?.length && list.total === 0) ? null : list.total, noun: ["программа", "программы", "программ"], hint: extra?.fetched_at ? <> · <Fetched at={extra.fetched_at} /></> : undefined }} onRefresh={() => list.reload()} refreshing={list.loading}
        report={canReport ? { onClick: () => setReport(reportFor(sel.ids, sel.count ? `Уязвимости выбранных программ (${sel.count})` : "Уязвимости программ по условиям страницы")),
          disabled: !list.total || list.refreshing || !!list.error || columns.editing || q !== applied.q || cve !== applied.cve,
          title: sel.count ? "Отчёт по отмеченным программам" : "Отчёт по всем уязвимым программам, подходящим под фильтры" } : null} />
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={5} /> : (
          <table className="table virt">
            <thead><tr><CheckAll all={sel.allOf(list.items.map(pk))} some={sel.someOf(list.items.map(pk))} onToggle={() => sel.toggleMany(list.items.map(pk))} />
              <SortTh k="name" label="Программа" sort={sort} desc={desc} onSort={onSort} /><SortTh k="hosts" label="Компьютеров" sort={sort} desc={desc} onSort={onSort} className="num" />
              <SortTh k="risk" label="Уровни опасности" sort={sort} desc={desc} onSort={onSort} /><SortTh k="vulns" label="Уязвимостей" sort={sort} desc={desc} onSort={onSort} className="num" /><SortTh k="total" label="Обнаружений" sort={sort} desc={desc} onSort={onSort} className="num" /><SortTh k="patchable" label="С исправлением" sort={sort} desc={desc} onSort={onSort} className="num" /><th><span className="sr-only">Действия</span></th></tr></thead>
            <tbody>
              <VirtualRows list={list} colSpan={8} estimate={40} row={(p) => (
                <tr className={`clickable ${sel.has(pk(p)) ? "sel" : ""}`} onClick={(e) => { if (!(e.target as HTMLElement).closest("input, button")) open(p); }}>
                  <td className="check"><input type="checkbox" aria-label={`Выбрать ${p.name}`} checked={sel.has(pk(p))} onChange={() => sel.toggle(pk(p))} /></td>
                  <td><button type="button" className="link-btn strong-link" onClick={() => open(p)}>{p.name}</button>{p.source && <span className="sub">{p.source}</span>}</td><td className="num"><CountButton n={p.hosts} onClick={() => open(p)} label="Показать компьютеры с этой программой" /></td>
                  <td><span className="sev-row">{vulnSeverities.map(([level, label]) => p[level]
                    ? <SeverityButton key={level} severity={level} label={`${label}: ${num(p[level])} обнаружений, ${p.name}`} onClick={() => open(p, level)}>{num(p[level])}</SeverityButton>
                    : <span key={level} className="sev zero" title={label}>0</span>)}</span></td>
                  <td className="num"><CountButton n={p.vulns} label="Показать устройства с уязвимостями этой программы" onClick={() => open(p)} /></td>
                  <td className="num"><CountButton n={p.total} label="Показать устройства с обнаружениями этой программы" onClick={() => open(p)} /></td>
                  <td className="num"><CountButton n={p.patchable} label="Показать устройства с доступными исправлениями" onClick={() => open(p, undefined, true)} /></td>
                  <td className="actions"><button type="button" className="btn mini ghost row-act" onClick={(e) => { e.stopPropagation(); open(p); }}><Icon name="monitor" size={15} />Компьютеры</button>
                    {canReport && <button type="button" className="btn mini ghost row-act" onClick={(e) => { e.stopPropagation(); setReport(reportFor([pk(p)], `Уязвимости программы: ${p.name}`)); }}><Icon name="file" size={15} />Отчёт</button>}</td>
                </tr>)} />
              {!list.items.length && !list.loading && <tr><td colSpan={8}><Empty icon="checkCircle" title="Уязвимых программ нет">По этим условиям KSC не нашёл неисправленных уязвимостей.</Empty></td></tr>}
            </tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
      <ReportDock label="Выбранные программы" count={sel.count} noun={["программа выбрана", "программы выбраны", "программ выбрано"]} canReport={canReport} onClear={sel.clear}
        onReport={() => setReport(reportFor(sel.ids, `Уязвимости выбранных программ (${sel.count})`))} />
      {panel && panelFilters && <VulnHostsPanel title={panel.row.name} lede={panel.patchable ? "Устройства с доступными исправлениями по данным KSC." :
        panelFilters.severity ? "Устройства с обнаружениями выбранного уровня. Откройте компьютер, чтобы увидеть версии и CVE." :
          "Откройте компьютер, чтобы посмотреть версии, CVE и сведения о доступных исправлениях."}
        filters={panelFilters} all={all} ctx={ctx} sourceId={panel.row.source_id ?? sid} onClose={() => setPanel(null)}
        report={canReport ? (query) => setReport(drawerReport(panelFilters, query, panel.row.source_id ?? sid, all, `Уязвимости программы: ${panel.row.name}`)) : undefined} />}
      {report && <QuickReportPanel {...report} activityDays={ctx.me.activity_days} canReport={canReport} onClose={() => setReport(null)} />}
    </>
  );
}

function ChecksView({ ctx }: { ctx: Ctx }) {
  const navigate = useNavigate();
  const [checks, setChecks] = useState<SavedCheck[] | null>(null);
  const [toast, show] = useToast();
  useEffect(() => { api.checks.list().then((r) => setChecks(r.items)).catch(() => setChecks([])); }, []);
  const canEdit = ctx.me.user.role !== "viewer";
  return (
    <>
      <div className="alert info"><Icon name="info" /><div className="alert-body">Проверка версий находит компьютеры, где версия программы соответствует заданному вами условию (например, Google Chrome ниже 130). Это не подтверждённая уязвимость KSC, а ваша граница устаревших версий.</div>
        {canEdit && <Link className="btn mini primary" to="/reports"><Icon name="target" size={15} />Проверить версии программы</Link>}</div>
      <div id="vuln-host-table" className="table-scroll">
        {!checks ? <SkelRows rows={3} cols={4} /> : (
          <StaticTable className="table">
            <thead><tr><th>Проверка</th><th>Программы и условия</th><th>Источники</th><th>Последний запуск</th><th><span className="sr-only">Действия</span></th></tr></thead>
            <tbody>
              {checks.map((c) => (
                <tr key={c.id}><td><b>{c.name}</b>{c.description && <span className="sub">{c.description}</span>}</td>
                  <td className="small">{c.kind === "legacy" ? "сценарий 0.1.0" : (c.params?.items ?? []).map(itemSummary).join("; ")}</td>
                  <td className="small">{c.source_names.join(", ")}</td><td className="small nowrap" data-sort={c.last_run_at}>{c.last_run_at ? fmt(c.last_run_at) : "—"}</td>
                  <td className="actions">{canEdit && <button className="btn mini primary" onClick={async () => { try { const j = await api.checks.run(c.id); navigate(`/reports/${j.id}`, { state: { toast: `Проверка «${c.name}» запущена` } }); } catch (e) { show((e as ApiError).message, "error"); } }}><Icon name="play" size={14} />Запустить</button>}
                    {c.last_job_id && <Link className="btn mini ghost" to={`/reports/${c.last_job_id}`}>Результат</Link>}
                    {canEdit && c.kind !== "legacy" && <Link className="btn mini ghost icon" to={`/reports?check=${c.id}`} aria-label={`Изменить проверку ${c.name}`}><Icon name="edit" size={15} /></Link>}</td></tr>))}
              {!checks.length && <tr><td colSpan={5}><Empty icon="target" title="Сохранённых проверок нет" action={canEdit ? <Link className="btn" to="/reports">Проверить версии программы</Link> : undefined}>
                Выберите программу и версию, ниже которой она считается устаревшей, затем сохраните проверку — её можно будет запускать повторно.</Empty></td></tr>}
            </tbody>
          </StaticTable>)}
      </div>
      {toast}
    </>
  );
}

/** Карточка уязвимостей компьютера: все действующие обнаружения с программой, версией, CVE, бюллетенями и исправлениями. */
export function VulnHostPage({ ctx }: { ctx: Ctx }) {
  const { hostId } = useParams();
  const [sp] = useSearchParams();
  const sid = sp.get("source_id") ?? ctx.current?.id;
  const context = Object.fromEntries(FINDING_CONTEXT.flatMap((key) => sp.get(key) ? [[key, sp.get(key)!]] : []));
  const signature = JSON.stringify(context);
  const initialSeverity = SEV_OPTS.some(([key]) => key === sp.get("severity")) ? sp.get("severity") as Sev : "";
  const initialPatchable = sp.get("patchable") === "1";
  const [d, setD] = useState<Awaited<ReturnType<typeof api.vulns.host>> | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    if (!sid || !hostId) return;
    let live = true;
    setD(null);
    setErr("");
    api.vulns.host(Number(hostId), sid, JSON.parse(signature)).then((result) => {
      if (live) setD(result);
    }).catch((e) => { if (live) setErr((e as ApiError).message); });
    return () => { live = false; };
  }, [sid, hostId, signature]);
  if (!sid) return <NoSource ctx={ctx} />;
  const back = <BackLink to="/vulnerabilities" label="Уязвимости" />;
  if (err) return <section><PageHead title="Компьютер" back={back} /><div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div></section>;
  if (!d) return <section><PageHead title={<span className="skel skel-title" />} back={back} /><div className="card"><SkelRows rows={5} cols={5} /></div></section>;
  if (d.unsupported) return <section><PageHead title="Компьютер" back={back} /><Unsupported missing={d.unsupported} /></section>;
  const h = d.host;
  return (
    <section>
      <PageHead title={h.name} back={back} lede={<>{h.ip && <span className="mono">{h.ip}</span>} · {h.os} · {h.group} · подключение к KSC {fmt(h.last_connected)} · <HostZones sourceId={sid} hostId={h.host_id} /></>}>
        <Fetched at={d.fetched_at} /><Link className="btn" to={`/hosts/${h.host_id}?source_id=${encodeURIComponent(sid)}&tab=vulns`}><Icon name="monitor" />Карточка компьютера</Link>
      </PageHead>
      {!!Object.keys(context).length && <div className="toolbar row wrap">
        <span className="muted small">Показаны обнаружения, связанные с исходной выборкой.</span>
        <Link to={findingHref(h.host_id, sid, {})}>Все уязвимости KSC на компьютере</Link>
      </div>}
      {d.truncated && <div className="alert warn" role="status">Достигнут предел просмотра обнаружений. Полный список формируется в отчёте.</div>}
      <HostVulns key={`${sid}:${h.host_id}:${signature}:${initialSeverity}:${initialPatchable}`} items={d.items} initialSeverity={initialSeverity} initialPatchable={initialPatchable} sourceId={sid}
        report={{ hostId: h.host_id, hostName: h.name, canReport: ctx.me.user.role !== "viewer", days: ctx.me.activity_days, context }} />
    </section>
  );
}

/** Уязвимости компьютера с поиском и фильтром по опасности (страница уязвимостей компьютера и вкладка карточки). */
const HOST_DETAIL_SORT = {
  severity: (v: HostVuln) => ["warning", "high", "critical"].indexOf(v.severity),
  kla: (v: HostVuln) => v.kla_id,
  product: (v: HostVuln) => [v.product || v.app_name, v.app_version || v.product_version].join(" "),
  cve: (v: HostVuln) => v.cve[0],
  detected: (v: HostVuln) => v.detected,
  fix: (v: HostVuln) => v.patches_available,
};
const DETAIL_REPORT_SORT = { severity: "severity_ru", kla: "kla_id", product: "product", cve: "cve", detected: "detected", fix: "patch" } as const;

export function HostVulns({ items: all, initialSeverity, initialPatchable, sourceId, report }: {
  items: HostVuln[]; initialSeverity: Sev; initialPatchable: boolean; sourceId: string;
  report: { hostId: number; hostName: string; canReport: boolean; days: number; context: Record<string, string> };
}) {
  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState<Sev>(initialSeverity);
  const [patchable, setPatchable] = useState(initialPatchable);
  const [reportOpen, setReportOpen] = useState(false);
  const ex = useExpanded<number>();
  const [{ sort, desc }, setSort] = useState<{ sort: keyof typeof HOST_DETAIL_SORT; desc: boolean }>({ sort: "severity", desc: true });
  const items = useMemo(() => {
    const hit = maskMatcher(q);
    const rows = all.filter((v) => (!severity || v.severity === severity) && (!patchable || v.patches_available) &&
      (!hit || hit(v.kla_id, v.product, v.app_name, v.product_version, v.app_version, ...v.cve, ...v.kb)));
    return sortLocalRows(rows, HOST_DETAIL_SORT[sort], desc);
  }, [all, q, severity, patchable, sort, desc]);
  const list = useStaticList(`host-vulns:${q}:${severity}:${patchable}:${all.length}:${sort}:${desc}`, items);
  const label = (v: HostVuln) => v.product || v.app_name || "Программа не определена";
  const selectedVersion = (v: HostVuln) => v.app_version || v.product_version;
  const { context } = report;
  return (
    <>
      <div className="meters">{vulnSeverities.map(([level, title]) => <div className="meter" key={level}>
        <span className="l">{title}</span><span className="v">
          <CountButton n={all.filter((item) => item.severity === level).length} label={`Показать обнаружения «${title}»`} onClick={() => { setQ(""); setPatchable(false); setSeverity(level); }} />
        </span></div>)}
        <div className="meter"><span className="l">С доступным исправлением</span><span className="v">
          <CountButton n={all.filter((item) => item.patches_available).length} label="Показать обнаружения с исправлением" onClick={() => { setQ(""); setSeverity(""); setPatchable(true); }} />
        </span></div>
      </div>
      <FilterBar search={{ value: q, onChange: (value) => setQ(value.slice(0, 200)), placeholder: "KLA, CVE, KB, программа или версия", label: "Поиск уязвимости" }}
        primary={<><Segmented<Sev> label="Уровень опасности" value={severity} onChange={setSeverity} options={SEV_OPTS} />
          <label className="check"><input type="checkbox" checked={patchable} onChange={(e) => setPatchable(e.target.checked)} />Есть исправление</label></>}
        count={{ n: items.length, noun: ["обнаружение", "обнаружения", "обнаружений"] }}
        report={report.canReport ? { onClick: () => setReportOpen(true), disabled: !items.length } : null} />
      <div className="table-scroll">
        <table className="table virt vuln-host-detail">
          <thead><tr>{([["severity", "Опасность"], ["kla", "Уязвимость"], ["product", "Программа и версия"], ["cve", "CVE", "hide-sm"],
            ["detected", "Обнаружена", "hide-sm"], ["fix", "Исправление"]] as const).map(([k, label, cls]) =>
            <SortTh key={k} k={k} label={label} sort={sort} desc={desc} className={cls}
              onSort={() => setSort({ sort: k, desc: sort === k ? !desc : k === "severity" || k === "detected" })} />)}</tr></thead>
          <VirtualRows group list={list} colSpan={6} estimate={56} row={(v) => {
            const expanded = ex.has(v.occurrence_id);
            const toggle = () => ex.toggle(v.occurrence_id);
            return <>
              <tr>
                <td><SeverityButton severity={v.severity} label={`Подробности оценки ${v.kla_id}`} open={expanded} onClick={toggle}>{v.severity_label}</SeverityButton></td>
                <td><button className="link-btn mono strong-link" type="button" aria-expanded={expanded} onClick={toggle}>{v.kla_id}</button></td>
                <td><button className="link-btn strong-link" type="button" aria-expanded={expanded} onClick={toggle}>{label(v)}</button>
                  <span className="sub"><button className="link-btn mono" type="button" aria-expanded={expanded} onClick={toggle}>{selectedVersion(v) || "Версия неизвестна"}</button></span></td>
                <td className="mono small hide-sm">{v.cve.length ? <CompactList items={v.cve} label="CVE" render={(id) => <VulnId value={id} sourceId={sourceId} />} /> : <span className="muted">—</span>}</td>
                <td className="nowrap small hide-sm">{fmtDate(v.detected)}</td>
                <td>{v.patches_available ? <button className="link-btn" type="button" onClick={toggle}>доступно</button> : <span className="muted small">нет сведений</span>}</td>
              </tr>
              <ExpandedRow id={String(v.occurrence_id)} open={expanded} colSpan={6}>
                <XGrid>
                  <XItem label="Источник обнаружения">Kaspersky Security Center</XItem>
                  <XItem label="Идентификаторы">{v.kla_id}{v.cve.map((id) => <div key={id}><VulnId value={id} sourceId={sourceId} /></div>)}</XItem>
                  <XItem label="Критичность по данным KSC">{v.severity_label}</XItem>
                  <XItem label="Программа и версия по справочнику">{label(v)} · {v.product_version || "Версия неизвестна"}</XItem>
                  <XItem label="Установленная программа и версия">{v.app_name ? `${v.app_name} · ${v.app_version || "Версия неизвестна"}` : "Установка с точной версией не найдена в реестре ПО KSC"}</XItem>
                  <XItem label="Бюллетени и обновления">{[...v.kb, ...v.mssb].join(", ")}</XItem>
                  <XItem label="Первоисточник">{v.url ? <a href={v.url} target="_blank" rel="noopener noreferrer">Описание Kaspersky <Icon name="external" size={13} className="ext" /></a> : ""}</XItem>
                </XGrid>
              </ExpandedRow>
            </>;
          }} />
          {!items.length && <tbody><tr><td colSpan={6}><Empty icon="checkCircle" title={all.length ? "Ничего не найдено" : "Уязвимостей нет"}>{all.length ? "Измените поиск или фильтры." : "По этой выборке KSC не нашёл неисправленных уязвимостей."}</Empty></td></tr></tbody>}
        </table>
      </div>
      {reportOpen && <QuickReportPanel kind="quick_vulns" title={`Уязвимости KSC: ${report.hostName}`} sourceIds={[sourceId]} activityDays={report.days} options={{ scope: false }} canReport onClose={() => setReportOpen(false)}
        params={{ host_ids: [report.hostId], include_inactive: true, severity, patchable, finding_search: q, sort: DETAIL_REPORT_SORT[sort], desc,
          vp_ids: context.product_id ? [Number(context.product_id)] : [], product_names: context.product_name ? [context.product_name] : [],
          descr_ids: context.descr_id ? [Number(context.descr_id)] : [], product_like: context.product, cve_like: context.cve }} />}
    </>
  );
}
