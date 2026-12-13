import { sortLocalRows, useTableOrder } from "../components/TableSort";
import { Fragment, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, isSecurity, type ApiError, type EolFinding, type EolMapping, type EolProductCard, type EolProductRow, type EolSummary } from "../api";
import { NoSource, type Ctx } from "../App";
import { Modal } from "../components/Dialogs";
import { EolBadge, EolDates, EolSev } from "../components/EolBits";
import { Icon } from "../components/Icons";
import { ListFoot, useInfinite, useKept, usePanel } from "../components/Infinite";
import { useColumnFilters, type ColumnFilter } from "../components/ColumnFilters";
import { CountButton, FilterBar, FilterRange, ReportButton, type FilterChip } from "../components/FilterBar";
import { ExpandCell, ExpandTh, ExpandedRow, XGrid, XItem, useExpanded } from "../components/ExpandRow";
import { HostsDrawer, type PanelQuery } from "../components/HostsDrawer";
import { EolFindingDrawer } from "../components/EolFindingDrawer";
import { QuickReportPanel } from "../components/QuickReport";
import { useToast } from "../components/Toast";
import { ZoneField } from "../components/ZoneBits";
import { Empty, PageHead, Segmented, SkelRows, SortTh, Tabs } from "../components/ui";
import { fmt, fmtDate, num, plural } from "../util";

type Tab = "infra" | "products" | "mappings";
type Kind = "" | "app" | "os";
type St = "" | "problems" | "eol" | "extended" | "upcoming" | "undetermined";

type Bucket = "eol" | "extended" | "upcoming" | "undetermined";
type Affected = { title: string; bucket?: Bucket; product?: string; release?: string; zone?: string };

function eolSources(ctx: Ctx) {
  return ctx.all ? ctx.sources.filter((s) => s.is_active).map((s) => s.id) : ctx.current ? [ctx.current.id] : [];
}

function AffectedDrawer({ ctx, selection, onClose }: { ctx: Ctx; selection: Affected; onClose: () => void }) {
  const [report, setReport] = useState<PanelQuery | null>(null);
  const { title, bucket, product, release, zone } = selection;
  const sourceIds = eolSources(ctx);
  return <>
    <HostsDrawer title={title} lede={bucket && bucket !== "undetermined" ? "Устройства со связью за период. Для каждого показано наихудшее состояние поддержки." : "Устройства со связью за период активности."}
      listKey={`eol-affected:${JSON.stringify(selection)}:${sourceIds.join(",")}`} deps={[]} activityDays={ctx.me.activity_days}
      search="Имя устройства или IP" sortKeys={{ name: "name", os: "os", group: "group", online: "online", last_connected: "last_connected" }}
      multiSource={ctx.all} fetchPage={async (offset, limit, query) => {
        const r = await api.eol.affected({ bucket, product, release, zone, ...query, offset, limit });
        return { total: r.total, items: r.items.map((h) => ({ ...h, active: h.active ?? undefined })) };
      }}
      report={ctx.me.user.role !== "viewer" ? { onClick: setReport } : null} onClose={onClose} />
    {report && <QuickReportPanel kind="quick_eol" title={title} options={{ scope: false }} canReport
      params={{ host_bucket: bucket, product_hosts: !!product, product, release, zone, host_q: report.q, host_sort: report.sort, host_desc: report.desc }}
      sourceIds={sourceIds} activityDays={ctx.me.activity_days} onClose={() => setReport(null)} />}
  </>;
}

/** Раздел «EOL»: жизненный цикл программ и ОС по данным endoflife.date и что из этого есть в инфраструктуре. */
export default function EolPage({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const tab = (["infra", "products", "mappings"].includes(sp.get("tab") ?? "") ? sp.get("tab") : "infra") as Tab;
  const [sum, setSum] = useState<EolSummary | null>(null);
  const [savedZone, setSavedZone] = useKept("eol.zone", "");
  const zone = sp.get("zone") ?? savedZone;
  const setZone = (z: string) => { setSavedZone(z); setSp((p) => { p.set("zone", z); return p; }, { replace: true }); };
  const [rev, setRev] = useState(0);
  const [affected, setAffected] = usePanel<Affected>("eol-summary-hosts");
  useEffect(() => {
    let current = true;
    setSum(null);
    if (ctx.current) api.eol.summary(zone).then((value) => { if (current) setSum(value); }).catch(() => {});
    return () => { current = false; };
  }, [ctx.current, ctx.all, zone, rev]);
  if (!ctx.current) return <NoSource ctx={ctx} />;
  const f = sum?.findings;
  const states = sum ? Object.entries(sum.sources) : [];
  const noResult = states.length > 0 && states.every(([, s]) => !s.computed_at);      // ни по одному источнику нет результата: ноль находок не показываем как факт
  const running = states.filter(([, s]) => s.state === "running" || s.state === "retrying");
  const failed = states.filter(([, s]) => s.state === "error" || s.state === "deferred" || s.state === "retrying");
  const stale = states.filter(([, s]) => s.state === "stale");
  const none = states.filter(([, s]) => s.state === "none" || s.state === "waiting" || s.state === "interrupted");
  const openFindings = (bucket: Bucket) => setSp((p) => { p.set("tab", "infra"); p.set("status", bucket); p.set("summary", "1"); return p; });
  const titleOf = (bucket: Bucket) => ({ eol: "Поддержка закончилась", extended: "Только расширенная поддержка", upcoming: "Поддержка скоро закончится", undetermined: "EOL операционной системы не определён" })[bucket];
  const openDevices = (bucket: Bucket) => setAffected({ title: `Устройства · ${titleOf(bucket)}`, bucket, zone });
  const devicesLabel = (bucket: Bucket, n: number) => <><CountButton n={n} onClick={() => openDevices(bucket)} label={`Устройства · ${titleOf(bucket)}`} /> {plural(n, "устройство", "устройства", "устройств")}</>;
  return (
    <section>
      <PageHead title="EOL: жизненный цикл ПО и ОС"
        lede="Когда производитель прекращает выпускать исправления безопасности. Сроки — из открытой базы endoflife.date; здесь видно, какие программы и операционные системы вашей инфраструктуры уже вышли из поддержки или выйдут в ближайшее время.">
      </PageHead>
      {sum && !sum.base.products && <div className="alert warn"><Icon name="alert" /><div className="alert-body">База endoflife.date ещё не загружена.{" "}
        {ctx.me.user.is_admin ? <>Включите источник «endoflife.date» в разделе <Link to="/admin?tab=sources&kind=vdb">Администрирование → Источники данных → Уязвимости и EOL</Link> и запустите загрузку.</> : "Попросите администратора включить источник «endoflife.date»."}</div></div>}
      {sum?.base.error && <div className="alert warn"><Icon name="alert" /><div className="alert-body">Последнее обновление базы EOL не удалось: {sum.base.error}. Используется прежняя копия{sum.base.last_ok_at ? ` от ${fmt(sum.base.last_ok_at)}` : ""}.</div></div>}
      {none.length > 0 && <div className="alert info"><Icon name="info" /><div className="alert-body"><b>{none.map(([, s]) => `${s.source}: ${s.state_ru.toLowerCase()}`).join("; ")}.</b> Расчёт запускается автоматически (если каталог программ ещё строится — по последнему готовому); нулевые значения ниже — не результат проверки.</div></div>}
      {running.length > 0 && <div className="alert info"><Icon name="info" /><div className="alert-body"><b>Выполняется:</b> {running.map(([k, s]) => <span key={k}>{s.source}{s.progress ? ` — ${s.progress}` : ""}{s.started_at ? ` (с ${fmt(s.started_at)})` : ""}. </span>)}{noResult ? "Результата пока нет." : "Показаны данные предыдущего расчёта."}</div></div>}
      {!noResult && sum && states.length > 1 && !sum.complete && sum.incomplete.length > 0 && <div className="alert warn"><Icon name="alert" /><div className="alert-body"><b>Данные неполные:</b> нет актуального результата по источникам {sum.incomplete.join(", ")}. Итоги ниже — по рассчитанным источникам (у источников с ошибкой — по последнему успешному расчёту, если он был); отсутствие находок не означает отсутствия EOL.</div></div>}
      {failed.length > 0 && <div className={`alert ${noResult ? "error" : "warn"}`}><Icon name="alert" /><div className="alert-body">{failed.map(([k, s]) => <p key={k}><b>{s.state_ru}</b> — источник «{s.source}»: {s.error}{s.error_at ? ` (${fmt(s.error_at)}${s.attempt_at && s.attempt_at !== s.error_at ? `, последняя попытка ${fmt(s.attempt_at)}` : ""})` : ""} {s.computed_at ? `Показаны данные последнего успешного расчёта от ${fmt(s.computed_at)}.` : "Результата нет: нули ниже не означают, что EOL нет."}{ctx.me.user.is_admin && s.error_detail && <span className="sub small mono">для администратора: {s.error_detail}</span>}</p>)}{ctx.me.user.is_admin && <p className="small">Повторная попытка выполняется автоматически через 15 минут; сразу — «Пересчитать» на вкладке «EOL в инфраструктуре».</p>}</div></div>}
      {stale.length > 0 && <div className="alert info"><Icon name="info" /><div className="alert-body"><b>Данные устарели:</b> {stale.map(([, s]) => `${s.source} (расчёт от ${fmt(s.computed_at)})`).join(", ")}. Исходные данные (база EOL, каталог, решения) изменились — пересчёт запустится автоматически.</div></div>}
      <div className="meters">
        {(["eol", "extended", "upcoming"] as const).map((bucket) => <div className="meter" key={bucket}>
          <span className="l">{titleOf(bucket)}</span>
          <span className={`v ${bucket === "eol" && f?.eol ? "bad-text" : ""}`}>{noResult ? "—" : f ? <CountButton n={f[bucket]} label={`Находки · ${titleOf(bucket)}`} onClick={() => openFindings(bucket)} /> : "…"}</span>
          <span className="t">{noResult ? "расчёта ещё нет" : sum ? devicesLabel(bucket, sum.devices[bucket]) : ""}</span>
        </div>)}
        {!!sum?.os_undetermined?.items && <div className="meter"><span className="l">ОС · EOL не определён</span>
          <span className="v warn-text"><CountButton n={sum.os_undetermined.devices} label="Устройства с неопределённым EOL ОС" onClick={() => openDevices("undetermined")} /></span>
          <span className="t"><button type="button" className="link-btn" onClick={() => openFindings("undetermined")}>Выпуски ОС без сведений</button></span></div>}
        <div className="meter"><span className="l">База endoflife.date</span><span className="v">{sum ? <CountButton n={sum.base.products} label="Продукты базы EOL" onClick={() => setSp((p) => { p.set("tab", "products"); p.delete("p"); return p; })} /> : "…"}</span><span className="t">продуктов{sum?.base.last_ok_at ? `, обновлена ${fmt(sum.base.last_ok_at)}` : ""}</span></div>
      </div>
      <Tabs label="Вид" value={tab} onChange={(t) => setSp((p) => { p.set("tab", t); p.delete("p"); return p; })}
        items={[{ id: "infra", label: "EOL в инфраструктуре", count: sum ? f!.eol + f!.extended + f!.upcoming + (sum.os_undetermined?.items ?? 0) || undefined : undefined }, { id: "products", label: "Все продукты" }, { id: "mappings", label: "Соответствия", count: sum?.ambiguous || undefined }]} />
      {tab === "infra" && <InfraView ctx={ctx} sum={sum} zone={zone} setZone={setZone} onRecalc={() => setRev((r) => r + 1)} />}
      {tab === "products" && <ProductsView ctx={ctx} />}
      {tab === "mappings" && <MappingsView ctx={ctx} onChanged={() => setRev((r) => r + 1)} />}
      {affected && <AffectedDrawer ctx={ctx} selection={affected} onClose={() => setAffected(null)} />}
    </section>
  );
}

const KIND_RU: Record<string, string> = { app: "Программы", os: "Операционные системы" };
const STATUS_RU: Record<string, string> = { problems: "С проблемой поддержки", eol: "EOL", extended: "Расширенная поддержка", upcoming: "Скоро EOL", undetermined: "Не определён" };
const SEV_RU: Record<string, string> = { critical: "Критическая", high: "Высокая", warning: "Предупреждение" };
const FINDING_COLUMNS: Record<string, string> = { title_text: "Программа или ОС", product_text: "Продукт EOL или ветка",
  eol_from: "Окончание стандартной поддержки с", eol_to: "Окончание стандартной поддержки по", hosts_min: "Устройств от", hosts_max: "Устройств до" };

function InfraView({ ctx, sum, zone, setZone, onRecalc }: { ctx: Ctx; sum: EolSummary | null; zone: string; setZone: (z: string) => void; onRecalc: () => void }) {
  const [q, setQ] = useKept("eol.q", ""); const [applied, setApplied] = useState(q);
  const [kind, setKind] = useKept<Kind>("eol.kind", ""); const [status, setStatus] = useKept<St>("eol.status", "");
  const [sev, setSev] = useKept("eol.sev", ""); const [pub, setPub] = useKept("eol.pub", "");
  const [values, setValues] = useKept<Record<string, string>>("eol.finding.columns", {});
  const [columns, setColumns] = useState(values);
  const [srcId, setSrcId] = useKept("eol.src", ""); const [all, setAll] = useKept("eol.all", false);
  const [sort, setSort] = useKept("eol.sort", "severity"); const [desc, setDesc] = useKept("eol.desc", true);
  const [panel, setPanel] = usePanel<EolFinding>("eol"); const [toast, show] = useToast(); const ex = useExpanded<string>();
  const [sp, setSp] = useSearchParams();
  const [report, setReport] = useState<{ title: string; params: Record<string, unknown>; sourceIds?: string[] } | null>(null);
  useEffect(() => {                                                    // переход из сводки («показать» у ОС с неопределённым EOL) задаёт тип и состояние
    const k = sp.get("kind"), st = sp.get("status");
    if (!k && !st) return;
    if (sp.has("summary")) {
      setQ(""); setApplied(""); setKind(""); setSev(""); setPub(""); setValues({}); setColumns({}); setSrcId(""); setAll(false);
    }
    if (k === "app" || k === "os") setKind(k);
    if (st === "problems" || st === "eol" || st === "extended" || st === "upcoming" || st === "undetermined") setStatus(st);
    setSp((p) => { p.delete("kind"); p.delete("status"); p.delete("summary"); return p; }, { replace: true });
  }, [sp, setSp, setKind, setStatus]);
  useEffect(() => {
    const timer = window.setTimeout(() => { setApplied(q); setColumns(values); }, 350);
    return () => window.clearTimeout(timer);
  }, [q, values]);
  const multi = ctx.all;                 // колонка «Источник» нужна, только когда показаны данные нескольких источников
  const list = useInfinite<EolFinding>(`eol:${ctx.current?.id}:${ctx.all}`, [applied, kind, status, sev, pub, columns, srcId, all, sort, desc, zone],
    (offset, limit) => api.eol.infra({ ...columns, q: applied, kind, status, severity: sev, publisher: pub, source_id: ctx.all ? srcId : "", all_hosts: all || undefined, zone, sort, desc, offset, limit }), 50);
  const extra = list.extra as { by_status?: Record<string, number>; computed_at?: string | null; publishers?: string[] } | null;
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(true); } };
  const keyOf = (f: EolFinding) => `${f.source_id}|${f.kind}|${f.subject}|${f.version}`;
  const canRecalc = ctx.me.user.role !== "viewer"; const canReport = ctx.me.user.role !== "viewer";
  const recalc = async () => { try { await api.eol.recalc(); show("Пересчёт поставлен в очередь: результат появится в течение нескольких минут"); onRecalc(); } catch (e) { show((e as ApiError).message, "error"); } };
  const srcName = ctx.sources.find((s) => s.id === srcId)?.name ?? "";
  const setColumn = (id: string, value: string) => setValues((prev) => ({ ...prev, [id]: value }));
  const selectedColumns = Object.entries(FINDING_COLUMNS).filter(([id]) => values[id]);
  const chips: FilterChip[] = [
    ...(kind ? [{ id: "kind", label: `Тип: ${KIND_RU[kind]}`, onRemove: () => setKind("") }] : []), ...(status ? [{ id: "status", label: `Состояние: ${STATUS_RU[status]}`, onRemove: () => setStatus("") }] : []),
    ...(sev ? [{ id: "sev", label: `Критичность: ${SEV_RU[sev]}`, onRemove: () => setSev("") }] : []), ...(pub ? [{ id: "pub", label: `Производитель: ${pub}`, onRemove: () => setPub("") }] : []),
    ...(srcId && ctx.all ? [{ id: "src", label: `Источник: ${srcName}`, onRemove: () => setSrcId("") }] : []),
    ...(zone ? [{ id: "zone", label: "Зона ответственности", onRemove: () => setZone("") }] : []), ...(all ? [{ id: "all", label: "Включая неактивные устройства", onRemove: () => setAll(false) }] : []),
    ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []),
    ...selectedColumns.map(([id, label]) => ({ id, label: `${label}: ${values[id]}`, onRemove: () => setColumn(id, "") })),
  ];
  const reset = () => { setQ(""); setKind(""); setStatus(""); setSev(""); setPub(""); setValues({}); setSrcId(""); setAll(false); setZone(""); };
  const reportParams = (): Record<string, unknown> => ({ ...columns, zone, q: applied || undefined, publisher: pub || undefined, severity: sev || undefined,
    include_inactive: all || undefined, hosts_min: columns.hosts_min || undefined, hosts_max: columns.hosts_max || undefined,
    finding_sort: sort, finding_desc: desc,
    kinds: kind ? [kind] : undefined, statuses: status === "problems" ? ["eol", "extended", "upcoming"] : status ? [status] : ["eol", "extended", "upcoming", "undetermined"] });
  const hostsOf = (f: EolFinding) => (all ? f.hosts : f.hosts_active);
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Программа, производитель, продукт: Windows Server 2012*, *Java*", label: "Поиск по программам и ОС" }}
        primary={<>
          <Segmented<Kind> label="Тип" value={kind} onChange={setKind} options={[["", "Всё"], ["app", "Программы"], ["os", "Операционные системы"]]} />
          <select value={status} onChange={(e) => setStatus(e.target.value as St)} aria-label="Состояние поддержки">
            <option value="">Все состояния{extra?.by_status ? ` · ${Object.values(extra.by_status).reduce((a, b) => a + b, 0)}` : ""}</option>
            <option value="problems">С проблемой поддержки</option><option value="eol">EOL{extra?.by_status?.eol ? ` · ${extra.by_status.eol}` : ""}</option><option value="extended">Расширенная поддержка{extra?.by_status?.extended ? ` · ${extra.by_status.extended}` : ""}</option>
            <option value="upcoming">Скоро EOL{extra?.by_status?.upcoming ? ` · ${extra.by_status.upcoming}` : ""}</option>
            {(extra?.by_status?.undetermined || status === "undetermined") && <option value="undetermined">Не определён · {extra?.by_status?.undetermined ?? 0}</option>}
          </select>
        </>}
        more={<>
          <label className="field">Критичность<select value={sev} onChange={(e) => setSev(e.target.value)}><option value="">Любая</option><option value="critical">Критическая</option><option value="high">Высокая</option><option value="warning">Предупреждение</option></select></label>
          <label className="field">Производитель<select value={pub} onChange={(e) => setPub(e.target.value)}><option value="">Любой</option>{(extra?.publishers ?? []).map((p) => <option key={p} value={p}>{p}</option>)}</select></label>
          {["title_text", "product_text"].map((id) => <label key={id} className="field">{FINDING_COLUMNS[id]}
            <input maxLength={200} value={values[id] ?? ""} onChange={(e) => setColumn(id, e.target.value)} />
          </label>)}
          <FilterRange label="Окончание стандартной поддержки" type="date" from={values.eol_from ?? ""} to={values.eol_to ?? ""}
            onFrom={(v) => setColumn("eol_from", v)} onTo={(v) => setColumn("eol_to", v)} />
          <FilterRange label="Устройств" type="number" min={0} from={values.hosts_min ?? ""} to={values.hosts_max ?? ""}
            onFrom={(v) => setColumn("hosts_min", v)} onTo={(v) => setColumn("hosts_max", v)} />
          {ctx.all && <label className="field">Источник KSC<select value={srcId} onChange={(e) => setSrcId(e.target.value)}><option value="">Все</option>{ctx.sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>}
          <ZoneField value={zone} onChange={setZone} />
          <label className="check"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />Включая давно не подключавшиеся устройства</label>
          {canRecalc && <div className="wide"><button type="button" className="link-btn" onClick={recalc}>Пересчитать сопоставление</button> <span className="muted small">— данные считает фоновая служба; страница не обращается к KSC</span></div>}
        </>}
        moreActive={[sev, pub, srcId && ctx.all ? srcId : "", zone, all ? "1" : ""].filter(Boolean).length + selectedColumns.length}
        chips={chips} onReset={reset} count={{ n: list.initial ? null : list.total, noun: ["запись", "записи", "записей"] }}
        report={canReport ? { onClick: () => setReport({ title: "EOL в инфраструктуре", params: reportParams(), sourceIds: multi && srcId ? [srcId] : undefined }),
          disabled: list.initial || list.refreshing || !!list.error || values !== columns || q !== applied } : null} />
      <p className="muted small fbar-note">Данные посчитаны фоновой службой{extra?.computed_at ? ` ${fmt(extra.computed_at)}` : ""}; страница не обращается к KSC. {all ? "Учитываются все устройства." : "Учитываются устройства со связью с KSC за период активности."}</p>
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={6} /> : (
          <table className="table">
            <thead><tr><ExpandTh /><SortTh k="severity" label="Критичность" sort={sort} desc={desc} onSort={onSort} /><SortTh k="title" label="Программа или ОС" sort={sort} desc={desc} onSort={onSort} />
              <SortTh k="release" label="Продукт EOL" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><SortTh k="eol_from" label="Поддержка" sort={sort} desc={desc} onSort={onSort} />
              <SortTh k="hosts" label="Устройств" sort={sort} desc={desc} onSort={onSort} className="num" />{multi && <SortTh k="source" label="Источник" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />}</tr></thead>
            <tbody>
              {list.items.map((f) => {
                const k = keyOf(f);
                return (
                  <Fragment key={k}>
                  <tr className={panel && keyOf(panel) === k ? "sel" : ""}>
                    <ExpandCell id={`e${k}`} open={ex.has(k)} onToggle={() => ex.toggle(k)} label={f.title} />
                    <td>{f.severity ? <button type="button" className="link-btn" aria-label={`Основание оценки · ${f.title} · ${f.severity_ru}`} onClick={() => setPanel(f)}><EolSev f={f} /></button> : <EolSev f={f} />}{!f.confirmed && f.status !== "undetermined" && <span className="sub small" title={f.condition}>не подтверждено</span>}</td>
                    <td><button type="button" className="link-btn strong-link" onClick={() => setPanel(f)}>{f.title}</button>{f.version && <span className="sub"><button type="button" className="link-btn mono small" aria-label={`${f.title} · версия ${f.version}`} onClick={() => setPanel(f)}>{f.version}</button></span>}<span className="sub small">{[f.publisher, f.kind_ru.toLowerCase()].filter(Boolean).join(" · ")}</span></td>
                    <td className="hide-sm">{f.eol_product ? <><a href={`https://endoflife.date/${f.eol_product}`} target="_blank" rel="noopener noreferrer">{f.eol_label}</a>{f.eol_release && <span className="sub mono small">ветка {f.eol_release}</span>}</> : <span className="muted">нет в базе</span>}
                      {f.confidence !== "high" && f.status !== "undetermined" && <span className="sub small muted">{f.confidence_ru}</span>}</td>
                    <td><button type="button" className="link-btn" onClick={() => setPanel(f)}><EolBadge s={f.status} /></button><EolDates f={f} />{f.condition && f.status !== "eol" && <span className="sub small">{f.condition}</span>}</td>
                    <td className="num"><CountButton n={hostsOf(f)} onClick={() => setPanel(f)} label="Показать устройства" />
                      {!all && f.hosts > f.hosts_active && <span className="sub small muted">всего {num(f.hosts)}</span>}</td>
                    {multi && <td className="hide-sm small">{f.source}</td>}
                  </tr>
                  <ExpandedRow id={`e${k}`} open={ex.has(k)} colSpan={multi ? 7 : 6}>
                    <XGrid>
                      <XItem label="Тип">{f.kind_ru}</XItem><XItem label="Версия">{f.kind === "app" ? <span className="mono">{f.version}</span> : f.version}</XItem><XItem label="Производитель">{f.publisher}</XItem>
                      <XItem label="Продукт endoflife.date">{f.eol_product ? <a href={f.link || `https://endoflife.date/${f.eol_product}`} target="_blank" rel="noopener noreferrer">{f.eol_label}{f.eol_release ? `, ветка ${f.eol_release}` : ""}</a> : "не сопоставлен"}</XItem>
                      <XItem label="Состояние"><EolBadge s={f.status} /></XItem>
                      <XItem label="Стандартная поддержка до">{f.eol_from ? fmtDate(f.eol_from) : ""}</XItem><XItem label="Расширенная поддержка до">{f.eoes_from ? fmtDate(f.eoes_from) : ""}</XItem>
                      <XItem label="Достоверность сопоставления">{f.confidence_ru}{!f.confirmed && " · не подтверждено: зависит от подписки, договора или сопоставлено по названию"}</XItem>
                      <XItem label="Устройств">{num(f.hosts_active)} активных{f.hosts > f.hosts_active ? `, всего ${num(f.hosts)}` : ""}{multi ? ` · ${f.source}` : ""}</XItem>
                      <XItem label="Условие и пояснение" wide>{f.condition}</XItem>
                      <XItem label="Рассчитано">{fmt(f.computed_at)}</XItem>
                      {f.kind === "app" && isSecurity(ctx.me.user.role) && <XItem label="Поиск"><Link className="btn mini" to={`/hunt?tab=new&pname=${encodeURIComponent(f.title)}&psrc=${f.source_id}&pmode=exact&pver=${encodeURIComponent(f.version)}`}>Найти в инфраструктуре</Link></XItem>}
                    </XGrid>
                  </ExpandedRow>
                  </Fragment>);
              })}
              {!list.items.length && !list.loading && <tr><td colSpan={6}><Empty icon="checkCircle" title="Ничего не найдено">{sum && !Object.values(sum.sources).some((s) => s.ready) ? "Сопоставление ещё не рассчитано." : chips.length ? "Измените запрос или фильтры." : "Программы и ОС с истёкшей или приближающейся датой окончания поддержки не найдены."}</Empty></td></tr>}
            </tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
      {toast}
      {panel && <EolFindingDrawer key={keyOf(panel)} ctx={ctx} finding={panel} zone={zone} all={all} multiSource={multi} onClose={() => setPanel(null)} />}
      {report && <QuickReportPanel kind="quick_eol" title={report.title} lede="Программы и ОС с закончившейся или приближающейся датой окончания поддержки и устройства, на которых они найдены" options={{ scope: false, eol: true, zoneFilter: true }}
        params={report.params} sourceIds={report.sourceIds ?? eolSources(ctx)} activityDays={ctx.me.activity_days} canReport={canReport} onClose={() => setReport(null)} />}
    </>
  );
}

const EOL_PRODUCT_COLUMNS: ColumnFilter[] = [
  { key: "releases_min", end: "releases_max", label: "Количество веток", type: "number" },
  { key: "supported_min", end: "supported_max", label: "Поддерживаемых веток", type: "number" },
  { key: "installed_min", end: "installed_max", label: "Устройств в EOL-срезе", type: "number" },
];

function ProductsView({ ctx }: { ctx: Ctx }) {
  const [q, setQ] = useKept("eolp.q", ""); const [applied, setApplied] = useState(q);
  const [cat, setCat] = useKept("eolp.cat", ""); const [vendor, setVendor] = useKept("eolp.vendor", "");
  const [state, setState] = useKept("eolp.state", ""); const [sort, setSort] = useKept("eolp.sort", "name"); const [desc, setDesc] = useKept("eolp.desc", false);
  const [sp, setSp] = useSearchParams(); const open = sp.get("p");
  const columns = useColumnFilters("eol_products", EOL_PRODUCT_COLUMNS);
  const [report, setReport] = useState(false);
  const [affected, setAffected] = usePanel<Affected>("eol-product-hosts");
  const filters = { ...columns.values, q: applied, category: cat, vendor, state };
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 350); return () => window.clearTimeout(t); }, [q]);
  const list = useInfinite<EolProductRow>(`eolp:${ctx.all}`, [applied, cat, vendor, state, sort, desc, columns.key, ctx.current?.id], (offset, limit) => api.eol.products({ ...filters, sort, desc, offset, limit }), 50);
  const cats = (list.extra as { categories?: string[] } | null)?.categories ?? [];
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(false); } };
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Продукт: windows, ubuntu, *sql*", label: "Поиск продукта" }}
        primary={<Segmented<string> label="Состояние" value={state} onChange={setState} options={[["", "Все"], ["installed", "Есть в EOL-срезе"], ["supported", "Поддерживаются"], ["eol", "Все ветки завершены"]]} />}
        more={<>
          <label className="field">Категория<select value={cat} onChange={(e) => setCat(e.target.value)}><option value="">Все</option>{cats.map((c) => <option key={c} value={c}>{c}</option>)}</select></label>
          <label className="field">Производитель<input value={vendor} onChange={(e) => setVendor(e.target.value.trim())} placeholder="microsoft, canonical…" /></label>
          {columns.controls}
        </>}
        moreActive={[cat, vendor].filter(Boolean).length + columns.chips.length}
        chips={[...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(state ? [{ id: "st", label: `Состояние: ${{ installed: "есть в EOL-срезе", supported: "поддерживаются", eol: "все ветки завершены" }[state] ?? state}`, onRemove: () => setState("") }] : []),
          ...(cat ? [{ id: "cat", label: `Категория: ${cat}`, onRemove: () => setCat("") }] : []), ...(vendor ? [{ id: "vnd", label: `Производитель: ${vendor}`, onRemove: () => setVendor("") }] : []), ...columns.chips]}
        onReset={() => { setQ(""); setState(""); setCat(""); setVendor(""); setSp((p) => { columns.clear(p); return p; }); }}
        count={{ n: list.initial ? null : list.total, noun: ["продукт", "продукта", "продуктов"] }} onRefresh={() => list.reload()} refreshing={list.refreshing}
        report={ctx.me.user.role !== "viewer" ? { disabled: list.refreshing || columns.editing || q !== applied,
          onClick: () => setReport(true) } : null} />
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={5} /> : (
          <table className="table"><thead><tr><SortTh k="name" label="Продукт" sort={sort} desc={desc} onSort={onSort} /><SortTh k="category" label="Категория" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />
            <SortTh k="releases" label="Ветки" sort={sort} desc={desc} onSort={onSort} className="num" /><SortTh k="supported" label="Поддерживается" sort={sort} desc={desc} onSort={onSort} className="num hide-sm" /><SortTh k="installed" label="В EOL-срезе" sort={sort} desc={desc} onSort={onSort} className="num" /></tr></thead>
            <tbody>{list.items.map((p) => (
              <tr key={p.name} >
                <td><button type="button" className="link-btn strong-link" onClick={() => setSp((s) => { s.set("p", p.name); return s; })}>{p.label}</button><span className="sub mono small">{p.name}</span></td>
                <td className="hide-sm small">{p.category || "—"}</td><td className="num">{num(p.releases)}</td><td className="num hide-sm">{num(p.supported)}</td>
                <td className="num">{p.installed_hosts ? <><CountButton n={p.installed_hosts} label={`Устройства с ${p.label} в EOL-срезе`} onClick={() => setAffected({ title: p.label, product: p.name })} /><span className="sub small muted">устройств</span></> : <span className="muted">—</span>}</td></tr>))}
              {!list.items.length && !list.loading && <tr><td colSpan={5}><Empty icon="search" title="Продукты не найдены">Измените запрос или фильтры.</Empty></td></tr>}</tbody></table>)}
      </div>
      <ListFoot list={list} />
      {report && <QuickReportPanel kind="quick_eol" title="Продукты базы EOL" options={{ scope: false }} canReport
        params={{ ...filters, catalog_view: "products", catalog_sort: sort, catalog_desc: desc }} sourceIds={eolSources(ctx)} activityDays={ctx.me.activity_days} onClose={() => setReport(false)} />}
      {open && <ProductModal key={open} ctx={ctx} name={open} onHosts={setAffected} onClose={() => setSp((s) => { s.delete("p"); return s; })} />}
      {affected && <AffectedDrawer ctx={ctx} selection={affected} onClose={() => setAffected(null)} />}
    </>
  );
}

function ProductModal({ ctx, name, onClose, onHosts }: { ctx: Ctx; name: string; onClose: () => void; onHosts: (selection: Affected) => void }) {
  const [d, setD] = useState<EolProductCard | null>(null); const [err, setErr] = useState("");
  const [report, setReport] = useState(false);
  const [release, setRelease] = useState("");
  const order = useTableOrder("");
  const columns = [["name", "Ветка", ""], ["status_ru", "Состояние", ""], ["eol_from", "Стандартная поддержка до", ""],
    ["eoes_from", "Расширенная до", "hide-sm"], ["latest", "Последняя версия", "hide-sm"], ["installed_hosts", "У нас", "num"]] as const;
  const releases = order.sort ? sortLocalRows(d?.releases ?? [], (r) => r[order.sort as typeof columns[number][0]], order.desc) : d?.releases ?? [];
  useEffect(() => { api.eol.product(name).then(setD).catch((e) => setErr((e as ApiError).message)); }, [name]);
  const selected = releases.find((r) => r.name === release);
  return (
    <>
    <Modal side wide title={d?.label ?? name} onClose={onClose} lede={d ? `${d.category || "Продукт"} · обновлено ${fmt(d.updated_at)}` : undefined}>
      {err && <div className="alert error"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {!d && !err && <span className="spin accent" role="status" aria-label="Загрузка" />}
      {d && <>
        <p className="small"><a href={d.links.html || `https://endoflife.date/${d.name}`} target="_blank" rel="noopener noreferrer">endoflife.date/{d.name}<Icon name="external" size={12} /></a>
          {d.links.releasePolicy && <> · <a href={d.links.releasePolicy} target="_blank" rel="noopener noreferrer">политика поддержки производителя<Icon name="external" size={12} /></a></>}</p>
        {Object.values(d.labels).some(Boolean) && <p className="muted small">Как производитель называет этапы: {Object.entries(d.labels).filter(([, v]) => v).map(([k, v]) => `${({ eoas: "конец активной поддержки", eol: "конец стандартной", eoes: "конец расширенной", discontinued: "снят с продажи" } as Record<string, string>)[k] ?? k} — «${v}»`).join("; ")}.</p>}
        {ctx.me.user.role !== "viewer" && <div className="row wrap"><ReportButton onClick={() => setReport(true)} title="Отчёт по веткам продукта" /></div>}
        <div className="table-scroll"><table className="table compact"><thead><tr>{columns.map(([key, title, cls]) =>
          <SortTh key={key} k={key} label={title} className={cls} {...order} />)}</tr></thead>
          <tbody>{releases.map((r) => (
            <tr key={r.name}><td><button className="link-btn strong-link mono" type="button" onClick={() => setRelease(r.name)}>{r.name}</button>{r.label && r.label !== r.name && <span className="sub small">{r.label}</span>}{r.lts && <span className="badge accent">LTS</span>}</td>
              <td><button type="button" className="link-btn" onClick={() => setRelease(r.name)}>{r.status === "supported" ? <span className="badge ok">Поддерживается</span> : <EolBadge s={(r.status as "eol") || "unknown"} short />}</button>
                {r.condition && r.status !== "eol" && r.status !== "supported" && <span className="sub small">{r.condition}</span>}</td>
              <td className="nowrap small">{r.eol_from ? fmtDate(r.eol_from) : "—"}</td><td className="nowrap small hide-sm">{r.eoes_from ? fmtDate(r.eoes_from) : "—"}</td>
              <td className="small mono hide-sm">{r.latest ? <button className="link-btn" type="button" onClick={() => setRelease(r.name)}>{r.latest}</button> : "—"}</td>
              <td className="num"><CountButton n={r.installed_hosts} label={`Устройства с ${d.label} · ветка ${r.name}`}
                onClick={() => onHosts({ title: `${d.label} · ${r.name}`, product: d.name, release: r.name })} /></td></tr>))}</tbody></table></div>
        <p className="muted small">«EOL» присваивается, только когда закончилась стандартная поддержка безопасности. Расширенная поддержка (платная или по договору) показывается отдельно и не считается подтверждённой.</p>
      </>}
    </Modal>
    {selected && d && <Modal title={`${d.label} · ${selected.name}`} onClose={() => setRelease("")}>
      <p>{selected.status_ru}</p>
      {selected.condition && <p>{selected.condition}</p>}
      <EolDates f={{ ...selected, status: selected.status as "eol", days_left: null }} />
      <p>Последняя версия · {selected.latest ?? "нет сведений"}</p>
    </Modal>}
    {report && <QuickReportPanel kind="quick_eol" title={`Ветки продукта · ${d?.label || name}`} options={{ scope: false }} canReport
      params={{ catalog_view: "releases", product: name, release_sort: order.sort, release_desc: order.desc }} sourceIds={eolSources(ctx)}
      activityDays={ctx.me.activity_days} onClose={() => setReport(false)} />}
    </>
  );
}

const EOL_MAPPING_COLUMNS: ColumnFilter[] = [
  { key: "map_program", label: "Программа каталога" },
  { key: "map_decision", label: "Решение", options: [["map", "Сопоставить"], ["exclude", "Не проверять EOL"]] },
  { key: "map_target", label: "Продукт EOL или основание" },
  { key: "map_actor", label: "Кто принял решение" },
  { key: "map_from", end: "map_to", label: "Дата решения", type: "date" },
];
const EOL_MATCH_COLUMNS: ColumnFilter[] = [
  { key: "candidate_name", label: "Программа" },
  { key: "candidate_publisher", label: "Производитель" },
  { key: "candidate_min", end: "candidate_max", label: "Количество устройств", type: "number" },
  { key: "candidate_source", label: "Источник" },
];
const EOL_AMBIGUOUS_COLUMNS: ColumnFilter[] = [...EOL_MATCH_COLUMNS, { key: "candidate_reason", label: "Причина" }];

function MappingsView({ ctx, onChanged }: { ctx: Ctx; onChanged: () => void }) {
  const [, setSp] = useSearchParams();
  const [q, setQ] = useState(""); const [applied, setApplied] = useState(q);
  const [pick, setPick] = useState<{ key: string; name: string } | null>(null); const [toast, show] = useToast();
  const [view, setView] = useState<"unmatched" | "ambiguous">("unmatched");
  const [report, setReport] = useState<"mappings" | "unmatched" | "ambiguous" | null>(null);
  const canEdit = ctx.me.user.role !== "viewer";
  const mapCols = useColumnFilters("eol_mappings", EOL_MAPPING_COLUMNS);
  const missingCols = useColumnFilters("eol_unmatched", EOL_MATCH_COLUMNS);
  const ambiguousCols = useColumnFilters("eol_ambiguous", EOL_AMBIGUOUS_COLUMNS);
  const matchCols = view === "ambiguous" ? ambiguousCols : missingCols;
  const [mapOrder, setMapOrder] = useKept("eol.maps.order", { sort: "created_at", desc: true });
  const [candidateOrder, setCandidateOrder] = useKept("eol.match.order", { sort: "hosts", desc: true });
  const matchParams = { ...matchCols.values, q: applied, ...candidateOrder };
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 300); return () => window.clearTimeout(t); }, [q]);
  const maps = useInfinite<EolMapping>("eol:mappings", [mapCols.key, mapOrder], (offset, limit) => api.eol.mappings({ ...mapCols.values, ...mapOrder, offset, limit }));
  const candidates = useInfinite<Awaited<ReturnType<typeof api.eol.unmatched>>["items"][number]>("eol:candidates",
    [view, applied, matchCols.key, candidateOrder, ctx.all, ctx.current?.id], (offset, limit) => api.eol.unmatched({ ...matchParams, view, offset, limit }));
  const mappingHead = (k: string, label: string, className = "") => <SortTh k={k} label={label} {...mapOrder} className={className}
    onSort={() => setMapOrder({ sort: k, desc: mapOrder.sort === k && !mapOrder.desc })} />;
  const candidateHead = (k: string, label: string, className = "") => <SortTh k={k} label={label} {...candidateOrder} className={className}
    onSort={() => setCandidateOrder({ sort: k, desc: candidateOrder.sort === k && !candidateOrder.desc })} />;
  const reload = () => { maps.reload(); candidates.reload(); onChanged(); };
  const del = async (m: EolMapping) => { try { await api.eol.delMapping(m.id); show("Решение удалено"); reload(); } catch (e) { show((e as ApiError).message, "error"); } };
  const exclude = async (key: string) => { try { await api.eol.setMapping({ catalog_key: key, action: "exclude", note: "Исключено из проверки EOL" }); show("Программа исключена из проверки EOL"); reload(); } catch (e) { show((e as ApiError).message, "error"); } };
  return (
    <>
      <p className="muted">Если соответствие неверное или не найдено, задайте его вручную. Решение сохраняется при обновлении справочника и каталога.</p>
      <h3 className="h3">Решения администратора</h3>
      <FilterBar more={mapCols.controls} moreActive={mapCols.chips.length} chips={mapCols.chips} onReset={() => setSp((p) => { mapCols.clear(p); return p; })}
        count={{ n: maps.initial ? null : maps.total, noun: ["решение", "решения", "решений"] }} onRefresh={() => maps.reload()} refreshing={maps.refreshing}
        report={canEdit ? { disabled: maps.initial || maps.refreshing || mapCols.editing, onClick: () => setReport("mappings") } : null} />
      <div className="table-scroll"><table className="table compact"><thead><tr>{mappingHead("name", "Программа каталога")}{mappingHead("action", "Решение")}
        {mappingHead("created_at", "Кто и когда", "hide-sm")}<th><span className="sr-only">Действия</span></th></tr></thead>
        <tbody>{maps.items.map((m) => <tr key={m.id}><td><Link className="strong-link" to={`/software/p/${encodeURIComponent(m.catalog_key)}`}>{m.catalog_name}</Link><span className="sub mono small">{m.catalog_key}</span></td>
          <td>{m.action === "exclude" ? <span className="badge">Не проверять EOL</span> : <>соответствует <Link to={`/eol?tab=products&p=${encodeURIComponent(m.eol_product ?? "")}`}>{m.eol_label || m.eol_product}</Link></>}{m.note && <span className="sub small">{m.note}</span>}</td>
          <td className="small hide-sm">{m.created_by} · {fmtDate(m.created_at)}</td><td className="actions">{canEdit && <button type="button" className="btn mini ghost" onClick={() => void del(m)}>Удалить</button>}</td></tr>)}
          {!maps.initial && !maps.items.length && <tr><td colSpan={4} className="muted">Решений по этим условиям нет.</td></tr>}</tbody></table></div>
      <ListFoot list={maps} />
      <h3 className="h3">Программы для сопоставления</h3>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Название, ключ или производитель", label: "Поиск программы" }}
        primary={<Segmented label="Отбор программ" value={view} onChange={setView} options={[["unmatched", "Без соответствия"], ["ambiguous", "Спорные"]]} />}
        more={matchCols.controls} moreActive={matchCols.chips.length} chips={matchCols.chips} onReset={() => { setQ(""); setSp((p) => { matchCols.clear(p); return p; }); }}
        count={{ n: candidates.initial ? null : candidates.total, noun: ["программа", "программы", "программ"] }} onRefresh={() => candidates.reload()} refreshing={candidates.refreshing}
        report={canEdit ? { disabled: candidates.initial || candidates.refreshing || matchCols.editing || q !== applied, onClick: () => setReport(view) } : null} />
      <div className="table-scroll"><table className="table compact"><thead><tr>{candidateHead("name", "Программа")}{candidateHead("publisher", "Производитель", "hide-sm")}
        {candidateHead("hosts", "Устройств", "num")}{candidateHead("source", "Источник", "hide-sm")}
        {view === "ambiguous" && candidateHead("reason", "Причина")}<th><span className="sr-only">Действия</span></th></tr></thead>
        <tbody>{candidates.items.map((u, i) => <tr key={`${u.source}:${u.catalog_key}:${i}`}><td><Link className="strong-link" to={`/software/p/${encodeURIComponent(u.catalog_key)}${u.source_id ? `?source=${u.source_id}` : ""}`}>{u.name}</Link>
            <span className="sub mono small">{u.version || u.catalog_key}</span></td>
          <td className="small hide-sm">{u.publisher || "—"}</td><td className="num">{u.hosts > 0 && u.source_id ? <Link className="strong-link" aria-label={`${u.hosts} · Устройства с ${u.name}`}
            to={`/software?${new URLSearchParams({ source: u.source_id, hosts_source: u.source_id, hosts: u.catalog_key, hn: u.version ? `${u.name} · ${u.version}` : u.name,
              hosts_active: "1", hosts_version: u.version ?? "" })}`}>{num(u.hosts)}</Link> : <span className="muted">{num(u.hosts)}</span>}</td><td className="small hide-sm">{u.source}</td>
          {view === "ambiguous" && <td className="small">{u.reason}</td>}
          <td className="actions">{canEdit && <><button type="button" className="btn mini" onClick={() => setPick({ key: u.catalog_key, name: u.name })}>Сопоставить</button> <button type="button" className="btn mini ghost" onClick={() => void exclude(u.catalog_key)}>Не проверять</button></>}</td></tr>)}
          {!candidates.initial && !candidates.items.length && <tr><td colSpan={view === "ambiguous" ? 6 : 5} className="muted">Программ по этим условиям нет.</td></tr>}</tbody></table></div>
      <ListFoot list={candidates} />
      {pick && <PickProduct item={pick} onClose={() => setPick(null)} onDone={() => { setPick(null); show("Соответствие сохранено, пересчёт запущен"); reload(); }} />}
      {report && <QuickReportPanel kind="quick_eol" title={report === "mappings" ? "Решения по сопоставлению EOL" : report === "ambiguous" ? "Спорные соответствия EOL" : "Программы без соответствия EOL"}
        options={{ scope: false }} params={{ ...(report === "mappings" ? { ...mapCols.values, mapping_sort: mapOrder.sort, mapping_desc: mapOrder.desc }
          : { ...matchCols.values, q: applied, candidate_sort: candidateOrder.sort, candidate_desc: candidateOrder.desc }), catalog_view: report }}
        sourceIds={eolSources(ctx)} activityDays={ctx.me.activity_days} canReport={canEdit} onClose={() => setReport(null)} />}
      {toast}
    </>
  );
}

function PickProduct({ item, onClose, onDone }: { item: { key: string; name: string }; onClose: () => void; onDone: () => void }) {
  const [q, setQ] = useState(item.name); const [rows, setRows] = useState<EolProductRow[]>([]); const [err, setErr] = useState("");
  useEffect(() => { const t = window.setTimeout(() => api.eol.products({ q, limit: 20 }).then((r) => setRows(r.items)).catch(() => setRows([])), 250); return () => window.clearTimeout(t); }, [q]);
  const save = async (name: string) => { try { await api.eol.setMapping({ catalog_key: item.key, eol_product: name, action: "map" }); onDone(); } catch (e) { setErr((e as ApiError).message); } };
  return (
    <Modal title={`Сопоставить: ${item.name}`} onClose={onClose} lede="Выберите продукт endoflife.date. Ветка определяется по установленной версии автоматически.">
      {err && <div className="alert error"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      <div className="input-icon"><Icon name="search" size={16} /><input value={q} onChange={(e) => setQ(e.target.value)} aria-label="Поиск продукта endoflife.date" autoFocus /></div>
      <ul className="pick-list">{rows.map((p) => <li key={p.name}><button type="button" className="pick" onClick={() => save(p.name)}><b>{p.label}</b><span className="mono small muted">{p.name}</span><span className="small muted">{p.category}</span></button></li>)}
        {!rows.length && <li className="muted">Ничего не найдено.</li>}</ul>
    </Modal>
  );
}

