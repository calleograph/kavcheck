import { StaticTable } from "../components/TableSort";
import { CountButton, FilterBar, FilterRange, ReportButton } from "../components/FilterBar";
import { useEffect, useMemo, useState } from "react";
import { CompactList } from "../components/CompactList";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, isAnalyst, type ApiError, type HostState, type ProblemKey, type ZoneDash, type ZoneTopItem, type ZoneHost, type ZoneHostCard, type ZoneVulnRow, type ZoneOverview, type TriageRow } from "../api";
import { NoSource, type Ctx } from "../App";
import { Charts } from "./zoneCharts";
import { OnlineBadge } from "../components/Common";
import { OwnerBlock } from "../components/OwnerBlock";
import { DataStamp, FreshnessNotes, RefreshButton } from "../components/ZoneBits";
import { Modal } from "../components/Dialogs";
import { Icon } from "../components/Icons";
import { ListFoot, VirtualRows, useInfinite, useKept, type Chunk } from "../components/Infinite";
import { CheckAll, QuickReportPanel, ReportDock, useRowSel } from "../components/QuickReport";
import { TriageBadge, TriageDialog, TriageHistory, type TriageTarget } from "../components/Triage";
import { Empty, PageHead, Segmented, SkelRows, SortTh, Tabs } from "../components/ui";
import { fmt, fmtDate, num, plural } from "../util";
import { DEFAULT_ZONE_CATS } from "./zoneCats";
import { PROBLEM_SHORT, PROBLEM_TONE } from "./ProtectionPage";

const STATE_TITLE: Record<HostState, string> = { critical: "Критические уязвимости", vulns: "Другие уязвимости", protection: "Только проблемы защиты", potential: "Только потенциальные", ok: "Без проблем" };
const SEV_CLASS: Record<string, string> = { critical: "crit", high: "high", warning: "warn" };
const SEV_RU: Record<string, string> = { critical: "Критическая", high: "Высокая", warning: "Предупреждение" };

export function StateBar({ state, total }: { state: Record<HostState, number>; total: number }) {
  if (!total) return <span className="muted small">нет компьютеров</span>;
  const order: HostState[] = ["critical", "vulns", "protection", "potential", "ok"];
  return <span className="state-bar" role="img" aria-label={order.map((k) => `${STATE_TITLE[k]}: ${state[k] ?? 0}`).join("; ")}>{order.filter((k) => state[k]).map((k) => <i key={k} className={`tone-${k}`} style={{ flexGrow: state[k] }} title={`${STATE_TITLE[k]}: ${state[k]}`} />)}</span>;
}

export default function ZonesPage({ ctx }: { ctx: Ctx }) {
  const { zid } = useParams();
  if (!ctx.sources.length) return <NoSource ctx={ctx} />;
  return zid ? <ZoneView ctx={ctx} zid={zid} /> : <ZonesHome ctx={ctx} />;
}

// ------------------------------------------------------------------------------------------------ список зон
function ZonesHome({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") === "decisions" ? "decisions" : "zones";
  return (
    <section>
      <PageHead title="Зоны ответственности" lede="Кто отвечает за какие компьютеры и в каком они состоянии: уязвимости, защита, активность. Зоны задаёт администратор по сетям и группам KSC.">
        {ctx.me.user.is_admin && <Link className="btn" to="/admin?tab=zones"><Icon name="sliders" />Настроить зоны</Link>}
      </PageHead>
      <Tabs label="Раздел" value={tab} onChange={(v) => setSp(v === "zones" ? {} : { tab: v })} items={[{ id: "zones", label: "Зоны" }, { id: "decisions", label: "Решения по уязвимостям" }]} />
      <div className="mt-sm">{tab === "zones" ? <ZoneList ctx={ctx} /> : <Decisions ctx={ctx} />}</div>
    </section>
  );
}

const ZONE_METRICS = [["total", "Всего"], ["active", "Активных"], ["online", "В сети"], ["critical", "Критические уязвимости"],
  ["other", "Другие уязвимости"], ["protection", "Проблемы защиты"], ["problems", "Проблемных"], ["eol", "Устройства с EOL"]] as const;

function ZoneList({ ctx }: { ctx: Ctx }) {
  const navigate = useNavigate();
  const [data, setData] = useState<ZoneOverview | null>(null); const [err, setErr] = useState("");
  const [q, setQ] = useKept("zones.q", ""); const [state, setState] = useKept("zones.state", ""); const [sort, setSort] = useKept("zones.sort", "risk"); const [desc, setDesc] = useKept("zones.desc", true);
  const [responsible, setResponsible] = useKept("zones.responsible", "");
  const [ranges, setRanges] = useKept<Record<string, string>>("zones.ranges", {});
  const rangeValue = (key: string) => ranges[key] || "";
  const setRange = (key: string, value: string) => setRanges((current) => ({ ...current, [key]: value }));
  const metricChips = ZONE_METRICS.flatMap(([key, label]) => (["min", "max"] as const).flatMap((bound) => {
    const id = `${key}_${bound}`;
    return rangeValue(id) ? [{ id, label: `${label} ${bound === "min" ? "от" : "до"} ${rangeValue(id)}`, onRemove: () => setRange(id, "") }] : [];
  }));
  const [force, setForce] = useState(0); const [report, setReport] = useState(false);
  const zoneIds = (data?.items ?? []).filter((z) => z.enabled !== false).map((z) => z.id).slice(0, 100);
  const calc = !!data?.freshness.job && data.freshness.job.status !== "done";
  useEffect(() => { if (!calc) return; const t = window.setInterval(() => setForce((x) => x + 1), 4000); return () => window.clearInterval(t); }, [calc]);        // пока идёт расчёт, список обновляется сам
  useEffect(() => {
    let live = true; setErr("");
    const t = window.setTimeout(() => { api.zones.overview({ q, state, sort, desc, responsible, ...ranges }).then((r) => live && setData(r)).catch((e) => live && setErr((e as ApiError).message)); }, 200);
    return () => { live = false; window.clearTimeout(t); };
  }, [q, state, sort, desc, force, responsible, ranges]);
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(!["name", "responsible", "os"].includes(k)); } };
  return (<>
    <FilterBar search={{ value: q, onChange: setQ, placeholder: "Зона или ответственный", label: "Поиск зоны" }}
      primary={<Segmented label="Состояние" value={state} onChange={setState} options={[["", "Все"], ["critical", "Критические"], ["vulns", "Уязвимости"], ["protection", "Защита"], ["ok", "Без проблем"]]} />}
      more={<>
        <label className="field">Ответственный<input value={responsible} onChange={(e) => setResponsible(e.target.value)} /></label>
        {ZONE_METRICS.map(([key, label]) => <FilterRange key={key} label={label} type="number" min={0} from={rangeValue(`${key}_min`)} to={rangeValue(`${key}_max`)}
          onFrom={(v) => setRange(`${key}_min`, v)} onTo={(v) => setRange(`${key}_max`, v)} />)}
      </>}
      moreActive={metricChips.length + (responsible ? 1 : 0)}
      chips={[...metricChips, ...(responsible ? [{ id: "responsible", label: `Ответственный: ${responsible}`, onRemove: () => setResponsible("") }] : []), ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(state ? [{ id: "st", label: `Состояние: ${{ critical: "критические", vulns: "уязвимости", protection: "защита", ok: "без проблем" }[state] ?? state}`, onRemove: () => setState("") }] : [])]}
      onReset={() => { setQ(""); setState(""); setResponsible(""); setRanges({}); }} count={data ? { n: data.items.length, noun: ["зона", "зоны", "зон"], hint: <> · <DataStamp fr={data.freshness} /></> } : undefined}
      report={ctx.me.user.role !== "viewer" ? { onClick: () => setReport(true), disabled: !zoneIds.length, title: "Отчёт по всем показанным зонам: сводка по каждой и проблемные компьютеры" } : null}
      extra={ctx.me.user.is_admin ? <Link className="btn ghost mini" to="/admin?tab=zcache" title="Расписание и состояние расчёта данных зон"><Icon name="clock" size={15} /><span>Расчёт данных</span></Link> : undefined} />
    {report && <QuickReportPanel kind="quick_zone" title={`Отчёт по зонам (${zoneIds.length})`} lede="Зоны, показанные в списке по текущим условиям: сводка, проблемные компьютеры, затем подробности" options={{ zone: true }}
      activityDays={data?.activity_days ?? ctx.me.activity_days} canReport params={{ zone_ids: zoneIds, categories: DEFAULT_ZONE_CATS, level: "technical", include_inactive: false, hosts: [] }} onClose={() => setReport(false)} />}
    <FreshnessNotes fr={data?.freshness} canRefresh={false} />
    {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
    {data && data.totals.conflicts > 0 && <div className="alert warn"><Icon name="alert" /><div className="alert-body">Компьютеров, подходящих нескольким зонам: <b>{num(data.totals.conflicts)}</b>. Они показаны в каждой зоне.{" "}
      {ctx.me.user.is_admin ? <Link to="/admin?tab=zones&view=conflicts">Разобрать пересечения</Link> : "Сообщите администратору."}</div></div>}
    {data?.notes.map((n) => <div key={n} className="alert info"><Icon name="info" /><div className="alert-body">{n}</div></div>)}
    {!!data?.eol_missing?.length && <div className="alert info"><Icon name="info" /><div className="alert-body">EOL ещё не рассчитан для: {data.eol_missing.join(", ")}. Данные EOL неполные: числа в колонке — только по рассчитанным источникам (если рассчитанных нет, колонка скрыта), ноль не означает «проблем нет». Состояние расчёта — <Link to="/eol">раздел EOL</Link>.</div></div>}
    <div className="table-scroll">
      {!data ? <SkelRows cols={8} /> : data.items.length <= 1 && !data.totals.zones ? (
        <Empty icon="grid" title="Зоны ещё не созданы" action={ctx.me.user.is_admin ? <Link className="btn primary" to="/admin?tab=zones"><Icon name="plus" />Создать зоны</Link> : undefined}>
          Зона — группа компьютеров по сетям или группам KSC с назначенными ответственными. Все компьютеры сейчас в категории «Без ответственного»: {num(data.totals.unassigned)}. Зоны можно создать вручную или загрузить из CSV.</Empty>
      ) : (
        <table className="table compact zones-table">
          <thead><tr>{[["name", "Зона"], ["responsible", "Ответственные", "hide-sm"], ["hosts", "Всего", "num"],
            ["active", "Активных", "num"], ["online", "В сети", "num hide-sm"], ["critical", "Критич.", "num"],
            ["other", "Др. уязв.", "num hide-sm"], ["protection", "Защита", "num"], ["problems", "Проблемных", "num"],
            ...(data.items.some((z) => z.eol) ? [["eol", "EOL", "num hide-sm"]] : []), ["state", "Состояние", "hide-sm"]]
            .map(([k, label, cls]) => <SortTh key={k} k={k} label={label} sort={sort} desc={desc} onSort={onSort} className={cls} />)}</tr></thead>
          <tbody>{data.items.map((z) => (
            <tr key={z.id} className="clickable" onClick={(e) => { if (!(e.target as HTMLElement).closest("a")) navigate(`/zones/${z.id}`); }}>
              <td><Link to={`/zones/${z.id}`} className="strong-link">{z.name}</Link>{!z.enabled && <span className="badge outline"> выключена</span>}{z.conflicts > 0 && <span className="zone-chip warn" title="Есть спорные компьютеры"> {z.conflicts} спорных</span>}<span className="sub">{z.description || z.purpose}</span></td>
              <td className="small hide-sm resp">{z.responsible.length ? <CompactList items={z.responsible} label="ответственные" render={(r) => r.replace(/\s*\(.*\)$/, "")} /> : z.id === "none" ? "—" : <span className="warn-text">не назначены</span>}</td>
              <td className="num"><ZoneCount z={z.id} n={z.stats.total} label="Показать компьютеры зоны" q="activity=all" /></td><td className="num"><ZoneCount z={z.id} n={z.stats.active} label="Показать активные компьютеры зоны" /></td><td className="num hide-sm"><ZoneCount z={z.id} n={z.stats.online} label="Показать компьютеры в сети" q="online=yes" /></td>
              <td className="num"><ZoneCount z={z.id} n={z.stats.critical} label="Показать компьютеры с критическими уязвимостями" q="state=critical" tone="bad-text" /></td>
              <td className="num hide-sm"><ZoneCount z={z.id} n={z.stats.other_vulns} label="Показать компьютеры с другими уязвимостями KSC" q="state=vulns" /></td><td className="num"><ZoneCount z={z.id} n={z.stats.protection} label="Показать компьютеры с проблемами защиты" q="issues=protection" tone="warn-text" /></td>
              <td className="num"><ZoneCount z={z.id} n={z.problem_hosts} label="Показать компьютеры с проблемами безопасности" q="issues=any&external=1" /></td>
              {data.items.some((x) => x.eol) && <td className="num hide-sm"><ZoneCount z={z.id} n={z.eol?.hosts ?? 0}
                label="Показать компьютеры с проблемами поддержки в зоне" q="activity=all&eol_status=any" tone={z.eol?.eol ? "bad-text" : "warn-text"} /></td>}<td className="hide-sm"><StateBar state={z.stats.state} total={z.stats.active} /></td></tr>))}
          </tbody>
        </table>)}
    </div>
    {data && <p className="muted small mt-sm">Источники: {data.sources.join(", ") || "—"}. «Активен» — связывался с KSC за {data.activity_days} сут; «в сети» — флаг KSC «видимо в сети», это разные состояния. Категории не суммируются: компьютер может быть и с уязвимостью, и с проблемой защиты.</p>}
  </>);
}

/** Число в обзоре зон: переход к списку компьютеров зоны с нужным фильтром (список, отчёт и боковая панель — на странице зоны). */
function ZoneCount({ z, n, label, q = "", tone = "" }: { z: string; n: number; label: string; q?: string; tone?: string }) {
  if (!n) return <span className="muted">0</span>;
  return <Link to={`/zones/${z}${q ? `?${q}` : ""}#zone-hosts`} className={`count-btn ${tone}`} title={label} aria-label={`${num(n)}: ${label}`} onClick={(e) => e.stopPropagation()}>{num(n)}</Link>;
}

// ------------------------------------------------------------------------------------------------ дашборд зоны
const ZONE_COLUMNS = { ip: "IP-адрес", os: "ОС", connected_from: "Подключение с", connected_to: "Подключение по",
  vulns_min: "Уязвимостей от", vulns_max: "Уязвимостей до" };
const PARAMS = ["state", "issues", "eol_status", "priority_product", "severity", "problem", "q", "online", "activity", "triage", "cve", "product", "source_id",
  "ip", "os", "connected_from", "connected_to", "vulns_min", "vulns_max"] as const;

export function ZoneView({ ctx, zid, portal = false }: { ctx: Ctx; zid: string; portal?: boolean }) {
  const [sp, setSp] = useSearchParams();
  const f = Object.fromEntries(PARAMS.map((k) => [k, sp.get(k) ?? ""])) as Record<(typeof PARAMS)[number], string>;
  if (!f.activity) f.activity = "active"; if (!f.triage) f.triage = "attention";
  const [q, setQ] = useState(f.q); const [cve, setCve] = useState(f.cve); const [product, setProduct] = useState(f.product);
  const [sort, setSort] = useKept("zone.sort", "risk"); const [desc, setDesc] = useKept("zone.desc", true);
  const [extPref, setExtPref] = useKept("zone.ext", true);
  const external = sp.get("external");
  const ext = external === null ? extPref : external === "1";
  const setExt = (value: boolean) => {
    setExtPref(value);
    if (external !== null) setSp((p) => { p.delete("external"); return p; }, { replace: true });
  };
  const [open, setOpen] = useState<{ sid: string; hid: number; section?: "ksc" | "ext" | "done" | "protection"; severity?: string } | null>(null);
  const openHost = (h: ZoneHost, section?: "ksc" | "ext" | "done" | "protection", severity?: string) =>
    setOpen({ sid: h.source_id, hid: h.host_id, section, severity });
  const [report, setReport] = useState<"all" | "filtered" | "sel" | null>(null);
  const [triage, setTriage] = useState<{ targets: TriageTarget[] } | null>(null);
  const sel = useRowSel<string>();
  const canReport = ctx.me.user.role !== "viewer";
  const canRefresh = isAnalyst(ctx.me.user.role);      // обновление из KSC и решения по уязвимостям — не для портала ответственного
  const setF = (kv: Partial<Record<(typeof PARAMS)[number], string>>) => setSp((p) => { for (const [k, v] of Object.entries(kv)) { if (v) p.set(k, v); else p.delete(k); } return p; }, { replace: true });
  useEffect(() => { const t = window.setTimeout(() => { if (q !== f.q || cve !== f.cve || product !== f.product) setF({ q, cve, product }); }, 350); return () => window.clearTimeout(t); }, [q, cve, product]); // eslint-disable-line react-hooks/exhaustive-deps
  const [forced, setForced] = useState(0);
  const [qbusy, setQbusy] = useState(false); const [qerr, setQerr] = useState("");
  const list = useInfinite<ZoneHost>(`zone:${zid}`, [zid, f, sort, desc, ext, forced], (offset, limit) =>
    api.zones.dashboard(zid, { ...f, ext, sort, desc: sort === "name" ? !desc : desc, offset, limit }) as unknown as Promise<Chunk<ZoneHost>>, 50);
  const d = list.extra as Omit<ZoneDash, "items" | "total"> | null;
  const jobActive = !!d?.freshness.job && (d.freshness.job.status === "queued" || d.freshness.job.status === "running");
  useEffect(() => {          // пока идёт пересчёт, ход читается лёгким запросом; по завершении таблица и показатели перечитываются один раз
    if (!jobActive) return;
    let stop = false;
    const t = window.setInterval(() => { api.zones.refreshState(zid).then((r) => { if (!stop && !r.job) { setForced((x) => x + 1); } }).catch(() => undefined); }, 3000);
    return () => { stop = true; window.clearInterval(t); };
  }, [jobActive, zid]);
  const startRefresh = () => { setQbusy(true); setQerr(""); api.zones.refresh(zid).then(() => setForced((x) => x + 1)).catch((e) => setQerr((e as ApiError).message)).finally(() => setQbusy(false)); };
  const st = d?.stats;
  const zone = d?.zone;
  const canAdmin = ctx.me.user.is_admin;
  const key = (h: ZoneHost) => `${h.source_id}:${h.host_id}`;
  const hostChips = (Object.keys(ZONE_COLUMNS) as (keyof typeof ZONE_COLUMNS)[]).filter((k) => f[k]).map((k) => ({
    id: k, label: `${ZONE_COLUMNS[k]}: ${f[k]}`, onRemove: () => setF({ [k]: "" }),
  }));
  const eolLabels: Record<string, string> = { any: "есть проблемы поддержки", eol: "поддержка закончилась", extended: "только расширенная", upcoming: "скоро закончится" };
  const filterChips = [
    { key: "state", label: "Состояние", text: STATE_TITLE[f.state as HostState] },
    { key: "issues", label: "Проблемы", text: f.issues === "any" ? "безопасности" : "защиты" },
    { key: "eol_status", label: "Поддержка", text: eolLabels[f.eol_status] },
    { key: "priority_product", label: "Программа с критическими уязвимостями", text: f.priority_product },
  ].filter(({ key }) => f[key as keyof typeof f]).map(({ key, label, text }) =>
    ({ id: key, label: `${label}: ${text}`, onRemove: () => setF({ [key]: "", ...(key === "eol_status" ? { activity: "" } : {}) }) }));
  const filtered = !!(hostChips.length || filterChips.length || f.severity || f.problem || f.q || f.online || f.cve || f.product || f.source_id || f.triage !== "attention" || f.activity !== "active");
  const reset = () => { setQ(""); setCve(""); setProduct(""); setSp({}, { replace: true }); };
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(k !== "name" && k !== "ip"); } };
  const reveal = () => window.requestAnimationFrame(() => document.getElementById("zone-hosts")?.scrollIntoView({ behavior: "smooth", block: "start" }));
  const showComputers = (filters: Partial<Record<(typeof PARAMS)[number], string>>, withExt = ext) => {
    setQ(""); setCve(""); setProduct(""); sel.clear();
    const params = new URLSearchParams({ ...(f.source_id ? { source_id: f.source_id } : {}), external: withExt ? "1" : "0", ...filters });
    setSp(params, { replace: true });
    reveal();
  };
  const pickChart = (key: "state" | "severity" | "problem", value: string) => showComputers({ [key]: f[key] === value ? "" : value });
  const meter = (label: string, value: number | undefined, filters: Partial<Record<(typeof PARAMS)[number], string>>, hint: string, tone = "") =>
    <button type="button" className="meter meter-btn" disabled={!value} onClick={() => showComputers(filters)}>
      <span className="l">{label}</span><span className={`v ${tone}`}>{value === undefined ? "…" : num(value)}</span><span className="t">{hint}</span>
    </button>;
  const people = useMemo(() => (zone?.contacts ?? []).filter((c) => c.enabled), [zone]);
  if (list.error && list.initial) return <section><PageHead title="Зона ответственности" back={<Link to={portal ? "/?list=1" : "/zones"} className="btn ghost mini"><Icon name="arrowL" size={15} />{portal ? "Мои зоны" : "Все зоны"}</Link>} /><div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div></section>;
  const reportParams = { zone_ids: [zid], categories: DEFAULT_ZONE_CATS, level: "technical", include_inactive: report !== "all" && f.activity !== "active", hosts: report === "sel" ? sel.ids : [],
    host_filters: report === "filtered" ? { ...Object.fromEntries(Object.entries(f).filter(([, value]) => value)), ext } : undefined };
  return (
    <section>
      <PageHead back={<Link to={portal ? "/?list=1" : "/zones"} className="btn ghost mini"><Icon name="arrowL" size={15} />{portal ? "Мои зоны" : "Все зоны"}</Link>} title={zone?.name ?? "Зона ответственности"}
        lede={zone ? <>{zone.purpose || zone.description || "Описание не задано"}</> : undefined}>
        <DataStamp fr={d?.freshness} />
        {canRefresh && <RefreshButton fr={d?.freshness} onClick={startRefresh} busy={qbusy} />}
        {canReport && <button className="btn primary" onClick={() => setReport("all")} disabled={list.initial}><Icon name="file" />Отчёт по зоне</button>}
        {canAdmin && zid !== "none" && <Link className="btn" to={`/admin?tab=zones&zone=${zid}`}><Icon name="edit" />Настройки зоны</Link>}
      </PageHead>
      {zone && <div className="zone-people" aria-label="Ответственные">
        {people.length ? people.map((c) => <span key={c.email}>{c.name || c.email}{c.position ? `, ${c.position}` : ""}<span className="p-role">{c.role === "responsible" ? "" : c.role === "cc" ? "копия" : "рассылка"} {c.name ? c.email : ""}</span></span>)
          : zid === "none" ? <span className="muted">Компьютеры, не подошедшие ни одной зоне</span> : <span className="warn-text">Ответственные не назначены — рассылка этой зоне не уйдёт</span>}
      </div>}
      <FreshnessNotes fr={d?.freshness} canRefresh={canRefresh} onRefresh={startRefresh} busy={qbusy} zoneMode />
      {qerr && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{qerr}</div></div>}
      {d?.notes.map((n) => <div key={n} className="alert info"><Icon name="info" /><div className="alert-body">{n}</div></div>)}
      {d?.conflicts ? <div className="alert warn"><Icon name="alert" /><div className="alert-body">Спорных компьютеров в зоне: <b>{d.conflicts}</b> — они подходят и другим зонам, поэтому показаны в каждой.{canAdmin ? <> <Link to="/admin?tab=zones&view=conflicts">Разобрать</Link></> : null}</div></div> : null}

      <div className="meters dense">
        {meter("Всего компьютеров", st?.total, { activity: "all" }, "включая давно не подключавшиеся")}
        {meter(`Активных за ${d?.activity_days ?? "…"} сут`, st?.active, {}, "связывались с KSC")}
        {meter("В сети сейчас", st?.online, { online: "yes" }, "среди активных")}
        {meter("С критическими уязвимостями", st?.critical, { state: "critical" }, "подтверждены KSC", st?.critical ? "bad-text" : "")}
        {meter("С другими уязвимостями", st?.other_vulns, { state: "vulns" }, "высокие и предупреждения", st?.other_vulns ? "warn-text" : "")}
        {meter("С проблемами защиты", st?.protection, { issues: "protection" }, "все с проблемами защиты", st?.protection ? "warn-text" : "")}
        {meter("Без проблем", st?.ok, { state: "ok" }, "среди активных", "ok-text")}
      </div>
      {st?.eol && <div className="meters dense zone-eol">
        {meter("EOL: поддержка закончилась", st.eol.eol, { activity: "all", eol_status: "eol" }, "по расчёту EOL", st.eol.eol ? "bad-text" : "")}
        {meter("Только расширенная поддержка", st.eol.extended, { activity: "all", eol_status: "extended" }, "по расчёту EOL", st.eol.extended ? "warn-text" : "")}
        {meter("Поддержка скоро закончится", st.eol.upcoming, { activity: "all", eol_status: "upcoming" }, "по расчёту EOL")}
      </div>}
      {st && <Charts st={st} f={f} pick={pickChart} ext={ext} />}
      {d?.top && d.top.items.length > 0 && <ZoneTop items={d.top.items} at={d.top.built_at} picked={f.priority_product}
        onPick={(product) => showComputers({ priority_product: f.priority_product === product ? "" : product }, true)} />}
      {st && ext && d?.ext_cap ? <p className="muted small mt-sm">Показатели потенциальных совпадений с внешними базами учитывают все совпадения; в списке компьютера сохранены до {d.ext_cap} самых опасных (сначала из каталога CISA KEV).</p> : null}
      {st && (st.excluded > 0 || st.accepted > 0 || st.review > 0) && <p className="muted small mt-sm">Решения специалистов: ложных и неактуальных обнаружений исключено <b>{num(st.excluded)}</b>, принятых рисков <b>{num(st.accepted)}</b> (учитываются отдельно), ждут проверки <b>{num(st.review)}</b>. Исходные сведения не удаляются.</p>}

      <div className="section-head" id="zone-hosts"><h2>Компьютеры</h2></div>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Компьютер или IP-адрес", label: "Компьютер" }}
        primary={<>
          <select value={f.severity} onChange={(e) => setF({ severity: e.target.value })} aria-label="Критичность"><option value="">Любая критичность</option><option value="critical">Критическая</option><option value="high">Высокая</option><option value="warning">Предупреждение</option><option value="none">Без уязвимостей</option></select>
          <Segmented label="Связь с KSC" value={f.activity || "active"} onChange={(v) => setF({ activity: v === "active" ? "" : v })} options={[["active", "Активные"], ["all", "Все"], ["inactive", "Без связи"]]} />
        </>}
        more={<>
          <label className="field">IP-адрес<input value={f.ip} onChange={(e) => setF({ ip: e.target.value })} placeholder="192.0.2.0/24" /></label>
          <label className="field">ОС<input value={f.os} onChange={(e) => setF({ os: e.target.value })} /></label>
          <FilterRange label="Подключение к KSC (UTC)" type="date" from={f.connected_from} to={f.connected_to}
            onFrom={(v) => setF({ connected_from: v })} onTo={(v) => setF({ connected_to: v })} />
          <FilterRange label="Уязвимостей" type="number" min={0} from={f.vulns_min} to={f.vulns_max}
            onFrom={(v) => setF({ vulns_min: v })} onTo={(v) => setF({ vulns_max: v })} />
          <label className="field">Уязвимость<input value={cve} onChange={(e) => setCve(e.target.value)} placeholder="CVE или KLA" className="mono" /></label>
          <label className="field">Программа<input value={product} onChange={(e) => setProduct(e.target.value)} placeholder="Например, *Chrome*" /></label>
          <label className="field">Проблема защиты<select value={f.problem} onChange={(e) => setF({ problem: e.target.value })}><option value="">Любые</option>{(st?.problems ?? []).map((p) => <option key={p.key} value={p.key}>{p.title}</option>)}</select></label>
          <label className="field">Состояние обработки<select value={f.triage || "attention"} onChange={(e) => setF({ triage: e.target.value === "attention" ? "" : e.target.value })}><option value="attention">Требуют внимания</option><option value="all">Все, включая исключённые</option><option value="review">Ждут проверки</option></select></label>
          <div className="field">В сети<Segmented label="В сети" value={f.online || "any"} onChange={(v) => setF({ online: v === "any" ? "" : v })} options={[["any", "Любые"], ["yes", "В сети"], ["no", "Не в сети"], ["unknown", "Нет данных"]]} /></div>
          {d && d.sources.length > 1 && <label className="field">Источник KSC<select value={f.source_id} onChange={(e) => setF({ source_id: e.target.value })}><option value="">Все источники</option>{d.sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>}
          <label className="check" title="Потенциальные совпадения с NVD, БДУ ФСТЭК, OSV и CISA KEV по каталогу программ"><input type="checkbox" className="switch" checked={ext} onChange={(e) => setExt(e.target.checked)} />Внешние базы</label>
        </>}
        moreActive={[cve, product, f.problem, f.triage !== "attention" ? f.triage : "", f.online, f.source_id, ext ? "1" : ""].filter(Boolean).length + hostChips.length}
        chips={[...hostChips, ...filterChips, ...(q ? [{ id: "q", label: `Компьютер: ${q}`, onRemove: () => setQ("") }] : []), ...(cve ? [{ id: "cve", label: `Уязвимость: ${cve}`, onRemove: () => setCve("") }] : []), ...(product ? [{ id: "prod", label: `Программа: ${product}`, onRemove: () => setProduct("") }] : []),
          ...(f.severity ? [{ id: "sev", label: `Критичность: ${{ critical: "критическая", high: "высокая", warning: "предупреждение", none: "без уязвимостей" }[f.severity] ?? f.severity}`, onRemove: () => setF({ severity: "" }) }] : []),
          ...(f.problem ? [{ id: "prob", label: `Проблема: ${st?.problems.find((p) => p.key === f.problem)?.title ?? f.problem}`, onRemove: () => setF({ problem: "" }) }] : []), ...(f.triage !== "attention" ? [{ id: "tri", label: `Обработка: ${f.triage === "all" ? "все" : "ждут проверки"}`, onRemove: () => setF({ triage: "" }) }] : []),
          ...(f.activity !== "active" ? [{ id: "act", label: `Связь: ${f.activity === "all" ? "все" : "без связи"}`, onRemove: () => setF({ activity: "" }) }] : []), ...(f.online ? [{ id: "onl", label: `В сети: ${f.online === "yes" ? "да" : f.online === "unknown" ? "нет данных" : "нет"}`, onRemove: () => setF({ online: "" }) }] : []),
          ...(f.source_id && d ? [{ id: "src", label: `Источник: ${d.sources.find((s) => s.id === f.source_id)?.name ?? ""}`, onRemove: () => setF({ source_id: "" }) }] : []), ...(ext ? [{ id: "ext", label: "Внешние базы", onRemove: () => setExt(false) }] : [])]}
        onReset={reset} count={{ n: list.initial ? null : list.total, noun: ["компьютер", "компьютера", "компьютеров"] }} onRefresh={() => list.reload()} refreshing={list.refreshing}
        report={canReport ? { onClick: () => setReport("filtered"), disabled: list.initial || !list.total, title: sel.count ? "Отчёт по отмеченным компьютерам — кнопка в панели выбора внизу" : "Отчёт по всем компьютерам списка с текущими фильтрами" } : null} />
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={8} /> : (
          <table className="table virt">
            <thead><tr><CheckAll all={sel.allOf(list.items.map(key))} some={sel.someOf(list.items.map(key))} onToggle={() => sel.toggleMany(list.items.map(key))} />
              <SortTh k="name" label="Компьютер" sort={sort} desc={desc} onSort={onSort} /><SortTh k="ip" label="IP" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><SortTh k="os" label="ОС" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />
              <SortTh k="last_connected" label="Последняя активность" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><SortTh k="online" label="В сети" sort={sort} desc={desc} onSort={onSort} /><SortTh k="risk" label="Критичность" sort={sort} desc={desc} onSort={onSort} />
              <SortTh k="vulns" label="Уязвимости" sort={sort} desc={desc} onSort={onSort} /><SortTh k="protection" label="Защита" sort={sort} desc={desc} onSort={onSort} /></tr></thead>
            <tbody>
              <VirtualRows list={list} colSpan={9} estimate={48} row={(h) => (
                <tr className={`clickable ${sel.has(key(h)) ? "sel" : ""} ${h.active ? "" : "dim-row"}`} onClick={(e) => { if (!(e.target as HTMLElement).closest("a, input, button")) openHost(h); }}>
                  <td className="check"><input type="checkbox" aria-label={`Выбрать ${h.name}`} checked={sel.has(key(h))} onChange={() => sel.toggle(key(h))} /></td>
                  <td><button type="button" className="link-btn strong-link" onClick={() => setOpen({ sid: h.source_id, hid: h.host_id })}>{h.name}</button>
                    {h.zone_conflict && <span className="zone-chip warn" title="Подходит нескольким зонам"> спорный</span>}{d && d.sources.length > 1 && <span className="sub">{h.source}</span>}</td>
                  <td className="mono small nowrap hide-sm">{h.ip || "—"}</td><td className="small hide-sm os-cell" title={h.os}>{h.os.replace(/^Microsoft /, "")}</td>
                  <td className="nowrap small hide-sm">{fmt(h.last_connected)}{!h.active && <span className="sub warn-text">нет связи за {d?.activity_days} сут</span>}</td>
                  <td><OnlineBadge online={h.online} /></td>
                  <td>{h.max_sev ? <button type="button" className="link-btn" onClick={() => openHost(h, h.max_sev_basis === "ext" ? "ext" : "ksc", h.max_sev)}>
                    <span className={`sev ${SEV_CLASS[h.max_sev]}`}>{h.max_sev_ru}{h.max_sev_basis === "ext" ? <span className="mark" title="Потенциально, по внешним базам"> *</span> : null}</span>
                  </button> : <span className="muted">—</span>}</td>
                  <td className="nowrap small">{h.ksc.total ? <span className="sev-row">
                    {(["critical", "high", "warning"] as const).map((level) => <span className={`sev ${SEV_CLASS[level]}`} key={level}>
                      <CountButton n={h.ksc[level]} label={`KSC · ${SEV_RU[level]} · ${h.name}`} onClick={() => openHost(h, "ksc", level)} />
                    </span>)}
                  </span> : <span className="muted">нет</span>}
                    {h.ext.total > 0 && <button type="button" className="sub link-btn" title="Потенциальные совпадения по внешним базам" onClick={() => openHost(h, "ext")}>потенц.: {h.ext.total}{h.ext.kev ? `, KEV ${h.ext.kev}` : ""}</button>}
                    {(h.ksc.accepted + h.ksc.excluded + h.ext.accepted + h.ext.excluded) > 0 && <button type="button" className="sub link-btn" onClick={() => openHost(h, "done")}>обработано: {h.ksc.excluded + h.ext.excluded} искл., {h.ksc.accepted + h.ext.accepted} риск</button>}</td>
                  <td>{h.problems.length ? <span className="badges"><CompactList items={h.problems} sep=" " label="проблемы" render={(p) =>
                    <button type="button" className="link-btn" onClick={() => openHost(h, "protection")}><span className={`badge ${PROBLEM_TONE[p.key as ProblemKey]}`}>{PROBLEM_SHORT[p.key as ProblemKey]}</span></button>} />
                  </span> : <span className="badge ok">в порядке</span>}</td>
                </tr>)} />
              {!list.items.length && !list.loading && <tr><td colSpan={9}><Empty icon="checkCircle" title={filtered ? "Ничего не найдено" : "Компьютеров нет"}>{filtered ? "По выбранным условиям компьютеров нет. Сбросьте фильтры или выберите другой сегмент диаграммы." : zid === "none" ? "Все компьютеры отнесены к зонам." : "Ни один компьютер не подошёл признакам зоны или активных за период нет. Проверьте сети в настройках зоны."}</Empty></td></tr>}
            </tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
      <ReportDock label="Выбранные компьютеры" count={sel.count} noun={["компьютер выбран", "компьютера выбрано", "компьютеров выбрано"]} canReport={canReport} onClear={sel.clear} onReport={() => setReport("sel")} />
      {report && <QuickReportPanel kind="quick_zone" title={report === "sel" ? `Отчёт по выбранным компьютерам (${sel.count})` : report === "filtered" ? "Отчёт по фильтрам компьютеров" : `Отчёт: ${zone?.name ?? "зона"}`} lede="Тот же отчёт, что уходит по рассылке: сводка, список проблемных компьютеров, затем подробности" options={report === "filtered" ? { scope: false } : { zone: true }}
        activityDays={d?.activity_days ?? ctx.me.activity_days} canReport={canReport} params={reportParams} onClose={() => setReport(null)} />}
      {open && <HostDrawer ctx={ctx} zid={zid} sid={open.sid} hid={open.hid} section={open.section} severity={open.severity} onClose={() => setOpen(null)} onTriage={(targets) => setTriage({ targets })} refreshKey={forced} />}
      {triage && <TriageDialog targets={triage.targets} onClose={() => setTriage(null)} onDone={() => { setTriage(null); setForced((x) => x + 1); }} />}
      <p className="muted small mt-sm">Критичность со звёздочкой (*) — потенциальная, по внешним базам; она не подтверждена KSC. Исключённые и принятые обнаружения не входят в показатели и отчёты по умолчанию.</p>
    </section>
  );
}

// ------------------------------------------------------------------------------------------------ карточка компьютера
/** «Что исправить в первую очередь»: программы с критическими уязвимостями на наибольшем числе компьютеров зоны (готовый расчёт worker); выбор строки — отбор компьютеров по программе. */
function ZoneTop({ items, at, picked, onPick }: { items: ZoneTopItem[]; at: string; picked: string; onPick: (product: string) => void }) {
  return (
    <section className="card zone-top" aria-labelledby="zone-top-h">
      <div className="card-head"><h3 id="zone-top-h">Что исправить в первую очередь</h3><span className="muted small">программы с критическими уязвимостями на большинстве компьютеров; расчёт {fmt(at)}</span></div>
      <div className="table-scroll"><StaticTable className="table compact">
        <thead><tr><th>Программа</th><th className="num" title="Активных компьютеров с критическими уязвимостями программы">Компьютеры</th><th className="num hide-sm" title="Различных критических уязвимостей">Критические</th><th className="num" title="Из них в каталоге CISA KEV (используются в атаках)">CISA KEV</th></tr></thead>
        <tbody>{items.map((r) => <tr key={r.product} aria-current={picked === r.product ? "true" : undefined}>
          <td><button type="button" className="link-btn strong-link" onClick={() => onPick(r.product)} title="Показать эти компьютеры в списке ниже">{r.product}</button></td>
          <td className="num"><CountButton n={r.hosts} onClick={() => onPick(r.product)} label={`Компьютеры с критическими уязвимостями · ${r.product}`} /></td><td className="num hide-sm">{num(r.critical)}</td><td className="num">{r.kev ? <span className="badge err">{num(r.kev)}</span> : <span className="muted">0</span>}</td></tr>)}</tbody>
      </StaticTable></div>
      <p className="muted small">Обновление этих программ закрывает больше всего критических уязвимостей зоны; уязвимости из каталога CISA KEV уже используются в атаках. Учтены решения специалистов (исключённые и принятые риски не входят).</p>
    </section>
  );
}

function HostDrawer({ ctx, zid, sid, hid, section, severity, onClose, onTriage, refreshKey }: { ctx: Ctx; zid: string; sid: string; hid: number; section?: "ksc" | "ext" | "done" | "protection"; severity?: string; onClose: () => void; onTriage: (t: TriageTarget[]) => void; refreshKey: number }) {
  const [h, setH] = useState<ZoneHostCard | null>(null); const [err, setErr] = useState("");
  const [tab, setTab] = useState<"ksc" | "ext" | "done">(section === "protection" ? "ksc" : section ?? "ksc");
  const [level, setLevel] = useState(severity ?? "");
  const [report, setReport] = useState(false);
  useEffect(() => {
    if (h && section === "protection") {
      const details = document.getElementById("zone-host-protection");
      details?.focus({ preventScroll: true });
      details?.scrollIntoView({ block: "nearest" });
    }
  }, [h, section]);
  const [hist, setHist] = useState<string | null>(null);
  const [pick, setPick] = useState<string[]>([]);
  const canSet = isAnalyst(ctx.me.user.role);
  useEffect(() => { setH(null); api.zones.host(zid, sid, hid).then(setH).catch((e) => setErr((e as ApiError).message)); }, [zid, sid, hid, refreshKey]);
  const zoneId = h?.zones_info[0]?.id; const zoneName = h?.zones_info[0]?.name;
  const target = (r: ZoneVulnRow, origin: "ksc" | "ext"): TriageTarget => ({ source_id: sid, host_id: hid, host_name: h?.name ?? "", vuln_key: (origin === "ksc" ? r.kla_id : r.vuln_key) ?? "", origin, product: r.product ?? "", version: r.installed_version, zone_id: zoneId, zone_name: zoneName });
  const rows = (o: "ksc" | "ext") => h?.rows[o].current ?? [];
  const done = h ? [...h.rows.ksc.accepted.map((r) => ({ r, o: "ksc" as const })), ...h.rows.ksc.excluded.map((r) => ({ r, o: "ksc" as const })), ...h.rows.ext.accepted.map((r) => ({ r, o: "ext" as const })), ...h.rows.ext.excluded.map((r) => ({ r, o: "ext" as const }))] : [];
  const list = tab === "done" ? [] : rows(tab).filter((row) => !level || row.severity === level);
  const rk = (r: ZoneVulnRow, o: string) => `${o}:${(o === "ksc" ? r.kla_id : r.vuln_key) ?? ""}:${r.product ?? ""}:${r.installed_version}`;
  const link = (r: ZoneVulnRow, o: "ksc" | "ext") => {
    const key = o === "ext" ? r.vuln_key : (r.cve_list?.[0] ?? (r.cve ? r.cve.split(", ")[0] : ""));
    return key && ctx.me.user.role !== "zone" ? <Link to={`/vdb?v=${encodeURIComponent(key)}`} className="mono strong-link" title="Открыть описание и источники сведений">{o === "ext" ? r.vuln_key : r.kla_id}</Link> : <span className="mono">{r.kla_id}</span>;
  };
  const table = (items: ZoneVulnRow[], o: "ksc" | "ext") => (
    <div className="table-scroll"><StaticTable className="table compact">
      <thead><tr>{canSet && <th className="check" />}<th>Опасность</th><th>Уязвимость</th><th>Программа и версия</th>{o === "ext" ? <th>Результат сопоставления</th> : <th>Исправление</th>}<th>Обработка</th>{canSet && <th />}</tr></thead>
      <tbody>{items.map((r) => { const k = rk(r, o); return (
        <tr key={k}>{canSet && <td className="check"><input type="checkbox" aria-label="Выбрать" checked={pick.includes(k)} onChange={() => setPick(pick.includes(k) ? pick.filter((x) => x !== k) : [...pick, k])} /></td>}
          <td data-sort={["", "warning", "high", "critical"].indexOf(r.severity)}><span className={`sev ${SEV_CLASS[r.severity]}`}>{SEV_RU[r.severity]}</span>{r.kev && <span className="badge err" title="Эксплуатация подтверждена CISA KEV"> KEV</span>}</td>
          <td>{link(r, o)}<span className="sub small">{o === "ext" ? r.title : r.cve}</span></td>
          <td className="small">{r.product || "—"}<span className="sub mono">{r.installed_version}</span></td>
          <td className="small">{o === "ext" ? <>{r.status_ru}<span className="sub" title={r.basis}>{r.basis}</span></> : r.fix}</td>
          <td data-sort={r.triage?.status_ru}><TriageBadge d={r.triage} />{r.triage && <button type="button" className="link-btn small" onClick={() => setHist(r.triage!.id)}> история</button>}</td>
          {canSet && <td className="nowrap"><span className="vrow-actions"><button type="button" className="btn mini" onClick={() => onTriage([target(r, o)])}>Отметить…</button></span></td>}</tr>); })}</tbody>
    </StaticTable></div>);
  const picked = [...rows("ksc").map((r) => ({ r, o: "ksc" as const })), ...rows("ext").map((r) => ({ r, o: "ext" as const }))].filter(({ r, o }) => pick.includes(rk(r, o)));
  return (
    <Modal side wide title={h?.name ?? "Компьютер"} onClose={onClose} guard={false}
      lede={h ? <span className="row tight" style={{ flexWrap: "wrap" }}><span className="mono">{h.ip}</span><span>{h.os}</span><OnlineBadge online={h.online} /></span> : undefined}
      footer={h && canSet && picked.length > 0 ? <><span className="muted small">Выбрано: {picked.length}</span><button className="btn primary" onClick={() => onTriage(picked.map(({ r, o }) => target(r, o)))}>Отметить выбранные…</button></> : undefined}>
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {!h && !err && <SkelRows rows={6} cols={4} />}
      {h && (<>
        <div className="host-card-head">
          {h.zones_info.length ? h.zones_info.map((z) => <span key={z.id} className="zone-chip">{z.name}{z.contacts.length ? ` · ${z.contacts.map((c) => c.name || c.email).slice(0, 2).join(", ")}` : ""}</span>) : <span className="zone-chip warn">Без ответственного</span>}
          {h.zone_conflict && <span className="zone-chip warn" title={h.candidates.map((c) => c.name).join(", ")}>подходит зонам: {h.candidates.map((c) => c.name).join(", ")}</span>}
          <span className="muted small">Подключение к KSC: {fmt(h.last_connected)} · группа KSC: {h.group || "—"}{h.source && <> · источник: {h.source}</>}</span>
        </div>
        <div className="row wrap"><p className="small">{h.summary}.</p><div className="spacer" />
          {ctx.me.user.role !== "viewer" && <ReportButton onClick={() => setReport(true)} title={`Состояние и обнаружения · ${h.name}`} />}</div>
        {h.protection.length > 0 && <div className="card flush"><div className="card-head"><h3 id="zone-host-protection" tabIndex={-1}>Проблемы защиты</h3></div><ul className="rows">{h.protection.map((p) => <li key={p.key}><div className="r-main"><b>{p.title}</b><span className="muted small"> — {p.detail}</span></div></li>)}</ul></div>}
        {ctx.me.user.role !== "zone" && <OwnerBlock sid={sid} hid={hid} activityDays={ctx.me.activity_days} />}
        <p className="muted small">Защитный продукт: {h.av.product ? `${h.av.product} ${h.av.build ?? ""}, ${h.av.state ?? ""}` : "не найден"}; базы: {fmtDate(h.av.bases)}; полная проверка: {fmtDate(h.av.last_full_scan)}; статус KSC: {h.av.ksc_status ?? "—"}.
          {ctx.me.user.role !== "zone" && <>{" "}<Link to={`/vulnerabilities/hosts/${h.host_id}`}>Страница компьютера в разделе «Уязвимости»</Link></>}</p>
        <Tabs label="Обнаружения" value={tab} onChange={(v) => { setTab(v); setLevel(""); }} items={[{ id: "ksc", label: "Подтверждены KSC", count: h.rows.ksc.current.length }, { id: "ext", label: "Потенциальные (внешние базы)", count: h.rows.ext.current.length }, { id: "done", label: "Обработанные", count: done.length }]} />
        <div className="mt-sm">
          {tab !== "done" && level && <button type="button" className="btn mini ghost" onClick={() => setLevel("")}>{SEV_RU[level]} · Показать все уровни</button>}
          {tab !== "done" && (list.length ? table(list, tab) : <Empty icon="checkCircle" title="Нет обнаружений">{tab === "ksc" ? "KSC не сообщает о действующих уязвимостях на этом компьютере (с учётом решений специалистов)." : "Совпадений с внешними базами не найдено или внешние базы не включены в фильтр."}</Empty>)}
          {tab === "ext" && list.length > 0 && <p className="muted small mt-sm">Это предположения по каталогу установленного ПО и внешним базам; KSC их не подтверждает. Основание — в столбце «Результат сопоставления».</p>}
          {tab === "done" && (done.length ? <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Опасность</th><th>Уязвимость</th><th>Программа</th><th>Решение</th><th>Основание</th><th>Кто и когда</th></tr></thead>
            <tbody>{done.map(({ r, o }, i) => <tr key={i}><td data-sort={["", "warning", "high", "critical"].indexOf(r.severity)}><span className={`sev ${SEV_CLASS[r.severity]}`}>{SEV_RU[r.severity]}</span></td><td>{link(r, o)}<span className="sub">{o === "ext" ? "внешние базы" : "KSC"}</span></td><td className="small">{r.product}<span className="sub mono">{r.installed_version}</span></td>
              <td data-sort={r.triage?.status_ru}><TriageBadge d={r.triage} /><span className="sub">{r.triage?.scope_ru}</span></td><td className="small">{r.triage?.reason_ru}<span className="sub">{r.triage?.comment}</span></td><td className="small nowrap" data-sort={r.triage?.at}>{r.triage?.by}<span className="sub">{fmt(r.triage?.at)}</span>
                {canSet && <button type="button" className="link-btn small" onClick={() => onTriage([target(r, o)])}> изменить</button>} {canSet && <button type="button" className="link-btn small" onClick={() => r.triage && setHist(r.triage.id)}>история</button>}</td></tr>)}</tbody></StaticTable></div>
            : <Empty icon="info" title="Решений по этому компьютеру нет">Ложные срабатывания, неактуальные уязвимости и принятые риски появятся здесь.</Empty>)}
        </div>
      </>)}
      {report && h && <QuickReportPanel kind="quick_zone" title={`Состояние и обнаружения · ${h.name}`}
        params={{ zone_ids: [zid], categories: DEFAULT_ZONE_CATS, level: "technical", include_inactive: true, show_excluded: true,
          host_filters: { source_id: sid, host_id: hid, activity: "all" } }}
        options={{ scope: false }} activityDays={ctx.me.activity_days} canReport onClose={() => setReport(false)} />}
      {hist && <TriageHistory id={hist} onClose={() => setHist(null)} />}
    </Modal>
  );
}

// ------------------------------------------------------------------------------------------------ реестр решений
function Decisions({ ctx }: { ctx: Ctx }) {
  const src = ctx.current?.id;
  const [status, setStatus] = useState(""); const [q, setQ] = useState("");
  const [err, setErr] = useState("");
  const [report, setReport] = useState(false);
  const [fields, setFields] = useKept<Record<string, string>>("triage.columns", {});
  const [{ sort, desc }, setOrder] = useKept("triage.sort", { sort: "updated", desc: true });
  const sortBy = (key: string) => setOrder({ sort: key, desc: key === sort ? !desc : key === "updated" });
  const order = { triage_sort: sort, triage_desc: desc };
  const setField = (key: string, value: string) => setFields((current) => ({ ...current, [key]: value }));
  const labels = { vuln: "Уязвимость", origin: "Источник обнаружения", scope: "Область", subject: "Компьютер, программа или зона",
    basis: "Основание или комментарий", actor: "Кто", updated_from: "Изменено с", updated_to: "Изменено по", review_from: "Пересмотр с", review_to: "Пересмотр по" };
  const labelsByValue: Record<string, string> = { ksc: "KSC", ext: "Внешние базы", host: "Компьютер", product: "Программа", zone: "Зона" };
  const chips = Object.entries(labels).filter(([key]) => fields[key]).map(([key, label]) => ({
    id: key, label: `${label}: ${labelsByValue[fields[key]] || fields[key]}`, onRemove: () => setField(key, ""),
  }));
  const [hist, setHist] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [aq, setAq] = useState(q);
  useEffect(() => { const t = window.setTimeout(() => setAq(q), 250); return () => window.clearTimeout(t); }, [q]);
  const list = useInfinite<TriageRow>(`triage:${src}`, [src, status, aq, tick, fields, sort, desc], (offset, limit) => (src ? api.triage.list({ ...fields, ...order, source_id: src, status, q: aq, offset, limit }) as unknown as Promise<Chunk<TriageRow>> : Promise.resolve({ items: [], total: 0 })), 50);
  const data = list.initial ? null : { items: list.items, total: list.total, counts: (list.extra?.counts ?? {}) as Record<string, number> };
  if (!src) return <NoSource ctx={ctx} />;
  const c = data?.counts ?? {};
  const revert = async (r: TriageRow) => { try { await api.triage.set({ source_id: r.source_id, vuln_key: r.vuln_key, origin: r.origin, scope: r.scope, host_id: r.host_id ?? undefined, host_name: r.host_name, zone_id: r.zone_id ?? undefined, product: r.product, version: r.version, status: "review", comment: "Возвращено на проверку" }); setTick(tick + 1); } catch (e) { setErr((e as ApiError).message); } };
  return (<>
    <FilterBar search={{ value: q, onChange: setQ, placeholder: "Уязвимость, компьютер, программа, комментарий", label: "Поиск решений" }}
      primary={<Segmented label="Статус" value={status} onChange={setStatus} options={[["", "Все"], ["false_positive", `Ложные ${c.false_positive ?? 0}`], ["obsolete", `Неактуальные ${c.obsolete ?? 0}`], ["risk_accepted", `Риск принят ${c.risk_accepted ?? 0}`], ["confirmed", `Подтверждённые ${c.confirmed ?? 0}`], ["recheck", "На повторной проверке"], ["expiring", "Скоро истекают"]]} />}
      more={<>
        {(["vuln", "subject", "basis", "actor"] as const).map((key) => <label key={key} className="field">{labels[key]}<input value={fields[key] || ""} onChange={(e) => setField(key, e.target.value)} /></label>)}
        <label className="field">Источник обнаружения<select value={fields.origin || ""} onChange={(e) => setField("origin", e.target.value)}>
          <option value="">Все</option><option value="ksc">KSC</option><option value="ext">Внешние базы</option>
        </select></label>
        <label className="field">Область<select value={fields.scope || ""} onChange={(e) => setField("scope", e.target.value)}>
          <option value="">Все</option><option value="host">Компьютер</option><option value="product">Программа</option><option value="zone">Зона</option>
        </select></label>
        {([["updated", "Изменено (UTC)"], ["review", "Пересмотр (UTC)"]] as const).map(([key, label]) => <FilterRange key={key} label={label} type="date"
          from={fields[`${key}_from`] || ""} to={fields[`${key}_to`] || ""} onFrom={(v) => setField(`${key}_from`, v)} onTo={(v) => setField(`${key}_to`, v)} />)}
      </>}
      moreActive={chips.length}
      chips={[...chips, ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(status ? [{ id: "st", label: `Статус: ${status}`, onRemove: () => setStatus("") }] : [])]} onReset={() => { setQ(""); setStatus(""); setFields({}); }}
      count={data ? { n: data.total, noun: ["решение", "решения", "решений"] } : undefined} onRefresh={() => setTick((x) => x + 1)}
      report={isAnalyst(ctx.me.user.role) ? { onClick: () => setReport(true), disabled: !list.total } : null} />
    {report && <QuickReportPanel kind="quick_triage" title="Решения по уязвимостям" params={{ q: aq, status, ...order, ...Object.fromEntries(Object.entries(fields).filter(([, value]) => value)) }}
      sourceIds={[src]} activityDays={ctx.me.activity_days} options={{ scope: false }} canReport onClose={() => setReport(false)} />}
    {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
    <div className="table-scroll">{!data ? <SkelRows cols={6} /> : !data.items.length ? <Empty icon="checkCircle" title="Решений нет">Откройте компьютер в зоне и отметьте обнаружение: ложное срабатывание, неактуальную уязвимость или принятый риск. Все решения хранятся с автором, датой и основанием.</Empty> : (
      <table className="table compact"><thead><tr>{Object.entries({ vuln: "Уязвимость", scope: "Область", status: "Статус", basis: "Основание", updated: "Кто и когда", review: "Пересмотр" }).map(([key, label]) =>
        <SortTh key={key} k={key} label={label} sort={sort} desc={desc} onSort={sortBy} />)}<th /></tr></thead>
        <tbody>{data.items.map((r) => (
          <tr key={r.id}><td className="mono nowrap">{r.vuln_key}<span className="sub">{r.origin === "ext" ? "внешние базы" : "KSC"}</span></td>
            <td className="small">{r.scope === "host" ? <>{r.host_name || `#${r.host_id}`}<span className="sub">{r.product} {r.version}</span></> : r.scope === "product" ? <>Программа: {r.product} {r.version}<span className="sub">все компьютеры источника</span></> : <>Вся зона<span className="sub">{r.zone_id}</span></>}</td>
            <td><span className={`tri ${r.status === "false_positive" ? "fp" : r.status === "risk_accepted" ? "risk" : r.status === "confirmed" ? "confirmed" : r.status === "obsolete" ? "obsolete" : "review"}`}>{r.status_ru}</span>{r.recheck && <span className="sub warn-text">{r.recheck_reason}</span>}</td>
            <td className="small">{r.reason_ru}<span className="sub">{r.comment}</span></td><td className="small nowrap">{r.created_by}<span className="sub">{fmt(r.updated_at)}</span></td>
            <td className="small nowrap">{r.review_until ? fmtDate(r.review_until) : "—"}</td>
            <td className="nowrap"><button type="button" className="link-btn small" onClick={() => setHist(r.id)}>история</button>{ctx.me.user.role !== "viewer" && r.stored_status !== "review" && <> · <button type="button" className="link-btn small" onClick={() => revert(r)}>вернуть на проверку</button></>}</td></tr>))}</tbody></table>)}</div>
    <ListFoot list={list} />
    {data && <p className="muted small mt-sm">{num(data.total)} {plural(data.total, "решение", "решения", "решений")}. Решения сохраняются при обновлении баз уязвимостей, повторной синхронизации KSC и обновлении KAV Checker. Если установленная версия или идентификатор устройства изменились, запись возвращается на проверку.</p>}
    {hist && <TriageHistory id={hist} onClose={() => setHist(null)} />}
  </>);
}
