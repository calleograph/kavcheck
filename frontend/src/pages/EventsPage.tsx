import { useEffect, useRef, useState, type ReactNode } from "react";
import { CountButton, FilterBar, FilterRange } from "../components/FilterBar";
import { ExpandCell, ExpandTh, ExpandedRow, XGrid, XItem, useExpanded } from "../components/ExpandRow";
import { ListFoot, VirtualRows, useInfinite, useKept, usePanel, type Chunk } from "../components/Infinite";
import { Link, useSearchParams } from "react-router-dom";
import { api, qs, req, type ApiError, type EvGroup, type EvSummary, type SecEvent } from "../api";
import { NoSource, type Ctx } from "../App";
import { Fetched } from "../components/Common";
import { HostsDrawer, type DrawerHost } from "../components/HostsDrawer";
import { Icon } from "../components/Icons";
import { CheckAll, QuickReportPanel, ReportDock, useRowSel } from "../components/QuickReport";
import { Empty, PageHead, Segmented, SkelRows, SortTh, Tabs } from "../components/ui";
import { fmt, localDateBound, num } from "../util";

import { DetectionAnalytics } from "./DetectionAnalytics";

const PERIODS: [string, string][] = [["1", "Сутки"], ["7", "7 суток"], ["30", "30 суток"]];
export type EvFilter = "" | EvGroup;
const GROUP_TYPES: Record<EvFilter, string> = { "": "", detections: "detected,suspicious", notcured: "notcured", resolved: "deleted,cured,quarantined", attacks: "attack" };
const GROUP_OPTS: [EvFilter, string][] = [["", "Все"], ["detections", "Обнаружения"], ["notcured", "Не вылечено"], ["resolved", "Обработано"], ["attacks", "Атаки"]];
const EVENT_TYPES = {
  detected: "Обнаружена угроза", suspicious: "Подозрительный объект", notcured: "Не вылечен",
  deleted: "Удалён", cured: "Вылечен", quarantined: "Помещён на карантин", attack: "Сетевая атака",
} as Record<string, string>;
const EVENT_COLUMNS = {
  event_from: "Время с", event_to: "Время по", computer: "Компьютер", event_type: "Событие",
  threat_text: "Угроза или атака", object_text: "Объект / источник атаки", user_text: "Пользователь",
};
const BAR: [EvGroup, string][] = [["detections", "обнаружения"], ["notcured", "не вылечено"], ["attacks", "сетевые атаки"]];
const bucketLabel = (iso: string, unit: "hour" | "day") => new Date(iso).toLocaleString("ru-RU", unit === "hour" ? { hour: "2-digit", minute: "2-digit" } : { day: "numeric", month: "short" });

/** Раздел «События безопасности»: что Kaspersky обнаружил за период, что осталось не вылеченным, где и какие угрозы. */
export default function EventsPage({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") === "detections" ? "detections" : "journal";
  const tabs = <Tabs label="События безопасности" value={tab} items={[{ id: "journal", label: "Журнал событий" }, { id: "detections", label: "Топ-10 ПК по срабатываниям" }]}
    onChange={(next) => setSp((p) => { if (next === "journal") p.delete("tab"); else p.set("tab", next); return p; })} />;
  if (!ctx.current) return <NoSource ctx={ctx} />;
  if (tab === "detections") return <section><PageHead title="События безопасности" />{tabs}<DetectionAnalytics ctx={ctx} /></section>;
  return <EventJournal key={ctx.current.id} ctx={ctx} tabs={tabs} />;
}

function EventJournal({ ctx, tabs }: { ctx: Ctx; tabs: ReactNode }) {
  const [sp, setSp] = useSearchParams();
  const days = ["1", "7", "30"].includes(sp.get("days") ?? "") ? Number(sp.get("days")) : 7;
  const group = (GROUP_OPTS.some(([k]) => k === sp.get("type")) ? sp.get("type") : "") as EvFilter;
  const threat = sp.get("threat") ?? "";
  const requestedHost = Number(sp.get("event_host"));
  const hostId = Number.isSafeInteger(requestedHost) && requestedHost > 0 ? requestedHost : undefined;
  const [s, setS] = useState<EvSummary | null>(null);
  const [hosts, setHosts] = usePanel<{ title: string; group: EvGroup; threat?: string }>("event-hosts");
  const [hostsReport, setHostsReport] = useState<Record<string, unknown> | null>(null);
  const [err, setErr] = useState(""); const [busy, setBusy] = useState(false); const [tick, setTick] = useState(0);
  const force = useRef(false);
  useEffect(() => {
    if (!ctx.current) return;
    const refresh = force.current || undefined; force.current = false;
    setBusy(true);
    let active = true;
    if (!refresh) setS(null);
    api.events.summary(days, refresh).then((r) => {
      if (active) { setS(r); setErr(""); }
    }).catch((e) => { if (active) setErr((e as ApiError).message); }).finally(() => { if (active) setBusy(false); });
    return () => { active = false; };
  }, [ctx.current, days, tick]);
  const set = (kv: Record<string, string>) => setSp((p) => { for (const [k, v] of Object.entries(kv)) { if (v) p.set(k, v); else p.delete(k); } return p; });
  // фильтр из показателя или списка угроз — к журналу, где виден результат
  const setShow = (kv: Record<string, string>) => { set(kv); if (Object.values(kv).some(Boolean)) window.requestAnimationFrame(() => document.getElementById("ev-journal")?.scrollIntoView({ behavior: "smooth", block: "start" })); };
  const host = s?.top_hosts.find((row) => row.host_id === hostId);
  const eventHost = (id: number, type: EvFilter = "") => setShow({ event_host: String(id), type, threat: "" });
  const per = days === 1 ? "за сутки" : `за ${days} суток`;
  const meter = (g: EvGroup, label: string, tone: string) => {
    const n = s?.totals[g] ?? 0;
    const on = group === g && !hostId && !threat;
    return (
      <div className={`meter event-meter ${on ? "on" : ""}`}>
        <span className="l">{label}</span>
        <span className={`v ${n ? tone : ""}`}>{s ? <CountButton n={n} label={`Показать события «${label}»`} onClick={() => setShow({ type: on ? "" : g, event_host: "", threat: "" })} /> : "…"}</span>
        {s && <span className="t">Устройств <CountButton n={s.hosts[g]} label={`Устройства · ${label}`} onClick={() => setHosts({ title: label, group: g })} /></span>}
      </div>);
  };
  if (s?.unsupported) return <section><PageHead title="События безопасности" />{tabs}<div className="alert warn"><Icon name="alert" /><div className="alert-body">В базе источника нет журнала событий KSC ({s.unsupported.join(", ")}). Раздел недоступен для этого источника.</div></div></section>;
  const max = Math.max(1, ...(s?.trend ?? []).map((b) => b.detections + b.notcured + b.attacks));
  const peak = s?.trend.reduce((a, b) => (b.detections + b.notcured + b.attacks > a.detections + a.notcured + a.attacks ? b : a), s.trend[0]);
  return (
    <section>
      <PageHead title="События безопасности" lede="Обнаружения угроз, результат их обработки и сетевые атаки из журнала событий KSC. Время события задаёт устройство; показано в вашем часовом поясе.">
        <Segmented label="Период" value={String(days)} onChange={(v) => set({ days: v === "7" ? "" : v })} options={PERIODS} />
        <button className="btn" onClick={() => { force.current = true; setTick((x) => x + 1); }} aria-busy={busy && !!s}><Icon name="refresh" /><span>Обновить</span></button>
      </PageHead>
      {tabs}
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      <div className="meters">
        {meter("detections", "Обнаружено угроз", "warn-text")}
        {meter("notcured", "Не вылечено", "bad-text")}
        {meter("attacks", "Сетевые атаки", "bad-text")}
        {meter("resolved", "Обработано", "")}
      </div>

      <div className="card mt">
        <div className="card-head"><h2>Динамика {per}</h2><div className="spacer" />
          <span className="tr-legend">{BAR.map(([g, l]) => <span key={g}><i className={`sw tr-${g}`} aria-hidden />{l}</span>)}</span>{s && <Fetched at={s.fetched_at} />}</div>
        {!s ? <span className="skel skel-chart" /> : !s.trend.length ? <p className="muted small pad">Нет точек за период.</p> : (
          <>
            <div className="ev-trend" role="img" aria-label={`Динамика событий ${per}: обнаружений ${s.totals.detections}, не вылечено ${s.totals.notcured}, атак ${s.totals.attacks}${peak ? `; наибольшее число — ${bucketLabel(peak.at, s.unit)}` : ""}`}>
              {s.trend.map((b) => {
                const t = b.detections + b.notcured + b.attacks;
                return (
                  <div key={b.at} className="tr-col" title={`${bucketLabel(b.at, s.unit)}: обнаружено ${b.detections}, не вылечено ${b.notcured}, атак ${b.attacks}, обработано ${b.resolved}`}>
                    {BAR.map(([g]) => b[g] > 0 && <i key={g} className={`tr-${g}`} style={{ height: `${(b[g] / max) * 100}%` }} />)}
                    {!t && <i className="tr-zero" />}
                  </div>);
              })}
            </div>
            <div className="tr-axis"><span>{bucketLabel(s.trend[0].at, s.unit)}</span><span>{s.unit === "hour" ? "по часам" : "по суткам"}</span><span>{bucketLabel(s.trend[s.trend.length - 1].at, s.unit)}</span></div>
          </>)}
      </div>

      <div className="split even mt">
        <div className="card flush">
          <div className="card-head"><h2>Компьютеры с наибольшим числом событий</h2></div>
          {!s ? <div className="pad"><SkelRows rows={5} cols={2} /></div> : !s.top_hosts.length ? <p className="muted small pad">Событий обнаружения {per} нет.</p> : (
            <ul className="rows pad-x">{s.top_hosts.map((h) => (
              <li key={h.host_id ?? h.name}>
                <div className="r-main">{h.host_id && !h.deleted ? <Link to={`/hosts/${h.host_id}?tab=events`} className="strong-link">{h.name}</Link> : <b>{h.deleted ? `Удалённое устройство (ID ${h.host_id ?? "?"}, имя неизвестно)` : h.name}</b>}
                  <span className="r-sub">{h.ip && <span className="mono">{h.ip} · </span>}последнее {fmt(h.last)}</span></div>
                {!!h.notcured && <span className="badge err">не вылечено {h.host_id
                  ? <CountButton n={h.notcured} label={`Не вылеченные события · ${h.name || h.host_id}`} onClick={() => eventHost(h.host_id!, "notcured")} /> : num(h.notcured)}</span>}
                {!!h.attacks && <span className="badge err">атаки {h.host_id
                  ? <CountButton n={h.attacks} label={`Сетевые атаки · ${h.name || h.host_id}`} onClick={() => eventHost(h.host_id!, "attacks")} /> : num(h.attacks)}</span>}
                <span className="num">{h.host_id
                  ? <CountButton n={h.n} label={`События · ${h.name || h.host_id}`} onClick={() => eventHost(h.host_id!)} /> : <b>{num(h.n)}</b>}</span>
              </li>))}</ul>)}
        </div>
        <div className="card flush">
          <div className="card-head"><h2>Угрозы и атаки</h2><div className="spacer" /><span className="muted small">по числу компьютеров</span></div>
          {!s ? <div className="pad"><SkelRows rows={5} cols={2} /></div> : !s.top_threats.length ? <p className="muted small pad">Угроз {per} не обнаружено.</p> : (
            <ul className="rows pad-x">{s.top_threats.map((t) => (
              <li key={t.kind + t.name}>
                <div className="r-main"><button type="button" className={`link-btn threat-name ${threat === t.name ? "on" : ""}`} aria-pressed={threat === t.name} onClick={() => setShow({ threat: threat === t.name ? "" : t.name, event_host: "", type: threat === t.name ? "" : t.kind === "attack" ? "attacks" : "detections" })}>{t.name}</button>
                  <span className="r-sub">{t.kind === "attack" ? "сетевая атака" : "угроза"} · {num(t.n)} событ. · последнее {fmt(t.last)}</span></div>
                <span className="num nowrap">{t.name === "(без названия)" ? num(t.hosts) :
                  <CountButton n={t.hosts} label={`Устройства · ${t.name}`} onClick={() => setHosts({ title: t.name, group: t.kind === "attack" ? "attacks" : "detections", threat: t.name })} />} <span className="muted small">комп.</span></span>
              </li>))}</ul>)}
        </div>
      </div>

      <div className="section-head" id="ev-journal"><h2>Журнал обнаружений {per}</h2></div>
      {hostId && <div className="row wrap"><span>Компьютер · {host?.name || `ID ${hostId}`}</span>
        <button type="button" className="btn mini" onClick={() => set({ event_host: "" })}>Все компьютеры</button></div>}
      <EventList key={hostId ?? ""} revision={tick} ctx={ctx} days={days} group={group} threat={threat} hostId={hostId} onGroup={(g) => set({ type: g })} onThreat={(t) => set({ threat: t })} />
      {hosts && <HostsDrawer title={`Устройства · ${hosts.title}`} lede={`События ${per}. Число рядом с устройством открывает события в журнале.`}
        listKey={`event-hosts:${ctx.current?.id}:${days}:${hosts.group}:${hosts.threat ?? ""}`} deps={[ctx.current?.id, days, hosts.group, hosts.threat]}
        activityDays={ctx.me.activity_days} showOwner={false} search="Компьютер, IP-адрес или ID удалённого устройства"
        sortKeys={{ name: "name", os: "os", last_connected: "last_connected" }}
        fetchPage={async (offset, limit, query) => {
          const result = await req<{ items: (DrawerHost & { events: number; host_known: boolean })[]; total: number }>("GET",
            `/events/hosts${qs({ days, group: hosts.group, threat: hosts.threat, computer: query.q, sort: query.sort, desc: query.desc, offset, limit })}`,
            undefined, { sourceId: ctx.current?.id });
          return { ...result, items: result.items.map((row) => ({ ...row,
            href: row.host_known ? `/hosts/${row.host_id}?tab=events&source_id=${encodeURIComponent(ctx.current?.id ?? "")}` : null,
            hostNote: <span className="sub">Событий <CountButton n={row.events} label={`Показать события · ${row.name}`} onClick={() => {
              setShow({ event_host: String(row.host_id), type: hosts.group, threat: hosts.threat ?? "" });
            }} /></span>,
          })) };
        }}
        report={ctx.me.user.role !== "viewer" ? { onClick: (query) => setHostsReport({ days, group: hosts.group, threat: hosts.threat, computer: query.q, linked_only: true }) } : null}
        onClose={() => setHosts(null)} />}
      {hostsReport && <QuickReportPanel kind="quick_events" title="События на выбранных устройствах" params={hostsReport} options={{ scope: false }}
        canReport sourceIds={ctx.current ? [ctx.current.id] : []} activityDays={ctx.me.activity_days} onClose={() => setHostsReport(null)} />}

    </section>
  );
}

/** Журнал событий обнаружения — непрерывный список с поиском и фильтром по результату; используется в разделе и в карточке компьютера. */
export function EventList({ ctx, days, hostId, group, threat, onGroup, onThreat, revision }: { revision?: number; ctx: Ctx; days: number; hostId?: number; group: EvFilter; threat: string; onGroup: (g: EvFilter) => void; onThreat: (t: string) => void }) {
  const [{ sort, desc }, setSort] = useKept(`events.sort:${hostId ?? ""}`, { sort: "at", desc: true });
  const [q, setQ] = useKept(`events.q:${hostId ?? ""}`, ""); const [applied, setApplied] = useState(q);
  const [values, setValues] = useKept<Record<string, string>>(`events.filters:${hostId ?? ""}`, {});
  const [columns, setColumns] = useState(values);
  useEffect(() => {
    const timer = window.setTimeout(() => { setApplied(q); setColumns(values); }, 350);
    return () => window.clearTimeout(timer);
  }, [q, values]);
  const filters = { ...columns, event_from: localDateBound(columns.event_from), event_to: localDateBound(columns.event_to, true), event_sort: sort, event_desc: desc };
  const list = useInfinite<SecEvent>(`events:${ctx.current?.id}:${hostId ?? "all"}`, [days, hostId, group, threat, applied, filters, revision],
    (offset, limit) => api.events.list({ ...filters, days, host_id: hostId, type: GROUP_TYPES[group], q: applied, threat, offset, limit }, ctx.current?.id) as unknown as Promise<Chunk<SecEvent>>);
  const unsupported = (list.extra as { unsupported?: string[] } | null)?.unsupported;
  const sel = useRowSel<number>(); const [report, setReport] = useState<"all" | "sel" | null>(null); const ex = useExpanded<number>();
  const canReport = ctx.me.user.role !== "viewer";
  const evIds = list.items.map((e) => e.event_id);
  useEffect(() => { sel.clear(); setReport(null); }, [ctx.current?.id, hostId, days, group, threat, applied, columns]);
  const setColumn = (id: string, value: string) => setValues((prev) => ({ ...prev, [id]: value }));
  const textFilter = (id: keyof typeof EVENT_COLUMNS) => <label className="field">{EVENT_COLUMNS[id]}
    <input type="text" maxLength={200} value={values[id] ?? ""} onChange={(e) => setColumn(id, e.target.value)} />
  </label>;
  const selectedColumns = Object.entries(EVENT_COLUMNS).filter(([id]) => values[id]);
  const isFiltered = applied || group || threat || Object.values(columns).some(Boolean);
  if (unsupported) return <div className="alert warn"><Icon name="alert" /><div className="alert-body">В базе источника нет журнала событий KSC ({unsupported.join(", ")}).</div></div>;
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: hostId ? "Угроза, объект или пользователь" : "Компьютер, угроза, объект или пользователь", label: "Поиск событий" }}
        primary={<Segmented<EvFilter> label="Результат" value={group} onChange={onGroup} options={GROUP_OPTS} />}
        more={<>
          <FilterRange label="Дата события" type="date" from={values.event_from ?? ""} to={values.event_to ?? ""}
            onFrom={(v) => setColumn("event_from", v)} onTo={(v) => setColumn("event_to", v)} />
          {!hostId && textFilter("computer")}
          <label className="field">Событие<select value={values.event_type ?? ""} onChange={(e) => setColumn("event_type", e.target.value)}>
            <option value="">Все виды событий</option>{Object.entries(EVENT_TYPES).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
          </select></label>
          {textFilter("threat_text")}{textFilter("object_text")}{textFilter("user_text")}
        </>}
        moreActive={selectedColumns.length}
        chips={[...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(group ? [{ id: "grp", label: `Результат: ${GROUP_OPTS.find((o) => o[0] === group)?.[1]}`, onRemove: () => onGroup("") }] : []),
          ...(threat ? [{ id: "thr", label: <>Угроза: <span className="mono">{threat}</span></>, onRemove: () => onThreat("") }] : []),
          ...selectedColumns.map(([id, label]) => ({ id, label: `${label}: ${id === "event_type" ? EVENT_TYPES[values[id]] : values[id]}`, onRemove: () => setColumn(id, "") }))]}
        onReset={() => { setQ(""); onGroup(""); onThreat(""); setValues({}); }}
        count={{ n: list.initial ? null : list.total, noun: ["событие", "события", "событий"] }} onRefresh={() => list.reload()} refreshing={list.refreshing}
        report={canReport ? { onClick: () => setReport("all"), disabled: list.initial || list.refreshing || !!list.error || values !== columns || q !== applied || !list.total,
          title: sel.count ? "Отчёт по отмеченным событиям — кнопка в панели выбора внизу" : "Отчёт по всем событиям списка с текущими фильтрами" } : null} />
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={5} /> : (
          <table className="table virt">
            <thead><tr><CheckAll all={sel.allOf(evIds)} some={sel.someOf(evIds)} onToggle={() => sel.toggleMany(evIds)} /><ExpandTh />
              {[["at", "Время"], ...(!hostId ? [["host", "Компьютер"]] : []), ["type", "Событие"], ["threat", "Угроза или атака"], ["object", "Объект"], ["user", "Пользователь", "hide-sm"]]
                .map(([k, label, cls]) => <SortTh key={k} k={k} label={label} sort={sort} desc={desc} className={cls}
                  onSort={() => setSort({ sort: k, desc: sort === k ? !desc : k === "at" })} />)}</tr></thead>
            <VirtualRows group list={list} colSpan={hostId ? 7 : 8} estimate={48} row={(e) => (
              <>
                <tr className={sel.has(e.event_id) ? "sel" : ""}>
                  <td className="check"><input type="checkbox" aria-label="Выбрать событие" checked={sel.has(e.event_id)} onChange={() => sel.toggle(e.event_id)} /></td>
                  <ExpandCell id={`ev${e.event_id}`} open={ex.has(e.event_id)} onToggle={() => ex.toggle(e.event_id)} label={`${e.type_title} ${fmt(e.at)}`} />
                  <td className="nowrap small">{fmt(e.at)}</td>
                  {!hostId && <td>{e.host_known ? <Link to={`/hosts/${e.host_id}?tab=events`}>{e.host}</Link> : <span className="muted" title="Устройства уже нет в KSC: имя и IP-адрес на момент события недоступны">{e.host}</span>}{e.ip ? <span className="sub mono">{e.ip}</span> : <span className="sub muted">IP: нет данных</span>}</td>}
                  <td><button className="link-btn" type="button" onClick={() => ex.toggle(e.event_id)} aria-expanded={ex.has(e.event_id)}>{e.type_title}</button></td>
                  <td>{e.threat ? <button type="button" className="link-btn mono threat-name" onClick={() => onThreat(e.threat)} title="Показать события этой угрозы">{e.threat}</button> : <span className="muted">—</span>}{e.threat_kind && <span className="sub">{e.threat_kind}</span>}</td>
                  <td className="small obj">{e.type === "attack" ? <span className="mono">{e.attacker || "?"}{e.port ? ` → порт ${e.port}` : ""}{e.protocol ? ` (${e.protocol})` : ""}</span> : e.object ? <span className="mono" title={e.object}>{e.object}</span> : <span className="muted">—</span>}</td>
                  <td className="small hide-sm">{e.user || <span className="muted">—</span>}</td>
                </tr>
                <ExpandedRow id={`ev${e.event_id}`} open={ex.has(e.event_id)} colSpan={hostId ? 7 : 8}>
                  <XGrid>
                    <XItem label="Время события (UTC)">{fmt(e.at)}</XItem><XItem label="Тип">{e.type_title}</XItem><XItem label="Идентификатор события"><span className="mono">{e.event_id}</span></XItem>
                    <XItem label="Компьютер">{e.host}{e.ip ? ` · ${e.ip}` : ""}</XItem><XItem label="Продукт">{e.product}</XItem><XItem label="Пользователь">{e.user}</XItem>
                    <XItem label="Угроза или атака">{e.threat}{e.threat_kind ? ` · ${e.threat_kind}` : ""}</XItem>
                    <XItem label="Источник атаки и порт">{e.type === "attack" ? `${e.attacker || "?"}${e.port ? ` → порт ${e.port}` : ""}${e.protocol ? ` (${e.protocol})` : ""}` : ""}</XItem>
                    <XItem label="Объект" wide>{e.object ? <span className="mono">{e.object}</span> : ""}</XItem>
                  </XGrid>
                </ExpandedRow>
              </>)} />
            {!list.items.length && !list.loading && <tbody><tr><td colSpan={hostId ? 7 : 8}><Empty icon="checkCircle" title={isFiltered ? "Ничего не найдено" : "Событий нет"}>{isFiltered ? "Измените поиск или фильтр." : `Kaspersky не сообщал об обнаружениях ${days === 1 ? "за сутки" : `за ${days} суток`}.`}</Empty></td></tr></tbody>}
          </table>)}
      </div>
      <ListFoot list={list} />
      <ReportDock label="Выбранные события" count={sel.count} noun={["событие выбрано", "события выбраны", "событий выбрано"]} canReport={canReport} onClear={sel.clear} onReport={() => setReport("sel")} />
      {report && <QuickReportPanel kind="quick_events" title={report === "sel" ? `События безопасности: выбранные (${sel.count})` : "События безопасности"} lede={report === "all" ? "Условия берутся из текущих фильтров страницы" : undefined}
        options={{ period: report === "all", scope: false }} sourceIds={ctx.current ? [ctx.current.id] : []} activityDays={ctx.me.activity_days} canReport={canReport} onClose={() => setReport(null)}
        params={{ ...filters, days, group, threat, q: applied, host_id: hostId ?? null, event_ids: report === "sel" ? sel.ids : [] }} />}
    </>
  );
}
