import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type ApiError, type DevicesStatus, type EolFinding, type DeviceCard, type DeviceRow } from "../api";
import { NoSource, type Ctx } from "../App";
import { CompactList } from "../components/CompactList";
import { Modal } from "../components/Dialogs";
import { EolTable } from "../components/EolBits";
import { EolFindingDrawer } from "../components/EolFindingDrawer";
import { CountButton, FilterBar, FilterRange, ReportButton } from "../components/FilterBar";
import { Icon } from "../components/Icons";
import { ListFoot, VirtualRows, useInfinite, useKept } from "../components/Infinite";
import { QuickReportPanel } from "../components/QuickReport";
import { useToast } from "../components/Toast";
import { ZoneField } from "../components/ZoneBits";
import { OwnerBlock, OwnerSub } from "../components/OwnerBlock";
import { SessionsTable, UserChip, UsersKv } from "../components/HostPeople";
import { WorkplaceLink } from "../components/WorkplaceLink";
import { Empty, PageHead, Segmented, SkelRows, SortTh, Tabs } from "../components/ui";
import BiPeople from "./people/BiPeople";
import KscUsers from "./people/KscUsers";
import SessionsNow from "./people/SessionsNow";
import Matches from "./people/Matches";
import { fmt, fmtDate, num } from "../util";


type Tab = "devices" | "now" | "ksc" | "bi" | "match";

/** Раздел «Устройства и пользователи»: устройства KSC, пользователи KSC, сотрудники и устройства BI с историей принадлежности, сопоставление BI и KSC. */
export default function DevicesPage({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const [bi, setBi] = useState<Awaited<ReturnType<typeof api.bi.summary>> | null>(null);
  useEffect(() => { api.bi.summary().then(setBi).catch(() => setBi(null)); }, []);
  const people = !!bi?.can_people && (bi.items.length > 0 || sp.has("bidev") || sp.has("person"));
  const raw = (sp.get("tab") ?? (sp.get("person") || sp.get("bidev") ? "bi" : "devices")) as Tab;
  const tab: Tab = (raw === "bi" || raw === "match") && !people ? "devices" : (["devices", "now", "ksc", "bi", "match"] as Tab[]).includes(raw) ? raw : "devices";
  const go = (t: Tab) => setSp((p) => { p.set("tab", t); ["person", "bidev"].forEach((k) => p.delete(k)); return p; });
  const card = sp.get("card");
  const cardSection = sp.get("details");
  const closeCard = () => setSp((p) => { p.delete("card"); p.delete("details"); return p; }, { replace: true });
  if (!ctx.current && tab !== "bi") return <><NoSource ctx={ctx} />
    {card && <CardModal id={card} details={cardSection} service={false} onClose={closeCard} ctx={ctx} />}</>;
  return (
    <section>
      <PageHead title="Устройства и пользователи" lede="Устройства KSC с пользователями, зонами и EOL; пользователи KSC; сотрудники и владельцы устройств по BI-выгрузкам с историей принадлежности." />
      <Tabs label="Разделы" value={tab} onChange={go} items={[{ id: "devices", label: "Устройства" }, { id: "now", label: "Сейчас в системе" }, { id: "ksc", label: "Пользователи KSC" },
        ...(people ? [{ id: "bi" as Tab, label: "Пользователи BI" }, { id: "match" as Tab, label: "Сопоставление BI и KSC" }] : [])]} />
      <div className="mt-sm">
        {tab === "devices" && <DeviceList ctx={ctx} />}
        {tab === "now" && <SessionsNow ctx={ctx} />}
        {tab === "ksc" && <KscUsers ctx={ctx} />}
        {tab === "bi" && bi && <BiPeople ctx={ctx} summary={bi} />}
        {tab === "match" && <Matches ctx={ctx} />}
      </div>
      {tab !== "devices" && card && <CardModal id={card} details={cardSection} service={false} onClose={closeCard} ctx={ctx} />}
      {bi && !people && bi.can_people && <p className="muted small mt-sm">BI-выгрузки не подключены: владельцев устройств и историю принадлежности можно получать из корпоративной Excel-выгрузки{ctx.me.user.is_admin ? <> (<Link to="/admin?tab=sources&kind=bi">Администрирование → Источники данных → BI и Excel</Link>)</> : ""}.</p>}
    </section>
  );
}

/** Устройства KSC: единая таблица устройств с пользователями, зонами и EOL; поиск по имени, IP (адрес, сеть CIDR, диапазон, маска) и логину. */
const DEVICE_COLUMNS = { group: "", ip: "", connected_from: "", connected_to: "", week_min: "", week_max: "", critical_min: "", critical_max: "" };
const DEVICE_COLUMN_LABELS = { group: "Группа", ip: "IP-адрес", connected_from: "Подключение с", connected_to: "Подключение по",
  week_min: "За 7 суток от", week_max: "За 7 суток до", critical_min: "Критических EOL от", critical_max: "Критических EOL до" };

function DeviceList({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useKept("dev.q", ""); const [applied, setApplied] = useState(q);
  const [zone, setZone] = useKept("dev.zone", ""); const [eol, setEol] = useKept("dev.eol", ""); const [osq, setOsq] = useKept("dev.os", ""); const [uq, setUq] = useKept("dev.user", "");
  const [srcId, setSrcId] = useKept("dev.src", ""); const [all, setAll] = useKept("dev.all", false); const [service, setService] = useKept("dev.service", false);
  const [columns, setColumns] = useKept("dev.columns", DEVICE_COLUMNS);
  const setColumn = (key: keyof typeof DEVICE_COLUMNS, value: string) => setColumns({ ...columns, [key]: value });
  const columnChips = (Object.keys(DEVICE_COLUMNS) as (keyof typeof DEVICE_COLUMNS)[]).filter((key) => columns[key]).map((key) => ({
    id: key, label: `${DEVICE_COLUMN_LABELS[key]}: ${columns[key]}`, onRemove: () => setColumn(key, ""),
  }));
  const [sort, setSort] = useKept("dev.sort", "name"); const [desc, setDesc] = useKept("dev.desc", false);
  const [status, setStatus] = useState<DevicesStatus | null>(null); const [toast, show] = useToast(); const [report, setReport] = useState(false);
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 400); return () => window.clearTimeout(t); }, [q]);
  useEffect(() => {
    let live = true;                       // ответ по прежнему источнику не должен перекрыть новый
    setStatus(null);
    if (ctx.current) api.devices.status().then((s) => { if (live) setStatus(s); }).catch(() => undefined);
    return () => { live = false; };
  }, [ctx.current, ctx.all]);
  const list = useInfinite<DeviceRow>(`dev:${ctx.current?.id}:${ctx.all}`, [applied, zone, eol, osq, uq, srcId, all, service, sort, desc, columns],
    (offset, limit) => api.devices.list({ ...columns, q: applied, zone, eol, os: osq, user: uq, source_id: ctx.all ? srcId : "", all_hosts: all || undefined, show_service: service || undefined, sort, desc, offset, limit }), 50, { snapshotKey: "snapshot" });
  const extra = list.extra as { limits?: string; not_ready?: string[]; stale_sources?: string[] } | null;
  const multi = ctx.all;
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(false); } };
  const card = sp.get("card");
  const cardSection = sp.get("details");
  const poll = async () => { try { const r = await api.devices.poll(); show(r.queued ? "Опрос поставлен в очередь: результат появится в течение минуты" : "Нет источников, которые отдают списки пользователей"); } catch (e) { show((e as ApiError).message, "error"); } };
  const bad = status?.items.filter((s) => !s.supported || s.error) ?? [];
  const canPoll = ctx.me.user.role !== "viewer";
  return (
    <>
      {(extra?.not_ready?.length ?? 0) > 0 && <div className="alert info"><Icon name="info" /><div className="alert-body">Данные зон ещё не рассчитаны для: {extra!.not_ready!.join(", ")}. Устройства появятся после первого расчёта (Администрирование → Расчёт данных зон).</div></div>}
      {!!extra?.stale_sources?.length && <div className="alert warn"><Icon name="alert" /><div className="alert-body">Показаны данные последнего успешного сбора для: {extra.stale_sources.join(", ")}.</div></div>}
      {bad.map((s) => <div key={s.source_id} className="alert warn"><Icon name="alert" /><div className="alert-body">Источник «{s.source}»: {!s.supported ? "в базе KSC нет таблиц пользователей — столбцы пользователей пусты." : `опрос пользователей не удался (${s.error}). Показаны данные последнего успешного опроса${s.polled_at ? ` от ${fmt(s.polled_at)}` : ""}.`}</div></div>)}
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Имя, логин или IP: srv-*, ivanov, 192.0.2.0/24, 10.1.2.5-40, 10.1.*", label: "Поиск устройств" }}
        primary={<Segmented<string> label="EOL" value={eol} onChange={setEol} options={[["", "Все"], ["any", "С проблемами поддержки"], ["eol", "С EOL"], ["none", "Без проблем"]]} />}
        more={<>
          <label className="field">IP-адрес<input value={columns.ip} onChange={(e) => setColumn("ip", e.target.value)} placeholder="192.0.2.0/24" /></label>
          <label className="field">Группа администрирования<input value={columns.group} onChange={(e) => setColumn("group", e.target.value)} /></label>
          <FilterRange label="Подключение к KSC (UTC)" type="date" from={columns.connected_from} to={columns.connected_to}
            onFrom={(v) => setColumn("connected_from", v)} onTo={(v) => setColumn("connected_to", v)} />
          <FilterRange label="Пользователей за 7 суток" type="number" min={0} from={columns.week_min} to={columns.week_max}
            onFrom={(v) => setColumn("week_min", v)} onTo={(v) => setColumn("week_max", v)} />
          <FilterRange label="Критических EOL" type="number" min={0} from={columns.critical_min} to={columns.critical_max}
            onFrom={(v) => setColumn("critical_min", v)} onTo={(v) => setColumn("critical_max", v)} />
          <label className="field">ОС<input value={osq} onChange={(e) => setOsq(e.target.value)} placeholder="Windows 10*" /></label>
          <label className="field">Пользователь<input value={uq} onChange={(e) => setUq(e.target.value)} placeholder="логин" /></label>
          {ctx.all && <label className="field">Источник KSC<select value={srcId} onChange={(e) => setSrcId(e.target.value)}><option value="">Все</option>{ctx.sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>}
          <ZoneField value={zone} onChange={setZone} />
          <label className="check"><input type="checkbox" className="switch" checked={service} onChange={(e) => setService(e.target.checked)} />Показывать служебные и системные учётные записи</label>
          <label className="check"><input type="checkbox" className="switch" checked={all} onChange={(e) => setAll(e.target.checked)} />Включая давно не подключавшиеся устройства</label>
        </>}
        moreActive={[osq, uq, srcId && ctx.all ? srcId : "", zone, service ? "1" : "", all ? "1" : ""].filter(Boolean).length + columnChips.length}
        chips={[...columnChips, ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(eol ? [{ id: "eol", label: `EOL: ${{ any: "с проблемами", eol: "с EOL", none: "без проблем" }[eol]}`, onRemove: () => setEol("") }] : []),
          ...(osq ? [{ id: "os", label: `ОС: ${osq}`, onRemove: () => setOsq("") }] : []), ...(uq ? [{ id: "user", label: `Пользователь: ${uq}`, onRemove: () => setUq("") }] : []),
          ...(srcId && ctx.all ? [{ id: "src", label: `Источник: ${ctx.sources.find((s) => s.id === srcId)?.name ?? ""}`, onRemove: () => setSrcId("") }] : []), ...(zone ? [{ id: "zone", label: "Зона ответственности", onRemove: () => setZone("") }] : []),
          ...(service ? [{ id: "svc", label: "Со служебными учётными записями", onRemove: () => setService(false) }] : []), ...(all ? [{ id: "all", label: "Включая неактивные", onRemove: () => setAll(false) }] : [])]}
        onReset={() => { setQ(""); setEol(""); setOsq(""); setUq(""); setSrcId(""); setZone(""); setService(false); setAll(false); setColumns(DEVICE_COLUMNS); }}
        count={{ n: list.initial ? null : list.total, noun: ["устройство", "устройства", "устройств"] }} onRefresh={() => list.reload()} refreshing={list.refreshing}
        extra={canPoll ? <button type="button" className="btn ghost mini" onClick={poll} title="Опросить KSC о вошедших пользователях сейчас"><Icon name="refresh" size={15} />Опросить пользователей</button> : undefined}
        report={canPoll ? { onClick: () => setReport(true), title: "Отчёт по всем устройствам, подходящим под фильтры страницы (пользователи — полными списками)" } : null} />
      <p className="muted small fbar-note">Адрес ищется по диапазону чисел: сети CIDR, диапазоны и маски по октетам работают на любом числе устройств. Поиск по логину учитывает накопленные наблюдения. {all ? "Показаны все устройства." : "Показаны устройства со связью с KSC за период активности."}</p>
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={7} /> : (
          <table className="table">
            <thead><tr><SortTh k="name" label="Устройство" sort={sort} desc={desc} onSort={onSort} /><SortTh k="ip" label="IP-адрес" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><SortTh k="os" label="ОС" sort={sort} desc={desc} onSort={onSort} className="hide-md" />
              <SortTh k="group" label="Группа и зона" sort={sort} desc={desc} onSort={onSort} className="hide-md" /><SortTh k="last_connected" label="Подключение к KSC" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /><SortTh k="users" label="Пользователи" sort={sort} desc={desc} onSort={onSort} className="users-col" /><SortTh k="week" label="За 7 сут" sort={sort} desc={desc} onSort={onSort} className="num hide-sm" />
              <SortTh k="eol" label="EOL (крит.)" sort={sort} desc={desc} onSort={onSort} className="num" />{multi && <SortTh k="source" label="Источник" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />}</tr></thead>
            <tbody>
              <VirtualRows list={list} colSpan={multi ? 9 : 8} row={(d) => (
                <tr key={`${d.source_id}:${d.host_id}`} className="clickable" onClick={(e) => { if (!(e.target as HTMLElement).closest("a, button")) setSp((p) => { p.set("card", `${d.source_id}:${d.host_id}`); return p; }); }}>
                  <td><button type="button" className="link-btn strong-link nowrap" onClick={() => setSp((p) => { p.set("card", `${d.source_id}:${d.host_id}`); return p; })}>{d.name}</button>{!d.active && <span className="badge">не активно</span>}<OwnerSub o={d.owner} /></td>
                  <td className="mono small nowrap hide-sm">{d.ip || "—"}</td><td className="small hide-md">{d.os || "—"}</td>
                  <td className="small hide-md">{d.group || "—"}<span className="sub"><CompactList items={d.zones} label="зоны" /></span></td>
                  <td className="nowrap small hide-sm">{fmt(d.last_connected)}</td>
                  <td className="small users-cell">
                    {d.current.length > 0 && <span className="block"><span className="muted">сейчас: </span><CompactList items={d.current} label="вошедшие сейчас" render={(u) => <UserChip u={u} />} /></span>}
                    {d.current.length === 0 && d.last_user && <span className="block"><span className="muted">последний замеченный: </span><UserChip u={d.last_user} />{d.last_user.last_session_at && <span className="sub small">наблюдение {fmt(d.last_user.last_session_at)}</span>}</span>}
                    {d.current.length === 0 && !d.last_user && (d.history.length > 0 ? <span className="block"><span className="muted">входили ранее (дат нет): </span><CompactList items={d.history} label="входившие ранее" render={(u) => <UserChip u={u} />} /></span> : <span className="muted">нет данных</span>)}
                  </td>
                  <td className="num hide-sm"><CountButton n={d.week_n} label={`Пользователи за 7 суток · ${d.name}`}
                    onClick={() => setSp((p) => { p.set("card", `${d.source_id}:${d.host_id}`); p.set("details", "users"); return p; })} /></td>
                  <td className="num">{d.eol ? <button type="button" className="link-btn" onClick={() => setSp((p) => { p.set("card", `${d.source_id}:${d.host_id}`); p.set("details", "eol"); return p; })}
                    title={`критических: ${d.eol_crit}; всего проблем поддержки: ${d.eol}`}><span className={`badge ${d.eol_crit ? "err" : "warn"}`}>{num(d.eol_crit || d.eol)}</span>{d.eol_crit > 0 && d.eol > d.eol_crit && <span className="sub small muted">из {num(d.eol)}</span>}</button> : <span className="muted">0</span>}</td>
                  {multi && <td className="small hide-sm">{d.source}</td>}
                </tr>)} />
              {!list.items.length && !list.loading && <tr><td colSpan={9}><Empty icon="search" title="Устройства не найдены">{applied || zone || eol || osq || uq ? "Измените запрос или фильтры." : "Подготовленных данных зон ещё нет или нет активных устройств."}</Empty></td></tr>}
            </tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
      {extra?.limits && <details className="disclosure"><summary>Что известно о пользователях и чего нет в KSC</summary><p className="small">{extra.limits}</p>
        {status && <ul className="small">{status.items.map((s) => <li key={s.source_id}>{s.source}: {s.polled_at ? `последний опрос ${fmt(s.polled_at)}` : "опроса ещё не было"}{s.first_poll_at ? `, наблюдения ведутся с ${fmtDate(s.first_poll_at)}` : ""}.</li>)}</ul>}</details>}
      {report && <QuickReportPanel kind="quick_devices" title="Отчёт: устройства и пользователи" lede="Все устройства, подходящие под фильтры страницы, с пользователями, зонами и признаком EOL" options={{ scope: false }}
        params={{ ...Object.fromEntries(Object.entries(columns).filter(([key, value]) => key !== "group" && value)), ksc_group: columns.group || undefined, q: applied || undefined, zone: zone || undefined, os: osq || undefined, user: uq || undefined, eol: eol || undefined, include_inactive: all || undefined, show_service: service || undefined, source_id: ctx.all && srcId ? srcId : undefined, table_sort: sort, table_desc: desc }}
        sourceIds={ctx.all ? ctx.sources.map((s) => s.id) : ctx.current ? [ctx.current.id] : []} activityDays={ctx.me.activity_days} canReport={canPoll} onClose={() => setReport(false)} />}
      {card && <CardModal id={card} details={cardSection} service={service} onClose={() => setSp((p) => { p.delete("card"); p.delete("details"); return p; }, { replace: true })} ctx={ctx} />}
      {toast}
    </>
  );
}

function CardModal({ id, details, service, onClose, ctx }: { id: string; details?: string | null; service: boolean; onClose: () => void; ctx: Ctx }) {
  const [sid, hid] = id.split(":");
  const [d, setD] = useState<DeviceCard | null>(null); const [err, setErr] = useState("");
  const [report, setReport] = useState<"device" | "eol" | null>(null);
  const [finding, setFinding] = useState<EolFinding | null>(null);
  const canReport = ctx.me.user.role !== "viewer";
  useEffect(() => {
    if (!d || !details) return;
    const heading = document.getElementById(`device-detail-${details}`);
    heading?.focus({ preventScroll: true });
    heading?.scrollIntoView({ block: "start" });
  }, [d, details]);
  useEffect(() => {
    let active = true;
    setD(null);
    setErr("");
    api.devices.card(sid, hid ?? "", service).then((result) => { if (active) setD(result); })
      .catch((e: ApiError) => { if (active) setErr(e.message); });
    return () => { active = false; };
  }, [sid, hid, service]);
  return (
    <Modal side wide title={d?.name ?? "Устройство"} onClose={onClose} lede={d ? `${d.source} · ${d.ip || "адрес неизвестен"} · ${d.os || "ОС неизвестна"}` : undefined}>
      {err && <div className="alert error"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {!d && !err && <span className="spin accent" role="status" aria-label="Загрузка" />}
      {d && <>
        {canReport && <div className="row end"><ReportButton onClick={() => setReport("device")} title="Отчёт по пользователям и данным оборудования этого устройства" /></div>}
        <dl className="kv">
          <div><dt>Группа администрирования</dt><dd>{d.group || "—"}</dd></div><div><dt>Зоны ответственности</dt><dd>{d.zones.length ? <CompactList items={d.zones} max={10} /> : "—"}</dd></div>
          <div><dt>Последнее подключение к KSC (UTC)</dt><dd>{fmt(d.last_connected)}{d.online !== null && <> · {d.online ? "в сети" : "не в сети"}</>}</dd></div>
        </dl>
        {d.source_id === ctx.current?.id && <p className="small"><Link to={`/hosts/${d.host_id}`}>Открыть полную карточку компьютера (данные KSC)</Link></p>}
        <div className="row"><h3 className="h3" id="device-detail-users" tabIndex={-1}>Пользователи</h3>{(ctx.me.user.is_admin || ctx.me.user.role === "security") &&
          <WorkplaceLink className="btn mini ghost" deviceId={`ksc:${d.source_id}:${d.host_id}`} />}</div>
        <UsersKv d={d} />
        <h3 className="h3">Сеансы</h3>
        <SessionsTable d={d} max={10} />
        {d.source_id === ctx.current?.id && d.sessions.length > 10 && <p className="small"><Link to={`/hosts/${d.host_id}?tab=sessions`}>Все сеансы ({d.sessions.length})</Link></p>}
        <OwnerBlock sid={d.source_id} hid={d.host_id} activityDays={ctx.me.activity_days} />
        {d.hidden_service > 0 && <p className="muted small">Скрыто служебных и системных учётных записей: {d.hidden_service}.</p>}
        <p className="muted small">{d.limits}</p>
        <h3 className="h3" id="device-detail-eol" tabIndex={-1}>Программы и ОС без поддержки производителя</h3>
        <EolTable items={d.eol} onSelect={setFinding} report={canReport ? <ReportButton onClick={() => setReport("eol")} title="EOL по этому устройству" /> : undefined} />
      </>}
      {finding && <EolFindingDrawer ctx={ctx} finding={finding} all onClose={() => setFinding(null)} />}
      {report && d && <QuickReportPanel kind={report === "eol" ? "quick_eol" : "quick_devices"}
        title={`${report === "eol" ? "EOL" : "Устройство и пользователи"} · ${d.name}`}
        params={{ host_id: d.host_id, include_inactive: true, ...(report === "device" ? { show_service: service } : {}) }} options={{ scope: false }}
        sourceIds={[d.source_id]} activityDays={ctx.me.activity_days} canReport={canReport} onClose={() => setReport(null)} />}
    </Modal>
  );
}
