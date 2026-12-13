import { StaticTable } from "../../components/TableSort";
/** Серверная и сетевая инфраструктура: обзор (показатели открывают списки), объекты источников и сопоставление с учётом, расхождения с решениями,
 *  состояние синхронизации, IP-адреса, стойки. Внешние системы только читаются. */
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, Navigate, useSearchParams } from "react-router-dom";
import type { ApiError } from "../../api";
import { Modal } from "../../components/Dialogs";
import { FilterBar, ReportButton } from "../../components/FilterBar";
import { Icon } from "../../components/Icons";
import { ListFoot, VirtualRows, useInfinite } from "../../components/Infinite";
import { CheckAll, useRowSel } from "../../components/QuickReport";
import { useToast } from "../../components/Toast";
import { Empty, Segmented, SkelRows, SortTh, Tabs } from "../../components/ui";
import { fmt, fmtDate, num } from "../../util";
import { AssetSearch, LocationPicker, PersonPicker, useInv } from "./InvBits";
import { columnFilterChips, columnFilterValues, ColumnFilters } from "../../components/ColumnFilters";
import { useInvReport } from "./InvReport";
import { Netscan } from "./InvNetscan";
import { inv, type InfraFinding, type InfraObject, type InfraOverview, type Rack } from "./invApi";

type Tab = "overview" | "objects" | "findings" | "ips" | "racks" | "netscan";
const SOURCES_URL = "/admin?tab=sources&kind=infra";
const SEV: Record<string, string> = { high: "err", medium: "warn", low: "" };
const ST_TONE: Record<string, string> = { attention: "err", review: "warn", fixing: "accent", confirmed: "", fixed: "ok", exception: "" };
const MATCH_RU: Record<string, string> = { confirmed: "подтверждено", auto: "автоматически", ambiguous: "неоднозначно", none: "нет в учёте", rejected: "не связывать" };
const SEVERITY: Record<string, string> = { high: "Высокая", medium: "Средняя", low: "Низкая" };
const FINDING_COLUMNS = [
  ["title_q", "Расхождение", 200], ["source_q", "Источник", 200], ["asset_q", "Объект учёта", 200],
  ["values_q", "Обнаружено или ожидалось", 200], ["action_q", "Рекомендация", 200], ["decision_q", "Ответственный или комментарий", 200],
  ["first_from", "Обнаружено впервые (UTC)", "date", "first_to"], ["due_from", "Срок решения", "date", "due_to"],
] as const;
const OBJECT_COLUMNS = [
  ["object_name", "Имя объекта или FQDN", 200], ["address", "IP-адрес", 100], ["asset_q", "Учётная карточка или основание связи", 200],
  ["cpu_min", "CPU", "number", "cpu_max"], ["ram_min", "ОЗУ, МБ", "number", "ram_max"],
] as const;
const IP_COLUMNS = [["ip_q", "IP-адрес", 100], ["account_q", "Учётная карточка", 200], ["object_q", "Объект", 200], ["source_q", "Источник", 200]] as const;
type OpenReport = ReturnType<typeof useInvReport>["open"];
type IpRow = Awaited<ReturnType<typeof inv.infraIps>>["items"][number];

function useInfraFilterParam() {
  const [sp, setSp] = useSearchParams();
  const set = (key: string, value: string) => setSp((p) => { if (value) p.set(key, value); else p.delete(key); return p; }, { replace: true });
  const reset = () => setSp({ tab: sp.get("tab") ?? "overview" }, { replace: true });
  return { sp, set, reset };
}

function useOrder() {
  const [order, setOrder] = useState({ sort: "", desc: false });
  const onSort = (sort: string) => setOrder((prev) => ({ sort, desc: sort === prev.sort && !prev.desc }));
  return { order, onSort };
}

function useAppliedFilters<T extends object>(filters: T) {
  const key = JSON.stringify(filters);
  const [applied, setApplied] = useState(key);
  useEffect(() => { const timer = window.setTimeout(() => setApplied(key), 250); return () => window.clearTimeout(timer); }, [key]);
  return { params: useMemo(() => JSON.parse(applied) as T, [applied]), pending: applied !== key };
}

export default function InvInfra() {
  const { isAdmin } = useInv();
  const [sp, setSp] = useSearchParams();
  const tab = ((["overview", "objects", "findings", "ips", "racks", "netscan"] as Tab[]).includes(sp.get("tab") as Tab) ? sp.get("tab") : "overview") as Tab;
  const go = (t: Tab, extra: Record<string, string> = {}) => setSp(() => { const p = new URLSearchParams({ tab: t, ...extra }); if (t === "overview") p.delete("tab"); return p; });
  const rep = useInvReport();
  const [toast, show] = useToast();
  if (sp.get("tab") === "sources") return <Navigate to={isAdmin ? SOURCES_URL : "/inventory/infra"} replace />;
  return (
    <div className="inv-page">
      <div className="inv-head"><h1>Инфраструктура</h1>
        <button className="btn" onClick={() => rep.open(["infra_registry", "infra_hypervisors", "infra_ips", "infra_racks", "infra_findings", "infra_changes", "infra_new_gone", "infra_sync", "infra_decom", "infra_asof", "infra_review", "infra_netscan"], {}, "Серверная и сетевая инфраструктура")}><Icon name="download" size={16} />Отчёт</button></div>
      <Tabs<Tab> label="Инфраструктура" value={tab} onChange={(t) => go(t)} items={[{ id: "overview", label: "Обзор" }, { id: "findings", label: "Расхождения" }, { id: "objects", label: "Объекты источников" },
        { id: "ips", label: "IP-адреса" }, { id: "racks", label: "Стойки" }, { id: "netscan", label: "Сетевое обнаружение" }]} />
      {tab === "overview" && <Overview go={go} show={show} report={() => rep.open(["infra_sync"], {})} />}
      {tab === "findings" && <Findings show={show} rep={rep.open} />}
      {tab === "objects" && <Objects show={show} rep={rep.open} />}
      {tab === "ips" && <Ips rep={rep.open} />}
      {tab === "racks" && <Racks rep={rep.open} />}
      {tab === "netscan" && <Netscan show={show} report={(params) => rep.open(["infra_netscan"], params)} />}
      {rep.node}{toast}
    </div>
  );
}

function Overview({ go, show, report }: { go: (t: Tab, x?: Record<string, string>) => void; show: (t: string, tone?: "ok" | "error") => void; report: () => void }) {
  const { isAdmin, can } = useInv();
  const [site, setSite] = useState<number | null>(null); const [resp, setResp] = useState<number | null>(null); const [rname, setRname] = useState("");
  const [d, setD] = useState<InfraOverview | null>(null); const [err, setErr] = useState("");
  const load = useCallback(() => inv.infraOverview({ site, resp }).then((data) => { setD(data); setErr(""); }).catch((e) => setErr((e as ApiError).message)), [site, resp]);
  useEffect(() => { void load(); }, [load]);
  const syncing = d?.sources.some((s) => s.requested);
  useEffect(() => {
    if (!syncing) return;
    const timer = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(timer);
  }, [load, syncing]);
  const sync = (id: number) => void inv.infraSync(id).then(load).catch((e) => show((e as ApiError).message, "error"));
  if (err) return <p className="field-err">{err}</p>;
  if (!d) return <div className="card"><SkelRows rows={4} cols={4} /></div>;
  const c = d.counts, f = d.findings;
  const link = (to: string, l: string, v: number, t = "", tone = "") => <div className="meter"><Link className="meter-link" to={to}><span className="l">{l}</span><span className={`v ${tone}`}>{num(v)}</span>{t && <span className="t">{t}</span>}</Link></div>;
  const fb = (code: string, l: string, t = "") => <div className="meter"><button type="button" className="meter-link" onClick={() => go("findings", { code })}><span className="l">{l}</span><span className={`v ${f[code] ? "warn-text" : ""}`}>{num(f[code] ?? 0)}</span>{t && <span className="t">{t}</span>}</button></div>;
  return (
    <div className="stack">
      <div className="row wrap inv-infra-filter"><LocationPicker label="Площадка или здание" value={site} onChange={setSite} placeholder="все" /><PersonPicker label="Ответственный" value={resp} name={rname} onChange={(id, n) => { setResp(id); setRname(n); }} /></div>
      {!d.sources.length && <div className="card"><Empty icon="database" title="Источники не подключены" action={isAdmin && <Link className="btn primary" to={SOURCES_URL}>Подключить источник</Link>}>
        Сведения о серверах и ВМ поступают из мониторинга, систем виртуализации и реестров инфраструктуры.</Empty></div>}
      <div className="meters">
        {link("/inventory/assets?cls=server&st=active", "Физические серверы", c.server)}{link("/inventory/assets?cls=vm&st=active", "Виртуальные машины", c.vm)}
        <div className="meter"><button type="button" className="meter-link" onClick={() => go("objects", { kind: "server" })}><span className="l">Хосты виртуализации · кластеры</span><span className="v">{num(c.hypervisors)} · {num(c.clusters)}</span></button></div>
        {link("/inventory/assets?cls=network&st=active", "Сетевое оборудование", c.network)}
        {link("/inventory/locations", "Площадки и серверные", c.sites)}
        <div className="meter"><button type="button" className="meter-link" onClick={() => go("objects", { kind: "resource" })}><span className="l">Внешние ресурсы</span><span className="v">{num(c.resources)}</span></button></div>
        {link("/inventory/assets?cls=server,vm,network,storage&st=use", "Активных", c.active)}{link("/inventory/assets?cls=server,vm,network,storage&st=decom,writeoff", "Выведено из эксплуатации", c.decom)}
      </div>
      <h2 className="vdb-h">Контроль</h2>
      <div className="meters">
        {fb("no_monitoring", "Без мониторинга", "серверы и ВМ")}{fb("no_backup", "Без резервного копирования")}{fb("no_admin", "Без ответственного")}{fb("not_registered", "Нет в учёте", "есть в источнике")}
        {fb("unavailable", "Недоступны", "по данным мониторинга")}{fb("gone", "Исчезли из источников")}{fb("stale", "Устаревшие сведения")}
        <div className="meter"><button type="button" className="meter-link" onClick={() => go("findings")}><span className="l">Все открытые расхождения</span><span className={`v ${d.findings_total ? "warn-text" : ""}`}>{num(d.findings_total)}</span></button></div>
      </div>
      {d.sources.length > 0 && <div className="card flush"><div className="card-head row wrap"><h2>Синхронизация источников</h2><div className="spacer" />{d.source_errors > 0 && <span className="badge err">с ошибкой: {d.source_errors}</span>}
        <ReportButton onClick={report} title="Отчёт по синхронизации источников" />{isAdmin && <Link className="btn mini ghost" to={SOURCES_URL}>Управление источниками</Link>}</div>
        <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Источник</th><th>Тип</th><th>Последняя успешная синхронизация</th><th>Получено</th><th>Состояние</th>{can("edit") && !isAdmin && <th>Действие</th>}</tr></thead>
          <tbody>{d.sources.map((s) => <tr key={s.id}><td>{s.name}</td><td className="small">{s.kind_ru}</td><td className="nowrap">{fmt(s.last_ok_at)}</td><td className="num">{num((s.last_stats.received as number | undefined) ?? null)}</td>
            <td>{!s.enabled ? <span className="badge">выключен</span> : s.last_error ? <span className="badge err" title={s.last_error}>ошибка</span> : s.last_ok_at ? <span className="badge ok">в порядке</span> : <span className="badge">ожидает</span>}</td>
            {can("edit") && !isAdmin && <td>{s.network && <button className="btn mini" disabled={s.requested || !s.enabled} onClick={() => sync(s.id)}>{s.requested ? "Запрошено…" : "Синхронизировать"}</button>}</td>}</tr>)}</tbody></StaticTable></div></div>}
    </div>
  );
}

function Findings({ show, rep }: { show: (t: string, tone?: "ok" | "error") => void; rep: OpenReport }) {
  const { can } = useInv();
  const { sp, set, reset } = useInfraFilterParam();
  const q = sp.get("q") ?? "", status = sp.get("status") ?? "open", code = sp.get("code") ?? "";
  const columns = columnFilterValues(sp, FINDING_COLUMNS, "severity");
  const { order, onSort } = useOrder();
  const filters = { q, status, code, ...columns, ...order };
  const { params, pending } = useAppliedFilters(filters);
  const list = useInfinite<InfraFinding>("infra-findings", [params], (offset, limit) => inv.infraFindings({ ...params, offset, limit }));
  const codes = list.extra?.codes as Record<string, string> | undefined;
  const statuses = list.extra?.statuses as Record<string, string> | undefined;
  const chips = [...columnFilterChips(FINDING_COLUMNS, columns, set), ...(columns.severity
    ? [{ id: "severity", label: SEVERITY[columns.severity], onRemove: () => set("severity", "") }] : [])];
  const sel = useRowSel<number>(); const [decide, setDecide] = useState<string | null>(null);
  useEffect(() => { sel.clear(); }, [JSON.stringify(filters)]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <div className="stack">
      <FilterBar search={{ value: q, onChange: (v) => set("q", v), placeholder: "Объект, адрес, описание", label: "Поиск расхождений" }}
        primary={<><label className="field inline"><span className="sr-only">Статус</span><select value={status} onChange={(e) => set("status", e.target.value)}>
          <option value="open">Открытые</option><option value="all">Все статусы</option>
          {Object.entries(statuses ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select></label>
          <label className="field inline"><span className="sr-only">Вид</span><select value={code} onChange={(e) => set("code", e.target.value)}><option value="">Все виды</option>{Object.entries(codes ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label></>}
        more={<div className="inv-more wide"><ColumnFilters columns={FINDING_COLUMNS} values={columns} onChange={set} />
          <label className="field">Важность<select value={columns.severity ?? ""} onChange={(e) => set("severity", e.target.value)}>
            <option value="">Любая</option>{Object.entries(SEVERITY).map(([v, name]) => <option key={v} value={v}>{name}</option>)}
          </select></label>
        </div>} moreActive={chips.length} chips={chips} onReset={reset}
        count={{ n: list.initial ? null : list.total, noun: ["расхождение", "расхождения", "расхождений"] }} onRefresh={list.reload} refreshing={list.refreshing}
        extra={can("edit") && <button className="btn mini" onClick={() => void inv.infraReconcile().then(list.reload).catch((e: ApiError) => show(e.message, "error"))}>Сверить</button>}
        report={{ onClick: () => rep(["infra_findings"], { infra_findings_columns: params }, "Расхождения"), disabled: pending || list.refreshing, title: "Отчёт по расхождениям" }} />
      {list.initial ? <div className="card"><SkelRows rows={4} cols={5} /></div> : !list.items.length ? <div className="card"><Empty icon="check" title="Расхождений нет">Сверка выполняется после каждой синхронизации источников.</Empty></div> :
        <div className="table-scroll"><table className="table"><thead><tr>{can("edit") && <CheckAll all={sel.allOf(list.items.map((x) => x.id))} some={sel.someOf(list.items.map((x) => x.id))} onToggle={() => sel.toggleMany(list.items.map((x) => x.id))} />}
          <SortTh k="title" label="Расхождение" {...order} onSort={onSort} />
          <SortTh k="asset" label="Объект" {...order} onSort={onSort} />
          <SortTh k="values" label="Обнаружено · ожидалось" {...order} onSort={onSort} className="hide-sm" />
          <SortTh k="action" label="Рекомендация" {...order} onSort={onSort} className="hide-md" />
          <SortTh k="status" label="Статус" {...order} onSort={onSort} /></tr></thead>
          <tbody><VirtualRows list={list} colSpan={can("edit") ? 6 : 5} estimate={54} row={(f) => <tr key={f.id} className={sel.has(f.id) ? "sel" : ""}>
            {can("edit") && <td className="check"><input type="checkbox" aria-label={`Выбрать: ${f.title}`} checked={sel.has(f.id)} onChange={() => sel.toggle(f.id)} /></td>}
            <td><span className={`badge ${SEV[f.severity]}`}>{{ high: "высокая", medium: "средняя", low: "низкая" }[f.severity]}</span> {f.title}<span className="sub">{f.source}{f.source && " · "}с {fmtDate(f.first_seen)}</span></td>
            <td>{f.asset ? <Link to={`/inventory/assets/${f.asset_id}?tab=infra`} className="mono">{f.asset.inv_no}</Link> : <span className="muted small">нет в учёте</span>}{f.asset && <span className="sub">{f.asset.name}</span>}</td>
            <td className="hide-sm small">{f.found}{f.expected && <span className="sub">ожидалось: {f.expected}</span>}</td><td className="hide-md small">{f.action}</td>
            <td><span className={`badge ${ST_TONE[f.status]}`}>{f.status_ru}</span>{(f.owner || f.due) && <span className="sub">{[f.owner, f.due && `до ${fmtDate(f.due)}`].filter(Boolean).join(", ")}</span>}{f.comment && <span className="sub">{f.comment}</span>}</td></tr>} /></tbody></table></div>}
      <ListFoot list={list} />
      {sel.count > 0 && <div className="row wrap inv-decide"><span><b>{sel.count}</b> выбрано</span>
        {([["confirmed", "Проверено"], ["fixing", "Исправляется"], ["fixed", "Устранено"], ["exception", "Исключение"]] as [string, string][]).map(([k, v]) => <button key={k} className={`btn mini ${k === "fixing" ? "primary" : ""}`} onClick={() => setDecide(k)}>{v}</button>)}</div>}
      {decide && <DecideDialog ids={sel.ids} status={decide} onClose={() => setDecide(null)} onDone={() => { setDecide(null); sel.clear(); list.reload(); show("Решение сохранено"); }} />}
    </div>
  );
}

function DecideDialog({ ids, status, onClose, onDone }: { ids: number[]; status: string; onClose: () => void; onDone: () => void }) {
  const [comment, setComment] = useState(""); const [owner, setOwner] = useState(""); const [due, setDue] = useState(""); const [err, setErr] = useState("");
  const go = async () => { try { await inv.infraDecide({ ids, status, comment, owner, due: due || null }); onDone(); } catch (e) { setErr((e as ApiError).message); } };
  return (
    <Modal title={{ confirmed: "Проверено", fixing: "Исправляется", fixed: "Устранено", exception: "Принять как исключение" }[status] ?? status} lede={`Выбрано: ${ids.length}`} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Отмена</button><div className="spacer" /><button className="btn primary" onClick={() => void go()}>Сохранить</button></>}>
      <div className="form-stack">
        <label className="field">{status === "exception" ? "Основание (обязательно)" : "Комментарий"}<textarea rows={2} value={comment} onChange={(e) => setComment(e.target.value)} placeholder={status === "exception" ? "кем и почему принято: например, резервное копирование не требуется" : ""} /></label>
        {status === "fixing" && <div className="row wrap"><label className="field">Ответственный<input value={owner} onChange={(e) => setOwner(e.target.value)} /></label><label className="field">Срок<input type="date" value={due} onChange={(e) => setDue(e.target.value)} /></label></div>}
        {status === "exception" && <label className="field">Действует до<input type="date" value={due} onChange={(e) => setDue(e.target.value)} /></label>}
        {err && <p className="field-err">{err}</p>}
      </div>
    </Modal>
  );
}

function Objects({ show, rep }: { show: (t: string, tone?: "ok" | "error") => void; rep: OpenReport }) {
  const { isAdmin } = useInv();
  const { sp, set, reset } = useInfraFilterParam();
  const kind = sp.get("kind") ?? "", match = sp.get("match") ?? "", q = sp.get("q") ?? "";
  const present = (sp.get("present") ?? "1") as "all" | "1" | "0";
  const columns = columnFilterValues(sp, OBJECT_COLUMNS, "source", "power_off", "unavailable");
  const { order, onSort } = useOrder();
  const filters = { kind, match, q, ...columns, ...order, ...(present === "all" ? {} : { present: present === "1" }) };
  const { params, pending } = useAppliedFilters(filters);
  const list = useInfinite<InfraObject>("infra-objects", [params], (offset, limit) => inv.infraObjects({ ...params, offset, limit }));
  const kinds = list.extra?.kinds as Record<string, string> | undefined;
  const sources = list.extra?.sources as { id: number; name: string }[] | undefined;
  const [open, setOpen] = useState<InfraObject | null>(null);
  const objectOptions = [["power_off", "Выключены"], ["unavailable", "Недоступны"]] as const;
  const chips = [...columnFilterChips(OBJECT_COLUMNS, columns, set),
    ...(columns.source ? [{ id: "source", label: sources?.find((x) => String(x.id) === columns.source)?.name ?? "Источник", onRemove: () => set("source", "") }] : []),
    ...objectOptions.flatMap(([key, label]) => columns[key] ? [{ id: key, label, onRemove: () => set(key, "") }] : [])];
  return (
    <div className="stack">
      <FilterBar search={{ value: q, onChange: (v) => set("q", v), placeholder: "Имя, IP, MAC, UUID, серийный номер", label: "Поиск объектов" }}
        primary={<><label className="field inline"><span className="sr-only">Вид</span><select value={kind} onChange={(e) => set("kind", e.target.value)}><option value="">Все виды</option>{Object.entries(kinds ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
          <label className="field inline"><span className="sr-only">Сопоставление</span><select value={match} onChange={(e) => set("match", e.target.value)}><option value="">Любое сопоставление</option>{Object.entries(MATCH_RU).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
          <Segmented label="Наличие" value={present} onChange={(v) => set("present", v)} options={[["1", "Есть в источнике"], ["0", "Исчезли"], ["all", "Все"]]} /></>}
        more={<div className="inv-more wide"><label className="field">Источник<select value={columns.source ?? ""} onChange={(e) => set("source", e.target.value)}>
          <option value="">Все источники</option>{sources?.map((source) => <option key={source.id} value={source.id}>{source.name}</option>)}
        </select></label><ColumnFilters columns={OBJECT_COLUMNS} values={columns} onChange={set} />
          {objectOptions.map(([key, label]) => <label className="chip-check" key={key}>
            <input type="checkbox" checked={!!columns[key]} onChange={(e) => set(key, e.target.checked ? "1" : "")} />{label}</label>)}
        </div>} moreActive={chips.length} chips={chips} onReset={reset}
        count={{ n: list.initial ? null : list.total, noun: ["объект", "объекта", "объектов"] }} onRefresh={list.reload} refreshing={list.refreshing}
        report={{ onClick: () => rep(["infra_objects"], { infra_objects_columns: params }, "Объекты источников"), disabled: pending || list.refreshing }} />
      {list.initial ? <div className="card"><SkelRows rows={4} cols={5} /></div> : !list.items.length ? <div className="card"><Empty icon="database" title="Объектов нет">Проверьте фильтры и состояние синхронизации источников. {isAdmin && <Link to={SOURCES_URL}>Управление источниками</Link>}</Empty></div> :
        <div className="table-scroll"><table className="table compact"><thead><tr><SortTh k="name" label="Объект" {...order} onSort={onSort} />
          <SortTh k="kind" label="Вид" {...order} onSort={onSort} />
          <SortTh k="source" label="Источник" {...order} onSort={onSort} className="hide-sm" />
          <SortTh k="ips" label="Адреса" {...order} onSort={onSort} className="hide-sm" />
          <SortTh k="resources" label="Ресурсы" {...order} onSort={onSort} className="hide-md" />
          <SortTh k="asset" label="Учёт" {...order} onSort={onSort} /></tr></thead>
          <tbody><VirtualRows list={list} colSpan={6} estimate={48} row={(o) => <tr key={o.id} className={o.present ? "clickable" : "clickable muted"} onClick={() => setOpen(o)}>
            <td><button type="button" className="link-btn" onClick={() => setOpen(o)}>{o.name || o.ext_id}</button>{!o.present && <span className="badge">нет в источнике</span>}<span className="sub mono">{o.fqdn}</span></td>
            <td className="small">{o.kind_ru}</td><td className="hide-sm small">{o.source}</td><td className="hide-sm mono small">{o.ips.slice(0, 3).join(", ")}</td>
            <td className="hide-md small">{[o.attrs.cpu && `${o.attrs.cpu} CPU`, o.attrs.ram_mb && `${num(Number(o.attrs.ram_mb))} МБ`, o.attrs.power === "off" && "выключена", o.attrs.available === false && "недоступен"].filter(Boolean).join(" · ")}</td>
            <td>{o.asset ? <Link to={`/inventory/assets/${o.asset.id}?tab=infra`} className="mono" onClick={(e) => e.stopPropagation()}>{o.asset.inv_no}</Link> : null}<span className={`sub ${o.match === "ambiguous" || o.match === "none" ? "warn-text" : ""}`}>{MATCH_RU[o.match]}{o.match_basis && ` · ${o.match_basis}`}</span></td></tr>} /></tbody></table></div>}
      <ListFoot list={list} />
      {open && <ObjectPanel id={open.id} onClose={() => setOpen(null)} onChanged={list.reload} show={show} />}
    </div>
  );
}

function ObjectPanel({ id, onClose, onChanged, show }: { id: number; onClose: () => void; onChanged: () => void; show: (t: string, tone?: "ok" | "error") => void }) {
  const { can } = useInv();
  const [o, setO] = useState<(InfraObject & { changes: { at: string; label: string; old: string; new: string }[] }) | null>(null);
  const load = useCallback(() => inv.infraObject(id).then(setO).catch((e) => show((e as ApiError).message, "error")), [id, show]);
  useEffect(() => { void load(); }, [load]);
  const act = async (action: string, asset_id?: number) => { try { await inv.infraMatch(id, action, asset_id); show("Сохранено"); void load(); onChanged(); } catch (e) { show((e as ApiError).message, "error"); } };
  return (
    <Modal side wide title={o?.name ?? "Объект"} lede={o ? `${o.kind_ru} · ${o.source}` : undefined} onClose={onClose}>
      {!o ? <SkelRows rows={5} cols={2} /> : <div className="stack">
        <dl className="kv pairs">{([["Идентификатор в источнике", o.ext_id], ["FQDN", o.fqdn], ["IP-адреса", o.ips.join(", ")], ["MAC-адреса", o.macs.join(", ")], ["SMBIOS UUID", o.bios_uuid], ["Серийный номер", o.serial], ["Хост", o.parent_ext],
          ...Object.entries(o.attrs).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : typeof v === "boolean" ? (v ? "да" : "нет") : String(v)]), ["Впервые", fmt(o.first_seen)], ["Обновлено", fmt(o.last_seen)]] as [string, string][])
          .filter(([, v]) => v).map(([k, v]) => <div key={k}><dt>{k}</dt><dd className={/UUID|MAC|IP|Идентификатор/.test(k) ? "mono small" : ""}>{v}</dd></div>)}</dl>
        <div className="card"><h3 className="vdb-h">Учёт</h3>
          <p>{o.asset ? <>Сопоставлен с <Link to={`/inventory/assets/${o.asset.id}?tab=infra`} className="mono">{o.asset.inv_no}</Link> {o.asset.name}</> : "Не сопоставлен с учётной карточкой."} <span className="muted small">({MATCH_RU[o.match]}{o.match_basis ? `: ${o.match_basis}` : ""})</span></p>
          {can("edit") && <div className="form-stack"><AssetSearch onPick={(a) => void act("link", a.id)} placeholder="Связать с карточкой: номер или имя" />
            <div className="row wrap">{["server", "vm", "network"].includes(o.kind) && !o.asset && can("create") && <button className="btn mini primary" onClick={() => void act("create")}>Создать карточку</button>}
              {o.match === "auto" && o.asset && <button className="btn mini" onClick={() => void act("link", o.asset!.id)}>Подтвердить</button>}
              <button className="btn mini ghost" onClick={() => void act("reject")}>Не связывать</button>{["confirmed", "rejected"].includes(o.match) && <button className="btn mini ghost" onClick={() => void act("reset")}>Вернуть автоматике</button>}</div></div>}
        </div>
        <div><h3 className="vdb-h">История изменений ({o.changes.length})</h3>
          {o.changes.length ? <ul className="inv-list">{o.changes.map((c, i) => <li key={i}><span className="muted small">{fmt(c.at)}</span><b>{c.label}</b><span className="small"><s>{c.old || "—"}</s> → {c.new || "—"}</span></li>)}</ul> : <p className="muted small">Изменений не было.</p>}</div>
      </div>}
    </Modal>
  );
}

function Ips({ rep }: { rep: OpenReport }) {
  const { sp, set, reset } = useInfraFilterParam();
  const q = sp.get("q") ?? "", dup = sp.get("dup") === "1";
  const columns = columnFilterValues(sp, IP_COLUMNS, "registered");
  const { order, onSort } = useOrder();
  const filters = { q, dup, ...columns, ...order };
  const { params, pending } = useAppliedFilters(filters);
  const list = useInfinite<IpRow>("infra-ips", [params], (offset, limit) => inv.infraIps({ ...params, offset, limit }), 250);
  const prefixes = list.extra?.prefixes as InfraObject[] | undefined, vlans = list.extra?.vlans as InfraObject[] | undefined;
  const chips = [...columnFilterChips(IP_COLUMNS, columns, set), ...(columns.registered
    ? [{ id: "registered", label: columns.registered === "yes" ? "Есть в учёте" : "Без учётной карточки", onRemove: () => set("registered", "") }] : [])];
  return (
    <div className="stack">
      <FilterBar search={{ value: q, onChange: (v) => set("q", v), placeholder: "Адрес или имя", label: "Поиск адреса" }}
        primary={<label className="chip-check"><input type="checkbox" checked={dup} onChange={(e) => set("dup", e.target.checked ? "1" : "")} />только повторы</label>}
        more={<div className="inv-more wide"><ColumnFilters columns={IP_COLUMNS} values={columns} onChange={set} />
          <label className="field">Учёт<select value={columns.registered ?? ""} onChange={(e) => set("registered", e.target.value)}>
            <option value="">Все адреса</option><option value="yes">Есть учётная карточка</option><option value="no">Без учётной карточки</option>
          </select></label></div>} moreActive={chips.length} chips={chips} onReset={reset}
        count={{ n: list.initial ? null : list.total, noun: ["адрес", "адреса", "адресов"] }} onRefresh={list.reload} refreshing={list.refreshing}
        report={{ onClick: () => rep(["infra_ips"], { infra_ips_columns: params }, "IP-адреса"), disabled: pending || list.refreshing }} />
      {list.initial ? <div className="card"><SkelRows rows={4} cols={4} /></div> : <div className="split">
        <div className="table-scroll"><table className="table compact"><thead><tr><SortTh k="ip" label="IP-адрес" {...order} onSort={onSort} />
          <SortTh k="account" label="Учёт" {...order} onSort={onSort} />
          <SortTh k="objects" label="Объекты" {...order} onSort={onSort} className="hide-sm" />
          <SortTh k="sources" label="Источники" {...order} onSort={onSort} className="hide-md" /></tr></thead>
          <tbody><VirtualRows list={list} colSpan={4} estimate={38} row={(i) => <tr key={i.ip} className={i.dup ? "row-bad" : ""}><td className="mono">{i.ip}{i.dup && <span className="badge err">повтор</span>}</td>
            <td>{i.assets.map((a) => <Link key={a.id} to={`/inventory/assets/${a.id}?tab=infra`} className="block mono small">{a.inv_no} {a.name}</Link>)}</td><td className="hide-sm small">{i.objects.join(", ")}</td><td className="hide-md small">{i.sources.join(", ")}</td></tr>} />
            {!list.items.length && <tr><td colSpan={4}><Empty icon="search" title="Адресов нет" /></td></tr>}</tbody></table></div>
        <div className="stack"><div className="card flush"><div className="card-head"><h2>Подсети</h2></div>{prefixes?.length ? <ul className="inv-list pad">{prefixes.map((p) => <li key={p.id}><span className="mono">{p.name}</span><span className="muted small">{[p.attrs.vlan && `VLAN ${String(p.attrs.vlan)}`, p.attrs.site].filter(Boolean).join(" · ")}</span></li>)}</ul> : <p className="muted small pad">Подсети приходят из реестра инфраструктуры.</p>}</div>
          <div className="card flush"><div className="card-head"><h2>VLAN</h2></div>{vlans?.length ? <ul className="inv-list pad">{vlans.map((v) => <li key={v.id}><span>{v.name}</span><span className="muted small">{String(v.attrs.site ?? "")}</span></li>)}</ul> : <p className="muted small pad">Нет данных.</p>}</div></div>
      </div>}
      <ListFoot list={list} />
    </div>
  );
}

function Racks({ rep }: { rep: OpenReport }) {
  const { role } = useInv();
  const [d, setD] = useState<Rack[] | null>(null);
  useEffect(() => { void inv.infraRacks().then((r) => setD(r.items)); }, []);
  if (!d) return <div className="card"><SkelRows rows={4} cols={3} /></div>;
  if (!d.length) return <div className="card"><Empty icon="server" title="Стоек нет">Создайте местоположение вида «Стойка» (с числом юнитов) и укажите у оборудования юнит и высоту.</Empty></div>;
  return (
    <div className="inv-racks">{d.map((r) => {
      const slots: (Rack["items"][number] | null | "cont")[] = Array.from({ length: r.units }, () => null);
      for (const it of r.items) if (it.unit) for (let k = 0; k < (it.units || 1); k++) { const idx = it.unit - 1 + k; if (idx < r.units) slots[idx] = k === 0 ? it : "cont"; }
      const equipment = `/inventory/assets?exact_location=${r.id}&st=active`;
      return <div key={r.id} className="card inv-rack"><div className="card-head row wrap"><div><h2><Link to={equipment}>{r.name}</Link></h2><span className="muted small">{r.path}</span></div>
        <div className="spacer" /><Link to={equipment} className="count-btn" aria-label={`Оборудование в стойке ${r.name}`}>{num(r.items.length)}</Link><span className="badge">свободно {r.free} из {r.units}</span>
        {role !== "viewer" && <ReportButton onClick={() => rep(["infra_racks"], { infra_rack_id: r.id })} title={`Отчёт по стойке ${r.name}`} />}</div>
        <ol className="inv-rack-units" reversed>{slots.map((s, i) => s === "cont" ? null : <li key={i} className={s ? `busy c-${s.cls}` : "free"} style={s ? { gridRow: `span ${s.units || 1}` } : undefined}>
          <span className="u">{s && s.units > 1 ? `${i + 1}–${i + s.units}` : i + 1}</span>{s ? <Link to={`/inventory/assets/${s.id}`}><b>{s.name}</b><span className="mono small">{s.inv_no}</span></Link> : <span className="muted small">свободно</span>}</li>).reverse()}</ol>
        {r.unplaced.length > 0 && <details className="disclosure"><summary>Без указания юнита ({r.unplaced.length})</summary>
          <ul className="small">{r.unplaced.map((asset) => <li key={asset.id}><Link to={`/inventory/assets/${asset.id}`}>{asset.inv_no} · {asset.name}</Link></li>)}</ul>
        </details>}</div>;
    })}</div>
  );
}
