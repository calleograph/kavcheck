import { useCallback, useEffect, useRef, useState } from "react";
import { api, type ApiError, type SessionsNow as Data } from "../../api";
import type { Ctx } from "../../App";
import { FilterBar, FilterRange } from "../../components/FilterBar";
import { Icon } from "../../components/Icons";
import { useKept } from "../../components/Infinite";
import { QuickReportPanel } from "../../components/QuickReport";
import { Empty, SkelRows, SortTh } from "../../components/ui";
import { fmt, num } from "../../util";

const KIND: Record<string, string> = { service: "служебная", system: "системная" };

const SESSION_COLUMNS = { ip: "", os: "", group: "", connected_from: "", connected_to: "" };
const SESSION_LABELS = { ip: "IP-адрес", os: "ОС", group: "Группа", connected_from: "Подключение с", connected_to: "Подключение по" };
const NETWORK_LABEL: Record<string, string> = { online: "В сети", offline: "Не в сети", unknown: "Нет данных", all: "Все" };
const HEADERS = [["login", "Учётная запись", ""], ["host", "Компьютер", ""], ["ip", "IP-адрес", "hide-sm"], ["os", "ОС", "hide-md"],
  ["group", "Группа", "hide-md"], ["online", "В сети", ""], ["last_connected", "Подключение к KSC", "hide-sm"], ["source", "Источник", "hide-sm"]];

/** «Сейчас в системе»: кто вошёл прямо сейчас — живой запрос к одному или нескольким KSC (текущий список вошедших, а не «входившие когда-либо»), с выгрузкой. */
export default function SessionsNow({ ctx }: { ctx: Ctx }) {
  const [q, setQ] = useKept("sn.q", ""); const [host, setHost] = useKept("sn.host", "");
  const [{ sort, desc }, setSort] = useKept("sn.sort", { sort: "", desc: false });
  const onSort = (k: string) => setSort({ sort: k, desc: (sort || "login") === k && !desc });
  const [online, setOnline] = useKept("sn.onlineState", "online");
  const [columns, setColumns] = useKept("sn.columns", SESSION_COLUMNS);
  const setColumn = (key: keyof typeof SESSION_COLUMNS, value: string) => setColumns({ ...columns, [key]: value });
  const columnChips = (Object.keys(SESSION_COLUMNS) as (keyof typeof SESSION_COLUMNS)[]).filter((key) => columns[key]).map((key) => ({
    id: key, label: `${SESSION_LABELS[key]}: ${columns[key]}`, onRemove: () => setColumn(key, ""),
  })); const [service, setService] = useKept("sn.service", false);
  const [picked, setPicked] = useState<string[]>([]);
  const [applied, setApplied] = useState({ q, host, ...columns });
  const scope = ctx.all ? "all" : ctx.current?.id;
  const pickedIds = ctx.all ? picked.filter((id) => ctx.sources.some((s) => s.id === id)).join(",") : "";
  const key = JSON.stringify([scope, pickedIds, applied, online, service]);
  const sequence = useRef(0);
  const [answer, setAnswer] = useState<{ key: string; data: Data } | null>(null);
  const d = answer?.key === key ? answer.data : null;
  const [err, setErr] = useState(""); const [busy, setBusy] = useState(false); const [report, setReport] = useState(false);
  useEffect(() => { const t = window.setTimeout(() => setApplied({ q, host, ...columns }), 450); return () => window.clearTimeout(t); }, [q, host, columns]);
  const onlineState = online === "all" ? undefined : online;
  const load = useCallback(async () => {
    if (!scope) return;
    const seq = ++sequence.current;
    setBusy(true); setErr("");
    try {
      const data = await api.devices.sessions({ ...applied, online: online === "online", online_state: onlineState, show_service: service || undefined, source_ids: pickedIds || undefined, sort, desc }, scope);
      if (sequence.current === seq) setAnswer({ key, data });
    } catch (e) {
      if (sequence.current === seq) { setErr((e as ApiError).message); setAnswer(null); }
    } finally { if (sequence.current === seq) setBusy(false); }
  }, [applied, online, onlineState, service, scope, pickedIds, key, sort, desc]);
  useEffect(() => { void load(); return () => { sequence.current += 1; }; }, [load]);
  const choices = d?.choices ?? [];
  const chips = [...columnChips, ...(q ? [{ id: "q", label: `Пользователь: ${q}`, onRemove: () => setQ("") }] : []), ...(host ? [{ id: "h", label: `Компьютер: ${host}`, onRemove: () => setHost("") }] : []),
    ...(online !== "online" ? [{ id: "on", label: `Онлайн: ${NETWORK_LABEL[online]}`, onRemove: () => setOnline("online") }] : []), ...(service ? [{ id: "sv", label: "Служебные и системные", onRemove: () => setService(false) }] : [])];
  return (<>
    <FilterBar search={{ value: q, onChange: setQ, placeholder: "Пользователь: логин, имя или UPN; маски *; несколько — через запятую", label: "Поиск пользователя" }}
      more={<>
        <label className="field">Компьютер<input value={host} onChange={(e) => setHost(e.target.value)} placeholder="srv-*" /></label>
        <label className="field">IP-адрес<input value={columns.ip} onChange={(e) => setColumn("ip", e.target.value)} placeholder="192.0.2.0/24" /></label>
        <label className="field">ОС<input value={columns.os} onChange={(e) => setColumn("os", e.target.value)} /></label>
        <label className="field">Группа<input value={columns.group} onChange={(e) => setColumn("group", e.target.value)} /></label>
        <FilterRange label="Подключение к KSC (UTC)" type="date" from={columns.connected_from} to={columns.connected_to}
          onFrom={(v) => setColumn("connected_from", v)} onTo={(v) => setColumn("connected_to", v)} />
        <label className="field">В сети<select value={online} onChange={(e) => setOnline(e.target.value)}>
          {Object.entries(NETWORK_LABEL).map(([v, label]) => <option key={v} value={v}>{label}</option>)}
        </select></label>
        <label className="check"><input type="checkbox" className="switch" checked={service} onChange={(e) => setService(e.target.checked)} />Показывать служебные и системные учётные записи</label>
        {ctx.all && choices.length > 1 && <fieldset className="qr-sections"><legend>Источники KSC</legend>
          {choices.map((c) => <label key={c.id} className="check"><input type="checkbox" checked={!picked.length || picked.includes(c.id)} onChange={(e) => {
            const cur = picked.length ? picked : choices.map((x) => x.id); const next = e.target.checked ? [...cur, c.id] : cur.filter((x) => x !== c.id);
            setPicked(next.length === choices.length ? [] : next); }} />{c.name}</label>)}</fieldset>}
      </>}
      moreActive={columnChips.length + (host ? 1 : 0) + (online === "online" ? 0 : 1) + (service ? 1 : 0) + (picked.length ? 1 : 0)} chips={chips}
      onReset={() => { setQ(""); setHost(""); setOnline("online"); setService(false); setPicked([]); setColumns(SESSION_COLUMNS); }} count={{ n: d ? d.total : null, noun: ["сеанс", "сеанса", "сеансов"] }}
      onRefresh={() => void load()} refreshing={busy} report={{ onClick: () => setReport(true), disabled: busy || !d?.total }} />
    {d && <p className="muted small fbar-note">{d.note} Получено {fmt(d.fetched_at)}.</p>}
    {d?.sources.filter((s) => s.error).map((s) => <div key={s.source_id} className="alert warn"><Icon name="alert" /><div className="alert-body">{s.source}: {s.error}</div></div>)}
    {d?.more && <div className="alert info"><Icon name="info" /><div className="alert-body">Выдача ограничена. Уточните пользователя или компьютер либо сформируйте отчёт.</div></div>}
    {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
    <div className={`table-scroll ${d && busy ? "is-busy" : ""}`} aria-busy={busy}>
      {!d && busy ? <SkelRows cols={ctx.all ? 8 : 7} /> : (
        <table className="table">
          <thead><tr>{HEADERS.slice(0, ctx.all ? 8 : 7).map(([k, label, className]) => <SortTh key={k} k={k} label={label} sort={sort || "login"} desc={desc} onSort={onSort} className={className} />)}</tr></thead>
          <tbody>
            {(d?.items ?? []).map((r) => <tr key={`${r.source_id}:${r.host_id}:${r.login}`}>
              <td><span className="mono small">{r.domain && r.domain !== "локальная" ? `${r.domain}\\` : ""}{r.login}</span>{KIND[r.kind] && <span className="badge"> {KIND[r.kind]}</span>}{r.local && <span className="badge">локальная</span>}
                {r.user_name && <span className="sub">{r.user_name}</span>}</td>
              <td>{r.host}{r.fqdn && r.fqdn !== r.host && <span className="sub">{r.fqdn}</span>}</td>
              <td className="mono small hide-sm">{r.ip || "—"}</td><td className="small hide-md">{r.os || "—"}</td><td className="small hide-md">{r.group || "—"}</td>
              <td>{r.online ? <span className="badge ok">в сети</span> : r.online === false ? <span className="badge">не в сети</span> : <span className="muted">нет данных</span>}</td>
              <td className="small nowrap hide-sm">{fmt(r.last_connected)}</td>{ctx.all && <td className="small hide-sm">{r.source}</td>}</tr>)}
            {d && !d.items.length && <tr><td colSpan={ctx.all ? 8 : 7}><Empty icon="users" title="Никто не найден">{applied.q ? "Сейчас в системе нет пользователя с таким логином или именем" + (online === "online" ? " на компьютерах в сети." : ".") : "KSC не сообщает вошедших пользователей по этим условиям."}</Empty></td></tr>}
          </tbody>
        </table>)}
    </div>
    {d && <p className="muted small">Всего: {num(d.total)} {d.total === 1 ? "сеанс" : "сеансов"} · пользователей {num(new Set(d.items.map((r) => r.login.toLowerCase())).size)} · компьютеров {num(new Set(d.items.map((r) => `${r.source_id}:${r.host_id}`)).size)}</p>}
    {report && <QuickReportPanel kind="quick_sessions" title="Отчёт: кто сейчас в системе" lede="Пользователи в текущем списке вошедших KSC по условиям вкладки" options={{ scope: false }}
      params={{ ...Object.fromEntries(Object.entries(applied).filter(([key, value]) => key !== "group" && value)), ksc_group: applied.group || undefined, online_only: online === "online", online_state: onlineState, show_service: service || undefined, table_sort: sort, table_desc: desc }}
      sourceIds={pickedIds ? pickedIds.split(",") : ctx.all ? ctx.sources.map((s) => s.id) : scope ? [scope] : []} activityDays={ctx.me.activity_days} canReport onClose={() => setReport(false)} />}
  </>);
}
