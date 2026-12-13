import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type KscUserRow } from "../../api";
import type { Ctx } from "../../App";
import { CountButton, FilterBar, FilterRange } from "../../components/FilterBar";
import { HostsDrawer, type PanelQuery } from "../../components/HostsDrawer";
import { Icon } from "../../components/Icons";
import { ListFoot, VirtualRows, useInfinite, useKept, usePanel } from "../../components/Infinite";
import { personLink } from "../../components/OwnerBlock";
import { QuickReportPanel } from "../../components/QuickReport";
import { Empty, SkelRows, SortTh } from "../../components/ui";
import { fmt } from "../../util";

const account = (u: KscUserRow) => [u.domain, u.login].filter(Boolean).join("\\");
type AccountPanel = { user: KscUserRow; q: string; allOs: boolean };
const USER_COLUMNS = { host_q: "", person_q: "", hosts_min: "", hosts_max: "", session_from: "", session_to: "", in_session: "" };
const USER_LABELS = { host_q: "Компьютер", person_q: "Сотрудник BI", hosts_min: "Компьютеров от", hosts_max: "Компьютеров до",
  session_from: "Последний сеанс с", session_to: "Последний сеанс по", in_session: "В сеансе сейчас" };
const HEADERS = [["login", "Учётная запись", ""], ["hosts", "Компьютеров", "num"], ["host_names", "Компьютеры", ""],
  ["last_session_at", "Последний сеанс (наблюдение)", "hide-sm"], ["bi", "Сотрудник по BI", "hide-md"]];

/** «Пользователи KSC»: учётные записи из списков вошедших (наблюдения KAV Checker). По умолчанию — только Windows: для Linux KSC обычно не передаёт пользователей, фиктивных записей нет. */
export default function KscUsers({ ctx }: { ctx: Ctx }) {
  const [sp] = useSearchParams();
  const urlQ = sp.get("q");
  const [q, setQ] = useKept("ku.q", urlQ ?? "");
  useEffect(() => { if (urlQ !== null) setQ(urlQ); }, [urlQ, setQ]);
  const [all, setAll] = useKept("ku.all", false);
  const [sortState, setSort] = useKept("ku.sort", { sort: "login", desc: false });
  const [columns, setColumns] = useKept("ku.columns", USER_COLUMNS);
  const canReport = ctx.me.user.role !== "viewer";
  const { sort, desc } = !canReport && sortState.sort === "bi" ? { sort: "login", desc: false } : sortState;
  const onSort = (k: string) => setSort({ sort: k, desc: sort === k && !desc });
  const setColumn = (key: keyof typeof USER_COLUMNS, value: string) => setColumns((current) => ({ ...current, [key]: value }));
  const chips = (Object.keys(USER_COLUMNS) as (keyof typeof USER_COLUMNS)[]).filter((key) => columns[key] && (key !== "person_q" || canReport)).map((key) => ({
    id: key, label: `${USER_LABELS[key]}: ${key === "in_session" ? columns[key] === "true" ? "да" : "нет" : columns[key]}`, onRemove: () => setColumn(key, ""),
  }));
  const [applied, setApplied] = useState({ q, ...columns });
  useEffect(() => { const t = window.setTimeout(() => setApplied({ q, ...columns }), 350); return () => window.clearTimeout(t); }, [q, columns]);
  const params = { ...applied, person_q: canReport ? applied.person_q : "", all_os: all || undefined };
  const list = useInfinite<KscUserRow>(`ku:${ctx.current?.id}:${ctx.all}`, [params, sort, desc], (offset, limit) => api.bi.kscUsers({ ...params, sort, desc, offset, limit }), 50);
  const note = (list.extra as { note?: string } | null)?.note;
  const [report, setReport] = useState(false);
  const scope = ctx.all ? "all" : ctx.current?.id;
  const [panel, setPanel] = usePanel<AccountPanel>(`ksc-user:${scope}`);
  const [hostReport, setHostReport] = useState<(AccountPanel & { order: PanelQuery }) | null>(null);
  const open = (user: KscUserRow) => setPanel({ user, q: applied.q, allOs: all });
  const selected = panel && { login: panel.user.login, domain: panel.user.domain, q: panel.q, all_os: panel.allOs };
  return (<>
    <FilterBar search={{ value: q, onChange: setQ, placeholder: "Логин, домен или имя компьютера", label: "Поиск пользователей KSC" }}
      more={<>
        <label className="field">Компьютер<input value={columns.host_q} onChange={(e) => setColumn("host_q", e.target.value)} /></label>
        {canReport && <label className="field">Сотрудник BI<input value={columns.person_q} onChange={(e) => setColumn("person_q", e.target.value)} placeholder="Имя или подразделение" /></label>}
        <FilterRange label="Компьютеров" type="number" min={0} from={columns.hosts_min} to={columns.hosts_max}
          onFrom={(v) => setColumn("hosts_min", v)} onTo={(v) => setColumn("hosts_max", v)} />
        <FilterRange label="Последний сеанс (UTC)" type="date" from={columns.session_from} to={columns.session_to}
          onFrom={(v) => setColumn("session_from", v)} onTo={(v) => setColumn("session_to", v)} />
        <label className="field">В сеансе сейчас<select value={columns.in_session} onChange={(e) => setColumn("in_session", e.target.value)}>
          <option value="">Все</option><option value="true">Да</option><option value="false">Нет</option>
        </select></label>
        <label className="check"><input type="checkbox" className="switch" checked={all} onChange={(e) => setAll(e.target.checked)} />Учитывать все ОС</label>
      </>}
      moreActive={chips.length + (all ? 1 : 0)} chips={[...chips, ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(all ? [{ id: "all", label: "Все ОС", onRemove: () => setAll(false) }] : [])]}
      onReset={() => { setQ(""); setAll(false); setColumns(USER_COLUMNS); }} count={{ n: list.initial ? null : list.total, noun: ["учётная запись", "учётные записи", "учётных записей"] }} onRefresh={() => list.reload()} refreshing={list.refreshing}
      report={canReport ? { onClick: () => setReport(true), disabled: list.initial || !list.total } : null} />
    {report && <QuickReportPanel kind="quick_devices" title="Отчёт: пользователи KSC" lede="Все учётные записи по условиям страницы, с полными списками компьютеров" options={{ scope: false }}
      params={{ view: "users", ...Object.fromEntries(Object.entries(params).filter(([, value]) => value)), table_sort: sort, table_desc: desc }} sourceIds={ctx.all ? ctx.sources.map((s) => s.id) : []} activityDays={ctx.me.activity_days} canReport onClose={() => setReport(false)} />}
    {note && <p className="muted small fbar-note">{note}</p>}
    {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
    <div className="table-scroll">
      {list.initial ? <SkelRows cols={canReport ? 5 : 4} /> : (
        <table className="table">
          <thead><tr>{HEADERS.slice(0, canReport ? 5 : 4).map(([k, label, className]) => <SortTh key={k} k={k} label={label} sort={sort} desc={desc} onSort={onSort} className={className} />)}</tr></thead>
          <tbody>
            <VirtualRows list={list} colSpan={canReport ? 5 : 4} row={(u) => <tr key={account(u)}>
              <td className="mono small"><button type="button" className="link-btn strong-link" onClick={() => open(u)}>{account(u)}</button>{u.now && <span className="badge ok">вошёл сейчас</span>}</td>
              <td className="num"><CountButton n={u.hosts} label={`Компьютеры учётной записи ${account(u)}`} onClick={() => open(u)} /></td>
              <td className="small"><button type="button" className="link-btn" onClick={() => open(u)}>{u.host_names.join(", ")}{u.hosts > u.host_names.length && ` +${u.hosts - u.host_names.length}`}</button></td>
              <td className="small nowrap hide-sm">{fmt(u.last_session_at)}</td>
              {canReport && <td className="small hide-md">{u.bi_person ? <><Link to={personLink(u.bi_person.id)}>{u.bi_person.name}</Link><span className="sub">{u.bi_person.department} · по совпадению логина с почтой</span></> : <span className="muted">—</span>}</td>}</tr>} />
            {!list.items.length && !list.loading && <tr><td colSpan={canReport ? 5 : 4}><Empty icon="users" title="Пользователей нет">{applied.q || chips.length ? "Измените условия отбора." : "KSC ещё не передал списки вошедших пользователей или опрос не выполнялся."}</Empty></td></tr>}
          </tbody>
        </table>)}
    </div>
    <ListFoot list={list} />
    {panel && selected && <HostsDrawer title={`Компьютеры · ${account(panel.user)}`} listKey={`ksc-user-hosts:${scope}:${account(panel.user)}`}
      deps={[selected]} report={canReport ? { onClick: (order) => setHostReport({ ...panel, order }) } : null}
      activityDays={ctx.me.activity_days} multiSource={ctx.all} onClose={() => setPanel(null)}
      sortKeys={{ name: "name", ip: "ip", os: "os", group: "group", source: "source", last_connected: "last_connected" }}
      fetchPage={async (offset, limit, order) => api.bi.kscUserHosts({ ...selected, offset, limit, sort: order.sort, desc: order.desc }, scope)} />}
    {hostReport && <QuickReportPanel kind="quick_devices" title={`Компьютеры · ${account(hostReport.user)}`}
      params={{ ksc_login: hostReport.user.login, ksc_domain: hostReport.user.domain, ksc_q: hostReport.q, all_os: hostReport.allOs,
        include_inactive: true, table_sort: hostReport.order.sort, table_desc: hostReport.order.desc }}
      sourceIds={ctx.all ? ctx.sources.map((s) => s.id) : ctx.current ? [ctx.current.id] : []}
      options={{ scope: false }} activityDays={ctx.me.activity_days} canReport={canReport} onClose={() => setHostReport(null)} />}

  </>);
}
