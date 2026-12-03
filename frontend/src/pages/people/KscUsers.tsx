import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type KscUserRow } from "../../api";
import type { Ctx } from "../../App";
import { FilterBar, FilterRange } from "../../components/FilterBar";
import { Icon } from "../../components/Icons";
import { ListFoot, VirtualRows, useInfinite, useKept } from "../../components/Infinite";
import { personLink } from "../../components/OwnerBlock";
import { QuickReportPanel } from "../../components/QuickReport";
import { Empty, SkelRows } from "../../components/ui";
import { fmt, num } from "../../util";

const USER_COLUMNS = { host_q: "", person_q: "", hosts_min: "", hosts_max: "", session_from: "", session_to: "", in_session: "" };
const USER_LABELS = { host_q: "Компьютер", person_q: "Сотрудник BI", hosts_min: "Компьютеров от", hosts_max: "Компьютеров до",
  session_from: "Последний сеанс с", session_to: "Последний сеанс по", in_session: "В сеансе сейчас" };

/** «Пользователи KSC»: учётные записи из списков вошедших (наблюдения KAV Checker). По умолчанию — только Windows: для Linux KSC обычно не передаёт пользователей, фиктивных записей нет. */
export default function KscUsers({ ctx }: { ctx: Ctx }) {
  const [q, setQ] = useKept("ku.q", ""); const [all, setAll] = useKept("ku.all", false);
  const [columns, setColumns] = useKept("ku.columns", USER_COLUMNS);
  const canReport = ctx.me.user.role !== "viewer";
  const setColumn = (key: keyof typeof USER_COLUMNS, value: string) => setColumns((current) => ({ ...current, [key]: value }));
  const chips = (Object.keys(USER_COLUMNS) as (keyof typeof USER_COLUMNS)[]).filter((key) => columns[key] && (key !== "person_q" || canReport)).map((key) => ({
    id: key, label: `${USER_LABELS[key]}: ${key === "in_session" ? columns[key] === "true" ? "да" : "нет" : columns[key]}`, onRemove: () => setColumn(key, ""),
  }));
  const [applied, setApplied] = useState({ q, ...columns });
  useEffect(() => { const t = window.setTimeout(() => setApplied({ q, ...columns }), 350); return () => window.clearTimeout(t); }, [q, columns]);
  const params = { ...applied, person_q: canReport ? applied.person_q : "", all_os: all || undefined };
  const list = useInfinite<KscUserRow>(`ku:${ctx.current?.id}:${ctx.all}`, [params], (offset, limit) => api.bi.kscUsers({ ...params, offset, limit }), 50);
  const note = (list.extra as { note?: string } | null)?.note;
  const [report, setReport] = useState(false);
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
      params={{ view: "users", ...Object.fromEntries(Object.entries(params).filter(([, value]) => value)) }} sourceIds={ctx.all ? ctx.sources.map((s) => s.id) : []} activityDays={ctx.me.activity_days} canReport onClose={() => setReport(false)} />}
    {note && <p className="muted small fbar-note">{note}</p>}
    {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
    <div className="table-scroll">
      {list.initial ? <SkelRows cols={canReport ? 5 : 4} /> : (
        <table className="table">
          <thead><tr><th>Учётная запись</th><th className="num">Компьютеров</th><th>Компьютеры</th><th className="hide-sm">Последний сеанс (наблюдение)</th>{canReport && <th className="hide-md">Сотрудник по BI</th>}</tr></thead>
          <tbody>
            <VirtualRows list={list} colSpan={canReport ? 5 : 4} row={(u) => <tr key={u.login} >
              <td className="mono small">{u.domain ? `${u.domain}\\` : ""}{u.login}{u.now && <span className="badge ok">вошёл сейчас</span>}</td>
              <td className="num">{num(u.hosts)}</td>
              <td className="small">{u.host_names.join(", ")}{u.hosts > u.host_names.length && <span className="muted"> +{u.hosts - u.host_names.length}</span>}</td>
              <td className="small nowrap hide-sm">{fmt(u.last_session_at)}</td>
              {canReport && <td className="small hide-md">{u.bi_person ? <><Link to={personLink(u.bi_person.id)}>{u.bi_person.name}</Link><span className="sub">{u.bi_person.department} · по совпадению логина с почтой</span></> : <span className="muted">—</span>}</td>}</tr>} />
            {!list.items.length && !list.loading && <tr><td colSpan={canReport ? 5 : 4}><Empty icon="users" title="Пользователей нет">{applied.q || chips.length ? "Измените условия отбора." : "KSC ещё не передал списки вошедших пользователей или опрос не выполнялся."}</Empty></td></tr>}
          </tbody>
        </table>)}
    </div>
    <ListFoot list={list} />
  </>);
}
