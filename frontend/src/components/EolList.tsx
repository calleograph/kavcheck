import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, isAnalyst, type EolFinding } from "../api";
import type { Ctx } from "../App";
import { EolBadge, EolDates, EolSev, EOL_STATUS_TEXT } from "./EolBits";
import { EolFindingDrawer } from "./EolFindingDrawer";
import { useTableOrder } from "./TableSort";
import { useColumnFilters, type ColumnFilter } from "./ColumnFilters";
import { CountButton, FilterBar, FilterRange } from "./FilterBar";
import { ListFoot, useInfinite, useKept, usePanel, VirtualRows } from "./Infinite";
import { QuickReportPanel } from "./QuickReport";
import { Empty, SkelRows, SortTh } from "./ui";

const STATUSES = ["eol", "extended", "upcoming", "undetermined"] as const;
const COLUMNS: ColumnFilter[] = [
  { key: "severity", label: "Критичность", options: [["critical", "Критическая"], ["high", "Высокая"], ["warning", "Предупреждение"]] },
  { key: "status", label: "Состояние поддержки", options: STATUSES.map(s => [s, EOL_STATUS_TEXT[s]]) },
  { key: "kind", label: "Тип", options: [["app", "Программа"], ["os", "Операционная система"]] },
  { key: "product_text", label: "Продукт EOL или ветка" },
  { key: "hosts_min", end: "hosts_max", label: "Устройств", type: "number" },
];

/** Общая выборка EOL для двух разделов уязвимостей, с теми же данными, что и в разделе EOL. */
export function EolList({ ctx, sourceId = "" }: { ctx: Ctx; sourceId?: string }) {
  const [, setSp] = useSearchParams();
  const columns = useColumnFilters("eolslice", COLUMNS);
  const keepScope = `eol-slice:${sourceId || "all"}`;
  const [q, setQ] = useKept(`${keepScope}.q`, "");
  const [query, setQuery] = useState(q);
  useEffect(() => {
    const timer = window.setTimeout(() => setQuery(q), 250);
    return () => window.clearTimeout(timer);
  }, [q]);
  const [from, setFrom] = useKept(`${keepScope}.from`, "");
  const [to, setTo] = useKept(`${keepScope}.to`, "");
  const [source, setSource] = useKept(`${keepScope}.source`, "");
  const [report, setReport] = useState(false);
  const [selected, setSelected] = usePanel<EolFinding>(keepScope);
  const order = useTableOrder("severity", true);
  const multiSource = !sourceId && ctx.all;
  const scoped = sourceId || source;
  const { status, kind, ...filters } = columns.values;
  const params = { ...filters, title_text: query, status, kind, eol_from: from, eol_to: to, source_id: scoped, sort: order.sort, desc: order.desc };
  const list = useInfinite<EolFinding>(`eol-slice:${scoped}:${multiSource}`, [params],
    (offset, limit) => api.eol.infra({ ...params, limit, offset }));
  const canReport = isAnalyst(ctx.me.user.role);
  const count = multiSource ? 5 : 4;
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, label: "Программа или ОС", placeholder: "Название программы или ОС" }}
        more={<>{columns.controls}<FilterRange label="Окончание стандартной поддержки" type="date" from={from} to={to} onFrom={setFrom} onTo={setTo} />
          {multiSource && <label className="field">Источник<select value={source} onChange={e => setSource(e.target.value)}>
            <option value="">Все источники</option>{ctx.sources.filter(s => s.is_active).map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select></label>}</>}
        chips={[...columns.chips,
          ...(q ? [{ id: "q", label: q, onRemove: () => setQ("") }] : []),
          ...(from || to ? [{ id: "dates", label: `Поддержка до · ${from || "…"} — ${to || "…"}`, onRemove: () => { setFrom(""); setTo(""); } }] : []),
          ...(source ? [{ id: "source", label: ctx.sources.find(s => s.id === source)?.name ?? "Источник", onRemove: () => setSource("") }] : [])]}
        moreActive={columns.chips.length + Number(!!source) + Number(!!(from || to))}
        onReset={() => { setSp(p => { columns.clear(p); return p; }); setQ(""); setFrom(""); setTo(""); setSource(""); }}
        count={{ n: list.initial ? null : list.total, noun: ["запись", "записи", "записей"] }}
        onRefresh={list.reload} refreshing={list.refreshing}
        report={canReport ? { onClick: () => setReport(true), disabled: list.initial || list.refreshing || !!list.error || columns.editing || q !== query || !list.total } : null} />
      {list.error && list.initial && <div className="alert error" role="alert"><div className="alert-body">{list.error}</div></div>}
      {list.initial ? <SkelRows cols={count} rows={3} /> : <div className={`table-scroll ${list.refreshing ? "is-busy" : ""}`}><table className="table compact">
        <thead><tr><SortTh k="severity" label="Критичность" {...order} />
          <SortTh k="title" label="Программа или ОС" {...order} /><SortTh k="eol_from" label="Поддержка" {...order} className="hide-sm" />
          <SortTh k="hosts" label="Устройств" {...order} className="num" />{multiSource && <SortTh k="source" label="Источник" {...order} className="hide-sm" />}</tr></thead>
        <tbody>
          <VirtualRows list={list} colSpan={count} estimate={62} row={f => {
            const open = () => setSelected(f);
            const label = `Показать устройства · ${f.title}${f.version ? ` ${f.version}` : ""}`;
            return <tr>
              <td>{f.severity ? <button className="link-btn" type="button" onClick={open} aria-label={`Основание критичности · ${f.title} ${f.version}`}><EolSev f={f} /></button> : <EolSev f={f} />}</td>
              <td><button className="link-btn strong-link" type="button" onClick={open}>{f.title}</button>
                {f.version && <span className="sub mono small"><button className="link-btn" type="button" onClick={open} aria-label={`${f.title}, версия ${f.version}`}>{f.version}</button></span>}
                <span className="sub small">{[f.kind_ru, f.eol_label, f.eol_release && `ветка ${f.eol_release}`].filter(Boolean).join(" · ")}</span>{multiSource && <span className="sub small sm-stack">{f.source}</span>}</td>
              <td className="hide-sm"><button className="link-btn" type="button" onClick={open} aria-label={`Сведения о поддержке · ${f.title} ${f.version}`}><EolBadge s={f.status} short /></button><EolDates f={f} /></td>
              <td className="num"><CountButton n={f.hosts_active} onClick={open} label={label} /></td>
              {multiSource && <td className="small hide-sm">{f.source}</td>}
            </tr>;
          }} />
          {!list.items.length && <tr><td colSpan={count}><Empty icon="checkCircle" title="По этим условиям записей нет">Измените фильтры или проверьте состояние расчёта в разделе EOL.</Empty></td></tr>}
        </tbody></table></div>}
      <ListFoot list={list} />
      <p className="muted small"><Link to="/eol">Открыть раздел EOL</Link></p>
      {selected && <EolFindingDrawer ctx={ctx} finding={selected} multiSource={multiSource} onClose={() => setSelected(null)} />}
      {report && <QuickReportPanel kind="quick_eol" title="EOL в инфраструктуре" options={{ scope: false, eol: true }} canReport
        params={{ ...filters, title_text: query, kinds: kind ? [kind] : undefined, eol_from: from, eol_to: to, statuses: status ? [status] : STATUSES, finding_sort: order.sort, finding_desc: order.desc }}
        sourceIds={scoped ? [scoped] : []} activityDays={ctx.me.activity_days} onClose={() => setReport(false)} />}
    </>
  );
}
