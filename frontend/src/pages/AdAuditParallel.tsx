import { useState, type ComponentProps, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type AdParallelSession, type AdParallelSource } from "../api";
import type { Ctx } from "../App";
import { useAuditColumns, type AuditColumn } from "../components/AdAuditColumnFilters";
import { CompactList } from "../components/CompactList";
import { FilterBar } from "../components/FilterBar";
import { ListFoot, useInfinite } from "../components/Infinite";
import { Empty, SkelRows, SortTh } from "../components/ui";
import { fmt, num } from "../util";

const COLS: AuditColumn[] = [
  { key: "parallel_account", label: "Учётная запись, ФИО или домен" },
  { key: "parallel_hosts", label: "Компьютер" },
  { key: "parallel_sources", label: "Источник" },
  { key: "parallel_more", end: "parallel_hosts_max", label: "Компьютеров (нижняя граница исключается)", type: "number" },
  { key: "parallel_days_min", end: "parallel_days_max", label: "Дней подряд", type: "number" },
  { key: "parallel_from", end: "parallel_to", label: "Последнее наблюдение", type: "date" },
];
const HEADERS = [
  ["account", "Учётная запись"], ["hosts_n", "Всего ПК"], ["devices", "Компьютеры"], ["sources", "Источники"],
  ["days", "Дней подряд"], ["last_at", "Последнее наблюдение"],
] as const;

export default function AdAuditParallel({ ctx, run, include, exclude, excludeOus, onOpen, report, scopeFields, scopeChips }: {
  ctx: Ctx; run: string; include: boolean; exclude: readonly string[]; excludeOus: readonly string[];
  onOpen: (guid: string) => void; report: (r: { title: string; params: Record<string, unknown> }) => void;
  scopeFields: ReactNode; scopeChips: ComponentProps<typeof FilterBar>["chips"];
}) {
  const [sp, setSp] = useSearchParams();
  const q = sp.get("parallel_q")?.slice(0, 200) ?? "";
  const [sort, setSort] = useState<{ key: string; desc: boolean }>({ key: "hosts_n", desc: true });
  const columns = useAuditColumns("parallel", COLS);
  const filters = { ...columns.values, q: q.trim(), parallel_sort: sort.key, parallel_desc: sort.desc };
  const sourceScope = ctx.all ? "all" : ctx.current?.id ?? "";
  const list = useInfinite<AdParallelSession>("ada-parallel", [run, include, exclude, excludeOus, sourceScope, filters],
    (offset, limit) => api.adaudit.parallelSessions({ ...filters, run: run || undefined, include_inactive: include,
      exclude_group: exclude, exclude_ou: excludeOus, offset, limit }));
  const coverage = (list.extra?.coverage ?? []) as AdParallelSource[];
  const refreshing = list.initial || list.refreshing || columns.editing;
  const change = (value: string) => setSp((p) => {
    if (value) p.set("parallel_q", value.slice(0, 200)); else p.delete("parallel_q");
    return p;
  }, { replace: true });
  const chips = [...(q ? [{ id: "q", label: "Поиск · " + q, onRemove: () => change("") }] : []), ...(scopeChips ?? []), ...columns.chips];
  const reset = () => setSp((p) => {
    p.delete("parallel_q");
    p.delete("exclude_ou");
    columns.clear(p);
    return p;
  }, { replace: true });
  const threshold = String(columns.values.parallel_more ?? 2);
  return <>
    <FilterBar search={{ value: q, onChange: change, label: "Поиск по сеансам", placeholder: "Логин, ФИО или компьютер" }}
      primary={<label className="field">Компьютеров больше<select value={threshold} onChange={(e) => {
        const value = e.target.value;
        setSp((p) => { p.set("ada_parallel_parallel_more", value); return p; }, { replace: true });
      }}>
        {[...new Set(["2", "3", "5", "6", threshold])].sort((a, b) => Number(a) - Number(b)).map((value) =>
          <option value={value} key={value}>{value}</option>)}
      </select></label>} more={<>{scopeFields}{columns.controls}</>} moreActive={columns.chips.length + (scopeChips?.length ?? 0)}
      count={{ n: refreshing || list.error ? null : list.total, noun: ["запись", "записи", "записей"] }}
      chips={chips} onReset={reset} refreshing={refreshing} onRefresh={list.reload}
      report={{ disabled: refreshing || !!list.error, onClick: () => report({ title: "Параллельные сеансы", params: { ...filters, view: "parallel" } }) }} />
    <details className="card ada-logon-coverage">
      <summary className="small"><strong>Охват опросов KSC</strong>{coverage.length > 0 &&
        <span className="muted"> · Свежие срезы {num(coverage.filter((s) => s.fresh).length)} из {num(coverage.length)}</span>}</summary>
      <p className="small muted">Последние опросы источников могут быть сделаны в разное время. KSC обновляет список при синхронизации агентов. Для серии дней порог должен быть зафиксирован в одном опросе в каждые сутки UTC. Параллельные сеансы — повод проверить обстоятельства входов.</p>
      {coverage.length > 0 && <ul className="ada-dcs small">{coverage.map((src) => <li key={src.id}>
        <strong>{src.name}</strong><span>{src.polled_at ? fmt(src.polled_at) : "Нет успешного опроса"}{src.polled_at && !src.fresh && " · Срез устарел"}</span>
      </li>)}</ul>}
    </details>
    <div className="table-scroll" role="region" aria-label="Параллельные сеансы" tabIndex={0} aria-busy={refreshing}>
      {list.initial ? <SkelRows cols={HEADERS.length} /> : list.items.length ? <table className="table compact">
        <thead><tr>{HEADERS.map(([key, title]) => <SortTh key={key} k={key} label={title} sort={sort.key} desc={sort.desc}
          onSort={() => setSort((old) => ({ key, desc: old.key === key ? !old.desc : ["hosts_n", "days", "last_at"].includes(key) }))} />)}</tr></thead>
        <tbody>{list.items.map((row) => <tr key={row.id}>
          <td>{run && row.guid ? <button type="button" className="link-btn strong-link" onClick={() => onOpen(row.guid)}>{row.account}</button> : <strong>{row.account}</strong>}
            {row.name && <span className="sub">{row.name}</span>}{row.domain && <span className="sub muted">{row.domain}</span>}</td>
          <td className="mono">{num(row.hosts_n)}</td><td><CompactList items={row.hosts.map((host) => host.host)} label="Компьютеры" /></td>
          <td>{row.sources}</td><td className="mono">{num(row.days)}</td><td className="nowrap">{fmt(row.last_at)}</td>
        </tr>)}</tbody>
      </table> : !list.error && <Empty icon="users" title="Параллельных сеансов по условиям нет">
        {coverage.some((s) => s.fresh) ? "Можно уменьшить порог или уточнить фильтры." : "Нужен свежий успешный опрос пользователей KSC."}
      </Empty>}
    </div>
    <ListFoot list={list} />
  </>;
}
