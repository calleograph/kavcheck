import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type OsRelease, type OsSnapshot } from "../api";
import type { Ctx } from "../App";
import { ColumnFilters, columnFilterChips, useColumnFilters, type ColumnFilter } from "../components/ColumnFilters";
import { CountButton, FilterBar } from "../components/FilterBar";
import { HostsDrawer, type PanelQuery } from "../components/HostsDrawer";
import { ListFoot, VirtualRows, useInfinite, useKept, usePanel } from "../components/Infinite";
import { QuickReportPanel } from "../components/QuickReport";
import { Empty, SkelRows, SortTh } from "../components/ui";
import { fmt } from "../util";

const PLATFORMS = [["windows", "Windows"], ["linux", "Linux"], ["other", "Другая"]] as const;
const RELEASE_FILTERS: ColumnFilter[] = [
  { key: "os_name", label: "Название ОС" },
  { key: "os_version", label: "Версия" },
  { key: "os_build", label: "Сборка" },
  { key: "computers_min", end: "computers_max", label: "Компьютеров", type: "number" },
];
const HEADERS = [["name", "Операционная система"], ["version", "Версия"], ["build", "Сборка"], ["platform", "Платформа"], ["computers", "Компьютеров"]] as const;
const HOST_FILTERS = [
  ["ip", "IP-адрес", 200],
  ["host_group", "Группа KSC", 200],
  ["connected_from", "Подключение к KSC", "date", "connected_to"],
] as const;
const HOST_SOURCE = ["source_name", "Источник", 200] as const;
type OsFilters = Record<string, string | number | boolean>;
type Report = { title: string; params: Record<string, unknown> };
const releaseKey = (row: OsRelease) => JSON.stringify([row.name, row.version, row.build, row.platform]);
const releaseLabel = (row: OsRelease) => [row.name || "ОС не указана", row.version, row.build && `сборка ${row.build}`].filter(Boolean).join(" · ");

export function OperatingSystemsView({ ctx, scope }: { ctx: Ctx; scope: string }) {
  const [, setSp] = useSearchParams();
  const [q, setQ] = useKept("os.q", "");
  const [applied, setApplied] = useState(q.trim());
  const [platform, setPlatform] = useKept("os.platform", "");
  const [allHosts, setAllHosts] = useKept("os.allHosts", false);
  const [{ sort, desc }, setSort] = useKept("os.sort", { sort: "computers", desc: true });
  const [release, setRelease] = usePanel<OsRelease>(`os-release:${scope}`);
  const [report, setReport] = useState<Report | null>(null);
  const closeReport = useCallback(() => setReport(null), []);
  const closeRelease = useCallback(() => setRelease(null), [setRelease]);
  const columns = useColumnFilters("os", RELEASE_FILTERS);
  const sourceIds = scope === "all" ? ctx.sources.filter((s) => s.is_active).map((s) => s.id) : [scope];
  const canReport = ctx.me.user.role !== "viewer";
  useEffect(() => {
    const timer = window.setTimeout(() => setApplied(q.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [q]);

  const filters = { ...columns.values, q: applied, platform, all_hosts: allHosts };
  const list = useInfinite<OsRelease>(`catalog-os:${scope}`, [filters, sort, desc, sourceIds, ctx.me.activity_days],
    async (offset, limit) => {
      const data = await api.catalog.os({ ...filters, sort, desc, offset, limit }, scope);
      return { ...data, items: data.items.map((row) => ({ ...row, key: releaseKey(row) })) };
    });
  const states = (list.extra?.states ?? []) as OsSnapshot[];
  const pending = applied !== q.trim() || columns.editing || list.initial || list.refreshing;
  const chips = [
    ...(q ? [{ id: "q", label: `Поиск · ${q}`, onRemove: () => setQ("") }] : []),
    ...(platform ? [{ id: "platform", label: `Платформа · ${PLATFORMS.find(([k]) => k === platform)?.[1]}`, onRemove: () => setPlatform("") }] : []),
    ...(allHosts ? [{ id: "all", label: "Включая давно не подключавшиеся", onRemove: () => setAllHosts(false) }] : []),
    ...columns.chips,
  ];
  return <>
    <FilterBar search={{ value: q, onChange: (value) => setQ(value.slice(0, 200)), label: "Поиск по ОС", placeholder: "Название ОС, версия или сборка" }}
      primary={<select aria-label="Платформа" value={platform} onChange={(e) => setPlatform(e.target.value)}>
        <option value="">Все платформы</option>{PLATFORMS.map(([key, label]) => <option value={key} key={key}>{label}</option>)}
      </select>}
      more={<>{columns.controls}<label className="check"><input type="checkbox" className="switch" checked={allHosts}
        onChange={(e) => setAllHosts(e.target.checked)} />Учитывать давно не подключавшиеся компьютеры</label></>}
      moreActive={columns.chips.length + Number(allHosts)} chips={chips}
      onReset={() => { setQ(""); setPlatform(""); setAllHosts(false); setSp((p) => { columns.clear(p); return p; }, { replace: true }); }}
      count={{ n: pending || list.error ? null : list.total, noun: ["конфигурация ОС", "конфигурации ОС", "конфигураций ОС"] }}
      onRefresh={list.reload} refreshing={pending}
      report={canReport ? { disabled: pending || !!list.error, onClick: () => setReport({ title: "Операционные системы и сборки",
        params: { view: "os", ...filters, os_sort: sort, os_desc: desc } }) } : null} />
    <div className="row wrap tight muted small fbar-note">
      <span>{allHosts ? "Все компьютеры" : `Компьютеры, активные за ${ctx.me.activity_days} сут.`}</span>
      {states.map((source) => <span key={source.source_id}>· {source.source} · {source.built_at ? fmt(source.built_at) : "Снимок ещё не готов"}</span>)}
    </div>
    <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`} role="region" aria-label="Список операционных систем" tabIndex={0} aria-busy={pending}>
      {list.initial ? <SkelRows cols={HEADERS.length} /> : list.items.length ? <table className="table compact virt">
        <thead><tr>{HEADERS.map(([key, label]) => <SortTh key={key} k={key} label={label} sort={sort} desc={desc}
          className={key === "computers" ? "num" : undefined} onSort={() => setSort({ sort: key, desc: sort === key ? !desc : key === "computers" })} />)}</tr></thead>
        <tbody><VirtualRows list={list} colSpan={HEADERS.length} row={(row) => <tr>
          <td><button type="button" className="link-btn strong-link" onClick={() => setRelease(row)}>{row.name || "ОС не указана"}</button></td>
          <td className="mono">{row.version ? <button type="button" className="link-btn mono" onClick={() => setRelease(row)}
            aria-label={`Компьютеры с ОС ${releaseLabel(row)}`}>{row.version}</button> : "—"}</td>
          <td className="mono">{row.build ? <button type="button" className="link-btn mono" onClick={() => setRelease(row)}
            aria-label={`Компьютеры со сборкой ${row.build} · ${row.name || "ОС не указана"}`}>{row.build}</button> : "—"}</td>
          <td>{PLATFORMS.find(([key]) => key === row.platform)?.[1] ?? "—"}</td>
          <td className="num"><CountButton n={row.computers} onClick={() => setRelease(row)} label={`Компьютеры с ОС ${releaseLabel(row)}`} /></td>
        </tr>} /></tbody>
      </table> : !list.error && <Empty icon="monitor" title="Операционные системы не найдены">
        {states.length && states.every((s) => !s.built_at) ? "Список появится после подготовки снимка компьютеров KSC." : "Уточните фильтры или увеличьте охват компьютеров."}
      </Empty>}
    </div>
    <ListFoot list={list} />
    {release && <OsHostsDrawer key={releaseKey(release)} ctx={ctx} scope={scope} release={release} filters={filters}
      onClose={closeRelease} onReport={canReport ? setReport : undefined} />}
    {report && <QuickReportPanel kind="quick_catalog" params={report.params} title={report.title} activityDays={ctx.me.activity_days}
      canReport={canReport} options={{ scope: false }} sourceIds={sourceIds} onClose={closeReport} />}
  </>;
}

function OsHostsDrawer({ ctx, scope, release, filters, onClose, onReport }: { ctx: Ctx; scope: string; release: OsRelease; filters: OsFilters;
  onClose: () => void; onReport?: (report: Report) => void }) {
  const multiSource = scope === "all";
  const filterColumns = multiSource ? [...HOST_FILTERS, HOST_SOURCE] : HOST_FILTERS;
  const [values, setValues] = useState<Record<string, string>>({});
  const [applied, setApplied] = useState(values);
  useEffect(() => {
    const timer = window.setTimeout(() => setApplied(values), 250);
    return () => window.clearTimeout(timer);
  }, [values]);
  const setColumn = (key: string, value: string) => setValues((prev) => {
    const next = { ...prev };
    if (value) next[key] = value; else delete next[key];
    return next;
  });
  const chips = columnFilterChips(filterColumns, values, setColumn);
  const params = { ...filters, ...applied, release_name: release.name, release_version: release.version,
    release_build: release.build, release_platform: release.platform };
  return <HostsDrawer title={`Компьютеры · ${releaseLabel(release)}`} listKey={`catalog-os-hosts:${scope}:${releaseKey(release)}`}
    deps={[params]} multiSource={multiSource} showOs={false} showOwner={false} activityDays={ctx.me.activity_days} onClose={onClose} search="Имя компьютера"
    sortKeys={{ name: "name", group: "group", source: "source", last_connected: "last_connected" }}
    filters={{ more: <ColumnFilters columns={filterColumns} values={values} onChange={setColumn} />, moreActive: chips.length, chips, onReset: () => setValues({}) }}
    fetchPage={async (offset, limit, query) => {
      const data = await api.catalog.osHosts({ ...params, host_name: query.q.slice(0, 200), sort: query.sort, desc: query.desc, offset, limit }, scope);
      return { ...data, items: data.items.map((host) => ({ ...host, os: host.os_name })) };
    }}
    report={onReport ? { disabled: applied !== values, onClick: (query: PanelQuery) => onReport({
      title: `Компьютеры · ${releaseLabel(release)}`, params: { ...params, view: "os_hosts", host_name: query.q.slice(0, 200), os_sort: query.sort, os_desc: query.desc },
    }) } : null} />;
}
