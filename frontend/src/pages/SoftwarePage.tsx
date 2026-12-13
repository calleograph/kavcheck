import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api, type Product, type ReportParams, type ScopedSourceError } from "../api";
import { NoSource, type Ctx } from "../App";
import { CountButton, FilterBar, FilterRange } from "../components/FilterBar";
import { HostsDrawer, INSTALL_HOST_SORT_KEYS, type DrawerHost, type PanelQuery } from "../components/HostsDrawer";
import { Icon } from "../components/Icons";
import { ExpandCell, ExpandTh, ExpandedRow, XGrid, XItem, useExpanded } from "../components/ExpandRow";
import { ListFoot, VirtualRows, useInfinite, useKept, type Chunk } from "../components/Infinite";
import { Dock, Empty, PageHead, SkelRows, SortTh, Tabs } from "../components/ui";
import { CatalogView, PublishersView } from "./CatalogPage";
import { OperatingSystemsView } from "./OperatingSystemsView";
import { fmtDate, num, plural } from "../util";

export { SortTh };

const installOrder = ({ sort, desc }: PanelQuery) => ({ install_host_sort: sort, install_host_desc: desc });
const reportHref = (params: ReportParams, title?: string, sourceIds: string[] = []) => `/reports?kind=software_hosts&params=${encodeURIComponent(JSON.stringify(params))}${title ? `&title=${encodeURIComponent(title)}` : ""}${sourceIds.length ? `&sources=${sourceIds.join(",")}` : ""}`;


type Tab = "catalog" | "publishers" | "registry" | "os";

/** Раздел «Программы»: каталог продуктов, производители, исходный реестр и операционные системы. */
export default function SoftwarePage({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const raw = sp.get("tab") ?? (sp.get("mode") === "registry" ? "registry" : "catalog");
  const tab: Tab = raw === "publishers" || raw === "registry" || raw === "os" ? raw : "catalog";
  if (!ctx.current) return <NoSource ctx={ctx} />;
  const scope = ctx.all ? "all" : ctx.current.id;
  return (
    <section>
      <PageHead title="Программы" lede={tab === "os" ? "Операционные системы, их версии и сборки на компьютерах KSC." : "Что установлено на компьютерах, каких версий и где. Каталог объединяет записи реестра KSC в продукты и ветки — выберите программу, чтобы увидеть версии и компьютеры или проверить устаревшие версии."} />
      <Tabs label="Вид" value={tab} onChange={(m) => setSp((p) => { p.set("tab", m); p.delete("mode"); if (m !== "catalog") p.delete("publisher"); return p; })}
        items={[{ id: "catalog", label: "Каталог" }, { id: "publishers", label: "Производители" }, { id: "registry", label: "Реестр KSC" }, { id: "os", label: "Операционные системы" }]} />
      {tab === "catalog" ? <CatalogView key={sp.get("source") ?? scope} ctx={ctx} /> : tab === "publishers" ? <PublishersView key={scope} ctx={ctx} />
        : tab === "os" ? <OperatingSystemsView key={scope} ctx={ctx} scope={scope} /> : <Registry key={scope} ctx={ctx} />}
    </section>
  );
}

const REGISTRY_COLUMNS = { first_from: "", first_to: "", installs_min: "", installs_max: "", computers_min: "", computers_max: "" };
const REGISTRY_COLUMN_LABELS = { first_from: "Впервые в сети с", first_to: "Впервые в сети по", installs_min: "Установок от", installs_max: "Установок до",
  computers_min: "Компьютеров от", computers_max: "Компьютеров до" };

function Registry({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const navigate = useNavigate();
  const sid = ctx.current?.id ?? "";
  const scope = ctx.all ? "all" : sid;
  const sourceIds = ctx.all ? ctx.sources.map((s) => s.id) : [sid];
  const pkey = (p: Product) => `${p.source_id ?? sid}|${p.product_id}`;
  const [q, setQ] = useKept("registry.q", sp.get("q") ?? ""); const [publisher, setPublisher] = useKept("registry.publisher", ""); const [version, setVersion] = useKept("registry.version", "");
  const [platform, setPlatform] = useKept("registry.platform", "");
  const [installedOnly, setInstalledOnly] = useKept("registry.installed", true);
  const [all, setAll] = useKept("registry.all", false);
  const [columns, setColumns] = useKept("registry.columns", REGISTRY_COLUMNS);
  const setColumn = (key: keyof typeof REGISTRY_COLUMNS, value: string) => setColumns({ ...columns, [key]: value });
  const columnChips = (Object.keys(REGISTRY_COLUMNS) as (keyof typeof REGISTRY_COLUMNS)[]).filter((key) => columns[key]).map((key) => ({
    id: key, label: `${REGISTRY_COLUMN_LABELS[key]}: ${columns[key]}`, onRemove: () => setColumn(key, ""),
  }));
  const [sort, setSort] = useKept("registry.sort", "name"); const [desc, setDesc] = useKept("registry.desc", false);
  const [applied, setApplied] = useState({ q, publisher, version });
  // отмеченные записи реестра живут весь сеанс: после карточки компьютера выбор и открытая панель на месте
  const [selected, setSelected] = useKept<Record<string, Product>>(`registry.sel:${scope}`, {});
  const ex = useExpanded<string>();
  useEffect(() => { const t = window.setTimeout(() => setApplied({ q, publisher, version }), 350); return () => window.clearTimeout(t); }, [q, publisher, version]);
  const list = useInfinite<Product>(`registry:${scope}`, [applied, platform, installedOnly, all, sort, desc, columns],
    (offset, limit) => api.software.registry({ ...applied, ...columns, platform, installed_only: installedOnly, all_hosts: all, sort, desc, offset, limit }, scope) as unknown as Promise<Chunk<Product>>);
  const toggle = (p: Product) => setSelected((s) => { const n = { ...s }; const k = pkey(p); if (n[k]) delete n[k]; else n[k] = p; return n; });
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(false); } };
  const ids = Object.keys(selected);
  const picked: Record<string, number[]> = {};
  for (const p of Object.values(selected)) (picked[p.source_id ?? sid] ??= []).push(p.product_id);
  const params: ReportParams = { product_sources: picked, include_inactive: all };
  const filterParams: ReportParams = { ...params, registry_view: true, installed_only: installedOnly,
    first_from: columns.first_from || undefined, first_to: columns.first_to || undefined,
    installs_min: columns.installs_min ? Number(columns.installs_min) : undefined, installs_max: columns.installs_max ? Number(columns.installs_max) : undefined,
    computers_min: columns.computers_min ? Number(columns.computers_min) : undefined, computers_max: columns.computers_max ? Number(columns.computers_max) : undefined,
    registry_q: applied.q || undefined, name_like: applied.q ? undefined : "%", publisher_contains: applied.publisher,
    version_prefix: applied.version, platform: platform || null };
  const reportIds = ids.length ? Object.keys(picked) : sourceIds;
  const errors = (list.extra as { source_errors?: ScopedSourceError[] } | null)?.source_errors;
  const recSource = sp.get("rec_source") ?? sid;
  const rec = sp.get("rec"); const found = sp.get("found");
  const setParam = (k: string, v: string | null, extra: Record<string, string> = {}) => setSp((x) => { if (v === null) { x.delete(k); Object.keys(extra).forEach((e) => x.delete(e)); } else { x.set(k, v); Object.entries(extra).forEach(([e, ev]) => x.set(e, ev)); } return x; });
  const openRecord = (p: Product) => setParam("rec", String(p.product_id), { rn: `${p.name} ${p.version}`, rec_source: p.source_id ?? sid });
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Название или часть названия", label: "Поиск по названию" }}
        primary={<select value={platform} onChange={(e) => setPlatform(e.target.value)} aria-label="Платформа"><option value="">Все платформы</option><option value="windows">Windows</option><option value="linux">Linux</option></select>}
        more={<>
          <FilterRange label="Установок" type="number" min={0} from={columns.installs_min} to={columns.installs_max}
            onFrom={(v) => setColumn("installs_min", v)} onTo={(v) => setColumn("installs_max", v)} />
          <FilterRange label="Компьютеров" type="number" min={0} from={columns.computers_min} to={columns.computers_max}
            onFrom={(v) => setColumn("computers_min", v)} onTo={(v) => setColumn("computers_max", v)} />
          <FilterRange label="Впервые в сети (UTC)" type="date" from={columns.first_from} to={columns.first_to}
            onFrom={(v) => setColumn("first_from", v)} onTo={(v) => setColumn("first_to", v)} />
          <label className="field">Производитель<input value={publisher} onChange={(e) => setPublisher(e.target.value)} placeholder="Например, *Adobe*" /></label>
          <label className="field">Версия начинается с<input value={version} onChange={(e) => setVersion(e.target.value)} placeholder="Например, 7.4" className="mono" /></label>
          <label className="check"><input type="checkbox" className="switch" checked={installedOnly} onChange={(e) => setInstalledOnly(e.target.checked)} />Только установленные</label>
          <label className="check"><input type="checkbox" className="switch" checked={all} onChange={(e) => setAll(e.target.checked)} />Учитывать давно не подключавшиеся компьютеры</label>
        </>}
        moreActive={[publisher, version, !installedOnly ? "1" : "", all ? "1" : ""].filter(Boolean).length + columnChips.length}
        chips={[...columnChips, ...(q ? [{ id: "q", label: `Название: ${q}`, onRemove: () => setQ("") }] : []), ...(platform ? [{ id: "pl", label: `Платформа: ${platform === "linux" ? "Linux" : "Windows"}`, onRemove: () => setPlatform("") }] : []),
          ...(publisher ? [{ id: "pub", label: `Производитель: ${publisher}`, onRemove: () => setPublisher("") }] : []), ...(version ? [{ id: "ver", label: `Версия: ${version}…`, onRemove: () => setVersion("") }] : []),
          ...(!installedOnly ? [{ id: "inst", label: "Включая удалённые программы", onRemove: () => setInstalledOnly(true) }] : []), ...(all ? [{ id: "all", label: "Включая неактивные компьютеры", onRemove: () => setAll(false) }] : [])]}
        onReset={() => { setQ(""); setPlatform(""); setPublisher(""); setVersion(""); setInstalledOnly(true); setAll(false); setColumns(REGISTRY_COLUMNS); }}
        count={{ n: list.initial || (errors?.length && list.total === 0) ? null : list.total, noun: ["запись реестра", "записи реестра", "записей реестра"] }}
        report={ctx.me.user.role !== "viewer" ? { onClick: () => navigate(reportHref(ids.length ? params : filterParams,
          ids.length ? `Компьютеры с выбранными версиями (${ids.length})` : "Реестр KSC: установки по текущим фильтрам", reportIds)),
          title: ids.length ? "Отчёт по отмеченным версиям" : "Отчёт по программам с текущими фильтрами" } : null} />
      {errors?.length ? <div className="alert warn" role="status"><Icon name="alert" /><div className="alert-body">Данные неполные. Не ответили источники: {errors.map((e) => e.source).join(", ")}.</div></div> : null}
      <p className="muted small fbar-note">Одна строка — запись реестра KSC как есть. «Установок» и «Компьютеров» — на компьютерах, {all ? "включая давно не подключавшиеся" : `активных за ${ctx.me.activity_days} сут`}. Отметьте версии, чтобы найти компьютеры.</p>
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={6} /> : (
          <table className="table virt">
            <thead><tr>
              <th className="check"><span className="sr-only">Выбор</span></th><ExpandTh />
              <SortTh k="name" label="Программа" sort={sort} desc={desc} onSort={onSort} />
              <SortTh k="version" label="Версия" sort={sort} desc={desc} onSort={onSort} />
              <SortTh k="publisher" label="Производитель" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />
              <SortTh k="installs" label="Установок" sort={sort} desc={desc} onSort={onSort} className="num" />
              <SortTh k="hosts" label="Компьютеров" sort={sort} desc={desc} onSort={onSort} className="num" />
              <SortTh k="first_seen" label="Впервые в сети" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /></tr></thead>
            <VirtualRows group list={list} colSpan={8} estimate={46} row={(p) => (
              <>
                <tr className={selected[pkey(p)] ? "sel" : ""}>
                  <td className="check"><input type="checkbox" checked={!!selected[pkey(p)]} onChange={() => toggle(p)} aria-label={`Выбрать ${p.name} ${p.version}`} disabled={!p.installs} /></td>
                  <ExpandCell id={`s${pkey(p)}`} open={ex.has(pkey(p))} onToggle={() => ex.toggle(pkey(p))} label={`${p.name} ${p.version}`} />
                  <td><button type="button" className="link-btn strong-link" onClick={() => p.hosts ? openRecord(p) : ex.toggle(pkey(p))}
                    aria-expanded={p.hosts ? undefined : ex.has(pkey(p))}>{p.name}</button><span className="sub">{[p.platform, p.source].filter(Boolean).join(" · ")}</span></td>
                  <td><button type="button" className="link-btn mono" onClick={() => p.hosts ? openRecord(p) : ex.toggle(pkey(p))}
                    aria-label={`Версия ${p.name} ${p.version || "не указана"}`}>{p.version || "—"}</button>{p.upstream_version !== p.version && <span className="sub mono">upstream {p.upstream_version}</span>}</td>
                  <td className="small hide-sm">{p.publisher || <span className="muted">—</span>}</td>
                  <td className="num"><CountButton n={p.installs} onClick={() => openRecord(p)} label={`Компьютеры и установки · ${p.name} ${p.version}`} /></td>
                  <td className="num"><CountButton n={p.hosts} onClick={() => openRecord(p)} label={`Показать компьютеры · ${p.name} ${p.version}`} /></td>
                  <td className="nowrap small hide-sm">{fmtDate(p.first_seen)}</td>
                </tr>
                <ExpandedRow id={`s${pkey(p)}`} open={ex.has(pkey(p))} colSpan={8}>
                  <XGrid>
                    <XItem label="Запись реестра KSC">{p.name}</XItem><XItem label="Платформа">{p.platform}</XItem><XItem label="Версия в реестре"><span className="mono">{p.version}</span></XItem>
                    <XItem label="Версия разработчика (сравниваемая)">{p.upstream_version !== p.version ? <span className="mono">{p.upstream_version}</span> : "совпадает с версией в реестре"}</XItem>
                    <XItem label="Производитель">{p.publisher}</XItem><XItem label="Впервые обнаружена">{fmtDate(p.first_seen)}</XItem>
                    <XItem label="Установок и компьютеров">{num(p.installs)} установок на {num(p.hosts)} компьютерах{!p.installs ? " (программа удалена)" : ""}</XItem><XItem label="Идентификатор записи"><span className="mono">{p.product_id}</span></XItem>
                  </XGrid>
                  <p className="pt-note">Версия пакета не обязательно равна версии работающей программы. Компьютеры с этой версией — по числу в строке (правая панель).</p>
                </ExpandedRow>
              </>)} />
            {!list.items.length && !list.loading && <tbody><tr><td colSpan={8}><Empty icon="search" title={errors?.length ? "Нет данных для полного списка" : "Ничего не найдено"}>{errors?.length ? "Повторите запрос после восстановления источников." : "Измените название, производителя или версию. Уберите «Только установленные», чтобы увидеть и удалённые программы."}</Empty></td></tr></tbody>}
          </table>)}
      </div>
      <ListFoot list={list} />
      {ids.length > 0 && (
        <Dock label="Выбранные версии">
          <span><b>{ids.length}</b> <span className="muted">{plural(ids.length, "версия выбрана", "версии выбраны", "версий выбрано")}</span></span>
          <button className="btn mini primary" onClick={() => setParam("found", "1")}><Icon name="monitor" size={15} />Найти компьютеры</button>
          {ctx.me.user.role !== "viewer" && <button className="btn mini" onClick={() => navigate(reportHref(params, undefined, reportIds))}><Icon name="file" size={15} />Отчёт</button>}
          <button className="btn mini icon" onClick={() => setSelected({})} aria-label="Снять выбор"><Icon name="close" size={15} /></button>
        </Dock>
      )}
      {rec && <HostsDrawer sortKeys={INSTALL_HOST_SORT_KEYS} title={sp.get("rn") ?? "Запись реестра"} lede={all ? "Все устройства с этой записью реестра KSC" : `Компьютеры, активные за ${ctx.me.activity_days} сут`} listKey={`registry-rec:${recSource}:${rec}`} deps={[rec, recSource, all]} activityDays={ctx.me.activity_days}
        fetchPage={(offset, limit, order) => api.software.hosts({ product_ids: [Number(rec)], include_inactive: all, ...installOrder(order) }, offset, limit, recSource) as unknown as Promise<Chunk<DrawerHost>>}
        report={ctx.me.user.role !== "viewer" ? { onClick: (order) => navigate(reportHref({ product_ids: [Number(rec)], include_inactive: all, ...installOrder(order) }, `Компьютеры: ${sp.get("rn") ?? "запись реестра"}`, [recSource])) } : null}
        onClose={() => setParam("rec", null, { rn: "", rec_source: "" })} />}
      {found && ids.length > 0 && <HostsDrawer sortKeys={INSTALL_HOST_SORT_KEYS} title={`Компьютеры с выбранными версиями (${ids.length})`}
        lede={<>Установки отмеченных записей реестра; {all ? "все устройства" : `подключавшиеся к KSC за ${ctx.me.activity_days} сут`}.</>}
        listKey={`registry-found:${scope}:${ids.join(",")}:${all}`} multiSource={reportIds.length > 1} versions deps={[ids, all]} activityDays={ctx.me.activity_days}
        fetchPage={(offset, limit, order) => api.software.hosts({ ...params, ...installOrder(order) }, offset, limit, scope) as unknown as Promise<Chunk<DrawerHost>>}
        report={ctx.me.user.role !== "viewer" ? { onClick: (order) => navigate(reportHref({ ...params, ...installOrder(order) }, `Компьютеры с выбранными версиями (${ids.length})`, reportIds)) } : null}
        onClose={() => setParam("found", null)} />}
    </>
  );
}
