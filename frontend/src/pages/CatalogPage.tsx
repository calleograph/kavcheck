import { useCallback, useEffect, useMemo, useState } from "react";
import { CompactList } from "../components/CompactList";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api, type ApiError, type CatalogItem, type CatalogState, type ScopedSource } from "../api";
import type { Ctx } from "../App";
import { FilterBar } from "../components/FilterBar";
import { useColumnFilters, type ColumnFilter } from "../components/ColumnFilters";
import { HostsDrawer, INSTALL_HOST_SORT_KEYS, type DrawerHost } from "../components/HostsDrawer";
import { Icon } from "../components/Icons";
import { ListFoot, VirtualRows, useInfinite, useKept, type Chunk } from "../components/Infinite";
import { useToast } from "../components/Toast";
import { QuickReportPanel } from "../components/QuickReport";
import { VdbCountBadge } from "../components/VdbBits";
import { Dock, Empty, SkelRows, SortTh } from "../components/ui";
import { selLabel, useSelection } from "../selection";
import { fmt, num, plural } from "../util";

/** Строка состояния каталога: когда построен, идёт ли сборка, ошибка; кнопка обновления для аналитика и администратора. */
export function CatalogStateLine({ state, sourceId, canRebuild, onRebuilt }: { state: CatalogState | null; sourceId?: string; canRebuild: boolean; onRebuilt?: (s: CatalogState) => void }) {
  const [busy, setBusy] = useState(false);
  const [toast, show] = useToast();
  if (!state) return null;
  const rebuild = async () => { setBusy(true); try { const s = await api.catalog.rebuild(sourceId); onRebuilt?.(s); show("Обновление каталога запрошено: обычно занимает до минуты"); } catch (e) { show((e as ApiError).message, "error"); } finally { setBusy(false); } };
  const building = state.status === "building" || (state.requested_at && (!state.started_at || state.requested_at > state.started_at));
  return (
    <span className="stamp catalog-state" role="status">
      {building ? <><span className="spin" aria-hidden />Каталог обновляется{state.status === "building" && state.progress ? `: ${state.progress}` : "…"}</>
        : state.built_at ? <><Icon name="clock" size={14} />Каталог построен {fmt(state.built_at)}</> : <><Icon name="clock" size={14} />Каталог ещё не построен</>}
      {state.error && <span className="err-text" title={state.error}> · {state.error.length > 80 ? state.error.slice(0, 80) + "…" : state.error}</span>}
      {canRebuild && !building && <button type="button" className="link-btn" onClick={rebuild} aria-busy={busy} disabled={busy}>Обновить</button>}
      {toast}
    </span>
  );
}

const PLATFORM_ICON: Record<string, string> = { Windows: "Win", Linux: "Linux" };

type Row = { item: CatalogItem; member?: boolean; self?: boolean };
const plural3 = (n: number) => plural(n, "компонент", "компонента", "компонентов");

/** Каталог: продукты источника. Без поиска — основные продукты, у семейства раскрываются связанные компоненты (php-xml, php-pear → PHP);
 *  с поиском — все совпадения с названием семейства. Отметки — выбор для проверки версий и отчёта (сохраняется между разделами);
 *  число компьютеров открывает список в боковой панели. */
const PRODUCT_COLUMNS: ColumnFilter[] = [
  { key: "product_name", label: "Название программы" },
  { key: "publisher_name", label: "Производитель" },
  { key: "branch_name", label: "Ветка версии" },
  { key: "versions_min", end: "versions_max", label: "Количество версий", type: "number" },
  { key: "latest", label: "Новейшая версия" },
  { key: "oldest", label: "Старейшая версия" },
  { key: "computers_min", end: "computers_max", label: "Количество компьютеров", type: "number" },
  { key: "vuln_state", label: "Известные уязвимости", options: [["known", "Есть"], ["none", "Нет"], ["pending", "Расчёт недоступен"], ["kev", "Есть в CISA KEV"]] },
  { key: "vuln_min", end: "vuln_max", label: "Количество уязвимостей", type: "number" },
];
const PUBLISHER_COLUMNS: ColumnFilter[] = [
  { key: "vendor_name", label: "Производитель" },
  { key: "products_min", end: "products_max", label: "Количество продуктов", type: "number" },
  { key: "top_product", label: "Название основного продукта" },
  { key: "largest_min", end: "largest_max", label: "Компьютеров у основного продукта", type: "number" },
];

export function CatalogView({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const navigate = useNavigate();
  const sid = sp.get("source") || (ctx.all ? "all" : ctx.current?.id ?? "");
  const scopedIds = sid === "all" ? ctx.sources.map((s) => s.id) : [sid];
  const srcName = ctx.sources.find((s) => s.id === sp.get("source"))?.name;
  const itemKey = (p: CatalogItem) => `${p.source_id ?? sid}|${p.key}`;
  const itemHref = (key: string, sourceId?: string) => `/software/p/${encodeURIComponent(key)}${sourceId ? `?source=${sourceId}` : ""}`;
  const sel = useSelection(sid ? ctx.me.user.id + ":" + sid : "");
  const [toast, show] = useToast();
  const [q, setQ] = useKept("catalog.q", sp.get("q") ?? "");
  const publisher = sp.get("publisher") ?? "";
  const [platform, setPlatform] = useKept("catalog.platform", "");
  const [components, setComponents] = useKept("catalog.components", false);
  const [all, setAll] = useKept("catalog.all", false);
  const [sort, setSort] = useKept("catalog.sort", "hosts"); const [desc, setDesc] = useKept("catalog.desc", true);
  const [applied, setApplied] = useState(q);
  const [tick, setTick] = useState(0);
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 300); return () => window.clearTimeout(t); }, [q]);
  const urlQ = sp.get("q");   // переход из поиска в верхней панели на уже открытый каталог
  useEffect(() => { if (urlQ !== null) setQ(urlQ); }, [urlQ]); // eslint-disable-line react-hooks/exhaustive-deps
  const columns = useColumnFilters("catalog", PRODUCT_COLUMNS);
  const [catalogReport, setCatalogReport] = useState(false);
  const grouped = !applied.trim() && !publisher && columns.key === "{}";
  const filters = { ...columns.values, q: applied, publisher, platform, components, all_hosts: all, roots: grouped };
  const list = useInfinite<CatalogItem>(`catalog:${sid}`, [applied, publisher, platform, components, all, sort, desc, tick, columns.key],
    (offset, limit) => api.catalog.list({ ...filters, sort, desc, offset, limit }, sid) as unknown as Promise<Chunk<CatalogItem>>);
  const extra = list.extra as { state?: CatalogState; states?: (CatalogState & ScopedSource)[] } | null;
  const states = extra?.states ?? [];
  const state = extra?.state ?? (states.some((s) => s.built_at) ? { status: "ready" as const } : states[0]) ?? null;
  // пока каталог строится — обновляем раз в 5 секунд
  const building = states.some((s) => s.status === "building" || s.status === "empty") || state?.status === "building" || state?.status === "empty";
  useEffect(() => { if (!building) return; const t = window.setInterval(() => setTick((x) => x + 1), 5000); return () => window.clearInterval(t); }, [building]);
  // раскрытые семейства и их состав
  const [open, setOpen] = useKept<string[]>(`catalog.open:${sid}`, []);
  const [members, setMembers] = useState<Record<string, CatalogItem[]>>({});
  const loadMembers = useCallback(async (ref: string) => {
    const cut = ref.indexOf("|");
    const sourceId = ref.slice(0, cut), key = ref.slice(cut + 1);
    const id = `${ref}|${all}`;
    if (members[id]) return members[id];
    const r = await api.catalog.list({ family: key, all_hosts: all, components: true, limit: 200 }, sourceId);
    setMembers((m) => ({ ...m, [id]: r.items.map((p) => ({ ...p, source_id: sid === "all" ? sourceId : p.source_id })) }));
    return r.items;
  }, [members, all, sid]);
  useEffect(() => { for (const k of open) void loadMembers(k).catch(() => undefined); }, [open, all]); // eslint-disable-line react-hooks/exhaustive-deps
  const rows = useMemo<Row[]>(() => list.items.flatMap((item) => {
    const m = grouped && item.family_size > 1 && open.includes(itemKey(item)) ? members[`${itemKey(item)}|${all}`] : undefined;
    return m ? [{ item }, { item, member: true, self: true }, ...m.map((x) => ({ item: x, member: true }))] : [{ item }];
  }), [list.items, open, members, grouped, all, sid]);
  const view = useMemo(() => ({ ...list, items: rows }), [list, rows]);
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(k === "hosts" || k === "versions"); } };
  const canEdit = ctx.me.user.role !== "viewer";
  const hostsKey = sp.get("hosts");
  const hostsSource = sp.get("hosts_source") ?? (sid === "all" ? ctx.current?.id : sid);
  const hostsAll = sp.has("hosts_active") ? false : all;
  const hostsVersion = sp.get("hosts_version") || undefined;
  const openHosts = (p: CatalogItem) => setSp((x) => { x.set("hosts", p.key); x.set("hn", p.name); x.set("hosts_source", p.source_id ?? sid); return x; });
  const pick = (p: CatalogItem) => ({ key: p.key, name: p.name, latest_version: p.latest_version });
  const toggleFamily = async (p: CatalogItem) => {
    try { const m = await loadMembers(itemKey(p)); sel.toggleFamily(pick(p), [pick(p), ...m.map(pick)]); } catch (e) { show((e as ApiError).message, "error"); }
  };
  const [auditReport, setAuditReport] = useState<Record<string, unknown> | null>(null); const [auditTitle, setAuditTitle] = useState(""); const [reportIds, setReportIds] = useState<string[]>([]);
  const report = () => {
    if (!sel.items.length) { setCatalogReport(true); return; }
    setAuditTitle("");
    setReportIds(scopedIds);
    const items = sel.items.map((e) => ({ kind: "product" as const, product_key: e.key, product_keys: e.family?.map((m) => m.key) ?? [],
      product_name: e.family && e.family.length > 1 ? `${e.name} и компоненты` : e.name, op: "any" as const, exclude: [], branches: [] }));
    setAuditReport({ items, include_inactive: all, active_days: null, group_contains: null });
  };
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Программа, пакет, производитель или вариант названия", label: "Поиск программы" }}
        primary={<select value={platform} onChange={(e) => setPlatform(e.target.value)} aria-label="Платформа"><option value="">Все платформы</option><option value="windows">Windows</option><option value="linux">Linux</option></select>}
        more={<>
          <label className="check"><input type="checkbox" className="switch" checked={components} onChange={(e) => setComponents(e.target.checked)} />Служебные компоненты</label>
          <label className="check"><input type="checkbox" className="switch" checked={all} onChange={(e) => setAll(e.target.checked)} />Учитывать давно не подключавшиеся компьютеры</label>
          {columns.controls}
          {publisher && canEdit && list.items.length > 0 && <div className="wide"><button type="button" className="link-btn" onClick={() => list.items.forEach((p) => { if (!sel.has(p.key)) sel.toggle(pick(p)); })}>Выбрать загруженные продукты ({list.items.length})</button></div>}
        </>}
        moreActive={columns.chips.length + Number(components) + Number(all)}
        chips={[...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(platform ? [{ id: "pl", label: `Платформа: ${platform === "linux" ? "Linux" : "Windows"}`, onRemove: () => setPlatform("") }] : []),
          ...(publisher ? [{ id: "pub", label: `Производитель: ${list.items[0]?.publisher || publisher}`, onRemove: () => setSp((p) => { p.delete("publisher"); p.delete("source"); return p; }) }] : []),
          ...(srcName ? [{ id: "src", label: srcName, onRemove: () => setSp((p) => { p.delete("source"); return p; }) }] : []), ...(components ? [{ id: "cmp", label: "Со служебными компонентами", onRemove: () => setComponents(false) }] : []), ...(all ? [{ id: "all", label: "Включая неактивные компьютеры", onRemove: () => setAll(false) }] : []), ...columns.chips]}
        onReset={() => { setQ(""); setPlatform(""); setComponents(false); setAll(false); setSp((p) => { p.delete("publisher"); p.delete("source"); p.delete("q"); columns.clear(p); return p; }); }}
        count={{ n: list.initial ? null : list.total, noun: sid === "all" ? ["позиция каталога", "позиции каталога", "позиций каталога"] : ["продукт", "продукта", "продуктов"] }} onRefresh={() => setTick((x) => x + 1)} refreshing={list.refreshing}
        report={canEdit ? { disabled: list.refreshing || columns.editing || q !== applied, onClick: report, title: sel.count ? "Отчёт по выбранным программам" : "Отчёт по всем программам текущего представления (поиск, производитель, платформа)" } : null} />
      {states.length ? <div className="row muted small fbar-note">
        {states.map((s) => <span key={s.source_id}>{s.source} · <CatalogStateLine state={s} sourceId={s.source_id} canRebuild={canEdit} onRebuilt={() => setTick((x) => x + 1)} /></span>)}
      </div> : <p className="muted small fbar-note"><CatalogStateLine state={state} sourceId={sid} canRebuild={canEdit} onRebuilt={() => setTick((x) => x + 1)} /></p>}
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      {state && state.status !== "ready" && !list.items.length && !list.loading && (
        <div className="card"><Empty icon="layers" title={state.status === "failed" ? "Каталог не построен" : "Каталог программ строится"}
          action={canEdit && state.status === "failed" ? <button className="btn" onClick={() => api.catalog.rebuild(sid === "all" ? states[0]?.source_id : sid).then(() => setTick((x) => x + 1))}><Icon name="refresh" />Повторить</button> : undefined}>
          {state.status === "failed" ? state.error : "Записи реестра KSC объединяются в продукты и ветки. Это происходит в фоне и обычно занимает до минуты; страница обновится сама."}
        </Empty></div>
      )}
      {(list.initial || list.items.length > 0 || state?.status === "ready") && (
        <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
          {list.initial ? <SkelRows cols={5} /> : (
            <table className="table virt catalog">
              <thead><tr>
                {canEdit && <th className="check"><span className="sr-only">Выбор</span></th>}
                <SortTh k="name" label="Программа" sort={sort} desc={desc} onSort={onSort} />
                <SortTh k="publisher" label="Производитель" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />
                <SortTh k="branches" label="Ветки" sort={sort} desc={desc} onSort={onSort} className="hide-sm col-branches" />
                <SortTh k="versions" label="Версий" sort={sort} desc={desc} onSort={onSort} className="num" />
                <SortTh k="latest" label="Новейшая / старейшая" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />
                <SortTh k="hosts" label="Компьютеров" sort={sort} desc={desc} onSort={onSort} className="num" />
                <SortTh k="vulnerabilities" label="Уязвимости" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />
                <th><span className="sr-only">Действия</span></th></tr></thead>
              <tbody>
                <VirtualRows list={view} colSpan={canEdit ? 9 : 8} estimate={46} row={({ item: p, member, self }) => {
                  const fam = !member && p.family_size > 1 && p.family_key === p.key;   // основной продукт семейства: отметка — весь набор
                  const checked = self ? sel.has(p.key) && !sel.hasFamily(p.key) : fam ? sel.hasFamily(p.key) : sel.has(p.key);
                  const partial = fam && !checked && (sel.has(p.key) || (members[`${itemKey(p)}|${all}`] ?? []).some((m) => sel.has(m.key)));
                  return (
                    <tr className={`${member ? "member" : ""} ${checked ? "sel" : ""}`}>
                      {canEdit && <td className="check"><input type="checkbox" checked={checked} ref={(el) => { if (el) el.indeterminate = !!partial; }}
                        aria-label={fam ? `Выбрать ${p.name} и ${p.family_size - 1} ${plural3(p.family_size - 1)}` : `Выбрать ${self ? `только ${p.name}` : p.name}`}
                        onChange={() => (fam ? void toggleFamily(p) : sel.toggle(pick(p)))} /></td>}
                      <td>{self ? <span className="muted small">только «{p.name}» — основной продукт</span> : <Link to={itemHref(p.key, p.source_id ?? (sp.get("source") || undefined))} className="strong-link">{p.name}</Link>}
                        {!self && <span className="sub">{p.platforms.map((x) => PLATFORM_ICON[x] ?? x).join(" · ")}{p.origin === "manual" ? " · исправлено вручную" : ""}{p.component ? " · служебный компонент" : ""}
                          {p.family_name && <> · компонент «<Link to={itemHref(p.family_key, p.source_id ?? (sp.get("source") || undefined))}>{p.family_name}</Link>»</>}</span>}
                        {!self && p.source && <span className="sub">{p.source}</span>}
                        {fam && !grouped && <span className="sub">основной продукт · {p.family_size - 1} {plural3(p.family_size - 1)}</span>}
                        {fam && grouped && <button type="button" className="fam-toggle" aria-expanded={open.includes(itemKey(p))} onClick={() => setOpen((o) => (o.includes(itemKey(p)) ? o.filter((k) => k !== itemKey(p)) : [...o, itemKey(p)]))}>
                          <Icon name="chevronD" size={14} />{p.family_size - 1} {plural3(p.family_size - 1)}</button>}</td>
                      <td className="small hide-sm">{self ? "" : p.publisher || <span className="muted">—</span>}</td>
                      <td className="hide-sm">{!self && <span className="branch-chips"><CompactList items={p.branches} max={5} sep=" " label="ветки" render={(b) => <span className="bchip" title={`${num(b.hosts)} комп.`}>{b.branch || "?"}</span>} /></span>}</td>
                      <td className="num">{self ? "" : num(p.versions_count)}</td>
                      <td className="mono small hide-sm">{self ? "" : <><span className="nowrap">{p.latest_version}</span>{p.oldest_version && p.oldest_version !== p.latest_version ? <span className="sub muted nowrap">{p.oldest_version}</span> : null}</>}</td>
                      <td className="num">{self ? "" : <button type="button" className="count-btn" onClick={() => openHosts(p)} title="Показать компьютеры">{num(p.hosts)}</button>}{!self && all && p.hidden_hosts > 0 && <span className="sub">{num(p.hidden_hosts)} неакт.</span>}</td>
                      <td className="hide-sm">{!self && (p.vuln_counts?.total ? <VdbCountBadge c={p.vuln_counts} productKey={p.key} sourceId={p.source_id ?? sid} />
                        : <span className="muted small" title={p.vuln_counts ? "Известных уязвимостей нет" : "Расчёт недоступен"}>{p.vuln_counts ? "0" : "—"}</span>)}</td>
                      <td className="actions">{canEdit && !self && <Link className="btn mini ghost row-act" to={`/reports?product=${encodeURIComponent(p.key)}&name=${encodeURIComponent(p.name)}${p.latest_version ? `&latest=${encodeURIComponent(p.latest_version)}` : ""}`} title={`Найти устаревшие версии: ${p.name}`} aria-label={`Найти устаревшие версии: ${p.name}`}><Icon name="target" size={15} /><span className="hide-xl-down">Проверить</span></Link>}</td>
                    </tr>);
                }} />
                {!list.items.length && !list.loading && state?.status === "ready" && <tr><td colSpan={9}><Empty icon="search" title="Ничего не найдено">Измените запрос или включите служебные компоненты и показ всех устройств.</Empty></td></tr>}
              </tbody>
            </table>)}
        </div>)}
      <ListFoot list={list} />
      {hostsKey && <HostsDrawer title={`Компьютеры: ${sp.get("hn") ?? hostsKey}`} lede={hostsAll ? "Все устройства, включая давно не подключавшиеся" : `Компьютеры, подключавшиеся к KSC за ${ctx.me.activity_days} сут`}
        listKey={`catalog-hosts:${hostsSource}:${hostsKey}`} deps={[hostsKey, hostsAll, hostsVersion]} activityDays={ctx.me.activity_days}
        sortKeys={INSTALL_HOST_SORT_KEYS} fetchPage={(offset, limit, order) => api.catalog.productHosts(hostsKey, { version: hostsVersion, all_hosts: hostsAll, sort: order.sort, desc: order.desc, offset, limit }, hostsSource).then((r) => ({ ...r, items: r.items.map((h) => ({ ...h, source_id: hostsSource })) })) as unknown as Promise<Chunk<DrawerHost>>}
        report={canEdit ? { onClick: (order) => { setAuditTitle(`Установки: ${sp.get("hn") ?? hostsKey}`); setReportIds(hostsSource ? [hostsSource] : scopedIds); setAuditReport({ items: [{ kind: "product" as const, product_key: hostsKey, product_keys: [], product_name: sp.get("hn") ?? hostsKey, op: hostsVersion ? "eq" as const : "any" as const, value: hostsVersion || null, exclude: [], branches: [] }], include_inactive: hostsAll, active_days: null, group_contains: null, install_host_sort: order.sort, install_host_desc: order.desc }); } } : null}
        onClose={() => setSp((x) => { x.delete("hosts"); x.delete("hn"); x.delete("hosts_source"); x.delete("hosts_active"); x.delete("hosts_version"); return x; })} />}
      {sel.count > 0 && <SelectionDock sel={sel} canEdit={canEdit} onCheck={() => navigate(`/reports?sel=1&source=${encodeURIComponent(sid)}`)} onReport={report} />}
      {catalogReport && <QuickReportPanel kind="quick_catalog" title="Каталог программ" options={{ scope: false }} canReport={canEdit}
        params={{ ...filters, view: "products", catalog_sort: sort, catalog_desc: desc }} sourceIds={scopedIds} activityDays={ctx.me.activity_days} onClose={() => setCatalogReport(false)} />}
      {auditReport && <QuickReportPanel kind="version_audit" title={(auditTitle || (sel.items.length ? `Установки: ${sel.items.map(selLabel).join(", ")}` : "Установки по текущим фильтрам")).slice(0, 120)} lede="Компьютеры, где установлены программы (любая версия)"
        params={auditReport} sourceIds={reportIds} options={{ scope: true }} activityDays={ctx.me.activity_days} canReport={canEdit} onClose={() => setAuditReport(null)} />}
      {toast}
    </>
  );
}

/** Панель выбранных программ: что выбрано и что с этим сделать. Выбор хранится по источнику и не теряется при переходах. */
export function SelectionDock({ sel, canEdit, onCheck, onReport }: { sel: ReturnType<typeof useSelection>; canEdit: boolean; onCheck: () => void; onReport: () => void }) {
  const shown = sel.items.slice(0, 3);
  return (
    <Dock label="Выбранные программы">
      <span className="dock-sel"><b>{num(sel.count)}</b> <span className="muted">{plural(sel.count, "программа", "программы", "программ")}:</span>
        {shown.map((e) => <span key={e.key} className="dock-chip">{selLabel(e)}<button type="button" aria-label={`Убрать ${e.name}`} onClick={() => sel.remove(e.key)}><Icon name="close" size={12} /></button></span>)}
        {sel.items.length > 3 && <span className="muted">и ещё {sel.items.length - 3}</span>}</span>
      {canEdit && <button className="btn mini primary" onClick={onCheck}><Icon name="target" size={15} />Проверить версии</button>}
      {canEdit && <button className="btn mini" onClick={onReport}><Icon name="file" size={15} />Сформировать отчёт</button>}
      <button className="btn mini icon" onClick={sel.clear} aria-label="Снять выбор"><Icon name="close" size={15} /></button>
    </Dock>
  );
}

export function PublishersView({ ctx }: { ctx: Ctx }) {
  const [, setSp] = useSearchParams();
  const scope = ctx.all ? "all" : ctx.current?.id;
  const columns = useColumnFilters("catalog_publishers", PUBLISHER_COLUMNS);
  const [report, setReport] = useState(false);
  const canReport = ctx.me.user.role !== "viewer";
  const [q, setQ] = useKept("publishers.q", ""); const [applied, setApplied] = useState(q);
  const [{ sort, desc }, setSort] = useKept("publishers.sort", { sort: "max_hosts", desc: true });
  const onSort = (k: string) => setSort({ sort: k, desc: sort === k ? !desc : k === "max_hosts" || k === "products" });
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 300); return () => window.clearTimeout(t); }, [q]);
  const list = useInfinite<ScopedSource & { publisher_key: string; publisher: string; products: number; top: string[]; max_hosts: number }>(`publishers:${scope}`, [applied, columns.key, sort, desc],
    (offset, limit) => api.catalog.publishers({ ...columns.values, q: applied, offset, limit, sort, desc }, scope) as unknown as Promise<Chunk<ScopedSource & { publisher_key: string; publisher: string; products: number; top: string[]; max_hosts: number }>>);
  const open = (key: string, sourceId?: string) => setSp((p) => { p.set("tab", "catalog"); p.set("publisher", key); if (sourceId) p.set("source", sourceId); return p; });
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Производитель или его программа", label: "Поиск производителя" }}
        more={columns.controls} moreActive={columns.chips.length}
        chips={[...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...columns.chips]}
        onReset={() => { setQ(""); setSp((p) => { columns.clear(p); return p; }); }} onRefresh={() => list.reload()} refreshing={list.refreshing}
        count={{ n: list.initial ? null : list.total, noun: scope === "all" ? ["позиция", "позиции", "позиций"] : ["производитель", "производителя", "производителей"] }}
        report={canReport ? { disabled: list.refreshing || columns.editing || q !== applied, onClick: () => setReport(true) } : null} />
      <p className="muted small fbar-note">Производители объединяются без учёта формы собственности: «Google LLC» и «Google Inc.» — один производитель. Показаны компьютеры, активные за {ctx.me.activity_days} сут.</p>
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={4} /> : (
          <table className="table virt">
            <thead><tr>
              <SortTh k="publisher" label="Производитель" sort={sort} desc={desc} onSort={onSort} />
              <SortTh k="products" label="Продуктов" sort={sort} desc={desc} onSort={onSort} className="num" />
              <SortTh k="top" label="Основные продукты" sort={sort} desc={desc} onSort={onSort} />
              <SortTh k="max_hosts" label="Компьютеров у самого распространённого" sort={sort} desc={desc} onSort={onSort} className="num" />
            </tr></thead>
            <tbody>
              <VirtualRows list={list} colSpan={4} estimate={38} row={(p) => (
                <tr className="clickable" onClick={() => open(p.publisher_key, p.source_id)}>
                  <td><button type="button" className="link-btn strong-link" onClick={() => open(p.publisher_key, p.source_id)}>{p.publisher}</button>{p.source && <span className="sub">{p.source}</span>}</td>
                  <td className="num">{num(p.products)}</td><td className="small"><CompactList items={p.top} label="продукты" /></td><td className="num">{num(p.max_hosts)}</td>
                </tr>)} />
              {!list.items.length && !list.loading && <tr><td colSpan={4}><Empty icon="search" title="Производители не найдены">Каталог пуст или запрос слишком узкий.</Empty></td></tr>}
            </tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
      {report && <QuickReportPanel kind="quick_catalog" title="Производители программ" options={{ scope: false }}
        params={{ ...columns.values, view: "publishers", q: applied, publisher_sort: sort, publisher_desc: desc }} sourceIds={ctx.all ? ctx.sources.map((s) => s.id) : scope ? [scope] : []}
        activityDays={ctx.me.activity_days} canReport={canReport} onClose={() => setReport(false)} />}
    </>
  );
}
