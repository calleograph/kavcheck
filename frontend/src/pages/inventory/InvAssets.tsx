/** Реестр оборудования: отбор в адресной строке (возврат из карточки сохраняет фильтры и место), сохранённые фильтры, группировка, массовые операции, создание карточек из KSC, отчёт по выборке. */
import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import type { ApiError } from "../../api";
import type { Ctx } from "../../App";
import { ConfirmDialog, Modal } from "../../components/Dialogs";
import { ExpandCell, ExpandedRow, ExpandTh, useExpanded, XGrid, XItem } from "../../components/ExpandRow";
import { FilterBar, ReportButton } from "../../components/FilterBar";
import HostOwnerActions from "../../components/HostOwnerActions";
import { Icon } from "../../components/Icons";
import { ListFoot, VirtualRows, useInfinite, type Chunk } from "../../components/Infinite";
import { CheckAll } from "../../components/QuickReport";
import { useToast } from "../../components/Toast";
import { Dock, Empty, SkelRows, SortTh } from "../../components/ui";
import { fmtDate, isCalendarDate, num, plural } from "../../util";
import { InvZoneSelect, KscBadge, LocCell, LocationPicker, PersonPicker, RefSelect, StBadge, GAP_FIELDS, refsOf, shortLabel, useInv } from "./InvBits";
import { InvBulkEdit, filtersForBulk, toggleAssetMarks, type BulkMode } from "./InvBulkEdit";
import { columnFilterChips, ColumnFilters } from "../../components/ColumnFilters";
import { InvLogonImport } from "./InvLogonImport";
import { useInvReport } from "./InvReport";
import { AssetViews } from "./InvAssetViews";
import "./InvAssets.css";
import { FILTER_KEYS, QUALITY, inv, type Asset, type BulkSelection, type Group, type KscHost } from "./invApi";

const GROUP_BY: [string, string][] = [["", "Без группировки"], ["type", "Тип"], ["cls", "Класс"], ["manufacturer", "Производитель"], ["model", "Модель"], ["status", "Статус"], ["location", "Местоположение"],
  ["dept", "Подразделение"], ["branch", "Филиал"], ["zone", "Зона ответственности"], ["user", "Пользователь"], ["owner", "Владелец"], ["resp", "Ответственный"], ["mol", "МОЛ"], ["supplier", "Поставщик"]];
const GROUP_PARAM: Record<string, string> = { type: "type_id", cls: "cls", manufacturer: "manufacturer_id", model: "model_id", status: "status_id", location: "exact_location", dept: "dept_id", branch: "branch_id",
  zone: "zone_id", user: "exact_user", owner: "exact_owner", resp: "exact_resp", mol: "exact_mol", supplier: "supplier_id" };
const PAGE_SIZE = 100;
const EMPTY_MARKS: ReadonlySet<number> = new Set();
const AssetForm = lazy(() => import("./InvAsset").then(m => ({ default: m.AssetForm })));
const enabled = (v: string) => ["1", "true", "yes"].includes(v.toLowerCase());
const ASSET_COLUMNS = [
  ["inv_no_q", "Инвентарный или бухгалтерский номер", 120],
  ["asset_name_q", "Наименование или имя компьютера", 200],
  ["serial_q", "Серийный номер", 120],
  ["loc_detail_q", "Уточнение местоположения", 200],
  ["city_q", "Учётный город", 200],
  ["resp_q", "Ответственный", 200],
  ["installed_component", "Компонент Windows, системное ПО KSC или KB", 200],
  ["warranty_from", "Гарантия", "date", "warranty_to"],
] as const;

function assetCell(a: Asset, key: string, today: string) {
  switch (key) {
    case "status": return <StBadge st={a.st_cls} label={a.status} />;
    case "location": return <><LocCell path={a.location || a.account_city || ""} detail={a.loc_detail} />{a.zone && <span className="sub">{a.zone}</span>}</>;
    case "resp": return a.resp ? <>{a.resp}{a.account_city && <span className="muted"> ({a.account_city})</span>}</> : <span className="muted">—</span>;
    case "user": return a.user || <span className="muted">—</span>;
    case "serial": return a.serial || "—";
    case "warranty": return a.warranty_until ? <span className={a.warranty_until < today ? "muted" : ""}>{fmtDate(a.warranty_until)}</span> : "—";
    default: return a.props_text[key.slice(2)] ?? "";
  }
}

export default function InvAssets({ ctx }: { ctx: Ctx }) {
  const { meta, can, locs } = useInv();
  const [sp, setSp] = useSearchParams();
  const nav = useNavigate();
  const f = useMemo(() => {
    const values: Record<string, string> = Object.fromEntries(FILTER_KEYS.map((k) => [k, sp.get(k) ?? ""]).concat([...sp.entries()].filter(([k]) => k.startsWith("p."))));
    for (const key of ["warranty_from", "warranty_to"]) if (!isCalendarDate(values[key])) values[key] = "";
    return values;
  }, [sp]);
  const [q, setQ] = useState(f.q);
  useEffect(() => setQ(f.q), [f.q]);
  const set = useCallback((kv: Record<string, string | null>) => {
    const next = new URLSearchParams(window.location.search);
    for (const [k, v] of Object.entries(kv)) { if (v) next.set(k, v); else next.delete(k); }
    setSp(next, { replace: true });
  }, [setSp]);
  useEffect(() => {
    if (q === f.q) return;
    const t = window.setTimeout(() => set({ q }), 350);
    return () => window.clearTimeout(t);
  }, [q, f.q, set]);
  const duplicate = f.quality === "duplicate_serial";
  const sort = sp.get("sort") ?? (duplicate ? "serial" : "inv_no"), desc = sp.get("desc") === "1", groupBy = sp.get("group") ?? "";
  const expanded = useExpanded<number>();
  const params = useMemo(() => Object.fromEntries(Object.entries(f).filter(([, v]) => v)), [f]);
  const list = useInfinite<Asset>("inv-assets", [params, sort, desc], (offset, limit) => inv.assets({ ...params, sort, desc, offset, limit }) as unknown as Promise<Chunk<Asset>>, PAGE_SIZE);
  const filterKey = JSON.stringify(params);
  useEffect(expanded.clear, [filterKey, expanded.clear]);
  const ownerQueue = enabled(f.owner_missing) || enabled(f.no_owner);
  const gapFields = GAP_FIELDS.filter(({ key }) =>
    (f.quality === "incomplete" && key !== "cost") || (key === "resp_id" && enabled(f.no_resp)) ||
    (key === "location_id" && enabled(f.no_location)) || f.quality === `no_${key}`);
  const editableGaps = gapFields.filter(g => can(g.perm));
  const [filling, setFilling] = useState<Asset | null>(null);
  const [selection, setSelection] = useState<{ filterKey?: string; marksKey?: string; marks: ReadonlySet<number> }>({ marks: EMPTY_MARKS });
  useEffect(() => setSelection((s) => (s.filterKey ?? s.marksKey) !== undefined && (s.filterKey ?? s.marksKey) !== filterKey ? { marks: EMPTY_MARKS } : s), [filterKey]);
  const whole = selection.filterKey === filterKey;
  const selectedKey = selection.filterKey ?? selection.marksKey;
  const marks = selectedKey !== undefined && selectedKey !== filterKey ? EMPTY_MARKS : selection.marks;
  const count = whole ? Math.max(0, list.total - marks.size) : marks.size;
  const [page, setPage] = useState(0);
  const onVisibleStart = useCallback((index: number) => setPage(Math.floor(index / PAGE_SIZE)), []);
  const pageStart = Math.min(page, Math.max(0, Math.ceil(list.items.length / PAGE_SIZE) - 1)) * PAGE_SIZE;
  const pageIds = list.items.slice(pageStart, pageStart + PAGE_SIZE).map((a) => a.id);
  const isSelected = (id: number) => marks.has(id) !== whole;
  const selectable = !list.initial && !list.refreshing && !list.error && q === f.q;
  const toggle = (ids: number[]) => setSelection((s) => {
    if (!selectable) return s;
    const active = (s.filterKey ?? s.marksKey) === undefined || (s.filterKey ?? s.marksKey) === filterKey;
    const fromFilters = s.filterKey === filterKey;
    return { filterKey: fromFilters ? filterKey : undefined, marksKey: filterKey, marks: toggleAssetMarks(active ? s.marks : EMPTY_MARKS, ids, fromFilters) };
  });
  const selectAll = () => setSelection({ filterKey, marks: EMPTY_MARKS });
  const clear = () => setSelection({ marks: EMPTY_MARKS });
  const [groupRevision, setGroupRevision] = useState(0);
  const groupKey = `${groupBy}:${filterKey}:${groupRevision}`;
  const [groupState, setGroupState] = useState<{ key: string; items: Group[]; error?: string }>();
  const groups = groupState?.key === groupKey ? groupState.items : null;
  useEffect(() => {
    if (!groupBy) return;
    let active = true;
    inv.groups(groupBy, params)
      .then(({ items }) => { if (active) setGroupState({ key: groupKey, items }); })
      .catch(e => { if (active) setGroupState({ key: groupKey, items: [], error: (e as ApiError).message }); });
    return () => { active = false; };
  }, [groupBy, params, groupKey]);
  const [bulk, setBulk] = useState<{ selection: BulkSelection; count: number; mode?: BulkMode } | null>(null);
  const closeBulk = useCallback(() => setBulk(null), []);
  const [kscOpen, setKscOpen] = useState(can("create") && sp.get("ksc_import") === "1");
  const [logonOpen, setLogonOpen] = useState(false);
  const logonSources = ctx.sources.filter((s) => s.is_active);
  const closeLogon = useCallback(() => setLogonOpen(false), []);
  const rep = useInvReport();
  const [toast, show] = useToast();
  const today = new Date().toISOString().slice(0, 10);
  const listProps = meta.props.filter((p) => p.active && p.in_list);
  const columns: Record<string, string> = {
    status: "Статус", location: "Местоположение", resp: "Ответственный", user: "Пользователь", serial: "Серийный номер", warranty: "Гарантия",
    ...Object.fromEntries(listProps.map(p => [`p.${p.code}`, p.name])),
  };
  const hidden = new Set(sp.get("hide")?.split(","));
  const visible = Object.keys(columns).filter(k => !hidden.has(k) && !(duplicate && k === "serial"));
  if (duplicate) visible.unshift("serial");
  const assign = ownerQueue && can("people");
  const colSpan = 4 + visible.length + Number(assign);
  const canBulk = can("edit") || can("location") || can("people");
  const onSort = (k: string) => set(sort === k ? { desc: desc ? null : "1" } : { sort: k, desc: null });
  const applyView = (next: URLSearchParams) => {
    setQ(next.get("q") || "");
    setSp(next, { replace: true });
  };
  const reset = () => applyView(new URLSearchParams());
  const refN = (kind: string, id: string) => meta.refs.find((r) => r.kind === kind && String(r.id) === id)?.name ?? id;
  const setColumn = (k: string, v: string) => set({ [k]: v });
  const chips = [
    ...(f.q ? [{ id: "q", label: `Поиск: ${f.q}`, onRemove: () => { setQ(""); set({ q: null }); } }] : []),
    ...(f.cls ? [{ id: "cls", label: `Класс: ${f.cls.split(",").map((c) => meta.cls[c] ?? c).join(", ")}`, onRemove: () => set({ cls: null }) }] : []),
    ...(f.quality ? [{ id: "quality", label: QUALITY[f.quality] ?? f.quality, onRemove: () => set({ quality: null }) }] : []),
    ...(f.st ? [{ id: "st", label: `Состояние: ${f.st === "active" ? "действующее" : f.st.split(",").map((c) => meta.st[c] ?? c).join(", ")}`, onRemove: () => set({ st: null }) }] : []),
    ...(["type_id", "manufacturer_id", "model_id", "status_id", "dept_id", "branch_id", "supplier_id"] as const).filter((k) => f[k]).map((k) => ({ id: k, label: refN(k.replace("_id", ""), f[k]), onRemove: () => set({ [k]: null }) })),
    ...(f.zone_id ? [{ id: "zone", label: (meta.zones ?? []).find((z) => z.id === f.zone_id)?.name ?? f.zone_id, onRemove: () => set({ zone_id: null }) }] : []),
    ...(f.location ? [{ id: "loc", label: `Местоположение: ${locs?.find((l) => String(l.id) === f.location)?.path ?? f.location}`, onRemove: () => set({ location: null }) }] : []),
    ...(["location", "user", "owner", "resp", "mol"] as const).filter(k => f[GROUP_PARAM[k]]).map(k => ({
      id: GROUP_PARAM[k], label: `${k === "location" ? "Точное место" : meta.roles[k]} · ${list.items[0]?.[k] || "#" + f[GROUP_PARAM[k]]}`,
      onRemove: () => set({ [GROUP_PARAM[k]]: null }),
    })),
    ...(f.role && !f.person ? [{ id: "role", label: `Роль · ${meta.roles[f.role]}`, onRemove: () => set({ role: null }) }] : []),
    ...(f.person ? [{ id: "person", label: `${f.role ? meta.roles[f.role] : "Сотрудник"} · ${sp.get("person_name") || "#" + f.person}`, onRemove: () => set({ person: null, person_name: null, role: null }) }] : []),
    ...(f.ksc ? [{ id: "ksc", label: { linked: "Связаны с KSC", unlinked: "Без связи с KSC", lost: "Пропали из KSC", auto: "Связь предполагается" }[f.ksc] ?? f.ksc, onRemove: () => set({ ksc: null }) }] : []),
    ...(f.warranty ? [{ id: "w", label: { soon: "Гарантия истекает", expired: "Гарантия истекла", none: "Гарантия не указана", valid: "На гарантии" }[f.warranty] ?? f.warranty, onRemove: () => set({ warranty: null }) }] : []),
    ...(f.ksc_source_id ? [{ id: "ksc_source_id", label: `Источник: ${ctx.sources.find((s) => s.id === f.ksc_source_id)?.name ?? f.ksc_source_id}`, onRemove: () => set({ ksc_source_id: null }) }] : []),
    ...(["no_location", "no_owner", "owner_missing", "no_resp", "transit", "stale"] as const).filter((k) => f[k]).map((k) => ({ id: k, label: { no_location: "Без учётной площадки", no_owner: "Без пользователя и владельца", owner_missing: "Владелец не назначен", no_resp: "Без ответственного", transit: "В пути", stale: "Давно не обновлялись" }[k], onRemove: () => set({ [k]: null }) })),
    ...(f.parent ? [{ id: "parent", label: "Состав единицы", onRemove: () => set({ parent: null }) }] : []),
    ...(f.possible_cve ? [{ id: "possible_cve", label: `Возможная подверженность · ${f.possible_cve}`, onRemove: () => set({ possible_cve: null }) }] : []),
    ...columnFilterChips(ASSET_COLUMNS, f, setColumn),
    ...Object.keys(f).filter((k) => k.startsWith("p.")).map((k) => ({ id: k, label: `${meta.props.find((p) => `p.${p.code}` === k)?.name ?? k}: ${f[k]}`, onRemove: () => set({ [k]: null }) })),
  ];
  const ids = whole ? [] : [...marks];
  const hasSelection = whole || ids.length > 0;
  const bulkFilters = filtersForBulk(params);
  const reportParams = { ...bulkFilters, asset_sort: sort, asset_desc: desc, ...(ids.length ? { ids } : whole ? { exclude_ids: [...marks] } : {}) };
  const openBulk = (mode?: BulkMode) => setBulk({ mode, count: hasSelection ? count : list.total,
    selection: { filters: { ...bulkFilters, ...(ids.length ? { ids } : {}) }, exclude_ids: whole ? [...marks] : [] } });
  const ownerRow = (id: number) => setBulk({ mode: "owner_from_user", count: 1, selection: { filters: { ...bulkFilters, ids: [id] }, exclude_ids: [] } });
  const assigned = (n: number, singleId?: number) => {
    closeBulk();
    if (!singleId || whole) clear();
    else if (marks.has(singleId)) toggle([singleId]);
    list.reload(); setGroupRevision((n) => n + 1); show(`Изменено карточек: ${num(n)}`);
  };
  const reportDisabled = !selectable || (hasSelection && !count);
  function gapAction(a: Asset) {
    const gaps = gapFields.filter(g => g.missing(a));
    const allowed = gaps.filter(g => can(g.perm)).map(g => g.label.toLowerCase()).join(", ");
    const locked = gaps.filter(g => !can(g.perm)).map(g => g.label.toLowerCase()).join(", ");
    return <>
      {allowed && <button type="button" className="link-btn asset-gaps" aria-label={`Заполнить ${a.inv_no} · ${allowed}`}
        disabled={!selectable} onClick={() => setFilling(a)}><Icon name="edit" size={13} />{allowed}</button>}
      {locked && <span className="sub">Только просмотр · {locked}</span>}
    </>;
  }
  const openReport = () => rep.open(["registry", "computers", "by_person", "by_resp", "by_location", "cost", "warranty", "hardware", "software", "owner_history", "moves", "duplicates", "components"],
    reportParams, hasSelection ? `Выбрано: ${num(count)}` : "Все единицы, подходящие под фильтры");
  return (
    <div className="inv-page asset-register">
      <div className="inv-head">
        <h1>{ownerQueue ? "Оборудование без владельца" : "Оборудование"}</h1>
        <AssetViews params={sp} pending={q !== f.q} apply={applyView} columns={columns} required={duplicate ? "serial" : ""} />
        <div className="row wrap">
          {ownerQueue && ctx.me.user.is_admin && can("people") && logonSources.length > 0 &&
            <button type="button" className="btn" onClick={() => setLogonOpen(true)}><Icon name="upload" size={16} />Загрузить журнал входов</button>}
          {can("create") && <button className="btn" onClick={() => setKscOpen(true)}><Icon name="monitor" size={16} />Из KSC</button>}
          {can("create") && <Link className="btn primary" to="/inventory/assets/new"><Icon name="plus" size={16} />Добавить</Link>}
        </div>
      </div>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Номер, имя, модель, сотрудник, помещение, тег…", label: "Поиск оборудования" }}
        primary={<>
          <label className="field inline"><span className="sr-only">Класс</span><select value={f.cls} onChange={(e) => set({ cls: e.target.value })}><option value="">Все классы</option>{f.cls.includes(",") && <option value={f.cls}>Классы ({f.cls.split(",").length})</option>}{Object.entries(meta.cls).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
          <label className="field inline"><span className="sr-only">Состояние</span><select value={f.st} onChange={(e) => set({ st: e.target.value })}><option value="">Любое состояние</option>{f.st.includes(",") && <option value={f.st}>Состояния ({f.st.split(",").length})</option>}<option value="active">Действующее</option>{Object.entries(meta.st).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
          <label className="field inline"><span className="sr-only">Качество карточки</span>
            <select title={QUALITY[f.quality]} value={f.quality} onChange={e => set({ quality: e.target.value, ...(e.target.value === "duplicate_serial" ? { sort: null, desc: null } : {}) })}>
              <option value="">Качество карточки</option>{Object.entries(QUALITY).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </label>
        </>}
        more={<div className="inv-more wide">
          <ColumnFilters columns={ASSET_COLUMNS} values={f} onChange={setColumn} />
          <RefSelect kind="type" label="Тип" value={f.type_id ? Number(f.type_id) : null} onChange={(v) => set({ type_id: v ? String(v) : null })} empty="Любой" />
          <RefSelect kind="manufacturer" label="Производитель" value={f.manufacturer_id ? Number(f.manufacturer_id) : null} onChange={(v) => set({ manufacturer_id: v ? String(v) : null, model_id: null })} empty="Любой" />
          <RefSelect kind="model" label="Модель" parent={f.manufacturer_id ? Number(f.manufacturer_id) : undefined} value={f.model_id ? Number(f.model_id) : null} onChange={(v) => set({ model_id: v ? String(v) : null })} empty="Любая" />
          <RefSelect kind="status" label="Статус" value={f.status_id ? Number(f.status_id) : null} onChange={(v) => set({ status_id: v ? String(v) : null })} empty="Любой" />
          <LocationPicker label="Местоположение (с вложенными)" value={f.location ? Number(f.location) : null} onChange={(v) => set({ location: v ? String(v) : null })} placeholder="любое" />
          <RefSelect kind="dept" label="Подразделение" value={f.dept_id ? Number(f.dept_id) : null} onChange={(v) => set({ dept_id: v ? String(v) : null })} empty="Любое" />
          <RefSelect kind="branch" label="Филиал" value={f.branch_id ? Number(f.branch_id) : null} onChange={(v) => set({ branch_id: v ? String(v) : null })} empty="Любой" />
          <InvZoneSelect value={f.zone_id} onChange={(v) => set({ zone_id: v })} empty="Любая" />
          <PersonPicker label="Сотрудник" value={f.person ? Number(f.person) : null} name={sp.get("person_name") ?? ""} onChange={(id, nm) => set({ person: id ? String(id) : null, person_name: nm || null, ...(!id ? { role: null } : {}) })} />
          <label className="field">Роль сотрудника<select disabled={!f.person} title={!f.person ? "Сначала выберите сотрудника" : undefined} value={f.role} onChange={(e) => set({ role: e.target.value })}><option value="">Любая</option>{Object.entries(meta.roles).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
          <label className="field">Связь с KSC<select value={f.ksc} onChange={(e) => set({ ksc: e.target.value })}><option value="">Любая</option><option value="linked">Связаны</option><option value="unlinked">Без связи (компьютеры)</option><option value="auto">Предполагается</option><option value="lost">Пропали из KSC</option></select></label>
          {ctx.sources.length > 0 && <label className="field">Источник KSC
            <select value={f.ksc_source_id} onChange={(e) => set({ ksc_source_id: e.target.value })}>
              <option value="">Все доступные, включая карточки без связи</option>
              {ctx.sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </label>}
          <label className="field">Гарантия<select value={f.warranty} onChange={(e) => set({ warranty: e.target.value })}><option value="">Любая</option><option value="soon">Истекает (≤ {meta.settings.warranty_days} дн.)</option><option value="expired">Истекла</option><option value="valid">Действует</option><option value="none">Не указана</option></select></label>
          <fieldset className="field"><legend>Требует внимания</legend><div className="row wrap tight">
            {([["no_location", "без учётной площадки"], ["no_owner", "без пользователя и владельца"], ["owner_missing", "без назначенного владельца"], ["no_resp", "без ответственного"], ["transit", "в пути"], ["stale", "давно не обновлялись"]] as const).map(([k, lb]) =>
              <label key={k} className="chip-check"><input type="checkbox" checked={!!f[k]} onChange={(e) => set({ [k]: e.target.checked ? "1" : null })} />{lb}</label>)}</div></fieldset>
          {meta.props.filter((p) => p.active).map((p) => <label key={p.code} className="field">{p.name}{p.type === "select" || p.type === "multiselect" ? <select value={f[`p.${p.code}`] ?? ""} onChange={(e) => set({ [`p.${p.code}`]: e.target.value })}><option value="">Любое</option>{p.options.map((o) => <option key={o}>{o}</option>)}</select>
            : p.type === "bool" ? <select value={f[`p.${p.code}`] ?? ""} onChange={(e) => set({ [`p.${p.code}`]: e.target.value })}><option value="">Любое</option><option value="true">да</option><option value="false">нет</option></select>
              : <input type={p.type === "date" || p.type === "number" ? p.type : "text"} step={p.type === "number" ? "any" : undefined}
                inputMode={p.type === "money" ? "decimal" : undefined} placeholder={p.type === "money" ? "₽" : undefined}
                maxLength={200}
                value={f[`p.${p.code}`] ?? ""} onChange={(e) => set({ [`p.${p.code}`]: e.target.value })} />}</label>)}
        </div>}
        moreActive={chips.length - (f.q ? 1 : 0) - (f.cls ? 1 : 0) - (f.st ? 1 : 0) - (f.quality ? 1 : 0)} chips={chips} onReset={reset}
        count={{ n: list.initial ? null : list.total, noun: ["единица", "единицы", "единиц"] }} onRefresh={() => { list.reload(); setGroupRevision(n => n + 1); }} refreshing={list.refreshing}
        extra={<>
          <label className="field inline"><span className="sr-only">Группировка</span><select value={groupBy} onChange={(e) => set({ group: e.target.value })}>{GROUP_BY.map(([k, v]) => <option key={k} value={k}>{k ? `Группа: ${v}` : v}</option>)}</select></label>
          {assign && !hasSelection && <button type="button" className="btn mini wrap" disabled={!selectable || !list.total}
            onClick={() => openBulk("owner_candidates")}><Icon name="checkCircle" size={15} />Подтвердить владельцев по всей выборке</button>}
        </>}
        report={{ onClick: openReport, disabled: reportDisabled, count: hasSelection ? count : undefined, title: hasSelection ? `Отчёт по отмеченным (${num(count)})` : "Отчёт по текущей выборке" }} />
      {list.total > 0 && gapFields.length > 0 && <div className="asset-fill row wrap small" role="group" aria-label="Заполнение карточек">
        <div className="grow">
          <strong>Заполнить пропуски</strong>
          <span className="muted"> · {hasSelection ? "отмечено" : "по фильтрам"} {num(hasSelection ? count : list.total)}</span>
          <div className="muted">{!editableGaps.length ? "Вам доступен только просмотр этих полей." : editableGaps.some(g => g.key !== "serial")
            ? "Выберите общее значение для пустых полей или заполните их в отдельной строке."
            : "Нажмите на пропущенное поле в строке. Серийные номера указываются по одному."}</div>
        </div>
        {editableGaps.map(({ key, label }) => key !== "serial" &&
          <button key={key} className="btn mini" type="button" disabled={reportDisabled} onClick={() => openBulk(key)}>{label}</button>)}
      </div>}
      {list.total > 0 && ownerQueue && !assign && <p className="small muted">Назначение владельцев доступно с правом изменения сотрудников карточки.</p>}
      {groupBy && <div className="inv-groups card">
        {groups && groups.length >= 500 && groups.reduce((n, g) => n + g.n, 0) < list.total && <p className="muted small">Показаны 500 крупнейших групп. Уточните отбор, чтобы увидеть остальные.</p>}
        {groups === null ? <SkelRows rows={2} cols={4} /> : groupState?.error ? <div role="alert" className="row wrap"><span>{groupState.error}</span><button className="btn mini" onClick={() => setGroupRevision(n => n + 1)}>Повторить</button></div> : groups.length === 0 ? <p className="muted small">Нет данных для группировки.</p> :
          <ul>{groups.map((g) => <li key={String(g.id)}><button type="button" disabled={g.id === null} onClick={() => g.id !== null && set({ [GROUP_PARAM[groupBy]]: String(g.id), group: null })}>
            <span>{g.name}</span><b>{num(g.n)}</b>{g.cost ? <span className="muted small">{g.cost_text} ₽</span> : null}</button></li>)}</ul>}
      </div>}
      {list.error && list.initial && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={7} /> : (
          <table className="table virt inv-table">
            <thead><tr><CheckAll all={pageIds.length > 0 && pageIds.every(isSelected)} some={pageIds.some(isSelected)} onToggle={() => toggle(pageIds)} label="Отметить текущую страницу" disabled={!selectable || !pageIds.length} />
              <ExpandTh />
              <SortTh k="inv_no" label="Инв. номер" sort={sort} desc={desc} onSort={onSort} /><SortTh k="name" label="Наименование" sort={sort} desc={desc} onSort={onSort} />
              {assign && <th>Назначение владельца</th>}
              {visible.map(k => <SortTh key={k} k={k} label={columns[k]} sort={sort} desc={desc} onSort={onSort} />)}
            </tr></thead>
            <VirtualRows list={list} group colSpan={colSpan} estimate={52} onVisibleStart={onVisibleStart} row={(a) => (<>
              <tr className={isSelected(a.id) ? "sel" : ""}>
                <td className="check"><input type="checkbox" aria-label={`Выбрать ${a.inv_no}`} checked={isSelected(a.id)} disabled={!selectable} onChange={() => toggle([a.id])} /></td>
                <ExpandCell id={`asset-${a.id}`} open={expanded.has(a.id)} onToggle={() => expanded.toggle(a.id)} label={a.inv_no} />
                <td className="nowrap"><Link to={`/inventory/assets/${a.id}`} className="mono">{a.inv_no}</Link>{a.acc_no && <span className="sub">бух. {a.acc_no}</span>}</td>
                <td className="asset-title">
                  <div className="row tight wrap"><Link to={`/inventory/assets/${a.id}`}>{shortLabel(a)}</Link><KscBadge a={a} />{a.in_transit && <span className="badge accent">в пути</span>}</div>
                  <span className="sub">{[a.type, a.hostname].filter(Boolean).join(" · ")}</span>
                  {gapFields.length > 0 && gapAction(a)}
                </td>
                {assign && <td className="asset-assign"><div className="row wrap tight" inert={!selectable}>
                  <HostOwnerActions sid={a.ksc_source_id ?? undefined} hid={a.ksc_host_id ?? undefined}
                    assetId={a.id} owner={a.owner} version={a.version} suggested={a.owner_candidate} canAssign onAssigned={() => assigned(1, a.id)} />
                  {!a.user_id && !a.owner_candidate && <span className="muted small">Нет предложения</span>}
                  {a.user_id && <button type="button" className="btn mini ghost" disabled={!selectable} onClick={() => ownerRow(a.id)} title={a.user}>Подтвердить пользователя</button>}
                </div></td>}
                {visible.map(k => <td key={k} className={k === "serial" ? "mono small" : k === "warranty" ? "nowrap small" : "small"}>
                  {assetCell(a, k, today)}
                </td>)}
              </tr>
              <ExpandedRow id={`asset-${a.id}`} open={expanded.has(a.id)} colSpan={colSpan}>
                <XGrid>
                  <XItem label="Статус">{a.status}</XItem>
                  <XItem label="Владелец">{a.owner || "Не назначен"}</XItem>
                  <XItem label="Пользователь">{a.user || "Не указан"}</XItem>
                  <XItem label="Ответственный">{a.resp || "Не назначен"}</XItem>
                  <XItem label="Подразделение">{a.dept}</XItem>
                  <XItem label="Местоположение">{[a.location, a.loc_detail, a.account_city].filter(Boolean).join(" · ")}</XItem>
                  <XItem label="Модель">{[a.manufacturer, a.model].filter(Boolean).join(" · ")}</XItem>
                  <XItem label="Серийный номер">{a.serial || "Не указан"}</XItem>
                  <XItem label="Стоимость">{a.cost_text && a.cost_text + " ₽"}</XItem>
                  <XItem label="Гарантия до">{a.warranty_until && fmtDate(a.warranty_until)}</XItem>
                  <XItem label="Обновлено">{a.updated_at && fmtDate(a.updated_at)}</XItem>
                  <XItem label="Теги">{a.tags?.join(", ")}</XItem>
                </XGrid>
                <div className="row wrap">
                  <Link className="btn mini" to={`/inventory/assets/${a.id}`}>Карточка</Link>
                  {a.owner_id && <Link className="btn mini" to={`/inventory/people/${a.owner_id}`}>Оборудование владельца</Link>}
                  <ReportButton disabled={!selectable} onClick={() => rep.open(["registry"], { ...bulkFilters, ids: [a.id] }, a.inv_no)} />
                </div>
              </ExpandedRow>
            </>)} />
            {!list.items.length && !list.loading && !list.error && <tbody><tr><td colSpan={colSpan}><Empty icon="package" title={chips.length ? "Ничего не найдено" : "Карточек пока нет"}
                action={chips.length ? <button className="btn" onClick={reset}>Сбросить фильтры</button> : can("create") ? <Link className="btn primary" to="/inventory/assets/new">Добавить оборудование</Link> : undefined}>
                {f.possible_cve ? "Среди выбранных карточек нет сохранённых результатов с возможной подверженностью этой CVE. Даты оценки и охват сбора доступны в карточке компьютера." : chips.length ? "Измените условия отбора." : "Создайте карточки из KSC, загрузите таблицу Excel или добавьте вручную."}</Empty></td></tr></tbody>}
          </table>)}
      </div>
      <ListFoot list={list} />
      {(count > 0 || whole) && <Dock label="Выбранное оборудование">
        <span aria-live="polite"><b>{num(count)}</b> <span className="muted">{plural(count, "единица выбрана", "единицы выбрано", "единиц выбрано")}{whole ? ` по фильтрам${marks.size ? `, исключено ${num(marks.size)}` : ""}` : ""}</span></span>
        {!whole && <button className="btn mini" disabled={!selectable || !list.total} onClick={selectAll}>Вся выборка ({num(list.total)})</button>}
        <button className="btn mini" disabled={!selectable || !pageIds.length} onClick={() => toggle(pageIds)}>{pageIds.every(isSelected) ? "Снять отметки страницы" : "Отметить страницу"}</button>
        {canBulk && <button className="btn mini" disabled={!selectable || !count} onClick={() => openBulk()}><Icon name="edit" size={15} />Изменить</button>}
        {assign && <>
          <button type="button" className="btn mini" disabled={!selectable || !count} onClick={() => openBulk("owner")}><Icon name="users" size={15} />Назначить владельца</button>
          <button type="button" className="btn mini" disabled={!selectable || !count} onClick={() => openBulk("owner_candidates")}>Подтвердить владельцев</button>
        </>}
        {!whole && can("docs") && <select className="mini" value="" aria-label="Оформить документ" onChange={(e) => e.target.value && nav(`/inventory/docs/new?kind=${e.target.value}&ids=${ids.join(",")}`)}>
          <option value="">Оформить документ…</option>{["issue", "return", "move", "accept", "handover", "defect", ...(can("repair") ? ["repair"] : []), ...(can("writeoff") ? ["writeoff"] : []), "work"].map((k) => <option key={k} value={k}>{meta.doc_short[k]}</option>)}</select>}
        {!whole && <a className="btn mini" href={inv.labelsUrl(ids)} target="_blank" rel="noopener"><Icon name="file" size={15} />Этикетки</a>}
        <ReportButton onClick={openReport} disabled={reportDisabled} />
        <button className="btn mini icon" onClick={clear} aria-label="Снять выбор"><Icon name="close" size={15} /></button>
      </Dock>}
      {filling && <Modal title={`Заполнить пропуски · ${filling.inv_no}`} lede={shortLabel(filling)} onClose={() => setFilling(null)} wide>
        <Suspense fallback={<SkelRows rows={2} cols={2} />}>
          <AssetForm initial={filling} gaps={editableGaps.filter(g => g.missing(filling)).map(g => g.key)} onCancel={() => setFilling(null)}
            onSaved={() => { setFilling(null); assigned(1, filling.id); }} />
        </Suspense>
      </Modal>}
      {bulk && <InvBulkEdit {...bulk} onClose={closeBulk} onDone={assigned} onReport={() => {
        const { selection } = bulk;
        const params = "filters" in selection ? { ...selection.filters, exclude_ids: selection.exclude_ids } : selection;
        rep.open(["registry"], { ...params, asset_sort: sort, asset_desc: desc, owner_confirmation: bulk.mode === "owner_candidates" || bulk.mode === "owner_from_user" });
      }} />}
      {logonOpen && <InvLogonImport sources={logonSources} preferred={f.ksc_source_id || (ctx.all ? undefined : ctx.current?.id)} onClose={closeLogon} />}
      {kscOpen && <KscImport ctx={ctx} onClose={() => { setKscOpen(false); set({ ksc_import: null }); }} onDone={(n) => { list.reload(); setGroupRevision(n => n + 1); show(`Создано карточек: ${n}`); }} />}
      {rep.node}
      {toast}
    </div>
  );
}

function KscImport({ ctx, onClose, onDone }: { ctx: Ctx; onClose: () => void; onDone: (n: number) => void }) {
  const { meta, isAdmin } = useInv();
  const sources = ctx.sources;
  const [srcs, setSrcs] = useState<string[]>(ctx.all || !ctx.current ? sources.map((s) => s.id) : [ctx.current.id]);
  const [days, setDays] = useState<number | "">(ctx.me.activity_days || 30);
  const [q, setQ] = useState(""); const [items, setItems] = useState<KscHost[]>([]); const [total, setTotal] = useState(0); const [hidden, setHidden] = useState<number | null>(null);
  const key = (h: { source_id: string; host_id: number }) => `${h.source_id}:${h.host_id}`;
  const [pick, setPick] = useState<string[]>([]); const [loc, setLoc] = useState<number | null>(null); const [st, setSt] = useState<number | null>(null);
  const [busy, setBusy] = useState(""); const [err, setErr] = useState(""); const [note, setNote] = useState("");
  const [order, setOrder] = useState({ sort: "name", desc: false });
  const onSort = (sort: string) => setOrder((prev) => ({ sort, desc: sort === prev.sort && !prev.desc }));
  const params = (limit: number) => ({ source: srcs.join(","), q, days: days || undefined, limit });
  const load = () => {
    if (!srcs.length) { setItems([]); setTotal(0); setHidden(null); return; }
    inv.kscHosts({ ...params(500), ...order }).then((r) => { setItems(r.items); setTotal(r.total); setHidden(r.hidden_old ?? null); setNote(r.note ?? ""); setErr(""); }).catch((e) => setErr((e as ApiError).message));
  };
  useEffect(() => { const t = window.setTimeout(load, 250); return () => window.clearTimeout(t); }, [srcs, q, days, order]); // eslint-disable-line react-hooks/exhaustive-deps
  const toggleSrc = (id: string) => { setSrcs(srcs.includes(id) ? srcs.filter((x) => x !== id) : [...srcs, id]); setPick([]); };
  const run = async (all: boolean) => {
    setErr(""); let created = 0;
    try {
      if (all) {
        for (let guard = 0; guard < 100; guard++) {
          const r = await inv.kscHosts(params(1000));
          if (!r.items.length) break;
          setBusy(`Создано ${created}, осталось ${r.total}…`);
          const x = await inv.kscImport(r.items.map((h) => ({ source_id: h.source_id, host_id: h.host_id })), st, loc);
          created += x.created;
          if (!x.created) break;
        }
      } else {
        const refs = pick.map((k) => { const [source_id, h] = k.split(":"); return { source_id, host_id: Number(h) }; });
        for (let i = 0; i < refs.length; i += 1000) { setBusy(`Создано ${created} из ${refs.length}…`); created += (await inv.kscImport(refs.slice(i, i + 1000), st, loc)).created; }
      }
      onDone(created); setPick([]); load();
    } catch (e) { setErr((e as ApiError).message); } finally { setBusy(""); }
  };
  const many = srcs.length > 1;
  const [ask, setAsk] = useState(false);
  return (
    <Modal side wide title="Создать карточки из KSC" lede="Компьютеры KSC без учётной карточки (подготовленные данные, KSC не опрашивается). Карточка сразу связывается с компьютером; повторный запуск дублей не создаёт." onClose={onClose}>
      <div className="form-stack">
        <div className="field"><span>Источники KSC</span>
          <div className="chips" role="group" aria-label="Источники KSC">{sources.map((x) => <button key={x.id} type="button" className={`chip toggle ${srcs.includes(x.id) ? "on" : ""}`} aria-pressed={srcs.includes(x.id)} onClick={() => toggleSrc(x.id)}>{x.name}</button>)}
            {sources.length > 1 && <button type="button" className="link-btn small" onClick={() => { setSrcs(srcs.length === sources.length ? [] : sources.map((x) => x.id)); setPick([]); }}>{srcs.length === sources.length ? "Снять все" : "Выбрать все"}</button>}</div></div>
        <div className="row wrap">
          <label className="field">Были на связи<select value={days} onChange={(e) => setDays(e.target.value ? Number(e.target.value) : "")}>
            {[7, 14, 30, 60, 90, 180].map((d) => <option key={d} value={d}>за последние {d} дн.</option>)}<option value="">когда угодно (включая давно без связи)</option></select></label>
          <LocationPicker label="Местоположение для новых карточек" value={loc} onChange={setLoc} placeholder="не указывать" />
          <RefSelect kind="status" label="Статус" value={st} onChange={setSt} empty="«В эксплуатации»" />
        </div>
        <div className="input-icon"><Icon name="search" size={16} /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Имя, адрес, группа KSC" aria-label="Поиск компьютеров KSC" /></div>
        {note && <div className="alert flat warn"><Icon name="info" /><div className="alert-body">{note}</div></div>}
        <div className="row wrap"><span className="muted small">Без карточки: <b>{num(total)}</b>{pick.length ? `, выбрано ${pick.length}` : ""}{hidden ? `. Не показаны давно не выходившие на связь: ${num(hidden)}` : ""}</span><div className="spacer" />
          <button className="btn" disabled={!!busy || !pick.length} onClick={() => void run(false)}>Создать для выбранных</button>
          <button className="btn primary" disabled={!!busy || !total || !srcs.length} onClick={() => (total > 200 ? setAsk(true) : void run(true))}>Создать для всех ({num(total)})</button></div>
        {busy && <p className="muted small"><span className="spin sm" /> {busy}</p>}
        {err && <p className="field-err">{err}</p>}
        <div className="table-scroll inv-ksc-list"><table className="table compact"><thead><tr><th className="check"><input type="checkbox" aria-label="Выбрать все" checked={items.length > 0 && items.every((h) => pick.includes(key(h)))} onChange={(e) => setPick(e.target.checked ? items.map(key) : [])} /></th><SortTh k="name" label="Компьютер" {...order} onSort={onSort} />
          {many && <SortTh k="source" label="Источник" {...order} onSort={onSort} className="hide-sm" />}
          <SortTh k="os" label="ОС" {...order} onSort={onSort} className="hide-sm" />
          <SortTh k="group" label="Группа KSC" {...order} onSort={onSort} className="hide-sm" /></tr></thead>
          <tbody>{items.map((h) => <tr key={key(h)}><td className="check"><input type="checkbox" aria-label={`Выбрать ${h.name}`} checked={pick.includes(key(h))} onChange={() => setPick(pick.includes(key(h)) ? pick.filter((x) => x !== key(h)) : [...pick, key(h)])} /></td>
            <td>{h.name}<span className="sub mono">{h.ip}</span>{!h.active && <span className="badge">давно без связи</span>}</td>{many && <td className="hide-sm small">{h.source}</td>}<td className="hide-sm small">{h.os}</td><td className="hide-sm small">{h.group}</td></tr>)}
            {!items.length && <tr><td colSpan={many ? 5 : 4}>{srcs.length ? <Empty icon="check" title="Компьютеров без карточки нет">{hidden ? "С учётом фильтра «Были на связи». " : ""}Карточки без пары можно связать вручную в карточке оборудования.</Empty> : <Empty icon="info" title="Выберите хотя бы один источник" />}</td></tr>}</tbody></table></div>
        <p className="muted small">Сначала применяются {isAdmin ? <Link to="/inventory/settings?tab=names">правила имён компьютеров</Link> : "правила имён компьютеров"}. Если имя не подошло, тип определяется по операционной системе: серверная ОС — «{refsOf(meta, "type").find((r) => r.data.cls === "server")?.name ?? "сервер"}», иначе — «{refsOf(meta, "type").find((r) => r.data.cls === "workstation")?.name ?? "рабочая станция"}». Тип можно поменять массово.</p>
      </div>
      {ask && <ConfirmDialog danger={false} title={`Создать ${num(total)} карточек?`} confirmLabel="Создать" onClose={() => setAsk(false)} onConfirm={() => { setAsk(false); void run(true); }}
        body={<p>Будут созданы карточки для всех {num(total)} компьютеров по текущему отбору{many ? ` из ${srcs.length} источников` : ""}{days ? `, выходивших на связь за ${days} дн.` : ", включая давно не выходившие на связь"}. Проверьте отбор: удалять лишние карточки придётся вручную.</p>} />}
    </Modal>
  );
}
