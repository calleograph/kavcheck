import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { type ApiError, qs, req } from "../../api";
import { DB_IP_LITE, GEOLITE, GEONAMES, GeoIpAttribution } from "../../components/DbIpAttribution";
import { FilterBar, FilterRange } from "../../components/FilterBar";
import { ListFoot, useInfinite, VirtualRows } from "../../components/Infinite";
import { useToast } from "../../components/Toast";
import { Empty, SkelRows, SortTh } from "../../components/ui";
import { fmt, fmtDate, num } from "../../util";
import { LocationPicker, useInv } from "./InvBits";
import { ACCOUNT_CITY_SOURCE, GEO_STATUS, accountCityBasis, placeOf, type GeoObservation } from "./InvGeoCard";
import InvGeoMap, { type GeoGroup } from "./InvGeoMap";
import InvGeoRules from "./InvGeoRules";
import { useInvReport } from "./InvReport";

type GeoRow = GeoObservation & { id: number; inv_no: string; name: string; account_location: string; proposal_fields: string[] };
type Source = { id: string; name: string; count?: number; finished_at?: string; geoip?: boolean; asn?: boolean; geo_provider?: string; error?: string; geo_errors?: string[]; capabilities?: string[] };
type OverviewSummary = { groups?: GeoGroup[]; groups_limited?: boolean; sources?: Source[]; dbip_attribution?: boolean; geo_attributions?: string[];
  with_coordinates?: number; with_account_city?: number; with_account_coordinates?: number; geonames_attribution?: boolean;
  diagnostics?: { code: string; label: string; count: number }[] };
type Overview = { items: GeoRow[]; total: number } & OverviewSummary;
type Filters = Record<string, string | number>;
type Level = "country" | "region" | "city" | "site";
const LEVELS: Record<Level, string> = { country: "Страны", region: "Регионы", city: "Города", site: "Площадки" };
const LABELS: Record<string, string> = {
  q: "Поиск", dept_id: "Подразделение", zone_id: "Зона", type_id: "Тип", country: "Страна на карте", region: "Регион на карте", city: "Город на карте", site_id: "Площадка",
  freshness: "Актуальность", network: "Сеть", observation_source: "Источник", status: "Состояние наблюдения", fill_available: "Предложения для пустых полей",
  reason: "Причина сетевого наблюдения", location: "Учётное местоположение", observed_from: "Наблюдение с", observed_to: "Наблюдение по",
  account_city: "Город по данным организации", account_city_source: "Источник города", point_basis: "Источник точки на карте",
};
const FRESH: Record<string, string> = { fresh: "Актуально", stale: "Старше 7 дней", unknown: "Время неизвестно" };
const POINT_BASIS: Record<string, string> = { network: "Сетевое наблюдение", account: "Город по данным организации", none: "Без координат" };
const ACCOUNT = new Set(["q", "dept_id", "zone_id", "type_id", "location"]);

function pickGroup(g: GeoGroup, level?: Level): Filters {
  const point: Filters = !level && g.point_basis ? { point_basis: g.point_basis } : {};
  if (level === "site" || (!level && g.site_id)) return g.site_id ? { site_id: g.site_id, ...point, ...(!level && g.reason ? { reason: g.reason } : {}) } : {};
  if (level && !g[level]) return {};
  const result: Filters = { ...point };
  for (const k of ["country", "region", "city"] as const) {
    if (g[k]) result[k] = g[k];
    if (k === level) break;
  }
  if (!level && g.point_basis !== "account") {
    if (g.status) result.status = g.status;
    if (g.reason) result.reason = g.reason;
  }
  return result;
}

export default function InvGeography() {
  const { meta, locs, isAdmin } = useInv();
  const rep = useInvReport();
  const [params, setParams] = useSearchParams();
  const [filters, setF] = useState<Filters>({});
  const fill = params.get("fill_available") === "1";
  const f = fill ? { ...filters, fill_available: 1 } : filters;
  const setFill = (enabled: boolean) => setParams((prev) => {
    if (enabled) prev.set("fill_available", "1"); else prev.delete("fill_available");
    return prev;
  }, { replace: true });
  const [version, reload] = useState(0);
  const [order, setOrder] = useState({ sort: "", desc: false });
  const onSort = (sort: string) => setOrder((prev) => ({ sort, desc: prev.sort === sort && !prev.desc }));
  const [level, setLevel] = useState<Level>("city");
  const [rulesOpen, showRules] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [toast, notify] = useToast();
  const filterKey = JSON.stringify(f);
  const list = useInfinite<GeoRow>("inv-geography", [filterKey, version, order], async (offset, limit) => {
    const result = await req<Overview>("GET", `/inv/geography${qs({ ...f, ...order, offset, limit, overview: offset === 0 })}`);
    return { ...result, filterKey };
  }, 100, { retainExtraOnAppend: true });
  const data = list.extra as (OverviewSummary & { filterKey: string }) | null;
  const current = data?.filterKey === filterKey ? data : null;
  const groups = current?.groups ?? [];
  const diagnostics = current?.diagnostics ?? [];
  const source = data?.sources ?? [];
  const credits = [DB_IP_LITE, GEOLITE].filter((provider) =>
    (data?.filterKey === filterKey && (data.geo_attributions?.includes(provider) || (provider === DB_IP_LITE && data.dbip_attribution))) ||
    list.items.some((item) => item.provider === provider));
  const change = (key: string, value: string | number) => setF((prev) => {
    const next = { ...prev };
    if (value === "") delete next[key];
    else next[key] = value;
    return next;
  });
  const drill = (selected: Filters) => setF((prev) => ({ ...Object.fromEntries(Object.entries(prev).filter(([key]) =>
    !["country", "region", "city", "site_id", "status"].includes(key))), ...selected }));
  const places = useMemo(() => {
    const rows = new Map<string, { name: string; n: number; filters: Filters }>();
    for (const g of groups) {
      const filters = pickGroup(g, level);
      const key = JSON.stringify(filters);
      const name = level === "site" ? g.site : g[level] && [g.country, g.region, g.city].slice(0, level === "country" ? 1 : level === "region" ? 2 : 3).filter(Boolean).join(" / ");
      const prev = rows.get(key);
      if (prev) prev.n += g.n;
      else rows.set(key, { name: name || "Не определено", n: g.n, filters });
    }
    return [...rows.values()].sort((a, b) => b.n - a.n || a.name.localeCompare(b.name));
  }, [groups, level]);

  const option = (key: string, opts: { id: string | number; name: string }[], empty: string) => (
    <label className="field">{LABELS[key]}<select aria-label={LABELS[key]} value={f[key] ?? ""} onChange={(e) => change(key, e.target.value)}>
      <option value="">{empty}</option>{opts.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}</select></label>);
  const titles = (key: string, value: string | number) => {
    if (key === "fill_available") return "Есть";
    if (key === "status") return GEO_STATUS[value];
    if (key === "reason") return diagnostics.find((item) => item.code === value)?.label ?? String(value);
    if (key === "freshness") return FRESH[value];
    if (key === "observed_from" || key === "observed_to") return fmtDate(value + "T00:00:00");
    if (key === "observation_source") return source.find((s) => s.id === value)?.name ?? String(value);
    if (key === "account_city_source") return ACCOUNT_CITY_SOURCE[value as keyof typeof ACCOUNT_CITY_SOURCE] ?? String(value);
    if (key === "point_basis") return POINT_BASIS[value] ?? String(value);
    if (key === "zone_id") return meta.zones.find((s) => s.id === value)?.name ?? String(value);
    if (key === "site_id" || key === "location") return locs?.find((s) => s.id === Number(value))?.path ?? String(value);
    if (key === "dept_id" || key === "type_id") return meta.refs.find((s) => s.id === Number(value))?.name ?? String(value);
    return String(value);
  };
  const requestRefresh = async () => {
    setSubmitting(true);
    try {
      await req("POST", "/inv/geography/refresh");
      notify("Обновление сетевых наблюдений поставлено в очередь");
    } catch (e) { notify((e as ApiError).message, "error"); }
    finally { setSubmitting(false); }
  };
  const report = () => {
    const entries = Object.entries(f);
    rep.open(["geography"], { ...Object.fromEntries(entries.filter(([k]) => ACCOUNT.has(k))), registry_sort: order.sort, registry_desc: order.desc,
      geography: Object.fromEntries(entries.filter(([k]) => !ACCOUNT.has(k))) }, "География оборудования");
  };

  return <div className="inv-page">
    <div className="inv-head"><h1>Карта оборудования</h1>
      {isAdmin && <div className="row wrap">
        <button type="button" className="btn" onClick={() => showRules(!rulesOpen)} aria-expanded={rulesOpen}>Правила принадлежности</button>
        <button type="button" className="btn" disabled={submitting} onClick={() => void requestRefresh()}>Запросить обновление</button>
      </div>}
    </div>
    {isAdmin && rulesOpen && <InvGeoRules sources={source} onChanged={() => reload((v) => v + 1)} />}
    <FilterBar search={{ value: String(f.q ?? ""), onChange: (v) => change("q", v), placeholder: "Инвентарный номер или имя" }}
      primary={<>{option("freshness", Object.entries(FRESH).map(([id, name]) => ({ id, name })), "Любая")}
        <label className="chip-check"><input type="checkbox" checked={fill} onChange={(e) => setFill(e.target.checked)} />Есть предложения</label></>}
      more={<>
        <LocationPicker label="Учётное местоположение (с вложенными)" value={f.location ? Number(f.location) : null}
          onChange={(v) => change("location", v ?? "")} placeholder="Все местоположения" />
        <LocationPicker label="Сетевая площадка" value={f.site_id ? Number(f.site_id) : null}
          onChange={(v) => change("site_id", v ?? "")} placeholder="Все площадки" />
        {option("dept_id", meta.refs.filter((r) => r.kind === "dept" && r.active), "Все подразделения")}
        {option("zone_id", meta.zones, "Все зоны")}
        {option("type_id", meta.refs.filter((r) => r.kind === "type" && r.active), "Все типы")}
        {option("observation_source", source, "Все источники")}
        {option("status", Object.entries(GEO_STATUS).map(([id, name]) => ({ id, name })), "Все состояния")}
        {option("reason", diagnostics.map(({ code, label }) => ({ id: code, name: label })), "Все причины")}
        {option("point_basis", Object.entries(POINT_BASIS).map(([id, name]) => ({ id, name })), "Любой")}
        {option("account_city_source", Object.entries(ACCOUNT_CITY_SOURCE).map(([id, name]) => ({ id, name })), "Любой")}
        {(["country", "region", "city", "account_city"] as const).map((key) => <label key={key} className="field">{LABELS[key]}
          <input value={f[key] ?? ""} onChange={(e) => change(key, e.target.value)} maxLength={200} />
        </label>)}
        <FilterRange type="date" label="Наблюдение (UTC)" from={String(f.observed_from ?? "")} to={String(f.observed_to ?? "")}
          onFrom={(v) => change("observed_from", v)} onTo={(v) => change("observed_to", v)} />
        <label className="field">Сеть из правила<input value={f.network ?? ""} onChange={(e) => change("network", e.target.value)} maxLength={300} placeholder="192.0.2.0/24" /></label>
      </>}
      moreActive={Object.keys(filters).filter((k) => !["q", "freshness"].includes(k)).length}
      chips={Object.entries(f).map(([key, value]) => ({ id: key, label: `${LABELS[key]} · ${titles(key, value)}`, onRemove: () => key === "fill_available" ? setFill(false) : change(key, "") }))}
      onReset={() => { setF({}); setFill(false); }} count={{ n: list.initial ? null : list.total, noun: ["устройство", "устройства", "устройств"] }}
      onRefresh={() => reload((v) => v + 1)} refreshing={list.initial} report={{ onClick: report, disabled: list.initial || !list.total }} />
    {list.error && list.initial && <p className="field-err" role="alert">{list.error}</p>}
    <div className="card stack">
      {current?.with_coordinates !== undefined && <div className="stack">
        <div className="row wrap small">
          <span>На карте <b>{num(current.with_coordinates)}</b> из {num(list.total)}</span>
          {current.with_account_city !== undefined && <span>Город по данным организации <b>{num(current.with_account_city)}</b></span>}
          {!!current.with_account_coordinates && <span>Отмечено по городу организации <b>{num(current.with_account_coordinates)}</b></span>}
        </div>
        {diagnostics.some((item) => item.count) && <div className="row wrap">
          <span className="small muted">Сетевые наблюдения</span>
          {diagnostics.filter((item) => item.count).map((item) => <button type="button" key={item.code} className="btn mini ghost"
            aria-pressed={f.reason === item.code} onClick={() => change("reason", f.reason === item.code ? "" : item.code)}>
            {item.label} · {num(item.count)}
          </button>)}
        </div>}
        {isAdmin && diagnostics.some((item) => item.code === "city_unavailable" && item.count > 0) &&
          <p className="small"><Link to="/admin?tab=sources&kind=geoip">Проверить загрузку базы City</Link></p>}
      </div>}
      <InvGeoMap groups={groups} select={(g) => drill(pickGroup(g))} />
      <p className="small muted">При наличии координат карта отмечает технику в городе зоны ответственности. Сетевые наблюдения доступны отдельно. Окружность вокруг сетевой точки показывает радиус оценки. Подложка Natural Earth.</p>
      {credits.map((provider) => <p key={provider} className="small muted"><GeoIpAttribution provider={provider} /></p>)}
      {current?.geonames_attribution && <p className="small muted"><GeoIpAttribution provider={GEONAMES} /></p>}
      {!!groups.length && <div className="row wrap inv-geo-groups">
        <label className="field">Сгруппировать<select value={level} onChange={(e) => setLevel(e.target.value as Level)}>
          {Object.entries(LEVELS).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select></label>
        {places.map((p, i) => Object.keys(p.filters).length ?
          <button key={i} type="button" className="btn mini" onClick={() => drill(p.filters)}>{p.name} · {num(p.n)}</button> :
          <span key={i} className="muted small">{p.name} · {num(p.n)}</span>)}
      </div>}
      {data?.filterKey === filterKey && data.groups_limited && <p className="muted small">На карте показаны до 500 крупнейших групп. Уточните фильтры для остальных.</p>}
    </div>
    {list.initial ? <div className="card"><SkelRows rows={6} cols={4} /></div> : !list.items.length ?
      <div className="card"><Empty icon="monitor" title="Устройств по этим условиям нет" /></div> :
      <div className="card flush table-scroll"><table className="table">
        <thead><tr>{[["name", "Оборудование"], ["account", "Учётная география"], ["network", "Сетевое местоположение"], ["observed", "Наблюдение"]]
          .map(([key, label]) => <SortTh key={key} k={key} label={label} {...order} onSort={onSort} />)}</tr></thead>
        <tbody><VirtualRows list={list} colSpan={4} estimate={64} row={(item) => <tr key={item.id}>
          <td><Link to={`/inventory/assets/${item.id}?tab=place`}>{item.name || item.inv_no}</Link><span className="sub mono">{item.inv_no}</span></td>
          <td>{item.account_city ? <><b>{item.account_city.city}</b><span className="sub">{accountCityBasis(item.account_city)}</span>
            {item.account_location && item.account_location !== item.account_city.basis && <span className="sub">{item.account_location}</span>}</> : item.account_location || "—"}
            {!!item.proposal_fields?.length && <span className="sub">Предложения · {item.proposal_fields.join(", ")}</span>}</td>
          <td>{placeOf(item) || "—"}<span className="sub">{item.reason_label || GEO_STATUS[item.status]}{item.network && ` · ${item.network}`}</span></td>
          <td>{fmt(item.observed_at)}<span className="sub">{source.find((s) => s.id === item.source_id)?.name}{item.observed_at && !item.fresh && " · устарело"}</span>
            {item.connection_ip?.ip && <span className="sub mono" title={item.connection_ip.source}>{item.connection_ip.ip}</span>}</td>
        </tr>} /></tbody></table><ListFoot list={list} /></div>}
    {!!source.length && <details className="card"><summary>Источники наблюдений</summary>
      <ul>{source.map((s) => <li key={s.id}><b>{s.name}</b> · {s.finished_at ? fmt(s.finished_at) : "снимок ожидается"}
        {s.count !== undefined && ` · наблюдений ${num(s.count)}`}{s.geo_provider && ` · ${s.geo_provider}`}
        {s.finished_at && (s.geoip ? " · база City доступна" : " · база City отсутствует")}
        {s.capabilities && !s.capabilities.some((cap) => cap === "public_connection" || cap === "peer_ip") && " · поля IP подключения недоступны для чтения"}
        {s.error && " · последнее обновление завершилось ошибкой"}{!!s.geo_errors?.length && " · ошибка базы GeoIP"}</li>)}</ul>
    </details>}
    {rep.node}{toast}
  </div>;
}
