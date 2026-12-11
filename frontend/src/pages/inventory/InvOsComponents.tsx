import { useRef, useState } from "react";
import { qs, rawPost, req } from "../../api";
import { FilterBar } from "../../components/FilterBar";
import { ListFoot, useInfinite, VirtualRows } from "../../components/Infinite";
import { Empty, SkelRows, SortTh } from "../../components/ui";
import { fmt } from "../../util";
import { useInvReport } from "./InvReport";
import type { AssetCard } from "./invApi";

const KINDS: Record<string, string> = { assessment: "Оценка по CVE", feature: "Роли и компоненты", service: "Службы", os: "Операционная система", kb: "Обновления KB", package: "Пакеты обслуживания Windows", file: "Системные файлы" };
const SOURCES: Record<string, string> = { local: "Локальный снимок Windows", ksc: "Kaspersky Security Center" };
const STATES: Record<string, string> = { present: "Присутствует", absent: "Отсутствует", unknown: "Нет сведений" };
const COVERAGE: Record<string, string> = { ok: "собрано", partial: "частично", unknown: "нет сведений" };
const COLUMNS = { kind: "Раздел", name: "Компонент", state: "Наличие компонента", version: "Версия", status: "Состояние", start_type: "Тип запуска" };
type Column = keyof typeof COLUMNS;
type Row = Record<Column, string>;
type Meta = { observed_at?: string; computer?: string; sections?: Record<string, string>; can_import?: boolean; source?: string;
  msrc_catalog_at?: string | null; msrc_assessed_at?: string | null; msrc_since?: string | null };
type Result = Meta & { items: Row[]; total: number };

export default function InvOsComponents({ asset }: { asset: AssetCard }) {
  const path = `/inv/assets/${asset.id}/os-components`;
  const report = useInvReport();
  const fileInput = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [failed, setFailed] = useState(false);
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [order, setOrder] = useState({ sort: "name", desc: false });
  const list = useInfinite<Row>(`inv-os-components-${asset.id}`, [filters, order], (offset, limit) =>
    req<Result>("GET", path + qs({ ...filters, ...order, offset, limit })), 100, { snapshotKey: "observed_at" });
  const meta = list.extra as Meta | null;
  const change = (key: string, value: string) => setFilters((prev) => {
    const next = { ...prev };
    if (value) next[key] = value;
    else delete next[key];
    return next;
  });
  const label = (key: string, value: string) => (key === "evidence_source" ? SOURCES[value] : key === "kind" ? KINDS[value] : key === "state" ? STATES[value] : value) || value;

  const importFile = async (file?: File) => {
    if (!file) return;
    setBusy(true); setMessage("");
    try {
      if (file.size > 4 * 1024 * 1024) throw new Error("Снимок превышает 4 МиБ.");
      await rawPost(path + "/import", file);
      setFailed(false); setMessage("Снимок загружен."); list.reload();
    } catch (error) {
      setFailed(true); setMessage((error as Error).message);
    } finally { setBusy(false); }
  };
  const dropdown = (key: Column, options: Record<string, string>) => <label className="field">{COLUMNS[key]}
    <select aria-label={COLUMNS[key]} value={filters[key] ?? ""} onChange={(e) => change(key, e.target.value)}><option value="">Все варианты</option>
      {Object.entries(options).map(([v, text]) => <option key={v} value={v}>{text}</option>)}</select></label>;

  return <section className="stack">
    <FilterBar search={{ value: filters.q ?? "", onChange: (v) => change("q", v), placeholder: "Компонент, CVE, KB или версия" }}
      primary={dropdown("kind", KINDS)} more={<>{dropdown("state", STATES)}
        <label className="field">Источник<select aria-label="Источник" value={filters.evidence_source ?? ""} onChange={(e) => change("evidence_source", e.target.value)}>
          <option value="">Автоматически</option>{Object.entries(SOURCES).map(([v, title]) => <option key={v} value={v}>{title}</option>)}
        </select></label>
        {(["name", "version", "status", "start_type"] as const).map((key) => <label key={key} className="field">{COLUMNS[key]}
          <input value={filters[key] ?? ""} maxLength={120} onChange={(e) => change(key, e.target.value)} /></label>)}</>}
      moreActive={Object.keys(filters).filter((k) => !["q", "kind"].includes(k)).length}
      chips={Object.entries(filters).map(([key, value]) => ({ id: key, label: `${(key === "evidence_source" ? "Источник" : COLUMNS[key as Column]) || "Поиск"} · ${label(key, value)}`, onRemove: () => change(key, "") }))}
      onReset={() => setFilters({})} count={{ n: list.initial ? null : list.total, noun: ["запись", "записи", "записей"] }}
      onRefresh={list.reload} refreshing={list.loading}
      report={{ disabled: !meta || !!list.error, onClick: () => report.open(["os_components"], { asset_id: asset.id, os_component_filters: { ...filters, ...order } }) }} />
    <div className="card stack">
      {meta?.source && <div className="small"><strong>{meta.computer || asset.hostname || asset.name}</strong> · {meta.source} · {meta.observed_at ? fmt(meta.observed_at) : "Время наблюдения неизвестно"}</div>}
      {meta?.sections && <div className="row wrap small">{Object.entries(meta.sections).map(([key, value]) =>
        <span key={key}>{KINDS[key] ?? key} · {COVERAGE[value] ?? value}</span>)}</div>}
      {meta && "msrc_catalog_at" in meta && <div className="row wrap small">
        <span><strong>Бюллетени Microsoft</strong> · {meta.msrc_catalog_at ? `каталог от ${fmt(meta.msrc_catalog_at)}` : "каталог ещё не загружен"}</span>
        {meta.msrc_since && <span>Бюллетени с {meta.msrc_since}</span>}
        {meta.msrc_assessed_at ? <span>Снимок проверен по каталогу от {fmt(meta.msrc_assessed_at)}</span>
          : meta.msrc_catalog_at && <span>Для выбранного источника ещё нет оценки по каталогу</span>}
      </div>}
      {meta?.can_import && <details><summary>Загрузка снимка Windows</summary>
        <p className="small">На компьютере из этой карточки выполните скрипт из каталога установки KAV Checker. Загрузите полученный файл.</p>
        <p className="mono small">.\scripts\windows\Export-KavOsComponents.ps1 -AssetUid {asset.uid} -OutFile components.json</p>
        <input hidden ref={fileInput} type="file" accept=".json,application/json" onChange={(e) => { void importFile(e.target.files?.[0]); e.target.value = ""; }} />
        <button type="button" className="btn mini" disabled={busy} onClick={() => fileInput.current?.click()}>{busy ? "Загрузка…" : "Загрузить снимок"}</button>
      </details>}
      {message && <div className={failed ? "field-err" : "small"} role={failed ? "alert" : "status"}>{message}</div>}
      {list.initial ? <SkelRows rows={4} cols={6} /> : list.items.length ? <div className="table-scroll">
        <table className="table"><thead><tr>{Object.entries(COLUMNS).map(([key, title]) => <SortTh key={key} k={key} label={title} {...order}
          onSort={(sort) => setOrder((prev) => ({ sort, desc: prev.sort === sort && !prev.desc }))} />)}</tr></thead>
          <tbody><VirtualRows list={list} colSpan={6} row={(row) => <tr key={JSON.stringify([row.kind, row.name])}>
            <td>{KINDS[row.kind] ?? row.kind}</td><td>{row.name}</td><td>{STATES[row.state] ?? row.state}</td>
            <td>{row.version || "—"}</td><td>{row.status || "—"}</td><td>{row.start_type || "—"}</td>
          </tr>} /></tbody></table>
      </div> : !list.error && <Empty icon="package" title={Object.keys(filters).length ? "По этим условиям записей нет" : "Сведений о компонентах пока нет"} />}
      <ListFoot list={list} />
    </div>
    {report.node}
  </section>;
}
