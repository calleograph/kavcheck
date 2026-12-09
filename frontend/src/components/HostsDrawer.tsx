import { useEffect, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { BiOwnerBrief } from "../api";
import { ActivityBadge, OnlineBadge } from "./Common";
import { Modal } from "./Dialogs";
import { FilterBar, ReportButton } from "./FilterBar";
import { Icon } from "./Icons";
import { ListFoot, VirtualRows, useInfinite, type Chunk } from "./Infinite";
import { Empty, MaskHint, SkelRows, SortTh, ToTop } from "./ui";
import { fmt, num, plural } from "../util";
import { OwnerSub } from "./OwnerBlock";

export interface DrawerHost { id?: string; host_id: number; name: string; ip: string; os: string; group: string; last_connected: string | null; days_since_connection?: number | null;
  online?: boolean | null; last_visible?: string | null; versions?: { app_name: string; app_version: string }[]; app_name?: string; app_version?: string;
  source_id?: string; source?: string; zones?: string[]; active?: boolean; hostNote?: ReactNode; note?: ReactNode; owner?: BiOwnerBrief | null; href?: string | null }

export interface PanelQuery { q: string; sort: string; desc: boolean }

export const INSTALL_HOST_SORT_KEYS = {
  name: "name", app_version: "app_version", online: "online", os: "os", group: "group", source: "source", last_connected: "last_connected",
} as const;

/** Единая боковая панель устройств: открывается по щелчку на числе («Устройств», «Затронуто компьютеров», «Установки»…) в любом разделе.
 *  Серверные поиск, сортировка и постраничная выдача (бесконечный список с виртуализацией); имя ведёт в карточку устройства; Escape и крестик закрывают.
 *  Кнопка «Сформировать отчёт» запускает единый конструктор именно по этим устройствам. Состояние панели — в адресе страницы (кнопка «Назад» возвращает сюда). */
export function HostsDrawer({ title, lede, listKey, deps, fetchPage, onClose, activityDays, foot, search, sortKeys, report, filters, versions: showVersions, showOs = true, showOwner = true, multiSource, defaultSort = "name" }: {
  title: string; lede?: ReactNode; listKey: string; deps: unknown[]; fetchPage: (offset: number, limit: number, query: PanelQuery) => Promise<Chunk<DrawerHost>>; onClose: () => void;
  activityDays: number; foot?: ReactNode;
  search?: string;                                              // подсказка поля поиска; без неё поиска в панели нет (сервер списка его не поддерживает)
  sortKeys?: Partial<Record<"name" | "ip" | "os" | "group" | "last_connected" | "source" | "online" | "app_version", string>>;   // какие столбцы сортируются на сервере и под каким ключом
  report?: { onClick: (query: PanelQuery) => void; disabled?: boolean; title?: string } | null;
  filters?: Pick<ComponentProps<typeof FilterBar>, "more" | "moreActive" | "chips" | "onReset">;
  versions?: boolean;                                           // столбец «Установленная версия» (списки по программам)
  showOs?: boolean;
  showOwner?: boolean;
  multiSource?: boolean;                                        // столбец «Источник KSC» и ссылки в карточку «Устройств» (режим «Все источники»)
  defaultSort?: string;
}) {
  const scroll = useRef<HTMLDivElement>(null);
  const [q, setQ] = useState(""); const [applied, setApplied] = useState("");
  const [sort, setSort] = useState(defaultSort); const [desc, setDesc] = useState(false);
  useEffect(() => { const t = window.setTimeout(() => setApplied(q.trim()), 300); return () => window.clearTimeout(t); }, [q]);
  const query = { q: applied, sort, desc };
  const list = useInfinite<DrawerHost>(listKey, [...deps, applied, sort, desc], (offset, limit) => fetchPage(offset, limit, query), 100);
  const sourceErrors = list.extra?.sourceErrors as string[] | undefined;
  useEffect(() => { scroll.current?.focus(); }, []);
  const vers = (h: DrawerHost) => (h.versions ?? (h.app_name ? [{ app_name: h.app_name, app_version: h.app_version ?? "" }] : []));
  const withVersions = showVersions ?? list.items.some((h) => vers(h).length > 0);
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(false); } };
  const th = (k: keyof NonNullable<typeof sortKeys>, label: string, cls = "", title?: string) => (sortKeys?.[k] ? <SortTh k={sortKeys[k]!} label={label} sort={sort} desc={desc} onSort={onSort} className={cls} title={title} /> : <th className={cls}>{label}</th>);
  const hasState = list.items.some((h) => h.online !== undefined || h.active !== undefined);        // столбец «Состояние» только если источник списка отдаёт признак сети или активности
  const cols = 3 + Number(showOs) + Number(hasState) + Number(withVersions) + Number(!!multiSource);
  const cardLink = (h: DrawerHost) => h.href === undefined ? (h.source_id ? `/devices?card=${h.source_id}:${h.host_id}` : `/hosts/${h.host_id}`) : h.href;
  const detailClass = filters ? "" : "hide-sm";
  const reportAction = report && { onClick: () => report.onClick(query), disabled: report.disabled || applied !== q.trim() ||
    (!!filters && (list.initial || list.refreshing || !!list.error)),
    title: report.title ?? "Сформировать отчёт по устройствам этого списка" };
  return (
    <Modal side title={title} lede={lede} onClose={onClose} scrollRef={scroll}>
      {filters ? <FilterBar {...filters} search={search !== undefined ? { value: q, onChange: setQ, placeholder: search, label: "Поиск по списку устройств" } : undefined}
        chips={[...(q ? [{ id: "host-search", label: `Компьютер: ${q}`, onRemove: () => setQ("") }] : []), ...(filters.chips ?? [])]}
        onReset={() => { setQ(""); filters.onReset?.(); }}
        count={{ n: list.initial ? null : list.total, noun: ["устройство", "устройства", "устройств"] }}
        onRefresh={list.reload} refreshing={list.refreshing} report={reportAction} /> : <div className="dp-bar">
        {search !== undefined && <div className="input-icon dp-search"><Icon name="search" size={16} /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder={search || "Имя компьютера или адрес"} aria-label="Поиск по списку устройств" /><MaskHint /></div>}
        <span className="dp-count" role="status" aria-live="polite">{list.initial ? "…" : <><b>{num(list.total)}</b> <span className="muted">{plural(list.total, "устройство", "устройства", "устройств")}</span></>}</span>
        {reportAction && <ReportButton {...reportAction} />}
      </div>}
      {list.error && list.initial && <div className="alert error" role="alert"><div className="alert-body">{list.error}</div></div>}
      {!!sourceErrors?.length && <div className="alert warn" role="status"><div className="alert-body">Данные получены не из всех источников.
        <ul>{sourceErrors.map((reason) => <li key={reason}>{reason}</li>)}</ul></div></div>}
      {list.initial ? <SkelRows rows={8} cols={5} /> : !list.items.length ? <Empty icon="monitor" title="Устройств нет">{applied ? "По этому запросу в списке ничего не найдено." : "По этим условиям устройств не найдено."}</Empty> : (
        <div className={filters ? "table-scroll flat" : undefined} role={filters ? "region" : undefined} aria-label={filters ? "Список компьютеров" : undefined} tabIndex={filters ? 0 : undefined}>
        <table className="table compact virt">
          <thead><tr>{th("name", "Компьютер")}{hasState && th("online", "Состояние")}{withVersions && th("app_version", "Установленная версия", "", "Если версий несколько, используется наименьшая")}{showOs && th("os", "ОС", detailClass)}
            {th("group", multiSource && !filters ? "Группа и зоны" : "Группа KSC", detailClass)}
            {multiSource && th("source", "Источник", detailClass)}{th("last_connected", "Подключение к KSC")}</tr></thead>
          <tbody>
            <VirtualRows list={list} colSpan={cols} estimate={44} scrollEl={scroll} row={(h) => {
              const href = cardLink(h);
              return <tr><td>{href ? <Link to={href} className="strong-link">{h.name}</Link> : <b>{h.name}</b>}<span className="sub mono nowrap">{h.ip || "—"}</span>
                {showOwner && <OwnerSub o={h.owner} />}{h.hostNote}</td>
                {hasState && <td>{h.online !== undefined ? <OnlineBadge online={h.online} seen={h.last_visible ?? null} /> : <span className="muted small">{h.active === false ? "давно не подключался" : h.active ? "активен" : "—"}</span>}</td>}
                {withVersions && <td className="mono small">{vers(h).map((v, i) => <span key={i} className="block" title={v.app_name}>{v.app_version}</span>)}</td>}
                {showOs && <td className={`small ${detailClass}`}>{h.os || "—"}</td>}<td className={`small ${detailClass}`}>{[h.group, ...(h.zones ?? [])].filter(Boolean).join(" · ") || "—"}</td>
                {multiSource && <td className={`small ${detailClass}`}>{h.source ?? ""}</td>}
                <td className="nowrap small">{fmt(h.last_connected)}{h.days_since_connection !== undefined && <span className="sub"><ActivityBadge days={h.days_since_connection} activityDays={activityDays} /></span>}{h.note}</td></tr>;
            }} />
          </tbody>
        </table></div>)}
      <ListFoot list={list} scrollEl={scroll} />
      <ToTop target={scroll} after={700} />
      {foot}
    </Modal>
  );
}
