import { cloneElement, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactElement, type RefObject } from "react";
import { useVirtualizer, useWindowVirtualizer, type VirtualItem } from "@tanstack/react-virtual";
import { useLocation } from "react-router-dom";
import type { ApiError } from "../api";
import { num } from "../util";

/** Порция с сервера: строки, общее число и любые дополнительные поля ответа (сводка, время получения…). */
export type Chunk<T> = { items: T[]; total: number } & Record<string, unknown>;

interface Saved { deps: string; items: unknown[]; total: number; extra: Record<string, unknown> | null; scrollY: number; offset: number }
// состояние списков на время сеанса: при возврате из карточки — те же строки, фильтры и место прокрутки, без повторной загрузки
const memory = new Map<string, Saved>();
const sizes = new Map<string, VirtualItem[]>();
const boxScroll = new Map<string, number>();       // прокрутка списков в боковой панели   // измеренные высоты строк списка — чтобы после возврата видны были те же строки

export interface Infinite<T> {
  items: T[]; total: number; extra: Record<string, unknown> | null; loading: boolean; error: string; done: boolean;
  /** перезагрузка с начала (новые фильтры): старые строки ещё видны, над таблицей — полоса загрузки */
  refreshing: boolean;
  /** первая порция ещё не пришла */
  initial: boolean;
  loadMore: () => void; reload: () => void; retry: () => void;
  /** для восстановления положения прокрутки и размеров строк */
  key: string; restoreY: number | null;
}

/** Бесконечный список с сервера: фильтры и сортировка — на сервере (deps), порции по pageSize, устаревшие ответы отбрасываются. */
export function useInfinite<T>(key: string, deps: unknown[], fetchPage: (offset: number, limit: number) => Promise<Chunk<T>>, pageSize = 100,
  { retainExtraOnAppend = false, snapshotKey }: { retainExtraOnAppend?: boolean; snapshotKey?: string } = {}): Infinite<T> {
  const depsKey = JSON.stringify(deps);
  const requestKey = JSON.stringify([key, depsKey]);
  const saved = memory.get(key);
  const hit = saved && saved.deps === depsKey ? saved : null;
  const [items, setItems] = useState<T[]>(() => (hit?.items as T[]) ?? []);
  const [total, setTotal] = useState(hit?.total ?? 0);
  const [extra, setExtra] = useState<Record<string, unknown> | null>(hit?.extra ?? null);
  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [initial, setInitial] = useState(!hit);
  const restoreY = useRef<number | null>(hit ? hit.scrollY : null);
  // Смещение по строкам ответа сервера. При пересечении страниц видимых строк меньше.
  const [offsetNext, setOffsetNext] = useState(hit?.offset ?? 0);
  const req = useRef(0);
  const currentKey = useRef(requestKey);
  currentKey.current = requestKey;
  const dataKey = useRef(hit ? requestKey : null);
  const retryReset = useRef(false);
  const state = useRef({ items, total, loading, offsetNext });
  state.current = { items, total, loading, offsetNext };
  const fetcher = useRef(fetchPage);
  fetcher.current = fetchPage;
  const extraRef = useRef(extra);
  extraRef.current = extra;

  const inflight = useRef<number | null>(null);                        // смещение запрошенной порции: быстрая прокрутка не шлёт один и тот же запрос дважды
  const load = useCallback((offset: number, reset: boolean): void => {
    if (!reset && inflight.current === offset) return;
    const id = ++req.current;
    retryReset.current = false;
    inflight.current = reset ? null : offset;
    setLoading(true); setError(""); if (reset) setRefreshing(true);
    fetcher.current(offset, pageSize).then((r) => {
      if (id !== req.current || currentKey.current !== requestKey) return;
      const { items: got, total: t, ...rest } = r;
      if (!reset && snapshotKey && rest[snapshotKey] !== extraRef.current?.[snapshotKey]) {
        load(0, true);
        return;
      }
      setItems((cur) => {
        if (reset) return got;
        const seen = new Set(cur.map(rowKey));                           // порция пересеклась с уже загруженной (данные изменились между запросами) — без повторов строк
        return [...cur, ...got.filter((x) => { const k = rowKey(x); return k === undefined || !seen.has(k); })];
      });
      // пустая порция при «всего» больше загруженного (число устарело) — список закончен: не грузить бесконечно
      setOffsetNext(offset + got.length);
      setTotal(got.length ? t : offset);
      setExtra((old) => reset || !retainExtraOnAppend ? rest : { ...old, ...rest });
      dataKey.current = requestKey;
      setInitial(false);
    }).catch((e) => { if (id === req.current && currentKey.current === requestKey) { retryReset.current = reset; setError((e as ApiError).message); setInitial(false); } })
      .finally(() => { if (id === req.current && currentKey.current === requestKey) { setLoading(false); setRefreshing(false); inflight.current = null; } });
  }, [pageSize, retainExtraOnAppend, snapshotKey, requestKey]);

  // для каких фильтров строки уже есть: при возврате к списку — из памяти; повторный вызов эффекта (StrictMode) не перезагружает
  const loadedFor = useRef<string | null>(hit ? requestKey : null);
  useEffect(() => {
    if (loadedFor.current === requestKey) return;
    loadedFor.current = requestKey;
    restoreY.current = null;
    dataKey.current = null;
    setItems([]);
    setOffsetNext(0);
    setTotal(0);
    setExtra(null);
    setInitial(true);
    load(0, true);
  }, [requestKey]); // eslint-disable-line react-hooks/exhaustive-deps

  // место прокрутки — по событиям прокрутки: к моменту ухода со страницы браузер уже укоротил документ под новую страницу
  const lastY = useRef(window.scrollY);
  const onPage = useRef(true);
  useLayoutEffect(() => { onPage.current = true; return () => { onPage.current = false; }; }, []);   // снимается синхронно при смене страницы
  useEffect(() => {
    const on = () => { if (onPage.current) lastY.current = window.scrollY; };
    window.addEventListener("scroll", on, { passive: true });
    return () => window.removeEventListener("scroll", on);
  }, []);
  useEffect(() => () => {                                               // уходим со страницы: запоминаем строки и место прокрутки
    if (dataKey.current === requestKey)
      memory.set(key, { offset: state.current.offsetNext, deps: depsKey, items: state.current.items, total: state.current.total, extra: extraRef.current, scrollY: lastY.current });
  }, [key, depsKey, requestKey]);

  const loadMore = useCallback(() => {
    const s = state.current;
    if (dataKey.current === requestKey && !s.loading && s.offsetNext < s.total) load(s.offsetNext, false);
  }, [load, requestKey]);
  const reload = useCallback(() => { restoreY.current = null; load(0, true); }, [load]);
  const retry = useCallback(() => {
    if (retryReset.current) reload();
    else loadMore();
  }, [reload, loadMore]);
  const switching = loadedFor.current !== requestKey;
  return { items: switching ? [] : items, total: switching ? 0 : total, extra: switching ? null : extra,
    loading: switching || loading, refreshing, error: switching ? "" : error, done: !switching && !initial && offsetNext >= total,
    initial: switching || initial, loadMore, reload, retry, key, restoreY: switching ? null : restoreY.current };
}

/** Строки таблицы с виртуализацией: в DOM только видимые строки; при подходе к концу — следующая порция.
 *  scrollEl — контейнер со своей прокруткой (боковая панель, окно); без него — прокрутка страницы. */
export function VirtualRows<T>({ list, colSpan, row, estimate = 44, scrollEl, group, onVisibleStart }: {
  list: Infinite<T>; colSpan: number; row: (item: T, index: number) => ReactElement; estimate?: number; scrollEl?: RefObject<HTMLElement | null>;
  onVisibleStart?: (index: number) => void;
  /** каждая запись — свой `<tbody>` (строка записи и раскрывающаяся строка подробностей измеряются вместе); таблица не должна иметь внешнего `<tbody>` */
  group?: boolean;
}) {
  const anchor = useRef<HTMLTableRowElement>(null);
  const [margin, setMargin] = useState(0);
  const Pad = ({ h, a }: { h: number; a?: boolean }) => (group ? <tbody aria-hidden><tr ref={a ? anchor : undefined} className="v-pad"><td colSpan={colSpan} style={{ height: Math.max(0, h) }} /></tr></tbody>
    : <tr ref={a ? anchor : undefined} className="v-pad" aria-hidden><td colSpan={colSpan} style={{ height: Math.max(0, h) }} /></tr>);
  useLayoutEffect(() => {
    const el = anchor.current;
    if (!el) return;
    const measure = () => {
      const top = el.getBoundingClientRect().top;
      setMargin(scrollEl?.current ? top - scrollEl.current.getBoundingClientRect().top + scrollEl.current.scrollTop : top + window.scrollY);
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(document.body);
    return () => ro.disconnect();
  }, [scrollEl]);
  const snapshot = useRef(list.restoreY != null ? sizes.get(list.key) : undefined).current;
  const opts = { count: list.items.length, estimateSize: () => estimate, overscan: 12, scrollMargin: margin, initialMeasurementsCache: snapshot };
  // хуки вызываются всегда в одном порядке: оба виртуализатора, используется нужный
  const win = useWindowVirtualizer({ ...opts, enabled: !scrollEl });
  const box = useVirtualizer({ ...opts, getScrollElement: () => scrollEl?.current ?? null, enabled: !!scrollEl });
  const v = scrollEl ? box : win;
  const vRef = useRef(v);
  vRef.current = v;
  useEffect(() => () => { sizes.set(list.key, vRef.current.takeSnapshot()); }, [list.key]);
  useEffect(() => {
    const el = scrollEl?.current;
    if (!el) return;
    const on = () => { boxScroll.set(list.key, el.scrollTop); };
    el.addEventListener("scroll", on, { passive: true });
    return () => el.removeEventListener("scroll", on);
  }, [scrollEl, list.key]);
  const vis: VirtualItem[] = v.getVirtualItems();
  const first = v.range?.startIndex;
  useEffect(() => { if (first !== undefined) onVisibleStart?.(first); }, [first, onVisibleStart]);
  const last = vis.length ? vis[vis.length - 1].index : -1;
  useEffect(() => { if (last >= list.items.length - 25) list.loadMore(); }, [last, list.items.length]); // eslint-disable-line react-hooks/exhaustive-deps
  // возврат к списку: та же позиция прокрутки (один раз, после первой отрисовки строк)
  const restored = useRef(false);
  useEffect(() => {
    if (restored.current || list.restoreY == null || !list.items.length) return;
    restored.current = true;
    const el = scrollEl?.current;
    // мгновенно: плавную прокрутку (scroll-behavior: smooth у html) обрывают поправки виртуализатора после измерения строк
    window.requestAnimationFrame(() => { if (el) el.scrollTop = boxScroll.get(list.key) ?? 0; else window.scrollTo({ top: list.restoreY ?? 0, behavior: "instant" }); });
  }, [list.items.length, list.restoreY, scrollEl]); // eslint-disable-line react-hooks/exhaustive-deps
  useStableCols(anchor, vis.length > 0, list.items[0]);
  const top = vis.length ? vis[0].start - margin : 0;
  const bottom = vis.length ? v.getTotalSize() - (vis[vis.length - 1].end - margin) : 0;
  return (
    <>
      {Pad({ h: top, a: true })}
      {group ? vis.map((vi) => <tbody key={vi.key} ref={v.measureElement} data-index={vi.index}>{row(list.items[vi.index], vi.index)}</tbody>)
        : vis.map((vi) => cloneElement(row(list.items[vi.index], vi.index) as ReactElement<{ ref?: unknown; "data-index"?: number }>, { key: vi.key, ref: v.measureElement, "data-index": vi.index }))}
      {Pad({ h: bottom })}
    </>
  );
}

/** Закреплённые ширины столбцов виртуализированной таблицы. Без них браузер считает ширины по видимым строкам: при прокрутке и подгрузке
 *  они меняются, строки переносятся иначе, виртуализатор перемеряет высоты — таблица «дрожит». Ширины снимаются с первых строк и задаются
 *  заголовкам как наименьшие; пересчёт — при смене ширины контейнера, набора столбцов, данных (новый отбор, сортировка) или когда строке
 *  не хватило места (неразрывное значение расширило столбец, таблица вышла за контейнер) — один раз, а не на каждой прокрутке. */
function useStableCols(anchor: RefObject<HTMLElement | null>, ready: boolean, first: unknown) {
  const st = useRef<{ wrap: number; table: number; n: number } | null>(null);
  const lock = (table: HTMLTableElement) => {
    const cells = Array.from(table.tHead?.rows[0]?.cells ?? []);
    if (!cells.length || !table.parentElement) return;
    for (const c of cells) c.style.width = "";
    const w = cells.map((c) => Math.floor(c.getBoundingClientRect().width));   // вниз: сумма не больше ширины таблицы
    cells.forEach((c, i) => { c.style.width = `${w[i]}px`; });
    st.current = { wrap: table.parentElement.clientWidth, table: table.offsetWidth, n: cells.length };
  };
  useLayoutEffect(() => {
    const table = anchor.current?.closest("table");
    if (!table || !ready || !table.parentElement) return;
    lock(table);
    const ro = new ResizeObserver(() => {
      const s = st.current;
      if (!s || !table.parentElement || Math.abs(table.parentElement.clientWidth - s.wrap) > 1 || Math.abs(table.offsetWidth - s.table) > 1) lock(table);
    });
    ro.observe(table); ro.observe(table.parentElement);
    return () => ro.disconnect();
  }, [ready, first]); // eslint-disable-line react-hooks/exhaustive-deps
  useLayoutEffect(() => {                                                // столбцы показали или скрыли
    const table = anchor.current?.closest("table");
    if (table && st.current && (table.tHead?.rows[0]?.cells.length ?? 0) !== st.current.n) lock(table);
  });
}

/** Под списком: сколько показано из скольких, автоматическая подгрузка следующей порции при подходе к концу, ошибка с повтором, конец списка.
 *  Подгрузка — здесь (а не только в VirtualRows): любой список с ListFoot догружается при прокрутке, сколько бы в нём ни было записей. */
export function ListFoot<T>({ list, scrollEl }: { list: Infinite<T>; scrollEl?: RefObject<HTMLElement | null> }) {
  const sentinel = useRef<HTMLDivElement>(null);
  const more = useRef(list.loadMore);
  more.current = list.loadMore;
  const want = !list.initial && !list.done && !list.error;
  useEffect(() => {
    const el = sentinel.current;
    if (!el || !want) return;
    const io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) more.current(); }, { root: scrollEl?.current ?? null, rootMargin: "800px 0px" });
    io.observe(el);
    return () => io.disconnect();
  }, [want, list.items.length, scrollEl]);
  if (list.initial && !list.error) return null;
  return (
    <div className="list-foot" role="status" aria-live="polite">
      <div ref={sentinel} className="list-sentinel" aria-hidden />
      {list.error ? <><span className="bad-text">Ошибка загрузки. {list.error}</span><button type="button" className="btn mini" onClick={list.retry}>Повторить</button></>
        : list.loading && list.items.length ? <><span className="dots" aria-hidden><i /><i /><i /></span>Загрузка… {num(list.items.length)} из {num(list.total)}</>
          : list.done && list.items.length < list.total ? <>Список изменился. Показано {num(list.items.length)} из {num(list.total)}
            <button type="button" className="link-btn" onClick={list.reload}>Обновить список</button></>
          : list.total ? <>{list.done ? (list.total > 50 ? `Это все записи: ${num(list.total)}` : `Всего: ${num(list.total)}`) : `Показано ${num(list.items.length)} из ${num(list.total)}`}
            {!list.done && <button type="button" className="link-btn" onClick={list.loadMore}>Загрузить ещё</button>}</> : null}
    </div>
  );
}

/** Ключ строки для защиты от повторов: id, key или пара источник+компьютер; без ключа строка не сверяется. */
function rowKey(x: unknown): string | undefined {
  const o = x as Record<string, unknown> | null;
  if (!o || typeof o !== "object") return undefined;
  const source = o.source_id ?? "";
  if (o.id != null) return `${source}:id:${o.id}`;
  if (o.key != null) return `${source}:key:${o.key}`;
  // В журнале KSC на одном компьютере много событий. В AD event_id — тип события.
  if ("host_id" in o && o.event_id != null) return `${source}:event:${o.event_id}`;
  if (o.host_id != null) return `${source}:host:${o.host_id}`;
  return undefined;
}

const kept = new Map<string, unknown>();
/** Задать сохранённое состояние другой вкладки до перехода к ней (отбор, вид). */
export const keep = (key: string, v: unknown) => { kept.set(key, v); };
/** useState, значение которого живёт весь сеанс: фильтры и сортировка списка сохраняются при уходе в карточку и возврате. */
export function useKept<T>(key: string, initial: T): [T, (v: T | ((p: T) => T)) => void] {
  const [v, setV] = useState<T>(() => (kept.has(key) ? (kept.get(key) as T) : initial));
  const set = useCallback((x: T | ((p: T) => T)) => setV((p) => {
    const n = typeof x === "function" ? (x as (p: T) => T)(p) : x;
    kept.set(key, n);
    return n;
  }), [key]);
  return [v, set];
}

/** Открытая боковая панель привязана к записи истории: «Назад» из карточки возвращает к ней, а переход из меню открывает страницу без панели. */
export function usePanel<T>(name: string): [T | null, (v: T | null) => void] {
  return useKept<T | null>(`panel:${name}:${useLocation().key}`, null);
}

/** Уже загруженный массив в том же интерфейсе, что и бесконечный список: для виртуализации строк, пришедших одним ответом. */
export const staticList = <T,>(key: string, items: T[]): Infinite<T> => ({ items, total: items.length, extra: null, loading: false, refreshing: false, error: "", done: true,
  initial: false, loadMore: () => undefined, reload: () => undefined, retry: () => undefined, key, restoreY: null });

export function useStaticList<T>(key: string, items: T[]): Infinite<T> {
  return useMemo(() => staticList(key, items), [key, items]);
}
