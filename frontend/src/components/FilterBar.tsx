import { useId, useRef, useState, type ReactNode } from "react";
import { num, plural } from "../util";
import { Icon } from "./Icons";
import { MaskHint } from "./ui";

export interface FilterChip { id: string; label: ReactNode; onRemove: () => void }

export function FilterRange({ label, type, from, to, onFrom, onTo, min, step }: {
  label: string; type: "date" | "number"; from: string; to: string;
  onFrom: (value: string) => void; onTo: (value: string) => void; min?: number; step?: number;
}) {
  const [first, last] = type === "date" ? ["с", "по"] : ["от", "до"];
  return <>
    <label className="field">{label} {first}
      <input type={type} value={from} min={min} max={to || undefined} step={step} onChange={(e) => onFrom(e.target.value)} />
    </label>
    <label className="field">{label} {last}
      <input type={type} value={to} min={from || min} step={step} onChange={(e) => onTo(e.target.value)} />
    </label>
  </>;
}

/** Кнопка «Сформировать отчёт»: одинаковая подпись и место во всех разделах (правый край панели фильтров или заголовка страницы). */
export function ReportButton({ onClick, disabled, title, count }: { onClick: () => void; disabled?: boolean; title?: string; count?: number }) {
  return (
    <button type="button" className="btn primary mini report-btn" onClick={onClick} disabled={disabled} title={title ?? "Открыть конструктор отчёта с текущими фильтрами страницы"}>
      <Icon name="file" size={15} />Сформировать отчёт{count ? <span className="report-btn-n">{num(count)}</span> : null}
    </button>
  );
}

/** Единая панель фильтрации: поиск и основные фильтры в одной строке, остальное — в «Все фильтры», активные условия — компактными чипами,
 *  справа — число найденных записей и предсказуемый набор кнопок (Сбросить, Обновить, Сформировать отчёт). На узком экране строка перестраивается, без горизонтальной прокрутки. */
export function FilterBar({ search, primary, more, moreLabel = "Все фильтры", moreActive = 0, chips = [], onReset, count, onRefresh, refreshing, report, extra }: {
  search?: { value: string; onChange: (v: string) => void; placeholder: string; label?: string; mask?: boolean };
  primary?: ReactNode;                                   // основные фильтры: выпадающие списки, переключатели
  more?: ReactNode;                                      // «Все фильтры»: дополнительные поля
  moreLabel?: string;
  moreActive?: number;                                   // сколько условий внутри «Все фильтры» включено (число на кнопке)
  chips?: FilterChip[];                                  // применённые условия: у каждого свой крестик
  onReset?: () => void;
  count?: { n: number | null; noun: [string, string, string]; hint?: ReactNode };
  onRefresh?: () => void; refreshing?: boolean;
  report?: { onClick: () => void; disabled?: boolean; title?: string; count?: number } | null;
  extra?: ReactNode;                                     // дополнительные действия справа (например, «Пересчитать»)
}) {
  const [open, setOpen] = useState(false);
  const panel = useId();
  const searchInput = useRef<HTMLInputElement>(null);
  const toggle = useRef<HTMLButtonElement>(null);
  const fields = useRef<HTMLDivElement>(null);
  function clearSearch() {
    search?.onChange("");
    searchInput.current?.focus();
  }
  return (
    <div className="fbar" role="search" aria-label="Фильтрация списка">
      <div className="fbar-main">
        {search && (
          <div className="input-icon fbar-search"><Icon name="search" size={16} />
            <input ref={searchInput} value={search.value} onChange={(e) => search.onChange(e.target.value)} placeholder={search.placeholder} aria-label={search.label ?? "Поиск"}
              onKeyDown={(e) => {
                if (e.key === "Escape" && search.value && !e.nativeEvent.isComposing) {
                  e.stopPropagation();
                  clearSearch();
                }
              }} />
            {search.value && <button type="button" className="fbar-clear" onClick={clearSearch} aria-label="Очистить поиск" title="Очистить поиск (Esc)"><Icon name="close" size={14} /></button>}
            {search.mask !== false && <MaskHint />}
          </div>)}
        {primary}
        {more && (
          <button ref={toggle} type="button" className={`btn mini fbar-more ${open ? "on" : ""}`} aria-expanded={open} aria-controls={open ? panel : undefined}
            onClick={(e) => {
              setOpen(!open);
              // С клавиатуры переходим к полям, минуя кнопки отчёта и активные условия.
              if (!open && e.detail === 0) requestAnimationFrame(() => {
                fields.current?.querySelector<HTMLElement>("input:enabled:not([type=hidden]), select:enabled, button:enabled, textarea:enabled")?.focus();
              });
            }}>
            <Icon name="sliders" size={15} />{moreLabel}{moreActive > 0 && <span className="fbar-badge" aria-label={`включено условий: ${moreActive}`}>{moreActive}</span>}
            <Icon name={open ? "chevronU" : "chevronD"} size={14} />
          </button>)}
        <div className="fbar-actions">
          {count && <span className="fbar-count" role="status" aria-live="polite">{count.n === null ? "…" : <><b>{num(count.n)}</b> <span className="muted">{plural(count.n, ...count.noun)}</span></>}{count.hint}</span>}
          {onRefresh && <button type="button" className="btn ghost mini icon" onClick={onRefresh} disabled={refreshing} aria-label="Обновить" title="Обновить данные">{refreshing ? <span className="spin" /> : <Icon name="refresh" size={15} />}</button>}
          {extra}
          {report && <ReportButton {...report} />}
        </div>
      </div>
      {chips.length > 0 && (
        <ul className="fbar-chips" aria-label="Применённые фильтры">
          {chips.map((c, i) => (
            <li key={c.id} className="fchip">
              <span>{c.label}</span>
              <button type="button" aria-label={`Убрать фильтр: ${typeof c.label === "string" ? c.label : c.id}`}
                onClick={(e) => {
                  const item = e.currentTarget.closest("li");
                  const next = i < chips.length - 1 ? item?.nextElementSibling : item?.previousElementSibling;
                  (next?.querySelector("button") ?? searchInput.current ?? toggle.current)?.focus({ preventScroll: true });
                  c.onRemove();
                }}><Icon name="close" size={13} /></button>
            </li>))}
          {onReset && <li><button type="button" className="btn ghost mini" title="Сбросить все фильтры" onClick={() => {
            (searchInput.current ?? toggle.current)?.focus({ preventScroll: true });
            onReset();
          }}>Сбросить</button></li>}
        </ul>)}
      {more && open && <div id={panel} ref={fields} className="fbar-panel" role="group" aria-label={moreLabel}
        onKeyDown={(e) => {
          if (e.key !== "Escape" || e.defaultPrevented || e.nativeEvent.isComposing || e.currentTarget.querySelector('[aria-expanded="true"]')) return;
          e.stopPropagation();
          setOpen(false);
          toggle.current?.focus();
        }}>{more}</div>}
    </div>
  );
}

/** Число, которое раскрывается в боковую панель: подчёркнутая кнопка с понятной подсказкой. Нулевые значения — обычный текст, без обещания действия. */
export function CountButton({ n, onClick, label, muted }: { n: number; onClick: () => void; label: string; muted?: boolean }) {
  if (!n) return <span className="muted">0</span>;
  return <button type="button" className={`count-btn ${muted ? "muted" : ""}`} onClick={(e) => { e.stopPropagation(); onClick(); }} title={label} aria-label={`${num(n)}: ${label}`}>{num(n)}</button>;
}
