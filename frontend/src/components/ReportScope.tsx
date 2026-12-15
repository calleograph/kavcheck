import { useEffect, useId, useRef, useState } from "react";
import { api, type Host, type QuickDoc } from "../api";
import { num, plural, vulnIds } from "../util";
import { Icon } from "./Icons";
import { TagInput } from "./ui";
import { useZones } from "./ZoneBits";

export const MAX_REPORT_VULNS = 300;
type Checked = NonNullable<QuickDoc["checked"]>[number];
const computers = (n: number) => `${num(n)} ${plural(n, "компьютер", "компьютера", "компьютеров")}`;

/** Короткий ответ по одной уязвимости. «Не найдена» — только когда данных для такого вывода достаточно. */
function verdict(r: Checked): [string, string] {
  if (r.hosts) return [computers(r.hosts), "hit"];
  if (!r.known) return ["нет в локальной базе", "unknown"];
  if (r.status_ru.startsWith("Не входит")) return ["вне условий отчёта", ""];
  return r.status_ru.startsWith("Компонент Windows") ? ["мало данных", "unknown"] : ["не найдена", ""];
}

/** Уязвимости отчёта: по одной через «+» или сразу списком из письма, бюллетеня, таблицы. У каждой — результат проверки в выбранной области. */
export function VulnList({ value, checked, busy, onChange }: { value: string[]; checked: QuickDoc["checked"]; busy: boolean; onChange: (ids: string[]) => void }) {
  const [text, setText] = useState(""); const [note, setNote] = useState("");
  const input = useRef<HTMLInputElement>(null); const id = useId();
  const result = new Map((checked ?? []).map((c) => [c.id, c]));
  const add = (raw: string) => {
    const found = vulnIds(raw);
    const fresh = found.filter((x) => !value.includes(x));
    if (!found.length) { setNote("Не распознан идентификатор. Примеры: CVE-2024-3094, BDU:2024-01234, GHSA-xxxx-xxxx-xxxx."); return; }
    const room = Math.max(0, MAX_REPORT_VULNS - value.length);
    if (fresh.length) onChange([...value, ...fresh.slice(0, room)]);
    setText("");
    setNote(fresh.length > room ? `В один отчёт входит не больше ${MAX_REPORT_VULNS} уязвимостей: не добавлено ${fresh.length - room}.`
      : !fresh.length ? "Уже в списке." : fresh.length > 1 ? `Добавлено: ${fresh.length}.` : "");
    input.current?.focus();
  };
  return (
    <fieldset className="rs-block">
      <legend>1. Какие уязвимости{value.length ? ` · ${num(value.length)}` : ""}</legend>
      {value.length > 0 && <ul className="rs-list" aria-label="Уязвимости отчёта">{value.map((v) => {
        const r = result.get(v); const [answer, tone] = r ? verdict(r) : [busy ? "проверяем…" : "", ""];
        const by = r ? ([["Kaspersky", r.by_ksc], ["внешние базы", r.by_ext], ["снимок Windows", r.by_win]] as [string, number][]).filter(([, n]) => n) : [];
        return <li key={v}>
          <span className="rs-cell"><span className="rs-main"><b className="mono">{v}</b>{r?.title && <span className="muted" title={r.title}>{r.title}</span>}</span>
            {by.length > 0 && <span className="rs-by">Чем найдено: {by.map(([who, n]) => `${who} — ${num(n)}`).join(", ")}</span>}
            {r?.note && <span className="rs-by">{r.note}</span>}</span>
          <span className={`rs-res ${tone}`}>{answer}</span>
          <button type="button" className="rs-x" aria-label={`Убрать ${v}`} title="Убрать из отчёта" onClick={() => { onChange(value.filter((x) => x !== v)); input.current?.focus(); }}><Icon name="close" size={14} /></button>
        </li>; })}</ul>}
      <div className="rs-add">
        <input ref={input} value={text} autoFocus={!value.length} aria-label="Добавить уязвимость" aria-describedby={id} placeholder={value.length ? "Ещё номер" : "CVE-2024-3094 или 2024-3094"} className="mono"
          onChange={(e) => { setText(e.target.value); setNote(""); }} onKeyDown={(e) => { if (e.key === "Enter" && !e.nativeEvent.isComposing) { e.preventDefault(); if (text.trim()) add(text); } }}
          onPaste={(e) => { const t = e.clipboardData.getData("text"); if (vulnIds(t).length > 1) { e.preventDefault(); add(t); } }} />
        <button type="button" className="btn" disabled={!text.trim()} onClick={() => add(text)}><Icon name="plus" size={16} />Добавить</button>
      </div>
      <p id={id} className="muted small" role="status">{note || "CVE, БДУ, GHSA. Можно вставить письмо целиком: номера найдутся сами."}</p>
    </fieldset>
  );
}

export interface Area { nets: string[]; zones: string[]; host_ids: number[] }

/** Где проверить: подсети, зоны ответственности и компьютеры складываются; ничего не выбрано — весь источник. */
export function AreaFields({ value, hostNames, result, sourceId, step, onChange }: { value: Area; step?: boolean; hostNames: Record<number, string>; result: QuickDoc["area"]; sourceId?: string; onChange: (patch: Partial<Area>, names?: Record<number, string>) => void }) {
  const zones = useZones() ?? [];
  const empty = !value.nets.length && !value.zones.length && !value.host_ids.length;
  return (
    <fieldset className="rs-block">
      <legend>{step ? "2. Где проверить" : "Где проверить"}</legend>
      <p className="muted small">{empty ? "Весь источник KSC. Чтобы сузить, добавьте подсети, зоны или компьютеры." : "В отчёт входят компьютеры, которые подходят хотя бы под одно из условий."}</p>
      <div className="rs-grid">
        <div className="field">Подсети и адреса<TagInput value={value.nets} onChange={(nets) => onChange({ nets })} label="Подсети и адреса" placeholder="192.0.2.0/24" /></div>
        {zones.length > 1 && <div className="field">Зоны ответственности
          <div className="tag-input">
            {value.zones.map((z) => { const name = zones.find((x) => x.id === z)?.name ?? z; return <span key={z} className="tag">{name}<button type="button" aria-label={`Убрать ${name}`} onClick={() => onChange({ zones: value.zones.filter((x) => x !== z) })}><Icon name="close" size={12} /></button></span>; })}
            <select value="" aria-label="Добавить зону ответственности" onChange={(e) => e.target.value && onChange({ zones: [...value.zones, e.target.value] })}>
              <option value="">Добавить зону…</option>{zones.filter((z) => !value.zones.includes(z.id)).map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</select>
          </div></div>}
        <div className="field">Компьютеры<HostPick ids={value.host_ids} names={hostNames} sourceId={sourceId} onChange={(host_ids, names) => onChange({ host_ids }, names)} /></div>
      </div>
      {!!result?.length && <ul className="rs-list" aria-label="Результат по области">{result.map((a, i) => <li key={i}>
        <span className="rs-main"><b>{a.area}</b><span className="muted">{a.kind}</span></span>
        <span className={`rs-res ${a.hosts ? "hit" : ""}`}>{a.hosts ? `${computers(a.hosts)}, уязвимостей ${num(a.vulns)}` : "находок нет"}</span></li>)}</ul>}
    </fieldset>
  );
}

function HostPick({ ids, names, sourceId, onChange }: { ids: number[]; names: Record<number, string>; sourceId?: string; onChange: (ids: number[], names?: Record<number, string>) => void }) {
  const [q, setQ] = useState(""); const [items, setItems] = useState<Host[] | null>(null); const [err, setErr] = useState(""); const [active, setActive] = useState(0); const listId = useId();
  useEffect(() => {
    setItems(null); setErr("");
    if (q.trim().length < 2) return;
    let live = true;
    const t = window.setTimeout(() => {
      api.hosts.list({ q: q.trim(), activity: "all", limit: 8 }, sourceId).then((r) => { if (live) { setItems(r.items); setActive(0); } }).catch((e) => { if (live) { setItems([]); setErr((e as Error).message); } });
    }, 300);
    return () => { live = false; window.clearTimeout(t); };
  }, [q, sourceId]);
  const found = (items ?? []).filter((h) => !ids.includes(h.host_id));
  const pick = (h: Host | undefined) => { if (h) { onChange([...ids, h.host_id], { [h.host_id]: h.name }); setQ(""); } };
  const open = q.trim().length >= 2;
  return (
    <div className="picker">
      <div className="tag-input">
        {ids.map((i) => <span key={i} className="tag">{names[i] ?? `№ ${i}`}<button type="button" aria-label={`Убрать ${names[i] ?? i}`} onClick={() => onChange(ids.filter((x) => x !== i))}><Icon name="close" size={12} /></button></span>)}
        <input value={q} role="combobox" aria-expanded={open} aria-controls={listId} aria-autocomplete="list" aria-label="Найти компьютер" aria-activedescendant={open && found[active] ? `${listId}-${active}` : undefined}
          placeholder={ids.length ? "Ещё компьютер" : "Имя или адрес"} onChange={(e) => setQ(e.target.value)} onBlur={() => setQ("")}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(a + 1, found.length - 1)); }
            else if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
            else if (e.key === "Enter") { e.preventDefault(); pick(found[active]); }
            else if (e.key === "Escape" && q) { e.stopPropagation(); setQ(""); }
            else if (e.key === "Backspace" && !q && ids.length) onChange(ids.slice(0, -1));
          }} />
      </div>
      {open && <ul className="picker-list" id={listId} role="listbox" aria-label="Найденные компьютеры">
        {!items && <li className="picker-empty">Поиск…</li>}
        {items && !found.length && <li className="picker-empty">{err || "Компьютеры не найдены"}</li>}
        {found.map((h, i) => <li key={h.host_id} id={`${listId}-${i}`} role="option" aria-selected={i === active} className={i === active ? "on" : ""} onMouseEnter={() => setActive(i)} onMouseDown={(e) => { e.preventDefault(); pick(h); }}>
          <span className="pl-main"><b>{h.name}</b><span className="muted">{h.group}</span></span><span className="pl-meta mono">{h.ip}</span></li>)}
      </ul>}
    </div>
  );
}
