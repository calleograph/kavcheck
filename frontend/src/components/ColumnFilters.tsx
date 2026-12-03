import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { FilterRange } from "./FilterBar";
import { fmtDate, isCalendarDate, localDateBound } from "../util";

type Column = readonly [key: string, label: string, length: number]
  | readonly [from: string, label: string, type: "date" | "number", to: string, step?: number];
type Values = Record<string, string>;
type SetValue = (key: string, value: string) => void;

export function columnFilterValues(params: URLSearchParams, columns: readonly Column[], ...keys: string[]): Values {
  const values: Values = {};
  for (const [key, , type, to, step] of columns) {
    if (typeof type === "number") {
      const value = params.get(key)?.slice(0, type);
      if (value) values[key] = value;
      continue;
    }
    for (const bound of [key, to]) {
      const value = params.get(bound) ?? "";
      if (type === "date" ? isCalendarDate(value) : numberBound(value, step) !== undefined) values[bound] = value;
    }
  }
  for (const key of keys) {
    const value = params.get(key);
    if (value) values[key] = value;
  }
  return values;
}

export function ColumnFilters({ columns, values, onChange }: { columns: readonly Column[]; values: Values; onChange: SetValue }) {
  return <>{columns.map(([key, label, type, to, step]) => typeof type === "number"
    ? <label key={key} className="field">{label}<input maxLength={type} value={values[key] ?? ""} onChange={(e) => onChange(key, e.target.value)} /></label>
    : <FilterRange key={key} label={label} type={type} from={values[key] ?? ""} to={values[to] ?? ""}
      onFrom={(v) => onChange(key, v)} onTo={(v) => onChange(to, v)} min={type === "number" ? 0 : undefined} step={step} />)}</>;
}

export function columnFilterChips(columns: readonly Column[], values: Values, onChange: SetValue) {
  return columns.flatMap(([key, label, type, to]) => {
    const keys = typeof type === "number" ? [key] : [key, to];
    return keys.filter((k) => values[k]).map((k) => ({
      id: k, label: `${label}${keys.length === 2 ? (k === to ? " до" : " от") : ""}: ${type === "date" ? fmtDate(values[k] + "T00:00:00") : values[k]}`,
      onRemove: () => onChange(k, ""),
    }));
  });
}

export type ColumnFilter =
  | { key: string; label: string; options?: [string, string][] }
  | { key: string; label: string; end: string; type: "date" | "number" };
type WireValue = string | number;

function numberBound(raw: string, step = 1) {
  if (!(step === 1 ? /^\d+$/ : /^\d+(?:\.\d+)?$/).test(raw)) return undefined;
  const value = Number(raw);
  return value <= 2147483647 ? value : undefined;
}

export function useColumnFilters(scope: string, fields: ColumnFilter[]) {
  const [sp, setSp] = useSearchParams();
  const urlKey = (key: string) => `${scope}_${key}`;
  const read = (key: string) => sp.get(urlKey(key)) ?? "";
  const write = (key: string, value: string) => {
    // BrowserRouter может обновить компонент позже, чем пользователь заполнит следующее поле.
    const current = new URLSearchParams(window.location.search);
    if (value) current.set(urlKey(key), value); else current.delete(urlKey(key));
    setSp(current, { replace: true });
  };
  const values: Record<string, WireValue> = {};
  const chips = [];
  const controls = [];
  for (const field of fields) {
    const { key, label } = field;
    if ("end" in field) {
      const first = read(key);
      const last = read(field.end);
      controls.push(<FilterRange key={key} label={label} type={field.type} from={first} to={last} min={field.type === "number" ? 0 : undefined}
        onFrom={(v) => write(key, v)} onTo={(v) => write(field.end, v)} />);
      for (const [param, raw, end] of [[key, first, false], [field.end, last, true]] as const) {
        if (!raw) continue;
        const value = field.type === "date" ? localDateBound(raw, end) : numberBound(raw);
        if (value !== undefined) values[param] = value;
        const side = field.type === "date" ? (end ? "по" : "с") : (end ? "до" : "от");
        chips.push({ id: param, label: `${label} ${side} ${raw}${value === undefined ? " · проверьте значение" : ""}`, onRemove: () => write(param, "") });
      }
    } else {
      const raw = read(key);
      const option = field.options?.find(([v]) => v === raw);
      const value = field.options ? (option?.[0] ?? "") : raw.slice(0, 200);
      controls.push(<label className="field" key={key}>{label}
        {field.options ? <select value={value} onChange={(e) => write(key, e.target.value)}><option value="">Любое значение</option>
          {field.options.map(([v, name]) => <option value={v} key={v}>{name}</option>)}</select>
          : <input value={value} maxLength={200} onChange={(e) => write(key, e.target.value)} />}
      </label>);
      if (value.trim()) {
        values[key] = value.trim();
        chips.push({ id: key, label: `${label} · ${option?.[1] ?? value}`, onRemove: () => write(key, "") });
      }
    }
  }
  const draft = JSON.stringify(values);
  const [key, setKey] = useState(draft);
  useEffect(() => {
    const timer = window.setTimeout(() => setKey(draft), 250);
    return () => window.clearTimeout(timer);
  }, [draft]);
  return { values: JSON.parse(key) as Record<string, WireValue>, key, controls, chips, editing: draft !== key,
    clear(p: URLSearchParams) {
      for (const field of fields) {
        p.delete(urlKey(field.key));
        if ("end" in field) p.delete(urlKey(field.end));
      }
    },
  };
}
