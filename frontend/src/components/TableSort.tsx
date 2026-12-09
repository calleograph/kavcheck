import { Children, Fragment, cloneElement, isValidElement, useState, type ComponentProps, type ReactElement, type ReactNode } from "react";
import { SortTh } from "./ui";

type Value = string | number | boolean | null | undefined;
type Part = ReactElement<{
  children?: ReactNode; className?: string; style?: ComponentProps<"th">["style"]; title?: string; colSpan?: number; rowSpan?: number; onClick?: unknown;
  "data-sort"?: Value; "data-no-sort"?: boolean;
}>;
const collator = new Intl.Collator("ru", { sensitivity: "base", numeric: true });

export function useTableOrder(defaultKey: string, defaultDesc = false) {
  const [order, setOrder] = useState({ sort: defaultKey, desc: defaultDesc });
  const onSort = (sort: string) => setOrder((old) => ({ sort, desc: old.sort === sort && !old.desc }));
  return { ...order, onSort };
}

function dateKey(value: string) {
  const date = /^(\d{2})\.(\d{2})\.(\d{4})(?:[, ]+([0-2]\d):([0-5]\d)(?::([0-5]\d))?)?$/.exec(value);
  const iso = date ? `${date[3]}-${date[2]}-${date[1]}T${date[4] ?? "00"}:${date[5] ?? "00"}:${date[6] ?? "00"}Z`
    : /^\d{4}-\d{2}-\d{2}(?:T[\d:.+-]+Z?)?$/.test(value) ? value : "";
  const time = Date.parse(iso);
  return Number.isFinite(time) ? time : null;
}

function sortValue(value: Value) {
  if (typeof value === "number") return { text: String(value), number: Number.isFinite(value) ? value : null, date: null };
  if (typeof value === "boolean") return { text: String(value), number: Number(value), date: null };
  const text = value?.trim() ?? "";
  if (!text || ["—", "–", "-"].includes(text)) return null;
  const numeric = /^[+−-]?(?:\d+|\d{1,3}(?:[ \u00a0\u202f]\d{3})+)(?:,\d+)?\s*[%₽]?$/.test(text)
    || /^[+−-]?\d+\.\d+\s*[%₽]$/.test(text);
  return { text, date: dateKey(text), number: numeric ? Number(text.replace(/[\s%₽]/g, "").replace("−", "-").replace(",", ".")) : null };
}

export function sortLocalRows<T>(rows: readonly T[], getValue: (row: T) => Value, desc: boolean): T[] {
  return rows.map((row) => ({ row, value: sortValue(getValue(row)) })).sort(({ value: a }, { value: b }) => {
    if (!a || !b) return Number(!a) - Number(!b);
    const ab = a.date !== null && b.date !== null ? a.date - b.date
      : a.number !== null && b.number !== null ? a.number - b.number : collator.compare(a.text, b.text);
    return desc ? -ab : ab;
  }).map(({ row }) => row);
}

function html(node: ReactNode, tag: string): node is Part {
  return isValidElement(node) && node.type === tag;
}

function content(node: ReactNode): string {
  return Children.toArray(node).map((child) =>
    typeof child === "string" || typeof child === "number" ? String(child)
      : isValidElement<{ children?: ReactNode }>(child) ? content(child.props.children) : "").filter(Boolean).join(" ");
}

function firstRow(node: ReactNode) {
  if (html(node, "tr")) return node;
  if (isValidElement<Part["props"]>(node) && node.type === Fragment) {
    const [main, ...details] = Children.toArray(node.props.children);
    if (html(main, "tr") && details.every((row) => {
      if (!html(row, "tr")) return false;
      const [cell, ...rest] = Children.toArray(row.props.children);
      return !rest.length && html(cell, "td") && (cell.props.colSpan ?? 1) > 1;
    })) return main;
  }
  return null;
}

/** Небольшая законченная таблица. Для постраничных выборок используйте SortTh и сортировку источника. */
export function StaticTable({ children, ...props }: ComponentProps<"table">) {
  const [sort, setSort] = useState({ key: "", desc: false });
  const parts = Children.toArray(children);
  const head = parts.find((part) => html(part, "thead")) as Part | undefined;
  const headRows = Children.toArray(head?.props.children);
  const header = headRows[0];
  if (!head || headRows.length !== 1 || !html(header, "tr")) return <table {...props}>{children}</table>;

  const cols = Children.toArray(header.props.children);
  const bodies = parts.filter((part): part is Part => html(part, "tbody"));
  const rows = bodies.map((body) => Children.toArray(body.props.children));
  const cells = (node: ReactNode) => Children.toArray(firstRow(node)?.props.children);
  const hasGrid = rows.some((group) => group.length) && rows.every((group) => group.every((node) => {
    const values = cells(node);
    return values.length === cols.length && values.every((cell) =>
      (html(cell, "td") || html(cell, "th")) && (cell.props.colSpan ?? 1) === 1 && (cell.props.rowSpan ?? 1) === 1);
  }));
  if (!hasGrid) return <table {...props}>{children}</table>;

  const sortedHeader = cloneElement(header, {}, cols.map((col, index) => {
    if (!html(col, "th") || col.props.onClick || col.props.colSpan || col.props["data-no-sort"]) return col;
    const label = content(col.props.children).trim();
    if (!label || /^(действия|выбор|команды|удалить|закрепить за)$/i.test(label)) return col;
    return <SortTh key={col.key} k={String(index)} label={label} sort={sort.key} desc={sort.desc}
      className={col.props.className} style={col.props.style} title={col.props.title}
      onSort={(key) => setSort((old) => ({ key, desc: key === old.key && !old.desc }))} />;
  }));
  function valueOf(row: ReactNode) {
    const cell = cells(row)[Number(sort.key)];
    if (!html(cell, "td") && !html(cell, "th")) return null;
    return "data-sort" in cell.props ? cell.props["data-sort"] : content(cell.props.children);
  }
  return <table {...props}>{parts.map((part) => {
    if (part === head) return cloneElement(head, {}, sortedHeader);
    if (sort.key && html(part, "tbody")) return cloneElement(part, {}, sortLocalRows(rows[bodies.indexOf(part)], valueOf, sort.desc));
    return part;
  })}</table>;
}
