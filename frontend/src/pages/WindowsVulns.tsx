import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import type { Ctx } from "../App";
import { qs, req } from "../api";
import { FilterBar, FilterRange } from "../components/FilterBar";
import { ListFoot, VirtualRows, useInfinite } from "../components/Infinite";
import { QuickReportPanel } from "../components/QuickReport";
import { VulnId } from "../components/VulnDetail";
import { Empty, SkelRows, SortTh } from "../components/ui";
import { fmt, isCalendarDate, num, vulnId } from "../util";

const STATES = { possible: "Возможная подверженность", review: "Требует проверки", no_data: "Недостаточно данных" };
const CLASSES: Record<string, string> = { servers: "Серверы и виртуальные машины", server: "Физические серверы", vm: "Виртуальные машины", workstation: "Рабочие станции", laptop: "Ноутбуки" };
const COLUMNS = { name: "Компьютер", cls: "Класс", cve: "CVE", state: "Оценка", status: "Основание", source: "Источник KSC", observed_at: "Снимок Windows" };
const MORE = { source: "Источник", status: "Основание", observed_from: "Наблюдение с (UTC)", observed_to: "Наблюдение по (UTC)" };
const STATE_KEYS = Object.keys(STATES) as (keyof typeof STATES)[];
type Row = { asset_id: number | null; source_id?: string; host_id?: number; name: string; cls: string; cve: string; state: keyof typeof STATES; status: string; source: string; observed_at?: string | null };
type Counts = Record<keyof typeof STATES, number>;

function CveInput({ applied, apply }: { applied: string; apply: (value: string) => void }) {
  const [draft, setDraft] = useState(applied);
  const cve = (vulnId(draft) || draft.trim()).toUpperCase();
  const valid = !cve || /^CVE-[0-9]{4}-[0-9]{4,}$/.test(cve);
  return <form className="field" onSubmit={(e) => { e.preventDefault(); if (valid) apply(cve); }}>
    <label htmlFor="windows-vuln-cve">CVE</label>
    <div className="row tight"><input id="windows-vuln-cve" type="search" maxLength={32} placeholder="CVE-2026-12345" value={draft}
      aria-invalid={!valid} aria-describedby={valid ? undefined : "windows-cve-format"}
      onChange={(e) => { setDraft(e.target.value); if (!e.target.value && applied) apply(""); }} />
      <button type="submit" className="btn mini" disabled={!valid || cve === applied}>Найти</button></div>
    {!valid && <span id="windows-cve-format" className="small muted">Укажите год и номер из четырёх или более цифр.</span>}
  </form>;
}

export default function WindowsVulns({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const [report, setReport] = useState(false);
  const update = (patch: Record<string, string>) => {
    const next = new URLSearchParams(window.location.search);
    for (const [k, v] of Object.entries(patch)) { if (v) next.set(k, v); else next.delete(k); }
    setSp(next, { replace: true });
  };
  const set = (key: string, value: string) => update({ [key]: value });
  const q = sp.get("wq") ?? "", cve = sp.get("cve") ?? "", state = sp.get("wstate") ?? "";
  const cls = sp.get("wcls") ?? "servers";
  const sort = sp.get("wsort") ?? "state", desc = sp.get("wdesc") === "1";
  const additional = Object.fromEntries(Object.keys(MORE).flatMap((key) => {
    const value = sp.get("w" + key);
    return value && (!key.startsWith("observed_") || isCalendarDate(value)) ? [[key, value]] : [];
  }));
  const source = additional.source || "", status = additional.status || "";
  const [text, setText] = useState({ q, source, status });
  useEffect(() => {
    const timer = window.setTimeout(() => setText({ q, source, status }), 250);
    return () => window.clearTimeout(timer);
  }, [q, source, status]);
  const typing = q !== text.q || source !== text.source || status !== text.status;
  const filters = { ...additional, ...text, cve, state, cls: cls === "all" ? "" : cls, sort, desc };
  const scope = ctx.all ? "all" : ctx.current?.id;
  const list = useInfinite("windows-vulns", [scope, filters], async (offset, limit) => {
    const result = await req<{ items: Row[]; total: number; counts: Counts }>("GET", "/vulnerabilities/windows" + qs({ ...filters, offset, limit }) + (cls === "all" ? "&cls=" : ""), undefined, { sourceId: scope });
    return { ...result, items: result.items.map((row) => ({ ...row, key: JSON.stringify([row.asset_id, row.source_id, row.host_id, row.cve, row.state]) })) };
  });
  const counts = list.extra?.counts as Counts | undefined;
  const chips = [
    ...(q ? [{ id: "q", label: "Компьютер · " + q, onRemove: () => set("wq", "") }] : []),
    ...(cve ? [{ id: "cve", label: cve, onRemove: () => set("cve", "") }] : []),
    ...(cls !== "all" ? [{ id: "cls", label: CLASSES[cls] || cls, onRemove: () => set("wcls", "all") }] : []),
    ...(state ? [{ id: "state", label: STATES[state as keyof typeof STATES] || state, onRemove: () => set("wstate", "") }] : []),
    ...Object.entries(additional).map(([k, v]) => ({ id: k, label: MORE[k as keyof typeof MORE] + " · " + v, onRemove: () => set("w" + k, "") })),
  ];
  const onSort = (key: string) => update({ wsort: key, wdesc: key === sort && !desc ? "1" : "" });
  return <section className="stack">
    <FilterBar search={{ value: q, onChange: (v) => set("wq", v.slice(0, 200)), placeholder: "Имя сервера или компьютера", label: "Компьютер Windows" }}
      primary={<><CveInput key={cve} applied={cve} apply={(v) => set("cve", v)} />
        <label className="field">Класс<select aria-label="Класс оборудования" value={cls} onChange={(e) => set("wcls", e.target.value)}>
          <option value="all">Все классы</option>{Object.entries(CLASSES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label></>}
      more={<>
        {(["source", "status"] as const).map((key) => <label key={key} className="field">{MORE[key]}
          <input value={additional[key] ?? ""} maxLength={key === "source" ? 120 : 200} onChange={(e) => set("w" + key, e.target.value)} /></label>)}
        <FilterRange type="date" label="Наблюдение (UTC)" from={additional.observed_from ?? ""} to={additional.observed_to ?? ""}
          onFrom={(v) => set("wobserved_from", v)} onTo={(v) => set("wobserved_to", v)} />
      </>} moreActive={Object.keys(additional).length} chips={chips}
      onReset={() => setSp({ tab: "windows", wcls: "all" }, { replace: true })}
      count={{ n: list.initial || list.error || typing ? null : list.total, noun: ["запись", "записи", "записей"] }}
      onRefresh={list.reload} refreshing={list.loading} report={ctx.me.user.role !== "viewer" ? { onClick: () => setReport(true), disabled: list.initial || list.refreshing || typing || !!list.error } : null} />
    <div className="row tight wrap" role="group" aria-label="Оценка подверженности">
      <button className={`chip ${!state ? "on" : ""}`} type="button" aria-pressed={!state} onClick={() => set("wstate", "")}>Все оценки</button>
      {STATE_KEYS.map((k) => <button key={k} className={`chip ${state === k ? "on" : ""}`} type="button" aria-pressed={state === k}
        onClick={() => set("wstate", k)}>{STATES[k]}{counts && ` · ${num(counts[k])}`}</button>)}
    </div>
    <div className="card flush table-scroll">
      {list.initial ? <SkelRows rows={5} cols={7} /> : list.items.length ? <table className="table virt">
        <thead><tr>{Object.entries(COLUMNS).map(([k, title]) => <SortTh key={k} k={k} label={title} sort={sort} desc={desc} onSort={onSort} />)}</tr></thead>
        <tbody><VirtualRows list={list} colSpan={7} estimate={58} row={(row) => {
          const href = row.asset_id ? `/inventory/assets/${row.asset_id}?tab=os_components` :
            row.host_id && row.source_id ? `/hosts/${row.host_id}?source_id=${encodeURIComponent(row.source_id)}` : "";
          return <tr key={row.key}><td>{href ? <Link to={href}>{row.name}</Link> : row.name}</td><td>{row.cls === "server_unknown" ? "Сервер (KSC)" : CLASSES[row.cls] || row.cls || "—"}</td>
            <td className="mono nowrap">{row.cve ? <VulnId value={row.cve} sourceId={row.source_id} /> : "—"}</td>
            <td><button type="button" className="link-btn" onClick={() => set("wstate", row.state)}>{STATES[row.state]}</button></td>
            <td>{row.status || "—"}</td><td>{row.source || "—"}</td><td>{fmt(row.observed_at)}</td></tr>;
        }} /></tbody></table> : !list.error && <Empty icon="bug" title="По выбранным условиям записей нет">Для просмотра охвата выберите «Все оценки».</Empty>}
      <ListFoot list={list} />
    </div>
    {report && <QuickReportPanel kind="quick_inv" title="Оценка уязвимостей компонентов Windows" params={{ view: "windows_vulns", windows_vuln_filters: filters }}
      options={{ scope: false }} canReport={ctx.me.user.role !== "viewer"} activityDays={ctx.me.activity_days} onClose={() => setReport(false)} />}
  </section>;
}
