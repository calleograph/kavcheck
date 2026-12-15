import { useEffect, useState } from "react";
import { isAnalyst } from "../api";
import type { Ctx } from "../App";
import { num, plural, vulnIds } from "../util";
import { Icon } from "./Icons";
import { useKept } from "./Infinite";
import { QuickReportPanel } from "./QuickReport";
import { MAX_REPORT_VULNS } from "./ReportScope";

export type VulnCheck = ReturnType<typeof useVulnCheck>;

/** «Проверить уязвимости»: номера → где проверить → один ответ по данным Kaspersky, внешних баз и снимков Windows. Набор номеров общий для страниц и не сбрасывается поиском. */
export function useVulnCheck(ctx: Ctx) {
  const [bag, setBag] = useKept<string[]>("vdb.bag", []);
  const [open, setOpen] = useState<string[] | null>(null);             // номера открытой проверки: свой набор или номера из поиска
  const own = open === bag;
  const sid = ctx.current?.id;
  useEffect(() => setOpen(null), [sid]);                              // выбранные компьютеры относятся к прежнему источнику
  return {
    has: (id: string) => bag.includes(id),
    toggle: (id: string) => setBag((b) => (b.includes(id) ? b.filter((x) => x !== id) : [...b, id].slice(0, MAX_REPORT_VULNS))),
    start: (ids: string[]) => setOpen(ids.slice(0, MAX_REPORT_VULNS)),   // собранный набор не трогает
    button: sid && <button type="button" className="btn primary" onClick={() => setOpen(bag)} title="Какие компьютеры затронуты: по номерам CVE, БДУ, GHSA, с выбором подсетей, зон и компьютеров">
      <Icon name="target" size={16} />Проверить уязвимости{bag.length > 0 && <span className="fbar-badge" aria-label={`в списке: ${bag.length}`}>{num(bag.length)}</span>}</button>,
    panel: open && sid ? <QuickReportPanel kind="quick_extvulns" title="Проверить уязвимости" lede={`Какие компьютеры затронуты и чем это подтверждено. Источник: ${ctx.current?.name}`}
      sourceIds={[sid]} options={{ scope: true, ext: true, area: true, vulns: true }} onVulns={own ? (ids) => { setBag(ids); setOpen(ids); } : undefined} params={{ vuln_keys: open }}
      activityDays={ctx.me.activity_days} canReport={isAnalyst(ctx.me.user.role)} onClose={() => setOpen(null)} /> : null,
  };
}

/** В поиск вставили номера: предлагает проверить именно их, а не искать по тексту. `min` — со скольких номеров показывать. */
export function CheckFromSearch({ text, min, check }: { text: string; min: number; check: VulnCheck }) {
  const ids = vulnIds(text);
  if (ids.length < min) return null;
  return <div className="alert info" role="status"><Icon name="target" /><div className="alert-body">
    {ids.length > 1 ? `В поиске ${num(ids.length)} ${plural(ids.length, "номер", "номера", "номеров")} уязвимостей, а список ниже ищет по одному.` : `Здесь показано только то, что нашёл Kaspersky. Внешние базы и компоненты Windows проверяются отдельно.`}</div>
    <button type="button" className="btn mini" onClick={() => check.start(ids)}>Проверить {ids.length > 1 ? "все вместе" : ids[0]}</button></div>;
}
