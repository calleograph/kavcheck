import { useState } from "react";
import { api, type EolFinding } from "../api";
import type { Ctx } from "../App";
import { EolBadge, EolDates, EolSev } from "./EolBits";
import { HostsDrawer, type PanelQuery } from "./HostsDrawer";
import { QuickReportPanel } from "./QuickReport";

export function EolFindingDrawer({ ctx, finding: f, onClose, all = false, zone = "", multiSource = false }: {
  ctx: Ctx; finding: EolFinding; onClose: () => void; all?: boolean; zone?: string; multiSource?: boolean;
}) {
  const [report, setReport] = useState<PanelQuery | null>(null);
  const identity = { source_id: f.source_id, kind: f.kind, subject: f.subject, version: f.version };
  const canReport = ctx.me.user.role !== "viewer";
  return <>
    <HostsDrawer title={f.title} lede={<><span className="row tight wrap"><EolSev f={f} /><EolBadge s={f.status} />
      {f.version && <span>Версия {f.version}</span>}{f.source && <span>{f.source}</span>}</span>
      <span className="block"><EolDates f={f} /></span>
      {f.eol_product && <span className="block">Данные о поддержке — <a href={`https://endoflife.date/${encodeURIComponent(f.eol_product)}`} target="_blank" rel="noopener noreferrer">{f.eol_label || f.eol_product}{f.eol_release ? `, ветка ${f.eol_release}` : ""}</a></span>}
      {(f.condition || f.confidence_ru) && <span className="block">{[f.condition, f.confidence_ru].filter(Boolean).join(" · ")}</span>}</>}
      listKey={`eolhosts:${JSON.stringify(identity)}`} deps={[zone, all]} search="Имя устройства или IP"
      sortKeys={{ name: "name", os: "os", group: "group", online: "online", last_connected: "last_connected" }}
      activityDays={ctx.me.activity_days} multiSource={multiSource}
      fetchPage={async (offset, limit, { q, sort, desc }) => {
        const r = await api.eol.hosts({ ...identity, zone, all_hosts: all || undefined, q, sort, desc, offset, limit });
        return { items: r.items.map((h) => ({ ...h, active: h.active ?? undefined, source_id: f.source_id, source: f.source })), total: r.total };
      }}
      report={canReport ? { onClick: setReport } : null} onClose={onClose} />
    {report && <QuickReportPanel kind="quick_eol" title={`EOL · ${f.title}`} options={{ scope: false }}
      params={{ finding: identity, statuses: [f.status], include_inactive: all, zone, host_q: report.q, host_sort: report.sort, host_desc: report.desc }}
      sourceIds={[f.source_id]} activityDays={ctx.me.activity_days} canReport onClose={() => setReport(null)} />}
  </>;
}
