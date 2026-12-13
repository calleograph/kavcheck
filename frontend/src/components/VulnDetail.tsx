import { Link } from "react-router-dom";
import type { ReactNode } from "react";

export const SEVERITY_LABELS: Record<string, string> = { critical: "Критическая", high: "Высокая", warning: "Средняя и ниже" };

export function VulnId({ value, sourceId }: { value: string; sourceId?: string }) {
  if (!/^(CVE|BDU|GHSA)[-:]/i.test(value)) return <span className="mono nowrap">{value}</span>;
  const params = new URLSearchParams({ tab: "search", q: value, v: value });
  if (sourceId) params.set("source_id", sourceId);
  return <Link className="mono strong-link nowrap" to={`/vdb?${params}`}>{value}</Link>;
}

export function SeverityButton({ severity, label, open, onClick, children }: { severity: string; label: string; open?: boolean; onClick: () => void; children: ReactNode }) {
  const tone = severity === "critical" ? "crit" : severity === "high" ? "high" : "warn";
  return <button type="button" className={`sev ${tone} sev-link`} title={label} aria-label={label} aria-expanded={open} onClick={onClick}>{children}</button>;
}
