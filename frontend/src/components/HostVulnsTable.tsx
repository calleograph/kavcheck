import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type HostVulnGroup, type HostVulnRow, type HostVulnsAll } from "../api";
import { CompactList } from "./CompactList";
import { Icon } from "./Icons";
import { Kev } from "./VdbBits";
import { CountButton, FilterBar } from "./FilterBar";
import { QuickReportPanel } from "./QuickReport";
import { ExpandedRow, XGrid, XItem } from "./ExpandRow";
import { SEVERITY_LABELS, SeverityButton, VulnId } from "./VulnDetail";
import { ListFoot, useInfinite } from "./Infinite";
import { useTableOrder } from "./TableSort";
import { Empty, Segmented, SkelRows, SortTh } from "./ui";
import { fmtDate } from "../util";

type V = "" | "confirmed_ksc" | "external_only";
const GROUP_HEADERS = [["product", "Программа и версия", ""], ["severity", "Критичность", ""], ["cves", "CVE", "num", "Уникальных уязвимостей"],
  ["kev", "KEV", "num", "Из них в каталоге CISA KEV"], ["eol", "EOL", ""], ["sample", "Уязвимости", ""], ["sources", "Источники", "hide-sm"]] as const;
const ITEM_HEADERS = [["severity", "Критичность"], ["key", "Уязвимость"], ["sources", "Источник обнаружения"], ["verdict", "Статус проверки"]] as const;
const DB: Record<string, string> = { nvd: "NVD", kev: "CISA KEV", osv: "OSV", bdu: "БДУ ФСТЭК" };
const EOL_TONE: Record<string, string> = { eol: "err", extended: "warn", upcoming: "warn" };
type Filters = Record<string, string | boolean>;
type OpenGroup = "" | "all" | "severity" | "kev" | "confirmed_ksc" | "external_only";

/** Уязвимости компьютера по установленным продуктам: одна строка на продукт и версию (критичность, число уникальных CVE, KEV, EOL, первые три идентификатора). Полный список раскрывается по требованию и подгружается с сервера страницами.
 *  Это только представление: счётчики считаются по всем уязвимостям, выгрузки и отчёты не сокращаются. */
export function HostVulnsTable({ data, hostId, hostName, sourceId, canReport, activityDays }: {
  data: HostVulnsAll; hostId: number; hostName: string; sourceId: string; canReport: boolean; activityDays: number;
}) {
  const [q, setQ] = useState(""); const [applied, setApplied] = useState(""); const [v, setV] = useState<V>("");
  const { sort, desc, onSort } = useTableOrder("");
  const [report, setReport] = useState<{ filters: Filters; title: string } | null>(null);
  const filters = { q: applied, verdict: v };
  const startReport = canReport && data.external_checked ? (selected: Filters, title: string) => setReport({ filters: selected, title }) : undefined;
  useEffect(() => { const timer = window.setTimeout(() => setApplied(q.trim()), 250); return () => window.clearTimeout(timer); }, [q]);
  const list = useInfinite<HostVulnGroup & { id: string }>(`host-vulns:${sourceId}:${hostId}`, [data.fetched_at, applied, v, sort, desc],
    async (offset) => {
      const current = !offset && !applied && !v && !sort ? data
        : await api.hosts.vulns(hostId, data.external_checked, offset, sourceId, { ...filters, sort, desc });
      return { items: current.groups.map((g) => ({ ...g, id: g.gid })), total: current.groups_total };
    });
  const c = data.counts;
  const other = c.confirmed_ext + c.potential;
  return (
    <>
      {!data.external_checked && <div className="alert info calc-progress"><span className="spin sm" /><div className="alert-body">Показаны данные KSC. Идёт проверка установленного ПО по внешним базам (NVD, CISA KEV, OSV, БДУ) — результаты появятся здесь автоматически.</div></div>}
      {data.notes.map((n) => <div key={n} className="alert warn"><Icon name="alert" /><div className="alert-body">{n}</div></div>)}
      {data.ext?.state === "fresh" && data.ext.built_at && <p className="muted ext-stamp">Внешние базы: результаты рассчитаны {new Date(data.ext.built_at).toLocaleString("ru-RU", { dateStyle: "short", timeStyle: "short" })} — актуальны для текущих баз и каталога программ.</p>}
      <div className="alert info"><Icon name="info" /><div className="alert-body">
        Подтверждено Kaspersky Security Center <CountButton n={c.confirmed_ksc} label="Показать подтверждённые KSC" onClick={() => setV("confirmed_ksc")} />
        {data.external_checked && <> · Только по внешним базам <CountButton n={other} label="Показать уязвимости из внешних баз" onClick={() => setV("external_only")} />
          <span className="sub">Данные внешних баз основаны на сопоставлении версии. Подтверждение KSC отмечено отдельно.</span></>}
      </div></div>
      <FilterBar search={{ value: q, onChange: (value) => setQ(value.slice(0, 200)), placeholder: "Программа, версия или идентификатор", label: "Поиск продукта" }}
        primary={<Segmented<V> label="Достоверность" value={v} onChange={setV} options={[["", "Все"], ["confirmed_ksc", "Подтверждены KSC"], ["external_only", "Только внешние базы"]]} />}
        count={{ n: list.initial ? null : list.total, noun: ["версия", "версии", "версий"] }}
        report={startReport ? { onClick: () => startReport(filters, `Уязвимости: ${hostName}`), disabled: q.trim() !== applied || list.initial || list.refreshing || !!list.error } : null} />
      <div className={`table-scroll${list.refreshing ? " is-busy" : ""}`}>{list.initial ? <SkelRows cols={7} rows={3} /> : <table className="table compact">
        <thead><tr>{GROUP_HEADERS.map(([key, label, cls, title]) =>
          <SortTh key={key} k={key} label={label} sort={sort} desc={desc} onSort={onSort} className={cls} title={title} />)}</tr></thead>
        <tbody>
          {list.items.map((g) => <GroupRow key={g.gid} g={g} hostId={hostId} sourceId={sourceId} external={data.external_checked} filters={filters} onReport={startReport} />)}
          {!list.items.length && !list.error && <tr><td colSpan={7}><Empty icon="search" title="Уязвимостей по выбранным условиям нет">
            {applied || v ? "Измените поиск или фильтр достоверности." : data.notes.length ? "Сведения о доступности источников приведены выше." : undefined}</Empty></td></tr>}
        </tbody></table>}</div>
      <ListFoot list={list} />
      {report && <QuickReportPanel kind="quick_hosts" title={report.title}
        params={{ host_ids: [hostId], sections: ["vulns"], host_vuln_filters: report.filters }}
        options={{ scope: false }} canReport sourceIds={[sourceId]} activityDays={activityDays} onClose={() => setReport(null)} />}
    </>
  );
}

function GroupRow({ g, hostId, sourceId, external, filters, onReport }: { g: HostVulnGroup; hostId: number; sourceId: string; external: boolean; filters: Filters; onReport?: (filters: Filters, title: string) => void }) {
  const [open, setOpen] = useState<OpenGroup>("");
  const toggle = (group: OpenGroup) => setOpen(open === group ? "" : group);
  const selected: Filters = { ...filters, product: g.product, version: g.version };
  if (open === "severity") selected.severity = g.severity;
  if (open === "kev") selected.kev_only = true;
  if (open === "confirmed_ksc" || open === "external_only") selected.verdict = open;
  const title = open === "severity" ? `Наивысшая критичность · ${g.severity_ru}` :
    open === "kev" ? "Эксплуатируемые уязвимости · CISA KEV" :
      open === "confirmed_ksc" ? "Подтверждено KSC" : open === "external_only" ? "Только внешние базы" : "Все уязвимости версии";
  return (
    <>
      <tr className={`grp ${open ? "open" : ""}`}>
        <td><button type="button" className="linklike strong-link" aria-expanded={!!open} onClick={() => toggle("all")}><Icon name={open ? "chevronD" : "chevronR"} size={14} /> {g.product}</button>
          <button type="button" className="sub mono link-btn" onClick={() => toggle("all")} aria-expanded={!!open}>{g.version || "версия не указана"}</button></td>
        <td className="nowrap"><SeverityButton severity={g.severity} label={`Почему уровень «${g.severity_ru}» для ${g.product}`} open={open === "severity"} onClick={() => toggle("severity")}>{g.severity_ru}</SeverityButton></td>
        <td className="num"><CountButton n={g.cves} label={`Идентификаторы уязвимостей ${g.product} ${g.version}`} onClick={() => toggle("all")} /></td>
        <td className="num"><CountButton n={g.kev} label={`Записи CISA KEV для ${g.product} ${g.version}`} onClick={() => toggle("kev")} /></td>
        <td>{g.eol ? <Link className={`badge ${EOL_TONE[g.eol.status] ?? "warn"}`} to={`/hosts/${hostId}?tab=eol&source_id=${encodeURIComponent(sourceId)}`} title={g.eol.status_ru}>{g.eol.status === "eol" ? "EOL" : g.eol.status_ru}</Link> : <span className="muted">—</span>}</td>
        <td>{g.sample.map((k, i) => <span key={k}>{i > 0 && ", "}<VulnId value={k} sourceId={sourceId} /></span>)}{g.more > 0 && <>{", "}<button type="button" className="clist-more" aria-expanded={open === "all"} onClick={() => toggle("all")} title="Показать полный список">+{g.more}</button></>}</td>
        <td className="hide-sm">
          {!!g.confirmed_ksc && <div><CountButton n={g.confirmed_ksc} label="Показать уязвимости, подтверждённые KSC" onClick={() => toggle("confirmed_ksc")} /> KSC</div>}
          {!!g.external_only && <div><CountButton n={g.external_only} label="Показать уязвимости только по внешним базам" onClick={() => toggle("external_only")} /> по базам</div>}
        </td>
      </tr>
      {open && <tr className="grp-detail"><td colSpan={7}>
        <GroupItems key={open} title={title} g={g} hostId={hostId} sourceId={sourceId} external={external} filters={selected} onReport={onReport} />
      </td></tr>}
    </>
  );
}

/** Полный список уязвимостей одного продукта: подгружается при раскрытии, страницами по 25. */
function GroupItems({ g, title, hostId, sourceId, external, filters, onReport }: { g: HostVulnGroup; title: string; hostId: number; sourceId: string; external: boolean; filters: Filters; onReport?: (filters: Filters, title: string) => void }) {
  const { sort, desc, onSort } = useTableOrder("");
  const list = useInfinite<HostVulnRow>(`host-vulns:${sourceId}:${hostId}:${g.gid}`, [external, sort, desc, filters],
    (offset) => api.hosts.vulnItems(hostId, g.product === "—" ? "" : g.product, g.version, offset, external, sourceId, sort, desc, filters), 25);
  if (list.initial) return <SkelRows cols={5} rows={3} />;
  return (
    <><div className="toolbar row wrap"><strong>{title}</strong><div className="spacer" />
      {onReport && <button className="btn mini" type="button" disabled={list.refreshing || !!list.error} onClick={() => onReport(filters, `Уязвимости: ${g.product} ${g.version}`)}><Icon name="file" size={15} />Сформировать отчёт</button>}</div>
    <div className="table-scroll"><table className="table compact nested">
      <thead><tr>{ITEM_HEADERS.map(([key, label]) => <SortTh key={key} k={key} label={label} sort={sort} desc={desc} onSort={onSort} />)}
        <th className="hide-sm">Описание</th></tr></thead>
      <tbody>{list.items.map((r) => <Row key={r.id} r={r} sourceId={sourceId} />)}</tbody>
    </table><ListFoot list={list} /></div></>
  );
}

function Row({ r, sourceId }: { r: HostVulnRow; sourceId: string }) {
  const [open, setOpen] = useState(false);
  const ext = r.external; const ksc = r.ksc;
  const vdbKey = ext?.key ?? r.keys.find((k) => k.startsWith("CVE-")) ?? "";
  return (
    <><tr>
      <td className="nowrap"><SeverityButton severity={r.severity} label={`Подробности оценки ${r.keys.join(", ")}`} open={open} onClick={() => setOpen(!open)}>{r.severity_ru}</SeverityButton>{r.exploited && <> <Kev /></>}</td>
      <td><CompactList items={r.keys} label="идентификаторы" sep=" " render={(k) => <VulnId value={k} sourceId={sourceId} />} />
        {r.kla_id && r.keys[0] !== r.kla_id && <span className="sub mono small">{r.kla_id}</span>}{r.title && <span className="sub clamp2" title={r.title}>{r.title}</span>}</td>
      <td>{r.detected_by.includes("ksc") && <span className="chip tiny" title="Найдено Kaspersky Security Center">KSC</span>}
        {r.detected_by.includes("external") && <span className="chip tiny" title="Совпадение с внешней базой уязвимостей">{r.sources.some((d) => d !== "KSC") ? r.sources.filter((d) => d !== "KSC").map((d) => DB[d] ?? d).join(", ") : "Внешняя база"}</span>}</td>
      <td><span className={`badge ${r.verdict === "confirmed_ksc" ? "err" : r.verdict === "confirmed_ext" ? "warn" : "accent"}`}>{r.verdict_ru}</span>
        {ext && r.verdict === "confirmed_ksc" && <span className="sub small">внешняя база: {ext.status_ru}</span>}
        {r.verdict !== "confirmed_ksc" && <span className="sub small clamp2" title={r.basis}>{r.basis}</span>}{ksc?.detected && <span className="sub small">обнаружено {fmtDate(ksc.detected)}</span>}</td>
      <td className="small hide-sm">{ksc?.url && <a href={ksc.url} target="_blank" rel="noopener noreferrer" className="block">Описание KSC<Icon name="external" size={12} className="ext" /></a>}
        {vdbKey && <Link className="block" to={`/vdb?tab=search&q=${encodeURIComponent(vdbKey)}&v=${encodeURIComponent(vdbKey)}`}>В базе уязвимостей</Link>}
        {ksc?.patches_available && <span className="badge ok">есть исправление</span>}</td>
    </tr>
    <ExpandedRow id={r.id} open={open} colSpan={5}>
      <XGrid>
        <XItem label="Идентификаторы">{r.keys.map((id) => <div key={id}><VulnId value={id} sourceId={sourceId} /></div>)}</XItem>
        <XItem label="Программа и установленная версия">{r.product || "Не определена"} · {r.version || "Версия неизвестна"}</XItem>
        <XItem label="Критичность Kaspersky Security Center">{ksc?.severity && SEVERITY_LABELS[ksc.severity]}</XItem>
        <XItem label="Критичность по внешней базе">{ext?.severity && SEVERITY_LABELS[ext.severity]}</XItem>
        <XItem label="Источник обнаружения">{r.sources.map((d) => DB[d] ?? d).join(", ")}</XItem>
        <XItem label="Основание подтверждения" wide>{r.basis}</XItem>
        {ext && ext.basis !== r.basis && <XItem label="Основание внешней оценки" wide>{ext.basis}</XItem>}
        <XItem label="Исправление">{ksc?.patches_available ? (ksc.kb.join(", ") || "KSC сообщает о доступном исправлении") : "KSC не передал сведений об исправлении"}</XItem>
      </XGrid>
    </ExpandedRow></>
  );
}
