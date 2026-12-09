import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type HostVulnGroup, type HostVulnRow, type HostVulnsAll } from "../api";
import { CompactList } from "./CompactList";
import { Icon } from "./Icons";
import { Kev } from "./VdbBits";
import { ListFoot, useInfinite } from "./Infinite";
import { useTableOrder } from "./TableSort";
import { Empty, MaskHint, Segmented, SkelRows, SortTh } from "./ui";
import { fmtDate, num } from "../util";

type V = "" | "confirmed_ksc" | "external_only";
const GROUP_HEADERS = [["product", "Программа и версия", ""], ["severity", "Критичность", ""], ["cves", "CVE", "num", "Уникальных уязвимостей"],
  ["kev", "KEV", "num", "Из них в каталоге CISA KEV"], ["eol", "EOL", ""], ["sample", "Уязвимости", ""], ["sources", "Источники", "hide-sm"]] as const;
const ITEM_HEADERS = [["severity", "Критичность"], ["key", "Уязвимость"], ["sources", "Источник обнаружения"], ["verdict", "Статус проверки"]] as const;
const SEV_CLS: Record<string, string> = { critical: "crit", high: "high", warning: "warn" };
const DB: Record<string, string> = { nvd: "NVD", kev: "CISA KEV", osv: "OSV", bdu: "БДУ ФСТЭК" };
const EOL_TONE: Record<string, string> = { eol: "err", extended: "warn", upcoming: "warn" };
const idLink = (k: string) => (/^(CVE|BDU|GHSA)/i.test(k) ? <Link className="mono strong-link nowrap" to={`/vdb?tab=search&q=${encodeURIComponent(k)}&v=${encodeURIComponent(k)}`}>{k}</Link> : <span className="mono nowrap">{k}</span>);

/** Уязвимости компьютера по установленным продуктам: одна строка на продукт и версию (критичность, число уникальных CVE, KEV, EOL, первые три идентификатора). Полный список раскрывается по требованию и подгружается с сервера страницами.
 *  Это только представление: счётчики считаются по всем уязвимостям, выгрузки и отчёты не сокращаются. */
export function HostVulnsTable({ data, hostId, sourceId }: { data: HostVulnsAll; hostId: number; sourceId?: string }) {
  const [q, setQ] = useState(""); const [applied, setApplied] = useState(""); const [v, setV] = useState<V>("");
  const { sort, desc, onSort } = useTableOrder("");
  useEffect(() => { const timer = window.setTimeout(() => setApplied(q.trim()), 250); return () => window.clearTimeout(timer); }, [q]);
  const list = useInfinite<HostVulnGroup & { id: string }>(`host-vulns:${sourceId}:${hostId}`, [data.fetched_at, applied, v, sort, desc],
    async (offset) => {
      const current = !offset && !applied && !v && !sort ? data
        : await api.hosts.vulns(hostId, data.external_checked, offset, sourceId, { q: applied, verdict: v, sort, desc });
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
        {data.external_checked ? <>Продуктов с уязвимостями: <b>{num(data.groups_total)}</b>; уязвимостей всего <b>{num(c.total)}</b>: <b>{num(c.confirmed_ksc)}</b> подтверждено Kaspersky Security Center, <b>{num(other)}</b> найдено только по внешним базам (NVD, CISA KEV, OSV, БДУ ФСТЭК) —
          это предварительное совпадение установленной версии с описанием уязвимости, а не доказанный факт. Уязвимость, найденная обоими источниками, показана одной строкой. Нажмите на продукт, чтобы увидеть полный список.</>
          : <>Подтверждено Kaspersky Security Center: <b>{num(c.confirmed_ksc)}</b>. Отсутствие других записей пока ничего не значит: проверка по внешним базам ещё не завершена.</>}</div></div>
      <div className="toolbar">
        <div className="input-icon grow"><Icon name="search" size={16} /><input value={q} maxLength={200} onChange={(e) => setQ(e.target.value)} placeholder="Программа или идентификатор в списке" aria-label="Поиск продукта" /><MaskHint /></div>
        <Segmented<V> label="Достоверность" value={v} onChange={setV} options={[["", `Все · ${data.groups_total}`], ["confirmed_ksc", "Подтверждены KSC"], ["external_only", "Только внешние базы"]]} />
      </div>
      <div className={`table-scroll${list.refreshing ? " is-busy" : ""}`}>{list.initial ? <SkelRows cols={7} rows={3} /> : <table className="table compact">
        <thead><tr>{GROUP_HEADERS.map(([key, label, cls, title]) =>
          <SortTh key={key} k={key} label={label} sort={sort} desc={desc} onSort={onSort} className={cls} title={title} />)}</tr></thead>
        <tbody>
          {list.items.map((g) => <GroupRow key={g.gid} g={g} hostId={hostId} sourceId={sourceId} external={data.external_checked} />)}
          {!list.items.length && !list.error && <tr><td colSpan={7}><Empty icon="search" title="Уязвимостей по выбранным условиям нет">
            {applied || v ? "Измените поиск или фильтр достоверности." : data.notes.length ? "Сведения о доступности источников приведены выше." : undefined}</Empty></td></tr>}
        </tbody></table>}</div>
      <ListFoot list={list} />
    </>
  );
}

function GroupRow({ g, hostId, sourceId, external }: { g: HostVulnGroup; hostId: number; sourceId?: string; external: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <tr className={`grp ${open ? "open" : ""}`}>
        <td><button type="button" className="linklike strong-link" aria-expanded={open} onClick={() => setOpen(!open)}><Icon name={open ? "chevronD" : "chevronR"} size={14} /> {g.product}</button><span className="sub mono">{g.version || "версия не указана"}</span></td>
        <td className="nowrap"><span className={`sev ${SEV_CLS[g.severity] ?? "warn"}`}>{g.severity_ru}</span></td>
        <td className="num"><b>{num(g.cves)}</b></td>
        <td className="num">{g.kev ? <Kev /> : <span className="muted">0</span>}{g.kev > 1 && <span className="sub small">{g.kev}</span>}</td>
        <td>{g.eol ? <span className={`badge ${EOL_TONE[g.eol.status] ?? "warn"}`} title={g.eol.status_ru}>{g.eol.status === "eol" ? "EOL" : g.eol.status_ru}</span> : <span className="muted">—</span>}</td>
        <td>{g.sample.map((k, i) => <span key={k}>{i > 0 && ", "}{idLink(k)}</span>)}{g.more > 0 && <>{", "}<button type="button" className="clist-more" aria-expanded={open} onClick={() => setOpen(true)} title="Показать полный список">+{g.more}</button></>}</td>
        <td className="hide-sm">{g.detected_by.includes("ksc") && <span className="chip tiny">KSC</span>}{g.detected_by.includes("external") && <span className="chip tiny">внешние базы</span>}
          <span className="sub small">{g.confirmed_ksc ? `${num(g.confirmed_ksc)} подтв. KSC` : ""}{g.confirmed_ksc && g.external_only ? ", " : ""}{g.external_only ? `${num(g.external_only)} по базам` : ""}</span></td>
      </tr>
      {open && <tr className="grp-detail"><td colSpan={7}><GroupItems g={g} hostId={hostId} sourceId={sourceId} external={external} /></td></tr>}
    </>
  );
}

/** Полный список уязвимостей одного продукта: подгружается при раскрытии, страницами по 25. */
function GroupItems({ g, hostId, sourceId, external }: { g: HostVulnGroup; hostId: number; sourceId?: string; external: boolean }) {
  const { sort, desc, onSort } = useTableOrder("");
  const list = useInfinite<HostVulnRow>(`host-vulns:${sourceId}:${hostId}:${g.gid}`, [external, sort, desc],
    (offset) => api.hosts.vulnItems(hostId, g.product === "—" ? "" : g.product, g.version, offset, external, sourceId, sort, desc), 25);
  if (list.initial) return <SkelRows cols={5} rows={3} />;
  return (
    <div className="table-scroll"><table className="table compact nested">
      <thead><tr>{ITEM_HEADERS.map(([key, label]) => <SortTh key={key} k={key} label={label} sort={sort} desc={desc} onSort={onSort} />)}
        <th className="hide-sm">Описание</th></tr></thead>
      <tbody>{list.items.map((r) => <Row key={r.id} r={r} />)}</tbody>
    </table><ListFoot list={list} /></div>
  );
}

function Row({ r }: { r: HostVulnRow }) {
  const ext = r.external; const ksc = r.ksc;
  const vdbKey = ext?.key ?? r.keys.find((k) => k.startsWith("CVE-")) ?? "";
  return (
    <tr>
      <td className="nowrap"><span className={`sev ${SEV_CLS[r.severity] ?? "warn"}`}>{r.severity_ru}</span>{r.exploited && <> <Kev /></>}</td>
      <td><CompactList items={r.keys} label="идентификаторы" sep=" " render={(k) => (/^(CVE|BDU|GHSA)/i.test(k) ? <Link className="mono strong-link nowrap" to={`/vdb?tab=search&q=${encodeURIComponent(k)}&v=${encodeURIComponent(k)}`}>{k}</Link> : <span className="mono">{k}</span>)} />
        {r.kla_id && r.keys[0] !== r.kla_id && <span className="sub mono small">{r.kla_id}</span>}{r.title && <span className="sub clamp2" title={r.title}>{r.title}</span>}</td>
      <td>{r.detected_by.includes("ksc") && <span className="chip tiny" title="Найдено Kaspersky Security Center">KSC</span>}
        {r.detected_by.includes("external") && <span className="chip tiny" title="Совпадение с внешней базой уязвимостей">{ext?.databases.length ? ext.databases.map((d) => DB[d] ?? d).join(", ") : "Внешняя база"}</span>}</td>
      <td><span className={`badge ${r.verdict === "confirmed_ksc" ? "err" : r.verdict === "confirmed_ext" ? "warn" : "accent"}`}>{r.verdict_ru}</span>
        {ext && r.verdict === "confirmed_ksc" && <span className="sub small">внешняя база: {ext.status_ru}</span>}
        {r.verdict !== "confirmed_ksc" && <span className="sub small clamp2" title={r.basis}>{r.basis}</span>}{ksc?.detected && <span className="sub small">обнаружено {fmtDate(ksc.detected)}</span>}</td>
      <td className="small hide-sm">{ksc?.url && <a href={ksc.url} target="_blank" rel="noopener noreferrer" className="block">Описание KSC<Icon name="external" size={12} className="ext" /></a>}
        {vdbKey && <Link className="block" to={`/vdb?tab=search&q=${encodeURIComponent(vdbKey)}&v=${encodeURIComponent(vdbKey)}`}>В базе уязвимостей</Link>}
        {ksc?.patches_available && <span className="badge ok">есть исправление</span>}</td>
    </tr>
  );
}
