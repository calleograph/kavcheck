import "./ProtectionPage.css";
import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api, type DeviceKind, type ProblemKey, type ProtHost, type ProtSummary } from "../api";
import { NoSource, type Ctx } from "../App";
import { Fetched, OnlineBadge } from "../components/Common";
import { CountButton, FilterBar, FilterRange } from "../components/FilterBar";
import { ExpandCell, ExpandTh, ExpandedRow, XGrid, XItem, useExpanded } from "../components/ExpandRow";
import { ListFoot, VirtualRows, useInfinite, useKept, type Chunk } from "../components/Infinite";
import { Icon } from "../components/Icons";
import { CheckAll, QuickReportPanel, ReportDock, useRowSel } from "../components/QuickReport";
import { Empty, HiddenNote, PageHead, Segmented, SkelRows, SortTh, Spectrum } from "../components/ui";
import { fmt, fmtDate, localDateBound, num } from "../util";
import { ZoneSelect } from "../components/ZoneBits";
import { OwnerSub } from "../components/OwnerBlock";
import { UserSub } from "../components/HostPeople";

export const PROBLEM_TONE: Record<ProblemKey, "err" | "warn"> = { no_av: "err", rtp_off: "err", infected: "err", license: "err", bases_old: "warn", scan_old: "warn", reboot: "warn", hw_cpu: "warn", hw_ram: "warn" };
export const PROBLEM_SHORT: Record<ProblemKey, string> = { no_av: "нет антивируса", rtp_off: "защита не работает", infected: "невылеченные объекты", bases_old: "старые базы", license: "лицензия истекла", scan_old: "нет полной проверки", reboot: "нужна перезагрузка", hw_cpu: "мало ядер CPU", hw_ram: "мало ОЗУ" };
export const shortProduct = (s: string) => s.replace(/^Kaspersky\s+/, "").replace(" for ", " для ");
const daysAgo = (iso: string | null) => (iso ? Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 86400000)) : null);
const PROTECTION_DATES = { bases: "Дата баз", scan: "Полная проверка", connected: "Подключение к KSC" };
const KIND: [DeviceKind, string, string][] = [["server", "Серверы", "сервер"], ["workstation", "Рабочие станции", "рабочая станция"], ["mobile", "Мобильные", "мобильное устройство"], ["other", "Тип не определён", "не определён"]];
const ONLINE = { online: "В сети", offline: "Не в сети", unknown: "Нет данных" } as Record<string, string>;
const PROTECTION_COLUMNS: Record<string, string> = { status_reason: "Причина статуса KSC", online_state: "Онлайн", product_text: "Защитный продукт", rtp_text: "Постоянная защита" };
for (const [key, name] of Object.entries(PROTECTION_DATES)) {
  PROTECTION_COLUMNS[`${key}_from`] = `${name} с`;
  PROTECTION_COLUMNS[`${key}_to`] = `${name} по`;
}

/** Проблемы защиты компьютера: красные — защиты фактически нет, жёлтые — требуют внимания. */
export function ProblemBadges({ problems, unknown, onDetails, expanded }: { problems: ProblemKey[]; unknown?: boolean; onDetails?: () => void; expanded?: boolean }) {
  const badge = (text: string, tone: "err" | "warn" | "ok") => onDetails
    ? <button type="button" className={`badge ${tone} sev-link`} onClick={onDetails} aria-expanded={expanded} title="Подробности состояния защиты">{text}</button>
    : <span className={`badge ${tone}`}>{text}</span>;
  if (!problems.length && !unknown) return badge("Без замечаний", "ok");
  return <span className="badges">{unknown && badge("Состояние защиты неизвестно", "warn")}
    {problems.map(p => <span key={p}>{badge(PROBLEM_SHORT[p], PROBLEM_TONE[p])}</span>)}</span>;
}

/** Раздел «Состояние защиты»: где защиты нет или она не работает, какие версии KES и Агента развёрнуты, что говорит статус KSC. */

export default function ProtectionPage({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const navigate = useNavigate();
  const problem = sp.get("problem") ?? ""; const hwLevel = sp.get("hw_level") ?? ""; const product = sp.get("product") ?? ""; const build = sp.get("build") ?? "";
  const onlineOnly = sp.get("online") !== "0";   // по умолчанию — только устройства, которые KSC сейчас видит в сети
  const [basesDays, setBasesDays] = useKept("prot.bases", "3"); const [scanDays, setScanDays] = useKept("prot.scan", "30");
  const [q, setQ] = useKept("prot.q", ""); const [group, setGroup] = useKept("prot.group", ""); const [applied, setApplied] = useState({ q, group });
  const [values, setValues] = useKept<Record<string, string>>("prot.columns", {});
  const [columns, setColumns] = useState(values);
  const filters: Record<string, string | undefined> = { ...columns };
  for (const key of Object.keys(PROTECTION_DATES)) {
    filters[`${key}_from`] = localDateBound(columns[`${key}_from`]);
    filters[`${key}_to`] = localDateBound(columns[`${key}_to`], true);
  }
  const [all, setAll] = useKept("prot.all", false); const [sort, setSort] = useKept("prot.sort", "risk"); const [desc, setDesc] = useKept("prot.desc", true);
  const zone = sp.get("zone") ?? ""; const kind = sp.get("kind") ?? "";
  const [detail, setDetail] = useState<"problems" | "versions" | "reasons" | null>(null);
  const force = useRef(false);
  useEffect(() => {
    const timer = window.setTimeout(() => { setApplied(prev => prev.q === q && prev.group === group ? prev : { q, group }); setColumns(values); }, 350);
    return () => window.clearTimeout(timer);
  }, [q, group, values]);
  const scopedOnline = onlineOnly && !["offline", "unknown"].includes(columns.online_state);
  const list = useInfinite<ProtHost>(`protection:${ctx.current?.id}`, [problem, hwLevel, product, build, basesDays, scanDays, applied, filters, all, scopedOnline, sort, desc, zone, kind], (offset, limit) => {
    if (!ctx.current) return Promise.resolve({ items: [], total: 0 });
    const refresh = (force.current && offset === 0) || undefined; force.current = false;
    return api.protection({ ...filters, device_kind: kind, problem, hw_level: hwLevel, product, build, bases_days: basesDays, scan_days: scanDays, ...applied, all_hosts: all, online: scopedOnline, zone, sort, desc, offset, limit, refresh }) as unknown as Promise<Chunk<ProtHost>>;
  });
  const data = list.extra as { summary?: ProtSummary | null; unsupported?: string[] } | null;
  const busy = list.loading;
  const pending = q !== applied.q || group !== applied.group || values !== columns;
  const blocked = pending || list.initial || list.refreshing || !!list.error || !list.total;
  const refresh = () => { force.current = true; list.reload(); };
  const sel = useRowSel<number>(); const ex = useExpanded<number>(); const [report, setReport] = useState<"all" | "sel" | ProtHost | null>(null);
  useEffect(() => { sel.clear(); ex.clear(); setReport(null); }, [ctx.current?.id, problem, hwLevel, product, build, basesDays, scanDays, applied, columns, all, scopedOnline, zone, kind]);
  const canReport = ctx.me.user.role !== "viewer";
  // После смены условий высота сводки меняется. Перейти к списку, когда известен результат.
  const [jump, setJump] = useState<string | null>(() => problem || product ? sp.toString() : null);
  const reveal = (query = sp) => { setDetail(null); setJump(query.toString()); };
  useEffect(() => {
    if (jump !== sp.toString() || !ctx.current || pending || list.initial) return;
    setJump(null);
    if (list.restoreY != null || list.error) return;
    const target = document.getElementById("prot-hosts");
    target?.focus({ preventScroll: true });
    // Виртуальная таблица измеряет первые строки после появления блока.
    requestAnimationFrame(() => target?.scrollIntoView({ block: "start", behavior: "instant" }));
  }, [jump, sp, ctx.current, pending, list.initial, list.error, list.restoreY]);
  if (!ctx.current) return <NoSource ctx={ctx} />;
  const setParams = (kv: Record<string, string>, show = false) => {
    const p = new URLSearchParams(sp);
    if ("problem" in kv && !("hw_level" in kv)) p.delete("hw_level");
    for (const [k, v] of Object.entries(kv)) { if (v) p.set(k, v); else p.delete(k); }
    setSp(p);
    if (show) reveal(p);
  };
  const onSort = (k: string) => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(!["name", "av", "rtp"].includes(k)); } };
  const s = data?.summary;
  const count = (k: ProblemKey) => s?.problems.find((p) => p.key === k)?.hosts ?? 0;
  const pct = (n: number) => (s?.hosts ? Math.round((n / s.hosts) * 100) : 0);
  const pTitle = s?.problems.find(p => p.key === problem)?.title ?? (problem === "ok" ? "Без замечаний" : problem === "unknown" ? "Состояние защиты неизвестно" : problem === "hw" ? "Недостаток аппаратных ресурсов" : problem);
  const vTitle = product ? `${shortProduct(s?.versions.find((v) => v.code === product)?.product ?? product)}${build ? ` ${build}` : ""}` : "";
  const setColumn = (id: string, value: string) => setValues((prev) => ({ ...prev, [id]: value }));
  const setOnlineOnly = (value: boolean) => {
    if (values.online_state) setColumn("online_state", "");
    setParams({ online: value ? "" : "0" });
  };
  const reasonLabel = (bit: string) => s?.reasons.find((r) => String(r.bit) === bit)?.title ?? bit;
  const selectedColumns = Object.entries(PROTECTION_COLUMNS).filter(([id]) => values[id]);
  const chooseVersion = (code: string, version: string) => {
    const remove = product === code && build === version;
    setParams({ product: remove ? "" : code, build: remove ? "" : version }, !remove);
  };
  const problemTotal = problem === "ok" ? s?.ok : problem === "unknown" ? s?.state_unknown : s?.problems.find(p => p.key === problem)?.hosts;
  const versionTotal = s?.versions.find(v => v.code === product)?.versions.find(v => v.build === build)?.hosts;
  const clearDetails = () => { setQ(""); setGroup(""); setValues({}); };
  const filtered = !!(problem || hwLevel || product || applied.q || applied.group || zone || kind || Object.values(columns).some(Boolean));
  if (data?.unsupported?.length) return <section><PageHead title="Состояние защиты" /><div className="alert warn"><Icon name="alert" /><div className="alert-body">В базе источника нет объектов состояния защиты ({data.unsupported.join(", ")}). Раздел недоступен для этого источника.</div></div></section>;
  return (
    <section className="prot-view">
      <PageHead title="Состояние защиты">
        <label className="check inline-check" title={s && !s.online_data ? "KSC не передаёт сведения о присутствии устройств в сети" : "Только устройства, которые KSC сейчас видит в сети"}>
          <input type="checkbox" className="switch" checked={scopedOnline && s?.online_data !== false} disabled={s?.online_data === false} onChange={(e) => setOnlineOnly(e.target.checked)} />Только онлайн</label>
        {s && <Fetched at={s.fetched_at} />}
        <button className="btn" onClick={refresh} disabled={busy || pending} aria-busy={busy && !!data}><Icon name="refresh" /><span>Обновить</span></button>
      </PageHead>
      {list.error && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{list.error}</div></div>}
      <div className="scope-line row wrap">
        {s && <span><b>{num(s.hosts)}</b> {s.online_only ? "в сети" : "в сводке"} · {all ? "включая неактивные" : `связь за ${s.activity_days} сут`}</span>}
        {s?.online_only && s.offline_hosts > 0 && <button type="button" className="link-btn" title="Включить компьютеры без подтверждения присутствия в сети" onClick={() => setOnlineOnly(false)}>Включить остальные ({num(s.offline_hosts)})</button>}
        {s && !s.online_data && <span>KSC не передаёт состояние сети</span>}
        {s && (all || s.hidden_hosts > 0) && <button type="button" className="link-btn" onClick={() => setAll(!all)}>{all ? "Скрыть неактивные" : `Включить неактивные (${num(s.hidden_hosts)})`}</button>}
      </div>
      {s && <div className="prot-kinds"><Segmented label="Тип компьютеров" value={kind} onChange={(value) => setParams({ kind: value })}
        options={[["", `Все ${num(Object.values(s.kinds).reduce((a, b) => a + (b ?? 0), 0))}`], ...KIND.filter(([id]) => ["server", "workstation"].includes(id) || (s.kinds[id] ?? 0) > 0 || kind === id)
          .map(([id, label]) => [id, `${label} ${num(s.kinds[id] ?? 0)}`] as [string, string])]} /></div>}
      <div className="meters">
        <div className="meter" title="Защита работает и базы актуальны. Другие замечания, например давность полной проверки, не исключают компьютер из этого показателя."><span className="l">Защищены</span><span className={`v ${s?.hosts && pct(s.protected) < 90 ? "warn-text" : ""}`}>{s ? (s.hosts ? `${pct(s.protected)}%` : "—") : "…"}</span><span className="t">{s ? `${num(s.protected)} из ${num(s.hosts)} · базы не старше ${s.bases_days} сут` : ""}</span></div>
        {([["no_av", "Без антивируса", "по данным KSC"], ["rtp_off", "Защита не работает", "остановлена, в сбое или не запущена"], ["bases_old", "Устаревшие базы", `старше ${s?.bases_days ?? "…"} сут или нет даты`]] as [ProblemKey, string, string][]).map(([k, l, t]) => (
          <button key={k} type="button" className={`meter meter-btn ${problem === k ? "on" : ""}`} aria-pressed={problem === k} onClick={() => setParams({ problem: problem === k ? "" : k }, problem !== k)}>
            <span className="l">{l}</span><span className={`v ${s && count(k) ? (PROBLEM_TONE[k] === "err" ? "bad-text" : "warn-text") : ""}`}>{s ? num(count(k)) : "…"}</span><span className="t">{t}</span>
          </button>))}
      </div>

      <div className="prot-tools" role="group" aria-label="Разбор защиты">
        {([["problems", "Проблемы и пороги"], ["versions", "Версии продуктов"], ["reasons", "Причины статуса KSC"]] as const).map(([id, label]) =>
          <button key={id} type="button" className="btn mini" aria-expanded={detail === id} aria-controls={detail === id ? "prot-detail" : undefined}
            onClick={() => setDetail(detail === id ? null : id)}>{label}<Icon name={detail === id ? "chevronU" : "chevronD"} size={14} /></button>)}
        {s && <span className="row wrap small muted">
          {!!s.state_unknown && <span>Нет данных о защите <CountButton n={s.state_unknown} label="Показать компьютеры с неизвестным состоянием защиты" onClick={() => setParams({ problem: "unknown" }, true)} /></span>}
          <span>Без замечаний <CountButton n={s.ok} label="Показать компьютеры без замечаний" onClick={() => setParams({ problem: "ok" }, true)} /></span>
        </span>}
      </div>
      {detail === "problems" && <div id="prot-detail" className="card flush">
          <div className="card-head"><h2>Проблемы защиты</h2><div className="spacer" />{s && <span className="muted small">из {num(s.hosts)} компьютеров</span>}</div>
          {!s ? <div className="pad"><SkelRows rows={5} cols={3} /></div> : (
            <ul className="ledger" aria-label="Проблемы защиты: выберите, чтобы показать компьютеры">
              {s.problems.map((p) => {
                const on = problem === p.key; const tone = p.hosts ? (PROBLEM_TONE[p.key] === "err" ? "bad" : "warn") : "ok";
                const hint = p.key === "bases_old" ? `базы старше ${s.bases_days} сут` : p.key === "scan_old" ? `полная проверка старше ${s.scan_days} сут или не выполнялась` : p.hint;
                return (
                  <li key={p.key}><button type="button" className={`ledger-row ${on ? "on" : ""}`} aria-pressed={on} onClick={() => setParams({ problem: on ? "" : p.key }, !on)}>
                    <span className={`dot ${tone}`} aria-hidden /><span className="lg-main"><b>{p.title}</b><span className="lg-sub">{hint}</span></span>
                    <span className="lg-bar" aria-hidden><i className={tone} style={{ width: `${p.hosts ? Math.max(2, pct(p.hosts)) : 0}%` }} /></span>
                    <span className="lg-n">{num(p.hosts)}<span className="lg-pct">{p.hosts ? `${pct(p.hosts)}%` : ""}</span></span>
                  </button></li>);
              })}
            </ul>)}
          {s && s.hw.linux > 0 && (
            <div className="card-foot hw-foot">
              <span className="small"><b>Аппаратные ресурсы Linux-серверов</b> (отдельно от уязвимостей и событий): критических {num(s.hw.critical)}, предупреждений {num(s.hw.warning)}
                {s.hw.with_data < s.hw.linux ? `; у ${num(s.hw.linux - s.hw.with_data)} из ${num(s.hw.linux)} Linux-устройств нет данных об оборудовании — оценка по ним не выполняется` : ""}.
                Пороги: ядер от {s.hw.thresholds.cpu_ok_cores} — норма, {s.hw.thresholds.cpu_critical_cores} — критично, ОЗУ меньше {s.hw.thresholds.ram_min_mb} МБ — предупреждение{ctx.me.user.is_admin ? <> (<Link to="/admin?tab=eolcfg">настроить</Link>)</> : ""}.</span>
              <span className="row tight"><Segmented label="Уровень проблемы ресурсов" value={problem === "hw" || problem.startsWith("hw_") ? hwLevel : "-"} onChange={(v) => setParams({ problem: problem.startsWith("hw") ? problem : "hw", hw_level: v === "-" ? "" : v }, true)}
                options={[["", "Все ресурсы"], ["critical", "Критические"], ["warning", "Предупреждения"]]} />{(problem === "hw" || hwLevel) && <button type="button" className="link-btn" onClick={() => setParams({ problem: "", hw_level: "" })}>Сбросить</button>}</span>
            </div>)}
          <div className="card-foot">
            <span className="muted small">Пороги:</span>
            <span className="row tight"><span className="small">базы старше</span><Segmented label="Порог актуальности баз, суток" value={basesDays} onChange={setBasesDays} options={[["1", "1"], ["3", "3"], ["7", "7"]]} /><span className="small">сут</span></span>
            <span className="row tight"><span className="small">проверка старше</span><Segmented label="Порог полной проверки, суток" value={scanDays} onChange={setScanDays} options={[["7", "7"], ["30", "30"], ["90", "90"]]} /><span className="small">сут</span></span>
          </div>
      </div>}
      {detail === "reasons" && <div id="prot-detail" className="card">
        <div className="card-head"><h2>Причины статуса KSC</h2><span className="small muted">По текущим фильтрам списка</span></div>
        {!s ? <SkelRows rows={3} /> : s.reasons.length ?
          <ul className="rows">{s.reasons.map(r => <li key={r.bit}><div className="r-main"><span>{r.title}</span></div>
            <CountButton n={r.hosts} label={`Показать компьютеры: ${r.title}`} onClick={() => { setColumn("status_reason", String(r.bit)); reveal(); }} /></li>)}</ul>
          : <p className="muted small">По текущим условиям KSC не указал причин статуса.</p>}
        {s && <div className="muted small">Во всей области · критический статус {num(s.ksc_status["критический"] ?? 0)}, предупреждение {num(s.ksc_status["предупреждение"] ?? 0)}</div>}
      </div>}
      {detail === "versions" && <div id="prot-detail" className="card">
          <div className="card-head"><h2>Версии продуктов</h2><span className="muted small">Выберите сборку для отбора компьютеров</span></div>
          {!s ? <SkelRows rows={4} cols={2} /> : !s.versions.length ? <Empty icon="shieldPulse" title="Нет сведений о продуктах">KSC не получал от Агентов данных о продуктах Kaspersky.</Empty> : (
            <div className="stack">
              {s.versions.map(v => {
                const complete = v.code && v.versions.every(x => x.build);
                return <div key={v.code} className="ver-block">
                  <div className="ver-head"><b>{shortProduct(v.product)}</b><span className="muted small">{v.latest ? `${num(v.on_latest)} из ${num(v.hosts)} на новейшей в KSC ${v.latest}` : "Не указан номер сборки"}</span></div>
                  {complete && <Spectrum label={`Версии: ${v.product}`} unit=" комп." legend={false} segs={v.versions.map(x => ({ key: x.build, label: x.build, value: x.hosts }))}
                    selected={product === v.code ? new Set([build]) : undefined} onToggle={b => chooseVersion(v.code, b)} />}
                  <div className="row wrap tight">{v.versions.map((x, i) =>
                    <button type="button" className="btn mini" key={x.build} disabled={!x.build || !v.code} aria-pressed={product === v.code && build === x.build}
                      onClick={() => chooseVersion(v.code, x.build)}>
                      {complete && <span aria-hidden className="prot-swatch" style={{ background: `var(--sp-${Math.min(i, 7)})` }} />}
                      {x.build || "Нет номера сборки"} · {num(x.hosts)}</button>)}</div>
                </div>;
              })}
            </div>)}
      </div>}

      <div className="section-head" id="prot-hosts" tabIndex={-1}>
        <h2>Компьютеры</h2>
        {s && <span className="muted small">{ctx.current.name} · {s.online_only ? "в сети" : "любое состояние сети"} · {all ? "включая неактивные" : `связь за ${s.activity_days} сут`}</span>}
        {!pending && !list.refreshing && problemTotal != null && problemTotal > list.total &&
          <button type="button" className="link-btn" onClick={() => { clearDetails(); setParams({ product: "", build: "", hw_level: "", online: scopedOnline ? "" : "0" }); }}>Все по фильтру «{pTitle}» ({num(problemTotal)})</button>}
        {!pending && !list.refreshing && versionTotal != null && versionTotal > list.total &&
          <button type="button" className="link-btn" onClick={() => { clearDetails(); setParams({ problem: "", online: scopedOnline ? "" : "0" }); }}>Все с этой сборкой ({num(versionTotal)})</button>}
      </div>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Компьютер или IP-адрес", label: "Компьютер" }}
        primary={<>
          <select aria-label="Проблемы" value={problem} onChange={e => setParams({ problem: e.target.value })}>
            <option value="">Все компьютеры</option><option value="ok">Без замечаний</option><option value="unknown">Состояние защиты неизвестно</option><option value="hw">Недостаток аппаратных ресурсов</option>
            {Object.entries(PROBLEM_SHORT).map(([id, name]) => <option key={id} value={id}>{s?.problems.find(p => p.key === id)?.title ?? name}</option>)}
          </select>
          <ZoneSelect value={zone} onChange={value => setParams({ zone: value })} />
        </>}
        more={<>
          <label className="field">Группа администрирования<input value={group} onChange={(e) => setGroup(e.target.value)} placeholder="Например, *Серверы*" /></label>
          <label className="field">Онлайн<select value={values.online_state ?? ""} onChange={(e) => setColumn("online_state", e.target.value)}>
            <option value="">По области раздела</option>{Object.entries(ONLINE).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
          </select></label>
          <label className="field">Причина статуса KSC<select value={values.status_reason ?? ""} onChange={(e) => setColumn("status_reason", e.target.value)}>
            <option value="">Все</option>{s?.reasons.map((r) => <option key={r.bit} value={r.bit}>{r.title}</option>)}
            {values.status_reason && !s?.reasons.some((r) => String(r.bit) === values.status_reason) && <option value={values.status_reason}>Код {values.status_reason}</option>}
          </select></label>
          {["product_text", "rtp_text"].map((id) => <label key={id} className="field">{PROTECTION_COLUMNS[id]}
            <input maxLength={200} value={values[id] ?? ""} onChange={(e) => setColumn(id, e.target.value)} />
          </label>)}
          {Object.entries(PROTECTION_DATES).map(([id, label]) => <FilterRange key={id} label={label} type="date" from={values[`${id}_from`] ?? ""} to={values[`${id}_to`] ?? ""}
            onFrom={(v) => setColumn(`${id}_from`, v)} onTo={(v) => setColumn(`${id}_to`, v)} />)}
        </>}
        moreActive={Number(!!group) + selectedColumns.length}
        chips={[...(q ? [{ id: "q", label: `Компьютер: ${q}`, onRemove: () => setQ("") }] : []), ...(problem && problem !== "ok" ? [{ id: "prob", label: `Проблема: ${pTitle}`, onRemove: () => setParams({ problem: "", hw_level: "" }) }] : []),
          ...(problem === "ok" ? [{ id: "ok", label: "Без замечаний", onRemove: () => setParams({ problem: "" }) }] : []), ...(product ? [{ id: "ver", label: `Версия: ${vTitle}`, onRemove: () => setParams({ product: "", build: "" }) }] : []),
          ...(hwLevel ? [{ id: "hw", label: hwLevel === "critical" ? "Ресурсы: критические" : "Ресурсы: предупреждения", onRemove: () => setParams({ hw_level: "" }) }] : []),
          ...(kind ? [{ id: "kind", label: `Тип: ${KIND.find(([id]) => id === kind)?.[1] ?? kind}`, onRemove: () => setParams({ kind: "" }) }] : []),
          ...(zone ? [{ id: "zone", label: "Зона ответственности", onRemove: () => setParams({ zone: "" }) }] : []), ...(group ? [{ id: "grp", label: `Группа: ${group}`, onRemove: () => setGroup("") }] : []),
          ...selectedColumns.map(([id, label]) => ({ id, label: `${label}: ${id === "status_reason" ? reasonLabel(values[id]) : id === "online_state" ? ONLINE[values[id]] : values[id]}`, onRemove: () => setColumn(id, "") }))]}
        onReset={() => { clearDetails(); setParams({ problem: "", product: "", build: "", zone: "", kind: "" }); }}
        count={{ n: list.initial ? null : list.total, noun: ["компьютер", "компьютера", "компьютеров"] }} onRefresh={refresh} refreshing={busy || pending}
        report={canReport ? { onClick: () => setReport("all"), disabled: blocked,
          title: sel.count ? "Отчёт по отмеченным компьютерам — кнопка в панели выбора внизу" : "Отчёт по всем компьютерам списка с текущими фильтрами" } : null} />
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={6} /> : (
          <table className="table virt">
            <thead><tr><CheckAll disabled={pending || list.refreshing} all={sel.allOf(list.items.map((h) => h.host_id))} some={sel.someOf(list.items.map((h) => h.host_id))} onToggle={() => sel.toggleMany(list.items.map((h) => h.host_id))} /><ExpandTh />
              <SortTh k="name" label="Компьютер" sort={sort} desc={desc} onSort={onSort} /><SortTh k="online" label="Онлайн" sort={sort} desc={desc} onSort={onSort} />
              <SortTh k="av" label="Защитный продукт" sort={sort} desc={desc} onSort={onSort} /><SortTh k="rtp" label="Постоянная защита" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />
              <SortTh k="bases" label="Базы" sort={sort} desc={desc} onSort={onSort} /><SortTh k="scan" label="Полная проверка" sort={sort} desc={desc} onSort={onSort} className="hide-sm" />
              <SortTh k="risk" label="Проблемы" sort={sort} desc={desc} onSort={onSort} /><SortTh k="last_connected" label="Подключение к KSC" sort={sort} desc={desc} onSort={onSort} className="hide-sm" /></tr></thead>
            <VirtualRows group list={list} colSpan={10} estimate={52} row={(h) => {
                const av = h.av; const b = daysAgo(av?.bases ?? null); const old = h.problems.includes("bases_old");
                return (
                  <>
                  <tr className={`clickable ${sel.has(h.host_id) ? "sel" : ""}`} onClick={(e) => { if (!(e.target as HTMLElement).closest("a, input, button")) navigate(`/hosts/${h.host_id}`); }}>
                    <td className="check"><input type="checkbox" disabled={pending || list.refreshing} aria-label={`Выбрать ${h.name}`} checked={sel.has(h.host_id)} onChange={() => sel.toggle(h.host_id)} /></td>
                    <ExpandCell id={`p${h.host_id}`} open={ex.has(h.host_id)} onToggle={() => ex.toggle(h.host_id)} label={h.name} />
                    <td><Link to={`/hosts/${h.host_id}`} className="strong-link">{h.name}</Link><span className="sub mono nowrap">{h.ip}</span>{h.zone && <span className="sub zone-sub" title="Зона ответственности">{h.zone}</span>}<OwnerSub o={h.owner} /><UserSub u={h.user} /></td>
                    <td className="nowrap"><OnlineBadge online={h.online} seen={h.last_visible} />{h.online === false && h.last_info_update && <span className="sub">сведения от {fmtDate(h.last_info_update)}</span>}</td>
                    <td>{h.av ? <><button type="button" className="link-btn" aria-expanded={ex.has(h.host_id)} onClick={() => ex.toggle(h.host_id)}>{shortProduct(h.av.product)}</button>
                      {h.av.build && <span className="sub">{av?.code ? <button type="button" className="link-btn mono" onClick={() => chooseVersion(av.code, h.av!.build)} title="Показать компьютеры с такой сборкой">{h.av.build}</button> : <span className="mono">{h.av.build}</span>}</span>}</> : h.problems.includes("no_av") ? <span className="bad-text">нет</span> : <span className="muted">нет сведений</span>}{h.agent_build && <span className="sub nowrap">Агент <span className="mono">{h.agent_build}</span></span>}</td>
                    <td className="small hide-sm">{h.problems.includes("rtp_off") ? <span className="bad-text">{h.rtp_display || "не работает"}</span> : h.rtp_display || (av ? h.rtp_label || av.state_label : "") || "—"}</td>
                    <td className="nowrap">{h.av ? (h.av.bases ? <span className={old ? "warn-text" : ""}>{fmtDate(h.av.bases)}<span className="sub">{b === 0 ? "сегодня" : `${b} сут назад`}</span></span> : <span className="warn-text">нет сведений</span>) : "—"}</td>
                    <td className="nowrap small hide-sm">{h.av ? (h.last_full_scan ? <span className={h.problems.includes("scan_old") ? "warn-text" : ""}>{fmtDate(h.last_full_scan)}</span> : <span className="muted">не выполнялась</span>) : "—"}</td>
                    <td>
                      {(h.problems.length > 0 || h.state_unknown) && <ProblemBadges problems={h.problems} unknown={h.state_unknown} expanded={ex.has(h.host_id)} onDetails={() => ex.toggle(h.host_id)} />}
                      {!h.problems.length && (h.status_reasons?.length ?
                        <button type="button" className="link-btn small" aria-expanded={ex.has(h.host_id)} onClick={() => ex.toggle(h.host_id)}>{h.status_reasons.join(" · ")}</button> : !h.state_unknown && <span className="muted small">{h.av ? "Без замечаний" : "Нет сведений"}</span>)}
                      {h.hw?.problems.map(p => <span key={p.key} className="sub small" title={p.level_ru}>{p.text}</span>)}
                    </td>
                    <td className="nowrap small hide-sm">{fmt(h.last_connected)}</td>
                  </tr>
                  <ExpandedRow id={`p${h.host_id}`} open={ex.has(h.host_id)} colSpan={10}>
                    <XGrid>
                      <XItem label="Компьютер">{h.fqdn || h.name}</XItem><XItem label="ОС">{h.os}{h.platform ? ` · ${h.platform}` : ""}</XItem>
                      <XItem label="Тип">{KIND.find(([id]) => id === h.kind)?.[2]}{h.kind_rule ? ` · по правилу имени ${h.kind_rule}` : h.kind === "other" ? "" : " · по названию ОС"}</XItem><XItem label="Группа KSC">{h.group}</XItem>
                      <XItem label="Защитный продукт">{h.av ? `${h.av.product} ${h.av.build}` : "не установлен или KSC не получал сведений"}</XItem>
                      <XItem label="Состояние продукта">{h.av ? `${h.av.state_label || "—"}${h.av.has_rtp ? "" : " · постоянная защита не предусмотрена"}` : ""}</XItem><XItem label="Постоянная защита (KSC)">{h.rtp_label}</XItem>
                      <XItem label="Базы">{h.av?.bases ? fmt(h.av.bases) : ""}</XItem><XItem label="Полная проверка">{h.av ? (h.last_full_scan ? fmt(h.last_full_scan) : "не выполнялась") : ""}</XItem>
                      <XItem label="Агент администрирования">{h.agent_build}</XItem><XItem label="Статус KSC">{h.ksc_status ?? ""}</XItem><XItem label="Причины статуса KSC" wide>{h.status_reasons?.join(" · ")}</XItem><XItem label="Невылеченных объектов">{h.uncured ? num(h.uncured) : ""}</XItem>
                      <XItem label="Подключение к KSC">{fmt(h.last_connected)} · {h.activity}</XItem><XItem label="Сведения об устройстве обновлены">{h.last_info_update ? fmt(h.last_info_update) : ""}</XItem>
                      {h.state_unknown && <XItem label="Достоверность" wide>{h.av ? "Последний статус мог быть связан с выключением компьютера. Дождитесь связи с KSC." : "Агент ещё не передавал сведения о защите в KSC."}</XItem>}
                      <XItem label="Проблемы" wide>{h.problems.length ? <ul className="xlist">{h.problems.map((p) => <li key={p}>{(s?.problems.find((x) => x.key === p)?.title ?? PROBLEM_SHORT[p])}</li>)}</ul> : h.state_unknown ? "Недостаточно данных" : "проблем не найдено"}</XItem>
                      <XItem label="Ресурсы Linux-сервера" wide>{h.hw?.problems.length ? h.hw.problems.map((p) => p.text).join("; ") : ""}</XItem>
                    </XGrid>
                    <div className="row wrap">
                      <Link className="btn mini" to={`/hosts/${h.host_id}`}>Карточка компьютера</Link>
                      {av?.code && av.build && <button type="button" className="btn mini" onClick={() => chooseVersion(av.code, av.build)}>
                        {product === av.code && build === av.build ? "Снять фильтр сборки" : "Та же сборка"}</button>}
                      {canReport && <button type="button" className="btn mini" disabled={blocked} onClick={() => setReport(h)}><Icon name="file" size={14} />Отчёт по компьютеру</button>}
                    </div>
                  </ExpandedRow>
                  </>);
              }} />
            {!list.items.length && !list.loading && !list.error && <tbody><tr><td colSpan={10}><Empty icon="checkCircle" title={filtered ? "Ничего не найдено" : "Компьютеров нет"}>{filtered ? "По выбранным условиям компьютеров нет." : s?.online_only ? "Сейчас KSC не видит в сети ни одного устройства. Выключите «Только онлайн», чтобы увидеть все." : "В источнике нет компьютеров, подключавшихся к KSC за порог активности."}</Empty></td></tr></tbody>}
          </table>)}
      </div>
      <ListFoot list={list} />
      {s && <HiddenNote hidden={s.hidden_hosts} days={s.activity_days} all={all} onToggle={() => setAll(!all)} />}
      {sel.count > 500 && <div role="status" className="alert warn">Можно выбрать до 500 компьютеров. Для всех строк с текущими фильтрами сформируйте отчёт из панели фильтров.</div>}
      <ReportDock disabled={blocked || sel.count > 500} label="Выбранные компьютеры" count={sel.count} noun={["компьютер выбран", "компьютера выбрано", "компьютеров выбрано"]} canReport={canReport} onClear={sel.clear} onReport={() => setReport("sel")} />
      {report && <QuickReportPanel kind="quick_protection" sourceIds={[ctx.current.id]} title={typeof report === "object" ? `Состояние защиты: ${report.name}` : report === "sel" ? `Состояние защиты: выбранные компьютеры (${sel.count})` : `Состояние защиты: ${problem ? pTitle : vTitle || "все компьютеры списка"}`}
        lede={report === "all" ? "Текущая выборка и сортировка списка" : undefined} options={{ scope: true, zoneFilter: true }} activityDays={ctx.me.activity_days} canReport={canReport} onClose={() => setReport(null)}
        params={{ ...filters, device_kind: kind, problem, hw_level: hwLevel, product, build, bases_days: Number(basesDays), scan_days: Number(scanDays), q: applied.q || null, group_contains: applied.group || null,
          include_inactive: all, zone: zone || undefined, online_only: scopedOnline && s?.online_data !== false, protection_sort: sort, protection_desc: desc, host_ids: typeof report === "object" ? [report.host_id] : report === "sel" ? sel.ids : [] }} />}
      <p className="muted small mt-sm">Время показано в вашем часовом поясе. Для компьютеров вне сети данные актуальны на момент последней связи. «Нет антивируса» означает, что KSC сообщает об отсутствии защиты или агент не передал данные о продукте Kaspersky.</p>
    </section>
  );
}
