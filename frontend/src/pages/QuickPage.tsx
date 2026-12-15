import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import type { Ctx } from "../App";
import { api, isSecurity, qs, type Job, type JobPage, type OvMetric, type OverviewAttention, type QuickPrefs } from "../api";
import { Icon, type IconName } from "../components/Icons";
import { GlobalSearch } from "../components/GlobalSearch";
import { OverviewHostsDrawer } from "./DashboardPage";
import { inv } from "./inventory/invApi";
import { keep, usePanel } from "../components/Infinite";
import { QuickReportPanel } from "../components/QuickReport";
import { Modal } from "../components/Dialogs";
import { ReportButton } from "../components/FilterBar";
import { PageHead } from "../components/ui";
import { ADMIN_SOURCE_ALIASES, DEFAULT_ITEMS, DEFAULT_REPORTS, FUNCTIONS, QUICK_ACTIONS, QUICK_REPORTS, roleOk, type QuickReportDef, type Role } from "../navModel";
import { readRecent } from "../recent";
import { fmt, fmtDate, num } from "../util";

/** «Быстрый доступ»: стартовая рабочая панель. Частые действия и готовые отчёты настраиваются под себя (избранное, порядок, восстановление исходного набора) и хранятся в профиле;
 *  «Требует внимания» — показатели с переходом к выборке; «Последняя работа» — разделы и карточки, открытые на этом устройстве. Видны только разрешённые роли действия и отчёты. */
interface Card { id: string; title: string; hint: string; icon: IconName; to?: string; search?: "hosts" | "software" | "users" | "vuln" }
const AREAS = { all: "Все", protection: "Защита", inventory: "Учёт", audit: "Домен", service: "Сервис" };
type Area = keyof typeof AREAS;
type Selection = { kind: "quick_inv" | "quick_adaudit" | "quick_bi" | "quick_overview"; params: Record<string, unknown> };
interface Tile { area: Exclude<Area, "all">; report?: Selection; id: string; label: string; value: number; to?: string; metric?: OvMetric; tone: "bad" | "warn" | "info"; hint?: string; icon: IconName }

export const SEARCH_EVENT = "kc:search";

function useCards(ctx: Ctx) {
  const role = ctx.me.user.role as Role;
  return useCallback((id: string): Card | null => {
    if (id.startsWith("fn:")) {
      const path = id.slice(3);
      const f = FUNCTIONS.find((x) => x.to === (ADMIN_SOURCE_ALIASES[path] ?? path));
      return f && roleOk(f.roles, role) && (!f.hier || ctx.hier) ? { id, title: f.title, hint: f.group, icon: f.icon, to: f.to } : null;
    }
    const a = QUICK_ACTIONS.find((x) => x.id === id);
    return a && roleOk(a.roles, role) && (!a.hier || ctx.hier) ? { id, title: a.title, hint: a.hint, icon: a.icon, to: a.to, search: a.search } : null;
  }, [role, ctx.hier]);
}

export default function QuickPage({ ctx }: { ctx: Ctx }) {
  const role = ctx.me.user.role as Role;
  const navigate = useNavigate();
  const resolve = useCards(ctx);
  const prefs = ctx.me.quick ?? null;
  const items = (prefs?.items ?? DEFAULT_ITEMS[role]).map(resolve).filter((x): x is Card => !!x);
  const reportIds = prefs?.reports ?? DEFAULT_REPORTS[role];
  const reports = reportIds.map((id) => QUICK_REPORTS.find((r) => r.id === id)).filter((r): r is QuickReportDef => !!r && roleOk(r.roles, role));
  const hidden = prefs?.hidden ?? [];
  const [revision, retry] = useState(0);
  const [history, setHistory] = useState<JobPage | null>();
  useEffect(() => {
    let active = true;
    setHistory(undefined);
    api.reports.list(false, { limit: 5, attention: true }).then(r => { if (active) setHistory(r); })
      .catch(() => { if (active) setHistory(null); });
    return () => { active = false; };
  }, [revision]);
  const [edit, setEdit] = useState(false);
  const [picker, setPicker] = useState<"items" | "reports" | null>(null);
  const [panel, setPanel] = useState<QuickReportDef | null>(null);
  const [drag, setDrag] = useState<{ list: "items" | "reports"; i: number } | null>(null);
  const [saved, setSaved] = useState<"saving" | "saved" | "reset" | "failed">();

  const [resetting, setResetting] = useState(false);
  const overview = QUICK_REPORTS.find(r => r.id === "r-overview" && roleOk(r.roles, role));
  // Сервер получает снимки в порядке действий, даже при медленном соединении.
  const queue = useRef(Promise.resolve());
  const save = (next: QuickPrefs | null) => {
    ctx.onQuick(next);
    setSaved("saving");
    const task = queue.current.then(() => api.setQuick(next ?? {})).then(
      () => { if (queue.current === task) setSaved(next ? "saved" : "reset"); },
      () => { if (queue.current === task) setSaved("failed"); },
    );
    queue.current = task;
  };
  const status = saved && <div role="status" className="row wrap small muted">
    {{ saving: "Сохраняем…", saved: "Сохранено", reset: "Восстановлен исходный набор", failed: "Не удалось сохранить панель" }[saved]}
    {saved === "failed" && <button className="btn mini" onClick={() => save(prefs)}>Повторить сохранение</button>}
  </div>;
  const current = (): Required<QuickPrefs> => ({ items: prefs?.items ?? DEFAULT_ITEMS[role].filter((id) => resolve(id)), reports: prefs?.reports ?? DEFAULT_REPORTS[role], hidden });
  const move = (list: "items" | "reports", from: number, to: number) => {
    const c = current(); const a = [...c[list]];
    const visible = list === "items" ? items : reports;
    if (!visible[from] || !visible[to]) return;
    const start = a.indexOf(visible[from].id), end = a.indexOf(visible[to].id);
    a.splice(end, 0, a.splice(start, 1)[0]);
    save({ ...c, [list]: a });
  };
  const remove = (list: "items" | "reports", id: string) => { const c = current(); save({ ...c, [list]: c[list].filter((x) => x !== id) }); };
  const add = (list: "items" | "reports", id: string) => { const c = current(); if (c[list].length < 60 && !c[list].includes(id)) save({ ...c, [list]: [...c[list], id] }); };
  const search = (c: Card) => window.dispatchEvent(new CustomEvent(SEARCH_EVENT, { detail: { cat: c.search } }));
  const open = (c: Card) => (c.search ? search(c) : c.to && navigate(c.to));
  const drop = (list: "items" | "reports", to: number) => { if (drag && drag.list === list && drag.i !== to) move(list, drag.i, to); setDrag(null); };

  return (
    <section className="qa">
      <PageHead title="Быстрый доступ">
        <div className="row wrap">
          {!edit && <button type="button" className="btn ghost icon" disabled={history === undefined} title="Обновить показатели" aria-label="Обновить показатели" onClick={() => retry(n => n + 1)}><Icon name="refresh" size={16} /></button>}
          {edit && <button type="button" className="btn ghost" onClick={() => setResetting(true)}><Icon name="refresh" size={15} />Восстановить исходный набор</button>}
          <button type="button" className={`btn ${edit ? "primary" : ""}`} aria-pressed={edit} aria-label={edit ? "Готово" : "Настроить панель"} title={edit ? "Готово" : "Настроить панель"} onClick={() => setEdit(e => !e)}><Icon name={edit ? "check" : "sliders"} size={15} />{edit ? "Готово" : <span>Настроить<span className="qa-long"> панель</span></span>}</button>
          {!edit && overview && ctx.current && role !== "viewer" && <button type="button" className="btn" title="Сводка инфраструктуры KSC" onClick={() => setPanel(overview)}><Icon name="file" size={15} />Сводка KSC</button>}
        </div>
      </PageHead>
      {!picker && status}
      {resetting && <Modal title="Восстановить исходный набор?" guard={false} onClose={() => setResetting(false)}
        footer={<><button className="btn" onClick={() => setResetting(false)}>Отмена</button><button className="btn primary" onClick={() => { setResetting(false); save(null); }}>Восстановить</button></>}>
        Действия, отчёты и скрытые показатели вернутся к настройкам вашей роли.
      </Modal>}

      <GlobalSearch page all={ctx.all} sourceId={ctx.current?.id ?? null} role={role} hier={ctx.hier} />

      <Attention ctx={ctx} history={history} revision={revision} retry={() => retry(n => n + 1)} hidden={hidden} edit={edit} onHide={(id, on) => { const c = current(); save({ ...c, hidden: on ? [...new Set([...c.hidden, id])] : c.hidden.filter((x) => x !== id) }); }} />
      <div className="qa-cols">
        <div className="qa-main">
          <div className="qa-head mt"><h2>Частые действия</h2><button type="button" className="btn mini ghost" aria-label="Добавить действие" onClick={() => setPicker("items")}><Icon name="plus" size={14} />Добавить</button></div>
          {!items.length ? <p className="muted small">Здесь пока ничего нет. {edit ? "Нажмите «Добавить»." : "Нажмите «Настроить панель», чтобы собрать свой набор."}</p> :
            <ul className="qa-grid" aria-label="Частые действия">
              {items.map((c, i) => (
                <li key={c.id} className={`qa-card ${edit ? "edit" : ""} ${drag?.list === "items" && drag.i === i ? "drag" : ""}`} draggable={edit}
                  onDragStart={() => setDrag({ list: "items", i })} onDragOver={(e) => edit && e.preventDefault()} onDrop={() => drop("items", i)} onDragEnd={() => setDrag(null)}>
                  <button type="button" className="qa-open" onClick={() => !edit && open(c)} disabled={edit}>
                    <span className="qa-ic"><Icon name={c.icon} size={20} /></span><span className="qa-t"><b>{c.title}</b><span>{c.hint}</span></span></button>
                  {edit && <span className="qa-tools"><span className="qa-grip" aria-hidden><Icon name="grip" size={16} /></span>
                    <button type="button" className="btn mini ghost icon" aria-label={`Сдвинуть «${c.title}» назад`} disabled={i === 0} onClick={() => move("items", i, i - 1)}><Icon name="arrowL" size={14} /></button>
                    <button type="button" className="btn mini ghost icon" aria-label={`Сдвинуть «${c.title}» вперёд`} disabled={i === items.length - 1} onClick={() => move("items", i, i + 1)}><Icon name="arrowR" size={14} /></button>
                    <button type="button" className="btn mini ghost icon danger" aria-label={`Убрать «${c.title}» с панели`} onClick={() => remove("items", c.id)}><Icon name="close" size={14} /></button></span>}
                </li>))}
            </ul>}

          <div className="qa-head mt"><h2>Быстрые отчёты</h2><button type="button" className="btn mini ghost" aria-label="Добавить отчёт" onClick={() => setPicker("reports")}><Icon name="plus" size={14} />Добавить</button><div className="spacer" /><Link className="small" to="/reports">Все отчёты</Link></div>
          {!reports.length ? <p className="muted small">Готовых отчётов на панели нет. {edit ? "Нажмите «Добавить»." : ""}</p> :
            <ul className="qa-grid rep" aria-label="Быстрые отчёты">
              {reports.map((r, i) => {
                const blocked = !!r.needsSource && !ctx.current;
                return (
                  <li key={r.id} className={`qa-card ${blocked && !edit ? "blocked" : ""} ${edit ? "edit" : ""} ${drag?.list === "reports" && drag.i === i ? "drag" : ""}`} draggable={edit}
                    onDragStart={() => setDrag({ list: "reports", i })} onDragOver={(e) => edit && e.preventDefault()} onDrop={() => drop("reports", i)} onDragEnd={() => setDrag(null)}>
                    <button type="button" className="qa-open" disabled={edit || blocked} title={blocked ? "Выберите источник KSC" : undefined}
                      onClick={() => (r.kind ? setPanel(r) : navigate(r.section))}>
                      <span className="qa-ic rep"><Icon name={r.icon} size={20} /></span><span className="qa-t"><b>{r.title}</b><span>{r.kind ? r.hint : `${r.hint} · в разделе`}</span></span></button>
                    {!edit && r.kind && <Link className="qa-sec" to={r.section} aria-label={`${r.title}: открыть раздел`} title="Открыть раздел и настроить условия на странице"><Icon name="arrowR" size={14} /></Link>}
                    {edit && <span className="qa-tools"><span className="qa-grip" aria-hidden><Icon name="grip" size={16} /></span>
                      <button type="button" className="btn mini ghost icon" aria-label={`Сдвинуть «${r.title}» назад`} disabled={i === 0} onClick={() => move("reports", i, i - 1)}><Icon name="arrowL" size={14} /></button>
                      <button type="button" className="btn mini ghost icon" aria-label={`Сдвинуть «${r.title}» вперёд`} disabled={i === reports.length - 1} onClick={() => move("reports", i, i + 1)}><Icon name="arrowR" size={14} /></button>
                      <button type="button" className="btn mini ghost icon danger" aria-label={`Убрать «${r.title}» с панели`} onClick={() => remove("reports", r.id)}><Icon name="close" size={14} /></button></span>}
                  </li>);
              })}
            </ul>}
        </div>
        <aside className="qa-side"><Sources ctx={ctx} /><Recent ctx={ctx} history={history?.items ?? []} /><Reports ctx={ctx} jobs={history?.items ?? []} /></aside>
      </div>

      <footer className="qa-footer muted small">
        © 2026 KAV Checker · Дизайн и разработка <a href="https://calleograph.ru/" target="_blank" rel="noopener noreferrer">@calleograph</a>
      </footer>

      {picker && <Picker status={status} kind={picker} ctx={ctx} have={current()[picker]} onPick={(id) => add(picker, id)} onClose={() => setPicker(null)} />}
      {panel && panel.kind && <QuickReportPanel kind={panel.kind} title={`Отчёт: ${panel.title}`} lede={panel.kind === "quick_overview" ? `${ctx.all ? "Все источники" : ctx.current?.name} · активность за ${ctx.me.activity_days} сут.` : "Условия можно изменить перед формированием отчёта."}
        options={panel.options} params={panel.kind === "quick_overview" ? { days: ctx.me.activity_days } : panel.params}
        sourceIds={panel.kind === "quick_overview" && ctx.current ? (ctx.all ? ctx.sources.map(s => s.id) : [ctx.current.id]) : panel.kind === "quick_extvulns" && ctx.current ? [ctx.current.id] : undefined} activityDays={ctx.me.activity_days} canReport={role !== "viewer"} onClose={() => setPanel(null)} />}
    </section>
  );
}

/** Окно добавления: действия, разделы и настройки (любой пункт указателя функций можно сделать избранным) либо готовые отчёты. */
function Picker({ kind, ctx, have, onPick, onClose, status }: { status: React.ReactNode; kind: "items" | "reports"; ctx: Ctx; have: string[]; onPick: (id: string) => void; onClose: () => void }) {
  const role = ctx.me.user.role as Role;
  const [q, setQ] = useState("");
  const rows = useMemo(() => {
    const t = q.trim().toLowerCase();
    const all: { id: string; title: string; hint: string; icon: IconName }[] = kind === "reports"
      ? QUICK_REPORTS.filter((r) => roleOk(r.roles, role)).map((r) => ({ id: r.id, title: r.title, hint: r.hint, icon: r.icon }))
      : [...QUICK_ACTIONS.filter((a) => roleOk(a.roles, role) && (!a.hier || ctx.hier)).map((a) => ({ id: a.id, title: a.title, hint: a.hint, icon: a.icon })),
        ...FUNCTIONS.filter((f) => roleOk(f.roles, role) && (!f.hier || ctx.hier)).map((f) => ({ id: `fn:${f.to}`, title: f.title, hint: f.group, icon: f.icon }))];
    return all.filter((r) => !have.includes(r.id) && (!t || `${r.title} ${r.hint}`.toLowerCase().includes(t)));
  }, [q, kind, role, have, ctx.hier]);
  return (
    <Modal title={kind === "reports" ? "Добавить отчёт" : "Добавить на панель"} guard={false} onClose={onClose}
      footer={<>{status}<button className="btn primary" onClick={onClose}>Готово</button></>}>
        <div className="input-icon"><Icon name="search" size={16} /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Название или раздел" aria-label="Фильтр списка" /></div>
        <ul className="qa-pick-list">
          {have.length >= 60 ? <li className="muted small pad">В списке уже 60 элементов. Уберите один из них в настройках панели.</li> : !rows.length ? <li className="muted small pad">Ничего не найдено или всё уже добавлено.</li> : rows.map((r) => (
            <li key={r.id}><button type="button" onClick={() => onPick(r.id)}><Icon name={r.icon} size={17} /><span className="qa-t"><b>{r.title}</b><span>{r.hint}</span></span><Icon name="plus" size={15} /></button></li>))}
        </ul>
    </Modal>
  );
}

/** «Требует внимания»: каждая плитка — выборка с переходом; источники данных независимы, сбой одного не прячет остальные. */
function Attention({ ctx, history, revision, retry, hidden, edit, onHide }: { ctx: Ctx; history?: JobPage | null; revision: number; retry: () => void; hidden: string[]; edit: boolean; onHide: (id: string, on: boolean) => void }) {
  const role = ctx.me.user.role as Role;
  const days = ctx.me.activity_days;
  const scope = ctx.all ? "all" : ctx.current?.id;
  const scopeKey = `${days}:${scope}:${ctx.all ? ctx.sources.map(s => s.id).sort().join(",") : ""}`;
  const [coverage, setCoverage] = useState<{ key: string; result?: OverviewAttention } | null>(null);
  const [panel, setPanel] = usePanel<{ metric: OvMetric; title: string; scope: string }>("attention-hosts");
  const [manual, setManual] = useState<number | null>();
  const [assets, setAssets] = useState<{ key: string; counts?: Awaited<ReturnType<typeof inv.attention>>; failed?: boolean }>();
  const [audit, setAudit] = useState<Awaited<ReturnType<typeof api.adaudit.attention>> | null>();
  const [sp, setSp] = useSearchParams();
  const [pick, setPick] = useState(false);
  const [report, setReport] = useState<{ title: string; data: Selection }>();
  const canAudit = isSecurity(role);
  const canReport = role !== "viewer";
  const inventorySource = ctx.all ? undefined : ctx.current?.id;
  const inventoryKey = `${ctx.me.user.id}:${role}:${scopeKey}:${revision}`;
  useEffect(() => {
    if (!scope) return;
    let alive = true;
    setCoverage(null);
    api.overviewAttention(days, scope)
      .then((result) => { if (alive) setCoverage({ key: scopeKey, result }); })
      .catch(() => { if (alive) setCoverage({ key: scopeKey }); });
    return () => { alive = false; };
  }, [scope, scopeKey, days, revision]);
  useEffect(() => {
    let alive = true;
    if (role === "viewer") return;
    setManual(undefined);
    api.bi.matches({ level: "needs_manual", limit: 1 })
      .then(r => { if (alive) setManual(r.counts?.needs_manual ?? 0); })
      .catch(e => { if (alive) setManual(e.status === 403 ? 0 : null); });
    return () => { alive = false; };
  }, [role, revision]);
  useEffect(() => {
    if (!ctx.sourcesReady) return;
    let alive = true;
    inv.attention(inventorySource)
      .then(counts => { if (alive) setAssets({ key: inventoryKey, counts }); })
      .catch(e => { if (alive) setAssets({ key: inventoryKey, failed: e.status !== 403 }); });
    return () => { alive = false; };
  }, [ctx.sourcesReady, inventoryKey, inventorySource]);
  useEffect(() => {
    if (!canAudit) return;
    let alive = true;
    setAudit(undefined);
    api.adaudit.attention()
      .then(data => { if (alive) setAudit(data); })
      .catch(() => { if (alive) setAudit(null); });
    return () => { alive = false; };
  }, [canAudit, revision]);
  const inventory = ctx.sourcesReady && assets?.key === inventoryKey ? assets : undefined;
  const answer = coverage?.key === scopeKey ? coverage : null;
  const result = answer?.result;
  const pending = !ctx.sourcesReady || (!!scope && !answer);
  const partial = !!scope && !!answer && (!result || result.scope.ok < result.scope.sources || !!result.security.snapshot_missing);
  const t = result?.totals;
  const crit = result?.security.hosts_crit;
  const bad = ctx.sources.filter((s) => s.last_check_ok === false);
  const tiles: Tile[] = [];
  const missing = [partial && "KSC", history === null && "отчёты", manual === null && "сверка BI",
    inventory?.failed && "инвентаризация", canAudit && audit === null && "аудит AD"].filter(Boolean);
  const run = history?.attention?.pending;
  const fail = history?.attention?.failed_day;
  if (run?.count) tiles.push({ area: "service", id: "job-run", label: "Отчёты в работе", value: run.count,
    to: "/reports?history=all&job_status=pending", tone: "info", hint: run.title ?? undefined, icon: "play" });
  if (fail?.count) tiles.push({ area: "service", id: "job-fail", label: "Отчёты с ошибкой за сутки", value: fail.count,
    to: "/reports?history=all&job_status=failed_day", tone: "warn", hint: fail.title ?? undefined, icon: "alert" });
  if (manual) tiles.push({ area: "inventory", id: "bi-manual", label: "Сопоставление BI требует решения", value: manual,
    to: "/devices?tab=match", tone: "warn", icon: "branch", report: { kind: "quick_bi", params: { view: "matches", level: "needs_manual" } } });
  if (inventory?.counts) {
    const { owner_missing, incomplete } = inventory.counts;
    const base = { st: "active", ksc_source_id: inventorySource };
    if (owner_missing) tiles.push({ area: "inventory", id: "bi-owner", label: "Устройства без подтверждённого владельца", value: owner_missing,
      to: `/inventory/assets${qs({ ...base, owner_missing: 1 })}`, tone: "warn", icon: "users",
      report: { kind: "quick_inv", params: { ...base, owner_missing: true, view: "registry" } } });
    if (incomplete) {
      const filter = { ...base, quality: "incomplete" };
      tiles.push({ area: "inventory", id: "incomplete", label: "Неполные карточки оборудования", value: incomplete,
        to: `/inventory/assets${qs(filter)}`, tone: "warn", icon: "monitor", report: { kind: "quick_inv", params: { ...filter, view: "registry" } } });
    }
  }
  if (canAudit && audit?.run_id) {
    const base = { run: audit.run_id, decision: "unresolved" };
    const finding = { ...base, view: "findings", include_inactive: false, audit_sort: "severity", audit_desc: true };
    const hint = audit.run_at ? fmtDate(audit.run_at) : undefined;
    if (audit.priority) tiles.push({ area: "audit", id: "ad-priority", label: "Критические и высокие замечания AD",
      value: audit.priority, hint, icon: "key", tone: "bad", to: `/adaudit${qs({ tab: "findings", ...base, severity: "high" })}`,
      report: { kind: "quick_adaudit", params: { ...finding, severity: "high_or_critical" } } });
    if (audit.reopened) tiles.push({ area: "audit", id: "ad-returned", label: "Замечания AD после отметки об устранении",
      value: audit.reopened, hint, icon: "history", tone: "warn", to: `/adaudit${qs({ tab: "findings", ...base, reopened: 1 })}`,
      report: { kind: "quick_adaudit", params: { ...finding, reopened: true } } });
  }
  if (bad.length) tiles.push({ area: "service", id: "src-err", label: "Ошибки источников", value: bad.length, to: ctx.me.user.is_admin ? "/admin?tab=sources" : undefined, tone: "bad", hint: bad.slice(0, 2).map((s) => s.name).join(", "), icon: "database" });
  if (t?.rtp_off) tiles.push({ area: "protection", id: "rtp", label: "Защита не работает", value: t.rtp_off, metric: "rtp_off", tone: "bad", icon: "shieldPulse" });
  if (t?.no_av) tiles.push({ area: "protection", id: "noav", label: "Компьютеры без антивируса", value: t.no_av, metric: "no_av", tone: "bad", icon: "alert" });
  if (t?.bases_old) tiles.push({ area: "protection", id: "bases", label: "Устаревшие базы", value: t.bases_old, metric: "bases_old", tone: "warn", icon: "clock" });
  if (crit) tiles.push({ area: "protection", id: "crit", label: "Устройства с критическими уязвимостями", value: crit, metric: "crit_vuln", tone: "bad", icon: "bug" });
  if (t?.license_expired) tiles.push({ area: "protection", id: "expired", label: "ПК с истёкшей лицензией", value: t.license_expired, metric: "license_expired", tone: "bad", icon: "key" });
  const severity = { bad: 0, warn: 1, info: 2 };
  tiles.sort((a, b) => severity[a.tone] - severity[b.tone] || a.id.localeCompare(b.id));
  const visible = tiles.filter(t => edit || !hidden.includes(t.id));
  const requested = sp.get("attention");
  const areas = (Object.keys(AREAS) as Area[]).filter(a => a === "all" || (a === requested && (a !== "audit" || canAudit)) || visible.some(t => t.area === a));
  const area = areas.find(a => a === requested) ?? "all";
  const shown = visible.filter(t => area === "all" || t.area === area);
  const loading = pending || history === undefined || (canReport && manual === undefined) || !inventory || (canAudit && audit === undefined);
  const empty = tiles.some(t => area === "all" || t.area === area) ? "Показатели скрыты в настройках панели."
    : area === "audit" && !audit?.run_id ? "Пока нет завершённых проверок домена."
    : !scope && (area === "all" || area === "protection") ? "Источник KSC не выбран." : "По видимым показателям замечаний нет.";
  const exportable = shown.filter(t => t.report || t.metric);
  const choose = (tile: Tile) => {
    setPick(false);
    setReport({ title: tile.label, data: tile.report ?? { kind: "quick_overview", params: { days, metric: tile.metric } } });
  };
  return (
    <div className="qa-att">
      <div className="qa-head">
        <h2>Требует внимания</h2>
        {(areas.length > 2 || area !== "all") && <div className="qa-areas" role="group" aria-label="Группа показателей">
          {areas.map(a => <button key={a} type="button" className="btn mini ghost" aria-pressed={a === area}
            onClick={() => setSp(p => { if (a === "all") p.delete("attention"); else p.set("attention", a); return p; }, { replace: true })}>{AREAS[a]}</button>)}
        </div>}
        <div className="spacer" />
        {scope && (area === "all" || area === "protection") && <span className="small muted">KSC · {days} сут.</span>}
        {area === "audit" && audit?.run_at && <span className="small muted">Проверка {fmt(audit.run_at)}</span>}
        {canReport && !edit && exportable.length > 0 && <ReportButton title="Отчёт по выбранному показателю"
          onClick={() => exportable.length === 1 ? choose(exportable[0]) : setPick(true)} />}
      </div>
      {!!missing.length && <div className="row wrap small warn-text" role="status">
        <span>Неполные данные · {missing.join(", ")}</span>
        {partial && result && <span>Источники KSC · {result.scope.ok} из {result.scope.sources}
          {!!result.security.snapshot_missing && ` · нет расчёта уязвимостей у ${result.security.snapshot_missing}`}</span>}
        <button type="button" className="btn mini" onClick={retry}>Повторить загрузку</button>
      </div>}
      {!shown.length && loading ? <div className="qa-tiles" aria-busy><span className="qa-tile skel" /><span className="qa-tile skel" /><span className="qa-tile skel" /></div>
        : !shown.length ? (missing.length ? null : <p className="qa-ok">{empty}</p>)
        : <ul className="qa-tiles">{shown.map((t) => {
          const body = <><span className="qa-ic sm"><Icon name={t.icon} size={16} /></span><span className="qa-n">{num(t.value)}</span><span className="qa-l">{t.label}{t.hint && <small title={t.hint}>{t.hint}</small>}</span></>;
          return <li key={t.id} className={`qa-tile ${t.tone} ${hidden.includes(t.id) ? "off" : ""}`}>
            {t.metric && scope && !edit ? <button type="button" className="qa-open" onClick={() => setPanel({ metric: t.metric!, title: t.label, scope })}>{body}</button>
              : t.to && !edit ? <Link to={t.to} onClick={t.id === "bi-manual" ? () => { keep("bm.q", ""); keep("bm.level", "needs_manual"); } : undefined}>{body}</Link> : <span className="qa-tile-in">{body}</span>}
            {edit && <button type="button" className="btn mini ghost" onClick={() => onHide(t.id, !hidden.includes(t.id))}>{hidden.includes(t.id) ? "Показать" : "Скрыть"}</button>}</li>;
        })}</ul>}
      {pending && shown.length > 0 && <p className="muted small" role="status">Обновляем показатели KSC…</p>}
      {pick && <Modal title="Отчёт по показателю" lede="Выберите список. Одно устройство или замечание может входить в несколько выборок." guard={false} onClose={() => setPick(false)}>
        <ul className="qa-pick-list">{exportable.map(t => <li key={t.id}>
          <button type="button" onClick={() => choose(t)}><Icon name={t.icon} size={16} /><span className="qa-t"><b>{t.label}</b>
            <span>{t.hint ?? (t.metric ? `Активность KSC · ${days} сут.` : AREAS[t.area])}</span></span><b>{num(t.value)}</b><Icon name="arrowR" size={16} /></button>
        </li>)}</ul>
      </Modal>}
      {canReport && report && <QuickReportPanel kind={report.data.kind} title={report.title}
        params={report.data.params} options={{ scope: false, bi: report.data.kind === "quick_bi" }}
        sourceIds={report.data.kind === "quick_overview" && ctx.current ? (ctx.all ? ctx.sources.map(s => s.id) : [ctx.current.id]) : undefined}
        activityDays={days} canReport onClose={() => setReport(undefined)} />}
      {panel && scope && panel.scope === scope && <OverviewHostsDrawer ctx={ctx} days={days} metric={panel.metric} title={panel.title}
        canReport={canReport} onClose={() => setPanel(null)} />}
    </div>
  );
}

const isRunning = (j: Job) => j.status === "queued" || j.status === "running";

function Recent({ ctx, history }: { ctx: Ctx; history: Job[] }) {
  const jobs = history.filter(isRunning).slice(0, 3);
  const recent = readRecent(ctx.me.user.id);
  return (
    <div className="card pad qa-recent">
      <h2>Последняя работа</h2>
      {jobs.length > 0 && <ul className="qa-rl">{jobs.map((j) => <li key={j.id}><Link to={`/reports/${j.id}`}><Icon name="play" size={15} /><span><b>{j.title}</b><small>{j.status === "queued" ? "в очереди" : `формируется${j.progress ? `: ${j.progress}` : ""}`}</small></span></Link></li>)}</ul>}
      {!recent.length && !jobs.length ? <p className="muted small">Здесь появятся недавно открытые разделы и карточки.</p> :
        <ul className="qa-rl">{recent.map((r) => <li key={r.to}><Link to={r.to}><Icon name="history" size={15} /><span><b>{r.label}</b><small>{fmt(new Date(r.at).toISOString())}</small></span></Link></li>)}</ul>}
    </div>
  );
}

/** Состояние подключённых источников KSC: видно сразу, что данные свежие и подключение работает. */
function Sources({ ctx }: { ctx: Ctx }) {
  if (!ctx.sources.length) return null;
  const multiple = ctx.sources.length > 1;
  return (
    <div className="card pad qa-recent">
      <div className="qa-head"><h2>Источники KSC</h2><div className="spacer" />{ctx.me.user.is_admin && <Link className="small" to="/admin?tab=sources">Настроить</Link>}</div>
      {multiple && <button type="button" className="qa-src" aria-pressed={ctx.all} onClick={() => ctx.setScope("all")}>
        <Icon name="database" size={15} /><b>Все источники · {num(ctx.sources.length)}</b>{ctx.all && <Icon name="check" size={16} />}</button>}
      <ul className="qa-rl qa-sources" aria-label="Подключения KSC">{ctx.sources.map(s => {
        const active = !ctx.all && ctx.current?.id === s.id;
        return <li key={s.id}><button type="button" className="qa-src" aria-pressed={active} onClick={() => ctx.setScope(s.id)}>
          <i className={`qa-dot ${s.last_check_ok === false ? "bad" : s.last_check_ok ? "ok" : ""}`} aria-hidden />
          <span><b>{s.name}</b><small>{s.last_check_ok === false ? "проверка не пройдена" : s.last_check_ok ? "доступен" : "не проверялся"}{s.last_check_at ? ` · ${fmt(s.last_check_at)}` : ""}</small></span>
          {active && <Icon name="check" size={16} />}</button></li>;
      })}</ul>
    </div>
  );
}

/** Последние отчёты: статус и прямые ссылки на готовые файлы. */
function Reports({ ctx, jobs }: { ctx: Ctx; jobs: Job[] }) {
  if (!jobs?.length) return null;
  const st: Record<string, string> = { queued: "в очереди", running: "формируется", done: "готов", failed: "ошибка", cancelled: "отменён" };
  return (
    <div className="card pad qa-recent">
      <div className="qa-head"><h2>Последние отчёты</h2><div className="spacer" /><Link className="small" to="/reports?history=all">Все</Link></div>
      <ul className="qa-rl">{jobs.map((j) => <li key={j.id}><Link to={`/reports/${j.id}`}><Icon name="file" size={15} /><span><b>{j.title}</b><small>{st[j.status] ?? j.status} · {fmt(j.created_at)}</small></span></Link>
        {j.status === "done" && ctx.me.user.role !== "viewer" && <span className="qa-dl">{(["xlsx", "pdf"] as const).filter(f => f === "xlsx" || j.kind?.startsWith("quick_")).map((f) => <a key={f} href={api.reports.downloadUrl(j.id, f)} download aria-label={`${j.title}: скачать ${f.toUpperCase()}`}>{f.toUpperCase()}</a>)}</span>}</li>)}</ul>
    </div>
  );
}
