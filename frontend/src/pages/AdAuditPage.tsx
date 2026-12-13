import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type AdAccount, type AdAccountCard, type AdCategory, type AdChange, type AdChangeKind, type AdDecision, type AdEvent, type AdFinding, type AdGroupMembers, type AdOu, type AdPolicy, type AdRun, type AdState, type ApiError } from "../api";
import type { Ctx } from "../App";
import { auditAccountColumns, auditEventColumns, auditFindingColumns, auditLogonColumns, auditAccountState, useAuditColumns, type AuditColumn } from "../components/AdAuditColumnFilters";
import { AdAuditFilters, MAX_EXCLUDED_GROUPS } from "../components/AdAuditFilters";
import { CompactList } from "../components/CompactList";
import { Modal } from "../components/Dialogs";
import { CountButton, FilterBar, ReportButton } from "../components/FilterBar";
import { Icon } from "../components/Icons";
import { ListFoot, useInfinite, useKept, usePanel, type Chunk } from "../components/Infinite";
import { QuickReportPanel } from "../components/QuickReport";
import { sortLocalRows, StaticTable } from "../components/TableSort";
import { useToast } from "../components/Toast";
import { Empty, PageHead, Segmented, SkelRows, SortTh, Tabs } from "../components/ui";
import { WorkplaceLink } from "../components/WorkplaceLink";
import { fmt, fmtDate, num, plural } from "../util";
import AdAuditLogons from "./AdAuditLogons";
import AdAuditParallel from "./AdAuditParallel";
import AdTab, { type AdSel } from "./hier/AdTab";

type Tab = "overview" | "findings" | "accounts" | "passwords" | "activity" | "logons" | "parallel" | "privileged" | "groups" | "changes" | "resets" | "catalog" | "policy" | "runs";
const TABS: { id: Tab; label: string }[] = [{ id: "overview", label: "Обзор" }, { id: "findings", label: "Замечания" }, { id: "accounts", label: "Учётные записи" }, { id: "passwords", label: "Пароли" },
  { id: "activity", label: "Активность" }, { id: "logons", label: "История входов" }, { id: "parallel", label: "Параллельные сеансы" }, { id: "privileged", label: "Админ. и сервисные" }, { id: "groups", label: "Группы" }, { id: "changes", label: "Изменения" }, { id: "resets", label: "Смена и сброс пароля" },
  { id: "catalog", label: "Каталог AD" }, { id: "policy", label: "Политика" }, { id: "runs", label: "Проверки" }];
const CAT_RU: Record<AdCategory, string> = { user: "Пользователь", admin: "Административная", service: "Сервисная", temp: "Временная", contractor: "Подрядчик", undefined: "Не определено" };
const SEV_TONE: Record<string, string> = { critical: "err", high: "err", medium: "warn", low: "" };
const SEV_RU: Record<string, string> = { critical: "критическое", high: "высокое", medium: "среднее", low: "низкое" };
const DEC: [AdDecision["state"], string][] = [["open", "Открыто"], ["in_progress", "В работе"], ["fixed", "Устранено"], ["exception", "Исключение"]];
const OP_RU: Record<string, string> = { change: "Смена пользователем (4723)", reset: "Сброс пароля (4724)", no_event: "Событие не найдено", before_logs: "Раньше сохранённых журналов", no_logs: "Журналов нет", no_pwd: "Пароль не задан" };
const SRC_RU: Record<string, string> = { dc: "lastLogon всех контроллеров домена — точная дата", llt: "lastLogonTimestamp — реплицируется с задержкой до ~14 суток", none: "нет данных" };
const BUCKETS: [string, string, string][] = [["gt180", "более 180 дней", "critical"], ["le180", "90–180 дней", "high"], ["le90", "30–90 дней", "warning"], ["le30", "до 30 дней", "ok"], ["unknown", "дата неизвестна", "none"]];

type Report = { params: Record<string, unknown>; title: string };
type AuditScope = { run: string; include: boolean; exclude: readonly string[]; excludeOus: readonly string[]; setExcludedOus: (ous: readonly string[]) => void };
const MAX_EXCLUDED_OUS = 16;
const NO_OUS: readonly string[] = [];
const days = (n: number | null | undefined) => (n === null || n === undefined ? "" : `${num(n)} ${plural(n, "день", "дня", "дней")}`);
const ouLabel = (ou: string) => ou || "корень домена";

type AuditHeader = readonly [key: string, label: string, className?: string];

function useAuditSort(initial = "", descending = false) {
  const [sort, setSort] = useState(initial);
  const [desc, setDesc] = useState(descending);
  const onSort = (key: string) => {
    setDesc(key === sort ? !desc : false);
    setSort(key);
  };
  return { sort, desc, onSort };
}

function AuditHeaders({ columns, order }: { columns: readonly AuditHeader[]; order: ReturnType<typeof useAuditSort> }) {
  return <>{columns.map(([key, label, className]) => <SortTh key={key} k={key} label={label} className={className} {...order} />)}</>;
}

const ACCOUNT_HEADERS: AuditHeader[] = [["login", "Учётная запись"], ["category", "Категория", "hide-sm"], ["state", "Состояние"],
  ["pwd_last_set", "Пароль изменён"], ["last_logon", "Последний вход"], ["created", "Создана", "hide-md"], ["findings", "Замечания", "num"]];
const FINDING_HEADERS: AuditHeader[] = [["severity", "Важность"], ["login", "Учётная запись"], ["category", "Категория", "hide-sm"],
  ["title", "Замечание"], ["first_seen", "Обнаружено", "hide-md"], ["decision", "Решение"]];
const EVENT_HEADERS: AuditHeader[] = [["at", "Время"], ["kind", "Операция"], ["target", "Учётная запись"], ["by", "Кто выполнил"],
  ["dc", "Контроллер", "hide-sm"], ["success", "Результат"]];
const GROUP_HEADERS: AuditHeader[] = [["login", "Учётная запись"], ["category_ru", "Категория"], ["state", "Состояние"],
  ["last_logon", "Последний вход"], ["pwd_age", "Пароль"], ["protected", "Protected Users"], ["member_change", "Изменение"]];
const CHANGE_HEADERS: AuditHeader[] = [["kind_ru", "Изменение"], ["login", "Учётная запись"], ["category_ru", "Категория", "hide-sm"],
  ["before", "Было"], ["after", "Стало"], ["state", "Состояние сейчас", "hide-md"]];

// подразделения проверки — один запрос на проверку за сеанс страницы (список для подсказок и обзора)
const ousCache = new Map<string, Promise<AdOu[]>>();
function useOus(run: string, include: boolean, exclude: readonly string[], excludeOus = NO_OUS): AdOu[] | null {
  const [v, setV] = useState<AdOu[] | null>(null);
  useEffect(() => {
    const key = `${run}:${include}`;
    const reuse = !exclude.length && !excludeOus.length;
    let p = reuse ? ousCache.get(key) : undefined;
    if (!p) {
      p = api.adaudit.ous(run || undefined, include, exclude, excludeOus).then((r) => r.items);
      if (reuse) { ousCache.set(key, p); p.catch(() => ousCache.delete(key)); }
    }
    let live = true; p.then((x) => { if (live) setV(x); }).catch(() => { if (live) setV([]); });
    return () => { live = false; };
  }, [run, include, exclude, excludeOus]);
  return v;
}

/** Подразделение (OU) учётной записи под логином: нажатие оставляет в списке только это подразделение. */
function OuSub({ ou, onPick }: { ou: string; onPick?: (ou: string) => void }) {
  return onPick ? <button type="button" className="link-btn sub small ada-ou" title={`Только подразделение «${ouLabel(ou)}»`} onClick={() => onPick(ou)}>{ouLabel(ou)}</button>
    : <span className="sub small muted ada-ou" title={ouLabel(ou)}>{ouLabel(ou)}</span>;
}

/** Отбор по подразделению: часть пути или маска со «*», подсказки — подразделения проверки с числом учётных записей; применяется с задержкой, как поиск. */
function OuField({ value, onChange, run, include, exclude }: { value: string; onChange: (v: string) => void; run: string; include: boolean; exclude: readonly string[] }) {
  const ous = useOus(run, include, exclude);
  const [t, setT] = useState(value);
  useEffect(() => setT(value), [value]);
  useEffect(() => { if (t === value) return; const h = window.setTimeout(() => onChange(t.trim()), 400); return () => window.clearTimeout(h); }, [t]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <label className="field">Подразделение (OU)
      <input value={t} onChange={(e) => setT(e.target.value)} list="ada-ous" placeholder="Например, Офис/Бухгалтерия или *Подрядчики*" maxLength={200} />
      <datalist id="ada-ous">{ous?.filter((o) => o.ou).map((o) => <option key={o.ou} value={o.ou}>{`${num(o.accounts)} уч. записей${o.open ? `, замечаний ${num(o.open)}` : ""}`}</option>)}</datalist>
    </label>
  );
}

function ExcludeOuField({ run, include, exclude, excludeOus, setExcludedOus }: AuditScope) {
  const ous = useOus(run, include, exclude);
  const selected = new Set(excludeOus.map((ou) => ou.toLowerCase()));
  const paths = new Set<string>();
  for (const { ou } of ous ?? []) {
    const parts = ou.split("/");
    for (let depth = 1; depth <= parts.length; depth++) {
      const path = parts.slice(0, depth).join("/");
      if (path && !selected.has(path.toLowerCase())) paths.add(path);
    }
  }
  const available = [...paths].sort((a, b) => a.localeCompare(b, "ru"));
  const full = excludeOus.length >= MAX_EXCLUDED_OUS;
  return <label className="field">Исключая OU
    <select value="" aria-label="Исключая OU" title="Исключает подразделение со всеми вложенными OU" disabled={full || !available.length}
      onChange={(e) => { if (e.target.value) setExcludedOus([...excludeOus, e.target.value]); }}>
      <option value="">{full ? "Достигнут предел выбора" : available.length ? "Выберите подразделение" : ous ? "Нет подразделений" : "Загрузка…"}</option>
      {available.map((ou) => <option key={ou} value={ou}>{ou}</option>)}
    </select>
  </label>;
}

function excludedOuChips(excludeOus: readonly string[], setExcludedOus: AuditScope["setExcludedOus"]) {
  return excludeOus.map((ou) => ({ id: `exclude-ou:${ou}`, label: `Исключая OU: ${ou}`, onRemove: () => setExcludedOus(excludeOus.filter((value) => value !== ou)) }));
}

/** Раздел «Аудит домена»: ежемесячная и квартальная проверка учётных записей AD, замечания с решениями, карточка учётной записи, смена и сброс пароля по журналам контроллеров. Только чтение домена. */
export default function AdAuditPage({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const tab = (TABS.some((t) => t.id === sp.get("tab")) ? sp.get("tab") : "overview") as Tab;
  const run = sp.get("run") ?? "";
  const include = sp.get("include_inactive") === "1";
  const encodedGroups = JSON.stringify(sp.getAll("exclude_group"));
  const exclude = useMemo(() => [...new Set((JSON.parse(encodedGroups) as string[]).filter((key) => key.length && key.length <= 512))]
    .slice(0, MAX_EXCLUDED_GROUPS), [encodedGroups]);
  const encodedOus = JSON.stringify(sp.getAll("exclude_ou"));
  const excludeOus = useMemo(() => [...new Set((JSON.parse(encodedOus) as string[]).filter((ou) => ou && ou.length <= 1000))]
    .slice(0, MAX_EXCLUDED_OUS), [encodedOus]);
  const runScope = `${run}:${include}`;
  const [state, setState] = useState<{ runScope: string; exclude: readonly string[]; excludeOus: readonly string[]; data: AdState } | null>(null);
  const st = state?.runScope === runScope ? state.data : null;
  const [err, setErr] = useState("");
  const seq = useRef(0);
  const [acc, setAccount] = usePanel<{ guid: string; finding?: string }>("adaudit-acc");
  const setAcc = (guid: string | null, finding?: string) => setAccount(guid ? { guid, finding } : null);
  const [revision, setRevision] = useState(0);
  const [subject, setSubject] = useState<{ guid: string; login: string; run: string }>();
  const subjectGuid = tab === "logons" || tab === "parallel" ? sp.get("account_guid") : null;
  const [report, setReport] = useState<Report | null>(null);
  const [adSel, setAdSel] = useKept<AdSel | null>("ada.adsel", null);
  const [toast, show] = useToast();
  const load = useCallback(() => {
    const request = ++seq.current;
    return api.adaudit.state(run || undefined, include, exclude, excludeOus)
      .then((data) => { if (request === seq.current) { setState({ runScope, exclude, excludeOus, data }); setErr(""); } })
      .catch((e) => { if (request === seq.current) setErr((e as ApiError).message); });
  }, [run, include, runScope, exclude, excludeOus]);
  useEffect(() => { void load(); }, [load]);
  const busy = !!st && (st.requested || st.last?.status === "running");
  useEffect(() => { if (!busy) return; const t = window.setInterval(() => void load(), 8000); return () => window.clearInterval(t); }, [busy, load]);
  const go = (t: Tab, extra: Record<string, string> = {}) => setSp((p) => {
    if ((tab === "overview" || tab === "runs") && t !== tab) {
      // Показатель относится ко всему срезу. Фильтры прежде открытой таблицы его не сужают.
      for (const key of [...p.keys()]) {
        if (!(tab === "runs" ? ["include_inactive"] : ["run", "include_inactive", "exclude_group", "exclude_ou"]).includes(key)) p.delete(key);
      }
    }
    if (t !== tab) p.delete("cat"); // Категория из сводки относится только к открытой таблице.
    if (subjectGuid && (t === "logons" || t === "parallel")) {
      p.set("tab", t);
      return p; // Сохраняем исходную выборку замечаний и фильтры двух журналов.
    }
    const returning = subjectGuid && t === "findings" && p.get("from_findings");
    if (t !== "logons" && t !== "parallel") {
      p.delete("account_guid");
      p.delete("from_findings");
    }
    p.set("tab", t);
    if (returning) {
      if (returning !== "1") p.set("run", returning);
      return p;
    }
    p.delete("ou_exact"); p.delete("account_view");
    for (const [k, v] of Object.entries(extra)) { if (v) p.set(k, v); else p.delete(k); }
    return p;
  });
  const start = async (kind: "manual" | "quarterly") => { try { await api.adaudit.run(kind); show(kind === "quarterly" ? "Квартальная проверка поставлена в очередь" : "Проверка поставлена в очередь"); void load(); } catch (e) { show((e as ApiError).message, "error"); } };
  const latest = st?.latest ?? null;
  const viewing = run && latest && run !== latest.id;
  const snapshot = run || latest?.id || "";
  const viewed = st?.viewed ?? latest;
  const policy = st && { ...st.policy, ...viewed?.policy };
  // В выборке устранённых замечания и учётная запись относятся к предыдущей проверке.
  const cardRun = tab === "findings" && sp.get("gone") === "1" && acc?.finding ? st?.previous?.id ?? snapshot : snapshot;
  const onDecision = () => { setRevision(r => r + 1); void load(); };
  const open = (r: Report, reportRun = snapshot) => setReport({ ...r, params: { ...r.params, ...(reportRun ? { run: reportRun } : {}), include_inactive: include, ...(exclude.length && r.params.view !== "krbtgt" ? { exclude_group: exclude } : {}), ...(excludeOus.length && r.params.view !== "krbtgt" ? { exclude_ou: excludeOus } : {}) } });
  const investigate = (account: AdAccountCard, target: "logons" | "parallel") => {
    setAcc(null);
    setSubject({ guid: account.guid, login: account.login, run: account.run.id });
    setSp(p => {
      // Поиск и даты прежней выборки не должны скрывать записи выбранного пользователя.
      for (const key of [...p.keys()]) {
        if (/^(ada_)?(logons|history|parallel)_/.test(key)) p.delete(key);
      }
      if (tab === "findings") p.set("from_findings", snapshot === account.run.id ? "1" : snapshot);
      p.set("account_guid", account.guid);
      p.set("tab", target);
      p.set("run", account.run.id);
      return p;
    });
  };
  const clearSubject = () => setSp(p => {
    p.delete("account_guid");
    p.delete("from_findings");
    return p;
  });
  const setGroups = (keys: readonly string[]) => {
    setAcc(null);
    setReport(null);
    setSp((p) => { p.delete("exclude_group"); keys.forEach((key) => p.append("exclude_group", key)); return p; });
  };
  const setExcludedOus = (ous: readonly string[]) => {
    setAcc(null);
    setReport(null);
    setSp((p) => { p.delete("exclude_ou"); ous.forEach((ou) => p.append("exclude_ou", ou)); return p; });
  };
  const auditScope = { run: snapshot, include, exclude, excludeOus, setExcludedOus };
  const scopeReady = state?.exclude === exclude && state.excludeOus === excludeOus;
  return (
    <section className="adaudit">
      <PageHead title="Аудит домена" lede="Учётные записи, пароли и привилегии Active Directory. Только чтение.">
        <div className="row">
          <button className="btn" disabled={busy} onClick={() => void start("quarterly")} title="Квартальная проверка: те же проверки, отчёт с разделом неиспользуемых учётных записей и давних паролей"><Icon name="clock" size={16} />Квартальная</button>
          <button className="btn primary" disabled={busy} aria-busy={busy} onClick={() => void start("manual")}><Icon name="refresh" size={16} />{busy ? "Идёт проверка…" : "Запустить проверку"}</button>
        </div>
      </PageHead>
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      <AdAuditFilters overview={tab === "overview" && latest && scopeReady ? {
        field: <ExcludeOuField {...auditScope} />, chips: excludedOuChips(excludeOus, setExcludedOus),
        reset: () => { setReport(null); setAcc(null); setSp((p) => { p.delete("exclude_group"); p.delete("exclude_ou"); return p; }); },
        report: () => open({ title: "Результаты проверки домена", params: { view: "audit" } }),
      } : undefined} run={run || state?.data.latest?.id || ""} include={include} groups={exclude} onGroups={setGroups} onInclude={(on) => {
        setAcc(null);
        setReport(null);
        setSp((p) => { if (on) p.set("include_inactive", "1"); else p.delete("include_inactive"); return p; });
      }} />
      {st && <RunLine st={st} viewing={!!viewing} onBack={() => setSp((p) => { p.delete("run"); return p; })} />}
      {!st && !err && <div className="card"><SkelRows rows={4} cols={4} /></div>}
      {st && <Tabs scrollable label="Раздел аудита" value={latest || tab === "logons" || tab === "parallel" ? tab : "overview"} onChange={(t) => go(t, { code: "", bucket: "" })}
        items={TABS.filter((t) => latest || t.id === "overview" || t.id === "logons" || t.id === "parallel").map((t) => ({ ...t, count: t.id === "findings" && scopeReady ? st.open ?? undefined : undefined }))} />}
      {st && subjectGuid && <div className="row" role="group" aria-label="Разбор учётной записи">
        {sp.has("from_findings") && <button className="btn mini" onClick={() => go("findings")}><Icon name="arrowL" size={14} />К замечаниям</button>}
        <button className="link-btn strong-link" title={`Открыть карточку · GUID ${subjectGuid}`} onClick={() => setAcc(subjectGuid)}>
          {subject?.guid === subjectGuid && run === subject.run ? subject.login : subjectGuid}
        </button>
        <span className="badge accent">По GUID</span>
        <button className="btn mini ghost" aria-label="Снять отбор по учётной записи" onClick={() => clearSubject()}><Icon name="close" size={14} />Снять отбор</button>
      </div>}
      {st && tab === "logons" && <AdAuditLogons ctx={ctx} {...auditScope} onOpen={setAcc} report={open}
        scopeFields={latest && <ExcludeOuField {...auditScope} />} scopeChips={excludedOuChips(excludeOus, setExcludedOus)} />}
      {st && tab === "parallel" && <AdAuditParallel ctx={ctx} {...auditScope} onOpen={setAcc} report={open}
        scopeFields={latest && <ExcludeOuField {...auditScope} />} scopeChips={excludedOuChips(excludeOus, setExcludedOus)} />}
      {st && !latest && tab !== "logons" && tab !== "parallel" && (
        <div className="card"><Empty icon="users" title="Проверок домена ещё не было" action={<button className="btn primary" disabled={busy} onClick={() => void start("manual")}>{busy ? "Идёт проверка…" : "Запустить первую проверку"}</button>}>
          Раздел использует подключение LDAPS из «Администрирование → Источники данных → Каталог LDAPS» (только чтение). Сроки паролей, категории учётных записей и расписание — в «Администрирование → Аудит домена».</Empty></div>)}
      {st && latest && policy && <>
        {tab === "overview" && (scopeReady ? <Overview st={st} {...auditScope} go={go} report={open} /> : !err && <div className="card"><SkelRows rows={4} cols={4} /></div>)}
        {tab === "findings" && <FindingsView st={st} revision={revision} onDecision={onDecision} {...auditScope} onOpen={setAcc} report={open} />}
        {tab === "accounts" && <AccountsView key={`a:${include}`} {...auditScope} onOpen={setAcc} report={open} views={[["", include ? "Все состояния" : "Активные"], ...(include ? [["enabled", "Активные"], ["disabled", "Отключённые"]] as [string, string][] : []),
          ["with_findings", "С замечаниями"], ["must_change", "Сменить при входе"]]} reportView={(v) => (v === "enabled" ? "active" : "accounts")} cats />}
        {tab === "passwords" && <PasswordsView {...auditScope} onOpen={setAcc} report={open} policy={policy} />}
        {tab === "activity" && <AccountsView key={`act:${include}`} {...auditScope} onOpen={setAcc} report={open} views={[["inactive", `Не входили > ${policy.inactive_days} дн.`], ["never", "Ни разу не входили"], ["new", `Созданы за ${policy.new_days} дн.`], ...(include ? [["locked", "Заблокированные"], ["expired", "Истёк срок"], ["disabled", "Отключённые"]] as [string, string][] : [])]} reportView={() => "accounts"} sortDefault="idle" />}
        {tab === "privileged" && <AccountsView key={`priv:${include}`} {...auditScope} onOpen={setAcc} report={open} catViews reportView={() => "privileged"} />}
        {tab === "groups" && <GroupsView {...auditScope} onOpen={setAcc} report={open} />}
        {tab === "changes" && <ChangesView {...auditScope} onOpen={setAcc} report={open} />}
        {tab === "resets" && <ResetsView st={st} revision={revision} {...auditScope} onOpen={setAcc} report={open} onImported={load} />}
        {tab === "catalog" && <>
          <p className="muted small fbar-note">Живой поиск LDAP. Отбор по состоянию, группам и OU действует на сохранённые проверки аудита.</p>
          <AdTab sel={adSel} setSel={setAdSel} canReport activityDays={ctx.me.activity_days} exchangeOk={false} onOpenPerson={() => undefined} />
        </>}
        {tab === "policy" && <PolicyView st={st} onSaved={load} onReport={(sort, desc) => open({ title: "Политика по проверкам", params: { view: "policy_history", sort, desc } })} />}
        {tab === "runs" && <RunsView include={include} current={run || latest.id} onReport={(sort, desc) => open({ title: "История проверок домена", params: { view: "runs", sort, desc } })}
          onPick={(id, tab = "overview", filters = {}) => go(tab, { run: id === latest.id ? "" : id, ...filters })} />}
      </>}
      {acc && snapshot && <AccountPanel key={JSON.stringify([cardRun, acc.guid, include, exclude, excludeOus])} checks={st?.checks} guid={acc.guid} selected={acc.finding} {...auditScope} run={cardRun}
        investigate={investigate} hasKsc={!!ctx.current} report={r => open(r, cardRun)}
        onClose={() => setAcc(null)} onChanged={onDecision} onCatalog={(g) => { setAcc(null); setAdSel({ t: "u", ref: g }); go("catalog"); }} />}
      {report && <QuickReportPanel kind="quick_adaudit" title={report.title} lede={report.params.view === "logons" ? "События Windows, наблюдения KSC и отметки AD по текущим фильтрам." : report.params.view === "parallel" ? "Одновременные сеансы и серии наблюдений по текущему отбору." : "Отчёт по сохранённой проверке домена: учётные записи, даты, основания, категория, статус и решения администратора"} params={report.params}
        options={{}} activityDays={ctx.me.activity_days} canReport onClose={() => setReport(null)} />}
      {toast}
    </section>
  );
}

function RunLine({ st, viewing, onBack }: { st: AdState; viewing: boolean; onBack: () => void }) {
  const r = st.viewed ?? st.latest; const failed = st.last && st.last.status === "failed" ? st.last : null; const running = st.last?.status === "running" || st.requested;
  return (
    <div className="ada-runline">
      {r && <span><Icon name="history" size={15} />{viewing ? <>Проверка {fmt(r.finished_at ?? r.started_at)} · {r.kind_ru} · <button type="button" className="link-btn" onClick={onBack}>к последней</button></> : <>Последняя проверка {fmt(r.finished_at)} · {r.kind_ru}</>} · {r.domain}</span>}
      {running && <span className="badge accent"><span className="spin sm" />проверка выполняется</span>}
      {failed && !running && <span className="badge err" title={failed.message}>последняя попытка {fmt(failed.started_at)} не удалась</span>}
      {st.schedule.enabled ? <span className="muted">по расписанию: {st.schedule.day}-го числа в {st.schedule.time} ({st.schedule.timezone}){st.next_run ? `, следующая ${fmt(st.next_run)}` : ""}</span> : <span className="muted">расписание выключено</span>}
      {failed && !running && <span className="muted small ada-fail">{failed.message}</span>}
    </div>
  );
}

function Workload({ data, show }: { data: NonNullable<AdState["workload"]>; show: (filters: Record<string, string>) => void }) {
  const [mode, setMode] = useState("severity");
  const rows: [string, number, string, Record<string, string>][] = mode === "severity" ? [
    ["Критические", data.severity.critical, "critical", { severity: "critical" }],
    ["Высокие", data.severity.high, "high", { severity: "high_only" }],
    ["Средние", data.severity.medium, "warning", { severity: "medium" }],
    ["Низкие", data.severity.low, "protection", { severity: "low" }],
  ] : [
    ["Без решения", data.open, "warning", { decision: "open" }],
    ["В работе", data.in_progress, "protection", { decision: "in_progress" }],
    ["Отмечены устранёнными", data.fixed, "high", { decision: "fixed" }],
    ["Исключения", data.exception, "none", { decision: "exception" }],
  ];
  const total = rows.reduce((sum, row) => sum + row[1], 0);
  return <div className="card ada-work">
    <div className="card-head"><h2>Разбор замечаний</h2><div className="spacer" />
      <Segmented label="Группировка замечаний" value={mode} onChange={setMode} options={[["severity", "Важность"], ["decision", "Решение"]]} />
    </div>
    <ul className="hbars">{rows.map(([label, count, tone, filters]) => <li key={label}>
      <button type="button" className={`hbar tone-${tone}`} disabled={!count} onClick={() => show(filters)}>
        <span className="hb-l">{label}</span><span className="hb-track"><i style={{ width: `${100 * count / (total || 1)}%` }} /></span><span className="hb-v">{num(count)}</span>
      </button>
    </li>)}</ul>
    <button className="ada-return" disabled={!data.reopened} onClick={() => show({ reopened: "1" })}>
      Найдены после устранения <b className={data.reopened ? "bad-text" : ""}>{num(data.reopened)}</b>
    </button>
  </div>;
}

function Advice({ code, checks }: { code: string; checks: AdState["checks"] }) {
  const hint = checks?.find(item => item.code === code)?.advice;
  return hint ? <details className="ada-advice small"><summary>Что проверить</summary>{hint}</details> : null;
}

function RuleGuide({ st, show }: { st: AdState; show: (code: string) => void }) {
  const run = st.viewed ?? st.latest;
  if (!st.checks?.length || !run) return null;
  const supported = run.coverage?.extended_checks;
  const totals = new Map(st.by_code.map(row => [row.code, row.total]));
  return <details className="card ada-guide">
    <summary>Правила аудита · {st.checks.length}{!supported && <span className="badge warn">Есть новые правила</span>}</summary>
    <p className="small muted">Число открывает все замечания по правилу, включая согласованные исключения. Отсутствие замечаний не гарантирует, что каталог вернул все атрибуты.</p>
    {!supported && <p className="small warn-text">Этот снимок сделан до расширения аудита. Запустите новую проверку или дождитесь проверки по расписанию.</p>}
    {st.checks.map(item => {
      const n = totals.get(item.code);
      return <div key={item.code} className="ada-rule">
        <details className="ada-advice"><summary>{item.title}</summary><p className="small">{item.advice}</p></details>
        {n ? <button className="link-btn" aria-label={`Все замечания · ${item.title} · ${n}`} onClick={() => show(item.code)}>{num(n)}</button>
          : <span className="small muted">{item.extended && !supported?.includes(item.code) ? "Новый запуск" : "—"}</span>}
      </div>;
    })}
  </details>;
}

function Overview({ st, go, report, ...scope }: AuditScope & { st: AdState; go: (t: Tab, x?: Record<string, string>) => void; report: (r: Report) => void }) {
  const { include } = scope;
  const r = st.viewed ?? st.latest;
  if (!r) return null;
  const s = r.stats as Record<string, number>;
  const v = (k: string) => Number(s[k] ?? 0);
  const enabled = v("enabled") || 1;
  const w = st.workload;
  const cov = r.coverage; const logs = cov ? Object.keys(cov.logs ?? {}) : [];
  return (
    <>
      <div className="work-summary ada-summary">
        <button onClick={() => go("accounts")}><span>Учётные записи</span><strong>{num(v("accounts"))}</strong><small>{include ? `Включены ${num(v("enabled"))} · отключены ${num(v("disabled"))}` : "Активны на дату проверки"}</small></button>
        <button onClick={() => go("findings")}><span>Требуют внимания</span><strong className={st.open ? "warn-text" : ""}>{num(st.open ?? 0)}</strong><small>Без действующих исключений</small></button>
        <button disabled={!w} onClick={() => go("findings", { severity: "high" })}><span>Критические и высокие</span><strong className={w && (w.severity.critical || w.severity.high) ? "bad-text" : ""}>{w ? num(w.severity.critical + w.severity.high) : "—"}</strong><small>Открытые замечания</small></button>
        <button disabled={w?.fresh == null} onClick={() => go("findings", { fresh: "1" })}><span>Новые</span><strong>{w?.fresh == null ? "—" : num(w.fresh)}</strong><small>{st.previous ? "С прошлой проверки" : "Нет предыдущей проверки"}</small></button>
        <button disabled={!st.previous} onClick={() => go("findings", { carried: "1" })}><span>Повторные</span><strong>{st.previous ? num(w?.carried ?? st.carried) : "—"}</strong><small>Две проверки подряд и более</small></button>
      </div>
      <div className="split ada-split">
        <div className="ada-side">
        <RuleGuide st={st} show={code => go("findings", { code, decision: "all" })} />
        <div className="card">
          <div className="card-head"><h2>Что требует внимания</h2><div className="spacer" />
            {st.previous && <button className="btn mini" onClick={() => go("findings", { gone: "1" })}>Устранено за период · {num(v("fixed_since_prev"))}</button>}
          </div>
          {st.by_code.length === 0 ? <p className="muted">Замечаний нет.</p> : (
            <ul className="ada-issues">{st.by_code.map((c) => (
              <li key={c.code}><button type="button" className="ada-issue" onClick={() => go("findings", { code: c.code, decision: c.open + c.in_progress ? "unresolved" : "exception" })}>
                <span className="ada-levels">{c.levels && Object.keys(c.levels).length > 1
                  ? Object.keys(SEV_RU).map(k => {
                    const n = c.levels?.[k as typeof c.severity];
                    return n ? <span key={k} className={`badge ${SEV_TONE[k]}`}>{SEV_RU[k]} · {num(n)}</span> : null;
                  })
                  : <span className={`badge ${SEV_TONE[c.severity]}`}>{SEV_RU[c.severity]}</span>}</span>
                <span className="ada-issue-t">{c.title}{c.code === "krbtgt_overdue" && st.krbtgt?.password_set_at && <span className="sub muted">Последняя смена {fmtDate(st.krbtgt.password_set_at)} · {days(st.krbtgt.age_days)}</span>}{c.status === "review" && <span className="sub muted">требует дополнительной проверки</span>}</span>
                <span className="ada-issue-n">{c.open + c.in_progress > 0 && <b>{num(c.open + c.in_progress)}</b>}{c.exception > 0 && <span className="sub muted">{num(c.exception)} искл.</span>}</span>
              </button></li>))}</ul>)}
        </div>
        <OusCard {...scope} go={go} report={report} />
        </div>
        <div className="ada-side">
          {w && <Workload data={w} show={(filters) => go("findings", filters)} />}
          <div className="card">
            <div className="card-head"><h2>Пароли активных учётных записей</h2></div>
            <ul className="hbars" aria-label="Давность смены пароля">{BUCKETS.map(([k, l, tone]) => { const n = v(`pwd_${k}`); return (
              <li key={k}><button type="button" className={`hbar tone-${tone} ${n ? "" : "zero"}`} disabled={!n} onClick={() => go("passwords", { bucket: k })}>
                <span className="hb-l">{l}</span><span className="hb-track"><i style={{ width: `${Math.round((n / enabled) * 100)}%` }} /></span><span className="hb-v">{num(n)}</span></button></li>); })}</ul>
            <p className="muted small">Пароль без срока действия — <button type="button" className="link-btn" onClick={() => go("passwords", { bucket: "" })}>{num(v("pne"))}</button>. Сроки: {Object.entries(r.policy?.pwd_days ?? st.policy.pwd_days).map(([k, d]) => `${CAT_RU[k as AdCategory].toLowerCase()} — ${d} дн.`).join(", ")}.</p>
          </div>
          <div className="card">
            <div className="card-head"><h2>Категории</h2></div>
            <ul className="hbars">{(Object.keys(CAT_RU) as AdCategory[]).map((k) => { const n = v(`cat_${k}`); return (
              <li key={k}><button type="button" className={`hbar tone-${k === "undefined" ? "warning" : k === "admin" ? "critical" : "protection"} ${n ? "" : "zero"}`} disabled={!n} onClick={() => go(k === "user" ? "accounts" : "privileged", { cat: k })}>
                <span className="hb-l">{CAT_RU[k]}</span><span className="hb-track"><i style={{ width: `${Math.round((n / Math.max(1, v("accounts"))) * 100)}%` }} /></span><span className="hb-v">{num(n)}</span></button></li>); })}</ul>
          </div>
          <div className="card">
            <div className="card-head"><h2>Смена и сброс пароля</h2></div>
            {logs.length ? <p className="small">Журналы контроллеров загружены: {logs.join(", ")}{cov?.logs_missing?.length ? <>; <b className="warn-text">нет журналов: {cov.logs_missing.join(", ")}</b></> : ""}. Сброс без последующей смены — <button type="button" className="link-btn" onClick={() => go("resets")}><b className={v("reset_pending") ? "bad-text" : ""}>{num(v("reset_pending"))}</b></button>.</p>
              : <p className="small">Журналы безопасности контроллеров не загружены: способ последней смены пароля неизвестен, сбросы (Reset Password) не выявляются. <button type="button" className="link-btn" onClick={() => go("resets")}>Как загрузить</button></p>}
            <button className="btn mini" onClick={() => report({ title: "Аудит домена: сводка для руководства", params: { view: "summary" } })}><Icon name="file" size={15} />Сводка для руководства</button>
          </div>
        </div>
      </div>
      {!!r.notes?.length && <details className="disclosure"><summary>Примечания проверки ({r.notes.length})</summary><ul className="small">{r.notes.map((n, i) => <li key={i}>{n}</li>)}</ul></details>}
    </>
  );
}

/** Обзор: подразделения (OU), где больше всего замечаний, требующих внимания, — переход к замечаниям и учётным записям подразделения. */
function OusCard({ run, include, exclude, excludeOus, go, report }: AuditScope & { go: (t: Tab, x?: Record<string, string>) => void; report: (r: Report) => void }) {
  const ous = useOus(run, include, exclude, excludeOus);
  const [all, setAll] = useState(false);
  const order = useAuditSort();
  const { sort, desc } = order;
  const withF = useMemo(() => (ous ?? []).filter((o) => o.open), [ous]);
  if (!ous || ous.length < 2) return null;
  const sorted = sort ? sortLocalRows(withF, (row) => row[sort as keyof AdOu], desc) : withF;
  const shown = all ? sorted : sorted.slice(0, 10);
  return (
    <div className="card">
      <div className="card-head"><h2>Подразделения (OU)</h2><span className="muted small">{withF.length ? `замечания есть в ${num(withF.length)} из ${num(ous.length)}` : `${num(ous.length)} подразделений, замечаний нет`}</span><div className="spacer" />
        <button className="btn mini" onClick={() => report({ title: "Аудит домена: сводка для руководства", params: { view: "summary" } })}><Icon name="file" size={15} />Сводка по подразделениям</button></div>
      {!!withF.length && <div className="table-scroll flat"><table className="table compact">
        <thead><tr><AuditHeaders columns={[["ou", "Подразделение"], ["open", "Требуют внимания", "num"], ["high", "Критических и высоких", "num"],
          ["with_findings", "Учётных записей с замечаниями", "num hide-sm"], ["accounts", "Всего учётных записей", "num hide-sm"]]} order={order} /></tr></thead>
        <tbody>{shown.map((o) => {
          const scope = { ou: o.ou, ou_exact: "1" };
          const open = (severity = "") => go("findings", { ...scope, decision: "unresolved", severity });
          return <tr key={o.ou}>
            <td><button type="button" className="link-btn strong-link" onClick={() => open()}>{ouLabel(o.ou)}</button></td>
            <td className="num"><CountButton n={o.open} label={`Требуют внимания · ${ouLabel(o.ou)}`} onClick={() => open()} /></td>
            <td className={`num ${o.high ? "bad-text" : ""}`}><CountButton n={o.high} label={`Критические и высокие · ${ouLabel(o.ou)}`} onClick={() => open("high")} /></td>
            <td className="num hide-sm"><CountButton n={o.with_findings} label={`Учётные записи с не решёнными замечаниями · ${ouLabel(o.ou)}`}
              onClick={() => go("accounts", { ...scope, account_view: "with_unresolved" })} /></td>
            <td className="num hide-sm"><CountButton n={o.accounts} label={`Все учётные записи · ${ouLabel(o.ou)}`} onClick={() => go("accounts", scope)} /></td>
          </tr>;
        })}</tbody></table></div>}
      {withF.length > 10 && <button type="button" className="link-btn" onClick={() => setAll(!all)}>{all ? "Свернуть" : `Показать все (${num(withF.length)})`}</button>}
    </div>
  );
}

function SevBadge({ s }: { s: string }) {
  return <span className={`badge ${SEV_TONE[s] ?? ""}`}>{SEV_RU[s] ?? s}</span>;
}

function DecisionBadge({ d }: { d: AdDecision | null }) {
  if (!d) return <span className="muted small nowrap">решения нет</span>;
  const tone = d.state === "exception" ? (d.expired ? "warn" : "accent") : d.state === "fixed" ? "ok" : d.state === "in_progress" ? "warn" : "";
  return <><span className={`badge ${tone}`}>{d.state_ru}{d.expired ? ": срок истёк" : ""}</span>{(d.owner || d.due) && <span className="sub small">{[d.owner, d.due && `до ${fmtDate(d.due)}`].filter(Boolean).join(", ")}</span>}</>;
}

/** Решение по одному или нескольким замечаниям: статус, ответственный, срок, комментарий. Исключение требует основания. */
function DecisionForm({ keys, init, onDone, onCancel }: { keys: string[]; init?: AdDecision | null; onDone: () => void; onCancel: () => void }) {
  const [state, setState] = useState<AdDecision["state"]>(init?.state ?? "in_progress");
  const [owner, setOwner] = useState(init?.owner ?? ""); const [due, setDue] = useState(init?.due ?? ""); const [comment, setComment] = useState(init?.comment ?? "");
  const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const save = async () => { if (busy) return; setBusy(true); setErr(""); try { await api.adaudit.decide({ keys, state, owner: owner.trim(), due: due || null, comment: comment.trim() }); onDone(); } catch (e) { setErr((e as ApiError).message); } setBusy(false); };
  return (
    <div className="ada-decide">
      <Segmented label="Решение" value={state} onChange={setState} options={DEC} />
      <div className="cols">
        <label>Ответственный<input value={owner} onChange={(e) => setOwner(e.target.value)} maxLength={200} placeholder="ФИО или подразделение" /></label>
        <label>{state === "exception" ? "Исключение действует до" : "Срок устранения"}<input type="date" value={due} onChange={(e) => setDue(e.target.value)} /></label>
      </div>
      <label>Комментарий{state === "exception" && <span className="help">Основание исключения обязательно: кем и когда согласовано</span>}<textarea rows={2} value={comment} onChange={(e) => setComment(e.target.value)} maxLength={4000} /></label>
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      <div className="row"><button type="button" className="btn ghost" onClick={onCancel}>Отмена</button><button type="button" className="btn primary" disabled={busy} aria-busy={busy} onClick={() => void save()}>Сохранить{keys.length > 1 ? ` (${keys.length})` : ""}</button></div>
    </div>
  );
}

function FindingsView({ st, revision, onDecision, run, include, exclude, excludeOus, setExcludedOus, onOpen, report }: AuditScope & { st: AdState; revision: number; onDecision: () => void; onOpen: (g: string, key: string) => void; report: (r: Report) => void }) {
  const [sp, setSp] = useSearchParams();
  const code = sp.get("code") ?? ""; const severity = sp.get("severity") ?? ""; const gone = sp.get("gone") === "1";
  const fresh = !gone && sp.get("fresh") === "1"; const carried = !gone && sp.get("carried") === "1";
  const reopened = !gone && sp.get("reopened") === "1"; const ou = sp.get("ou") ?? ""; const ouExact = sp.get("ou_exact") === "1";
  const set = (k: string, v: string, replace = false) => setSp((p) => { if (v) p.set(k, v); else p.delete(k); if (k === "ou") p.delete("ou_exact"); return p; }, { replace });
  const q = sp.get("finding_q") ?? "";
  const [applied, setApplied] = useState(q);
  const status = sp.get("finding_status") ?? "";
  const cat = sp.get("finding_category") ?? "";
  const decision = sp.get("decision") ?? "unresolved";
  const astate = include ? sp.get("finding_state") ?? "" : "";
  const columns = useAuditColumns("findings", auditFindingColumns);
  const sort = FINDING_HEADERS.find(([k]) => k === sp.get("finding_sort"))?.[0] ?? "severity";
  const desc = sp.get("finding_desc") !== "0";
  const order = { sort, desc, onSort: (key: string) => setSp(p => {
    p.set("finding_sort", key);
    p.set("finding_desc", sort === key && !desc ? "1" : "0");
    return p;
  }, { replace: true }) };
  const filter = { ...columns.values, include_inactive: include, q: applied, code, severity: severity === "high" ? "high_or_critical" : severity === "high_only" ? "high" : severity,
    status, category: cat, decision: gone || decision === "all" ? "" : decision, carried, fresh, reopened, gone, ou, ou_exact: ouExact, state: astate };
  const [sel, setSel] = useState<string[]>([]); const [deciding, setDeciding] = useState(false);
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 300); return () => window.clearTimeout(t); }, [q]);
  useEffect(() => { setSel([]); setDeciding(false); }, [revision, applied, code, severity, status, cat, decision, carried, fresh, reopened, gone, ou, astate, run, include, exclude, excludeOus, columns.key]);
  const list = useInfinite<AdFinding>(`ada-f:${run}`, [revision, applied, code, severity, status, cat, decision, carried, fresh, reopened, gone, ou, astate, run, include, exclude, excludeOus, columns.key, sort, desc], (offset, limit) =>
    api.adaudit.findings({ run: run || undefined, ...filter, exclude_group: exclude, exclude_ou: excludeOus, sort, desc, offset, limit }) as unknown as Promise<Chunk<AdFinding>>);
  const toggle = (k: string) => setSel((s) => (s.includes(k) ? s.filter((x) => x !== k) : [...s, k]));
  const options = gone && st.checks ? st.checks : st.by_code;
  const title = options.find((c) => c.code === code)?.title;
  const pending = list.initial || list.refreshing || !!list.error || columns.editing || q !== applied;
  const keys = list.items.filter((f) => f.guid).map((f) => f.key); const allSel = keys.length > 0 && keys.every((k) => sel.includes(k));
  return (
    <>
      <FilterBar search={{ value: q, onChange: (v) => set("finding_q", v, true), placeholder: "Логин, имя или подразделение", label: "Поиск замечаний" }}
        primary={<>
          <Segmented label="Статус проверки" value={status} onChange={(v) => set("finding_status", v)} options={[["", "Все"], ["violation", "Нарушения"], ["review", "Требуют проверки"]]} />
          <label className="field">Решение<select value={gone ? "gone" : decision} onChange={(e) => {
            const value = e.target.value;
            setSp((p) => {
              if (value === "gone") { p.set("gone", "1"); p.delete("fresh"); p.delete("carried"); p.delete("reopened"); }
              else { p.delete("gone"); p.set("decision", value); }
              return p;
            });
          }}>
            <option value="unresolved">Не решённые</option><option value="all">Все</option><option value="open">Без решения</option><option value="in_progress">В работе</option><option value="exception">Исключения</option><option value="fixed">Отмечены устранёнными</option><option value="gone">Устранены с прошлой проверки</option></select></label>
        </>}
        more={<>
          <label className="field">Замечание<select value={code} onChange={(e) => set("code", e.target.value)}><option value="">Все</option>{code && !title && <option value={code}>Нет в текущей выборке</option>}{options.map((c) => <option key={c.code} value={c.code}>{c.title}</option>)}</select></label>
          <label className="field">Важность<select value={severity} onChange={(e) => set("severity", e.target.value)}><option value="">Любая</option><option value="high">Критическая и высокая</option><option value="critical">Критическая</option><option value="high_only">Высокая</option><option value="medium">Средняя</option><option value="low">Низкая</option></select></label>
          <label className="field">Категория<select value={cat} onChange={(e) => set("finding_category", e.target.value)}><option value="">Все</option>{(Object.keys(CAT_RU) as AdCategory[]).map((k) => <option key={k} value={k}>{CAT_RU[k]}</option>)}</select></label>
          <OuField value={ou} onChange={(v) => set("ou", v)} run={run} include={include} exclude={exclude} />
          <ExcludeOuField run={run} include={include} exclude={exclude} excludeOus={excludeOus} setExcludedOus={setExcludedOus} />
          {include && <label className="field">Учётная запись<select value={astate} onChange={(e) => set("finding_state", e.target.value)}><option value="">Любая</option><option value="enabled">Активная</option><option value="disabled">Отключённая</option></select></label>}
          {!gone && <><label className="field">Появление<select disabled={!st.previous} value={fresh ? "fresh" : carried ? "carried" : ""} onChange={(e) => {
            const value = e.target.value;
            setSp((p) => { p.delete("fresh"); p.delete("carried"); if (value) p.set(value, "1"); return p; });
          }}><option value="">{st.previous ? "Все проверки" : "Нет предыдущей проверки"}</option><option value="fresh">Новые</option><option value="carried">Повторные</option></select></label>
          <label className="check"><input type="checkbox" className="switch" checked={reopened} onChange={(e) => set("reopened", e.target.checked ? "1" : "")} />Найдены после устранения</label></>}
          {columns.controls}
        </>} moreActive={[code, severity, cat, ou, astate, carried, fresh, reopened].filter(Boolean).length + excludeOus.length + columns.chips.length}
        chips={[...excludedOuChips(excludeOus, setExcludedOus), ...(code ? [{ id: "code", label: title ?? code, onRemove: () => set("code", "") }] : []), ...(severity ? [{ id: "sev", label: severity === "high" ? "Критические и высокие" : `Важность: ${SEV_RU[severity === "high_only" ? "high" : severity]}`, onRemove: () => set("severity", "") }] : []),
          ...(fresh ? [{ id: "fresh", label: "Новые", onRemove: () => set("fresh", "") }] : []),
          ...(reopened ? [{ id: "reopened", label: "Найдены после устранения", onRemove: () => set("reopened", "") }] : []),
          ...(carried ? [{ id: "car", label: "С прошлых проверок", onRemove: () => set("carried", "") }] : []), ...(gone ? [{ id: "gone", label: "Устранены с прошлой проверки", onRemove: () => set("gone", "") }] : []),
          ...(cat ? [{ id: "cat", label: CAT_RU[cat as AdCategory], onRemove: () => set("finding_category", "") }] : []), ...(ou || ouExact ? [{ id: "ou", label: `${ouExact ? "Точная OU" : "OU"}: ${ouLabel(ou)}`, onRemove: () => set("ou", "") }] : []),
          ...(astate ? [{ id: "ast", label: astate === "enabled" ? "Активные учётные записи" : "Отключённые учётные записи", onRemove: () => set("finding_state", "") }] : []), ...columns.chips]}
        onReset={() => setSp((p) => {
          ["code", "severity", "carried", "fresh", "reopened", "gone", "ou", "ou_exact", "exclude_ou", "decision", "finding_q", "finding_status", "finding_category", "finding_state"].forEach((k) => p.delete(k));
          columns.clear(p);
          return p;
        })}
        count={{ n: list.initial || list.error ? null : list.total, noun: ["замечание", "замечания", "замечаний"] }} onRefresh={() => list.reload()} refreshing={list.refreshing}
        report={{ disabled: pending, onClick: () => report({ title: title ? `Замечания: ${title}` : "Замечания аудита домена", params: { view: "findings", ...filter, audit_sort: sort, audit_desc: desc } }) }} />
      {sel.length > 0 && !gone && !pending && <div className="ada-bulk"><span><b>{sel.length}</b> {plural(sel.length, "замечание выбрано", "замечания выбраны", "замечаний выбрано")}</span><button className="btn mini primary" onClick={() => setDeciding(true)}>Решение…</button><button className="btn mini ghost" onClick={() => setSel([])}>Снять выбор</button></div>}
      {deciding && <Modal title={`Решение по ${sel.length} ${plural(sel.length, "замечанию", "замечаниям", "замечаниям")}`} onClose={() => setDeciding(false)}>
        <DecisionForm keys={sel} onCancel={() => setDeciding(false)} onDone={() => { setDeciding(false); setSel([]); onDecision(); }} /></Modal>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={6} /> : !list.items.length ? !list.error && <Empty icon="check" title={gone ? "Устранённых с прошлой проверки нет" : "Замечаний нет"}>Измените условия отбора.</Empty> : (
          <table className="table">
            <thead><tr>{!gone && <th className="check"><input type="checkbox" aria-label="Выбрать все загруженные замечания" checked={allSel} disabled={pending || !keys.length} onChange={() => setSel(allSel ? [] : keys)} /></th>}<AuditHeaders columns={FINDING_HEADERS} order={order} /></tr></thead>
            <tbody>{list.items.map((f) => (
              <tr key={f.key} className={`${f.code === "reset" || f.code === "krbtgt_overdue" ? "row-bad" : ""} ${sel.includes(f.key) ? "sel" : ""}`}>
                {!gone && <td className="check">{f.guid && <input type="checkbox" aria-label={`Выбрать: ${f.login}, ${f.title}`} checked={sel.includes(f.key)} disabled={pending} onChange={() => toggle(f.key)} />}</td>}
                <td><SevBadge s={f.severity} />{f.status === "review" && <span className="sub small muted">проверить</span>}</td>
                <td>{f.guid ? <button type="button" className="link-btn strong-link" onClick={() => onOpen(f.guid, f.key)}>{f.login}</button> : <b>{f.login}</b>}{f.name && f.name !== f.login && <span className="sub">{f.name}</span>}
                  {f.guid && <OuSub ou={f.ou} onPick={(v) => set("ou", v)} />}{f.acc_state && f.acc_state !== "активна" && <span className="sub small muted">{f.acc_state}</span>}</td>
                <td className="hide-sm small">{f.category_ru}</td>
                <td className="ada-basis">{f.guid ? <button className="link-btn strong-link" onClick={() => onOpen(f.guid, f.key)} title="Открыть замечание в карточке учётной записи">{f.title}</button> : <b>{f.title}</b>}<span className="sub small">{f.basis}</span><Advice code={f.code} checks={st.checks} /></td>
                <td className="hide-md small nowrap">{fmtDate(f.first_seen)}{f.runs_n > 1 && <span className="sub warn-text">{f.runs_n}-я проверка подряд</span>}</td>
                <td>{f.guid ? <DecisionBadge d={f.decision} /> : <button type="button" className="link-btn small" onClick={() => report({ title: "Состояние пароля KRBTGT", params: { view: "krbtgt" } })}>Отчёт</button>}</td>
              </tr>))}</tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
    </>
  );
}

function AccountState({ activeState }: { activeState: string }) {
  const tone = activeState === "активна" ? "ok" : activeState === "отключена" ? "" : "warn";
  return <span className={`badge ${tone}`}>{activeState}</span>;
}

function AccountRow({ a, onOpen, onOu }: { a: AdAccount; onOpen: (g: string) => void; onOu?: (ou: string) => void }) {
  return (
    <tr className={a.max_sev >= 3 ? "row-warn" : ""}>
      <td><button type="button" className="link-btn strong-link" onClick={() => onOpen(a.guid)}>{a.login}</button>{a.name && a.name !== a.login && <span className="sub">{a.name}</span>}<OuSub ou={a.ou} onPick={onOu} />{a.description && <span className="sub small muted ada-desc">{a.description}</span>}</td>
      <td className="small hide-sm">{a.category_ru}</td>
      <td><AccountState activeState={a.state} /></td>
      <td className="small nowrap">{a.must_change ? <span className="warn-text">сменить при входе</span> : a.pwd_last_set ? <>{fmtDate(a.pwd_last_set)}<span className="sub">{days(a.pwd_age)}</span></> : "—"}{a.pne && <span className="sub"><span className="badge err">бессрочный</span></span>}</td>
      <td className="small nowrap" title={SRC_RU[a.last_logon_src]}>{a.last_logon ? <>{fmtDate(a.last_logon)}<span className="sub">{days(a.idle_days)}{a.last_logon_src === "llt" ? " ±14" : ""}</span></> : <span className="muted">не входила</span>}</td>
      <td className="small nowrap hide-md">{fmtDate(a.created)}</td>
      <td className="num">{a.findings_n ? <span className={`badge ${a.max_sev >= 3 ? "err" : a.max_sev === 2 ? "warn" : ""}`}>{a.findings_n}</span> : <span className="muted">—</span>}</td>
    </tr>
  );
}

function AccountsView({ run, include, exclude, excludeOus, setExcludedOus, onOpen, report, views, reportView, cats, catViews, sortDefault = "risk" }: AuditScope & { onOpen: (g: string) => void; report: (r: Report) => void; views?: [string, string][]; reportView: (v: string) => string;
  cats?: boolean; catViews?: boolean; sortDefault?: string }) {
  const [sp, setSp] = useSearchParams();
  const ou = sp.get("ou") ?? ""; const ouExact = sp.get("ou_exact") === "1"; const setOu = (v: string) => setSp((p) => { if (v) p.set("ou", v); else p.delete("ou"); p.delete("ou_exact"); return p; });
  const [q, setQ] = useState(""); const [applied, setApplied] = useState("");
  const direct = sp.get("account_view") === "with_unresolved";
  const [view, setMode] = useState(direct ? "with_unresolved" : views?.[0]?.[0] ?? "");
  const setView = (value: string) => {
    setMode(value);
    if (direct) setSp((p) => { p.delete("account_view"); return p; }, { replace: true });
  };
  const [cat, setCat] = useState(catViews ? (sp.get("cat") || "admin") : cats ? (sp.get("cat") ?? "") : "");
  const columns = useAuditColumns(catViews ? "privileged" : sortDefault === "idle" ? "activity" : "accounts", auditAccountColumns);
  const order = useAuditSort(sortDefault, true);
  const { sort, desc } = order;
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 300); return () => window.clearTimeout(t); }, [q]);
  const list = useInfinite<AdAccount>(`ada-a:${run}:${catViews ? "p" : views?.[0]?.[0] ?? ""}`, [applied, view, cat, sort, desc, ou, ouExact, run, include, exclude, excludeOus, columns.key], (offset, limit) =>
    api.adaudit.accounts({ ...columns.values, run: run || undefined, q: applied, view, category: cat, sort, desc, ou, ou_exact: ouExact, include_inactive: include, exclude_group: exclude, exclude_ou: excludeOus, offset, limit }) as unknown as Promise<Chunk<AdAccount>>);
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Логин, имя, описание, отдел, OU", label: "Поиск учётных записей" }}
        primary={<>
          {views && <Segmented label="Отбор" value={view} onChange={setView} options={views} />}
          {catViews && <Segmented label="Категория" value={cat as AdCategory} onChange={(v) => setCat(v)} options={[["admin", "Административные"], ["service", "Сервисные"], ["temp", "Временные"], ["contractor", "Подрядчики"], ["undefined", "Не определено"]]} />}
          {cats && <label className="field">Категория<select value={cat} onChange={(e) => setCat(e.target.value)}><option value="">Все</option>{(Object.keys(CAT_RU) as AdCategory[]).map((k) => <option key={k} value={k}>{CAT_RU[k]}</option>)}</select></label>}
        </>}
        more={<><OuField value={ou} onChange={setOu} run={run} include={include} exclude={exclude} /><ExcludeOuField run={run} include={include} exclude={exclude} excludeOus={excludeOus} setExcludedOus={setExcludedOus} />{columns.controls}</>} moreActive={(ou ? 1 : 0) + excludeOus.length + columns.chips.length}
        chips={[...excludedOuChips(excludeOus, setExcludedOus), ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []), ...(cats && cat ? [{ id: "cat", label: CAT_RU[cat as AdCategory], onRemove: () => setCat("") }] : []),
          ...(ou || ouExact ? [{ id: "ou", label: `${ouExact ? "Точная OU" : "OU"}: ${ouLabel(ou)}`, onRemove: () => setOu("") }] : []), ...(view === "with_unresolved" ? [{ id: "issues", label: "С не решёнными замечаниями", onRemove: () => setView("") }] : []), ...columns.chips]}
        onReset={() => { setQ(""); if (cats) setCat(""); setView(views?.[0]?.[0] ?? ""); setSp((p) => { p.delete("ou"); p.delete("ou_exact"); p.delete("account_view"); p.delete("exclude_ou"); columns.clear(p); return p; }); }}
        count={{ n: list.initial || list.error ? null : list.total, noun: ["учётная запись", "учётные записи", "учётных записей"] }} onRefresh={() => list.reload()} refreshing={list.refreshing}
        report={{ disabled: list.initial || list.refreshing || !!list.error || columns.editing || q !== applied, onClick: () => report({ title: "Учётные записи домена", params: { ...columns.values, view: reportView(view), account_view: view, q: applied, category: cat, ou, ou_exact: ouExact, audit_sort: sort, audit_desc: desc } }) }} />
      {catViews && cat === "service" && <p className="muted small fbar-note">Сервисным учётным записям допускается бессрочный пароль только как согласованное исключение с ручной сменой не реже раза в 180 дней; ответственный и назначение должны быть указаны (manager или info, Description).</p>}
      {catViews && cat === "undefined" && <p className="muted small fbar-note">Категория не определена: признаков недостаточно или они противоречат друг другу. Откройте карточку и назначьте категорию вручную.</p>}
      <div className={`table-scroll ${list.refreshing && !list.initial ? "is-busy" : ""}`}>
        {list.initial ? <SkelRows cols={7} /> : !list.items.length ? !list.error && <Empty icon="users" title="Учётных записей нет">Под условия отбора ничего не подходит.</Empty> : (
          <table className="table">
            <thead><tr><AuditHeaders columns={ACCOUNT_HEADERS} order={order} /></tr></thead>
            <tbody>{list.items.map((a) => <AccountRow key={a.guid} a={a} onOpen={onOpen} onOu={setOu} />)}</tbody>
          </table>)}
      </div>
      <ListFoot list={list} />
    </>
  );
}

function PasswordsView({ run, include, exclude, excludeOus, setExcludedOus, onOpen, report, policy }: AuditScope & { onOpen: (g: string) => void; report: (r: Report) => void; policy: AdState["policy"] }) {
  const [sp, setSp] = useSearchParams();
  const bucket = sp.get("bucket") ?? "";
  const mode = bucket ? "age" : "pne";
  const set = (key: string, value: string) => setSp((p) => { if (value) p.set(key, value); else p.delete(key); return p; });
  const ou = sp.get("ou") ?? ""; const cat = sp.get("pwd_category") ?? "";
  const [q, setQ] = useState(""); const [applied, setApplied] = useState("");
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 300); return () => window.clearTimeout(t); }, [q]);
  const columns = useAuditColumns("passwords", auditAccountColumns);
  const order = useAuditSort("pwd_last_set");
  const { sort, desc } = order;
  const filters = { ...columns.values, q: applied, ou, category: cat, bucket };
  const list = useInfinite<AdAccount>(`ada-p:${run}`, [bucket, run, include, exclude, excludeOus, applied, ou, cat, columns.key, sort, desc], (offset, limit) =>
    api.adaudit.accounts({ ...filters, run: run || undefined, view: bucket ? "" : "pne", include_inactive: include, exclude_group: exclude, exclude_ou: excludeOus, sort, desc, offset, limit }) as unknown as Promise<Chunk<AdAccount>>);
  return (
    <>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Логин, имя, описание, отдел, OU", label: "Поиск учётных записей" }}
        primary={<><Segmented label="Проверка паролей" value={mode} onChange={(m) => set("bucket", m === "pne" ? "" : "gt180")} options={[["pne", "Бессрочный пароль"], ["age", "Давность смены"]]} />
          {mode === "age" && <Segmented label="Давность" value={bucket} onChange={(b) => set("bucket", b)} options={BUCKETS.map(([k, l]) => [k, l] as [string, string])} />}</>}
        more={<><label className="field">Категория<select value={cat} onChange={(e) => set("pwd_category", e.target.value)}><option value="">Все</option>{(Object.keys(CAT_RU) as AdCategory[]).map((k) => <option key={k} value={k}>{CAT_RU[k]}</option>)}</select></label>
          <OuField value={ou} onChange={(v) => set("ou", v)} run={run} include={include} exclude={exclude} />
          <ExcludeOuField run={run} include={include} exclude={exclude} excludeOus={excludeOus} setExcludedOus={setExcludedOus} />{columns.controls}</>}
        moreActive={excludeOus.length + columns.chips.length + Number(!!cat) + Number(!!ou)}
        chips={[...excludedOuChips(excludeOus, setExcludedOus), ...columns.chips, ...(cat ? [{ id: "cat", label: CAT_RU[cat as AdCategory], onRemove: () => set("pwd_category", "") }] : []),
          ...(ou ? [{ id: "ou", label: `OU: ${ou}`, onRemove: () => set("ou", "") }] : [])]}
        onReset={() => { setQ(""); setSp((p) => { p.delete("bucket"); p.delete("pwd_category"); p.delete("ou"); p.delete("exclude_ou"); columns.clear(p); return p; }); }}
        count={{ n: list.initial || list.error ? null : list.total, noun: ["учётная запись", "учётные записи", "учётных записей"] }} onRefresh={() => list.reload()} refreshing={list.refreshing}
        report={{ disabled: list.initial || list.refreshing || !!list.error || columns.editing || q !== applied, onClick: () => report({ title: mode === "pne" ? "Пароль без срока действия" : "Давность смены паролей", params: { ...filters, view: mode === "pne" ? "pne" : "pwd_age", audit_sort: sort, audit_desc: desc } }) }} />
      <p className="muted small fbar-note">{mode === "pne" ? "Флаг Password Never Expires: у административных — критическое замечание, у обычных — высокое; у сервисных допустим как согласованное исключение с ручной сменой (не реже раза в 180 дней)." :
        `Сроки смены по категориям: ${Object.entries(policy.pwd_days).map(([k, d]) => `${CAT_RU[k as AdCategory].toLowerCase()} — ${d} дн.`).join(", ")}.`}</p>
      <div className="table-scroll">{list.initial ? <SkelRows cols={7} /> : !list.items.length ? !list.error && <Empty icon="check" title="Учётных записей нет" /> : (
        <table className="table"><thead><tr><AuditHeaders columns={ACCOUNT_HEADERS} order={order} /></tr></thead>
          <tbody>{list.items.map((a) => <AccountRow key={a.guid} a={a} onOpen={onOpen} />)}</tbody></table>)}</div>
      <ListFoot list={list} />
    </>
  );
}

const PENDING_COLUMNS = auditFindingColumns.filter((f) => f.key === "finding_basis" || f.key === "decision_owner");

function ResetsView({ st, revision, run, include, exclude, excludeOus, setExcludedOus, onOpen, report, onImported }: AuditScope & { st: AdState; revision: number; onOpen: (g: string) => void; report: (r: Report) => void; onImported: () => void }) {
  const [kind, setKind] = useState<"" | "reset" | "change">("reset");
  const [q, setQ] = useState(""); const [applied, setApplied] = useState("");
  useEffect(() => { const t = window.setTimeout(() => setApplied(q), 300); return () => window.clearTimeout(t); }, [q]);
  const [, setSp] = useSearchParams();
  const pendingCols = useAuditColumns("pending", PENDING_COLUMNS);
  const pendingOrder = useAuditSort();
  const eventOrder = useAuditSort("at", true);
  const [pendingQ, setPendingQ] = useState(""); const [pendingApplied, setPendingApplied] = useState("");
  const [pendingDecision, setPendingDecision] = useState("");
  useEffect(() => { const t = window.setTimeout(() => setPendingApplied(pendingQ), 300); return () => window.clearTimeout(t); }, [pendingQ]);
  const pendingFilter = { ...pendingCols.values, code: "reset", q: pendingApplied, decision: pendingDecision };
  const pending = useInfinite<AdFinding>(`ada-rp:${run}`, [revision, run, include, exclude, excludeOus, pendingCols.key, pendingApplied, pendingDecision, pendingOrder.sort, pendingOrder.desc], (offset, limit) =>
    api.adaudit.findings({ ...pendingFilter, run: run || undefined, include_inactive: include, exclude_group: exclude, exclude_ou: excludeOus, sort: pendingOrder.sort, desc: pendingOrder.desc, offset, limit }) as unknown as Promise<Chunk<AdFinding>>);
  const columns = useAuditColumns("events", auditEventColumns);
  const evs = useInfinite<AdEvent>("ada-ev", [kind, applied, st.import?.at, run, include, exclude, excludeOus, columns.key, eventOrder.sort, eventOrder.desc], (offset, limit) =>
    api.adaudit.events({ ...columns.values, run: run || undefined, include_inactive: include, exclude_group: exclude, exclude_ou: excludeOus, kind, q: applied, sort: eventOrder.sort, desc: eventOrder.desc, offset, limit }) as unknown as Promise<Chunk<AdEvent>>);
  const [toast, show] = useToast(); const [busy, setBusy] = useState(false);
  const upload = async (f: File | undefined) => { if (!f) return; setBusy(true); try { const r = await api.adaudit.upload(f); show(`Загружено событий: ${r.added} из ${r.events}. ${r.note}`); onImported(); evs.reload(); } catch (e) { show((e as ApiError).message, "error"); } setBusy(false); };
  const cov = (st.viewed ?? st.latest)?.coverage;
  return (
    <>
      <div className="split ada-split">
        <div className="card">
          <div className="card-head"><h2>Сброс без последующей смены пользователем</h2></div>
          <p className="muted small">Штатный порядок — пользователь сам меняет пароль (Change Password, событие 4723). Сброс другой учётной записью (Reset Password, 4724) требует проверки, особенно если после него пользователь пароль не сменил.</p>
          <FilterBar search={{ value: pendingQ, onChange: setPendingQ, placeholder: "Логин или имя", label: "Поиск учётной записи" }}
            primary={<label className="field">Решение<select value={pendingDecision} onChange={(e) => setPendingDecision(e.target.value)}>
              <option value="">Все</option>{DEC.map(([key, label]) => <option value={key} key={key}>{label}</option>)}</select></label>}
            more={pendingCols.controls} moreActive={pendingCols.chips.length} chips={pendingCols.chips}
            onReset={() => { setPendingQ(""); setPendingDecision(""); setSp((p) => { pendingCols.clear(p); return p; }); }}
            count={{ n: pending.initial || pending.error ? null : pending.total, noun: ["запись", "записи", "записей"] }}
            report={{ disabled: pending.initial || pending.refreshing || !!pending.error || pendingCols.editing || pendingQ !== pendingApplied,
              onClick: () => report({ title: "Сброс без последующей смены пользователем", params: { view: "findings", ...pendingFilter, audit_sort: pendingOrder.sort, audit_desc: pendingOrder.desc } }) }} />
          {pending.initial ? <SkelRows rows={2} cols={3} /> : !pending.items.length ? !pending.error && <p className="small">{Object.keys(cov?.logs ?? {}).length ? "Таких учётных записей нет." : "Не определяется: журналы контроллеров не загружены."}</p> : (
            <div className="table-scroll"><table className="table compact"><thead><tr><AuditHeaders columns={[["login", "Учётная запись"], ["basis", "Основание"], ["decision", "Решение"]]} order={pendingOrder} /></tr></thead>
              <tbody>{pending.items.map((f) => <tr key={f.key} className="row-bad"><td><button type="button" className="link-btn strong-link" onClick={() => onOpen(f.guid)}>{f.login}</button><span className="sub">{f.name}</span></td><td className="small">{f.basis}</td><td><DecisionBadge d={f.decision} /></td></tr>)}</tbody></table></div>)}
          <ListFoot list={pending} />
        </div>
        <div className="card">
          <div className="card-head"><h2>Журналы контроллеров</h2></div>
          {cov?.dcs?.length ? <ul className="ada-dcs">{cov.dcs.map((d) => { const l = cov.logs?.[d] ?? cov.logs?.[d.split(".")[0]]; return (
            <li key={d}><span className={`dot ${l ? "ok" : "bad"}`} aria-hidden /><span className="mono small">{d}</span><span className="muted small">{l ? `журнал ${fmtDate(l[0])} — ${fmtDate(l[1])}` : "журнала нет"}</span></li>); })}</ul> : <p className="muted small">Контроллеры домена не определены.</p>}
          <p className="small">LDAP не хранит историю операций с паролем: события читаются из журналов Security контроллеров скриптом <span className="mono">scripts/windows/Export-KavPasswordEvents.ps1</span> от учётной записи из группы «Event Log Readers» (права администратора домена не нужны) и загружаются сюда.</p>
          <label className={`btn ${busy ? "" : "primary"} mini ada-upload`} aria-busy={busy}><Icon name="upload" size={15} />Загрузить журналы (JSON)<input type="file" accept=".json,application/json" onChange={(e) => { void upload(e.target.files?.[0]); e.target.value = ""; }} /></label>
          {st.import && <p className="muted small">Последняя загрузка {fmt(st.import.at)} ({st.import.by}): «{st.import.file_name}», новых событий {num(st.import.added)}.</p>}
        </div>
      </div>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Учётная запись или инициатор", label: "Поиск событий" }}
        primary={<Segmented label="Вид операции" value={kind} onChange={setKind} options={[["reset", "Сброс (4724)"], ["change", "Смена (4723)"], ["", "Все"]]} />}
        more={<><ExcludeOuField run={run} include={include} exclude={exclude} excludeOus={excludeOus} setExcludedOus={setExcludedOus} />{columns.controls}</>} moreActive={excludeOus.length + columns.chips.length} chips={[...excludedOuChips(excludeOus, setExcludedOus), ...columns.chips]}
        onReset={() => { setQ(""); setKind("reset"); setSp((p) => { p.delete("exclude_ou"); columns.clear(p); return p; }); }}
        count={{ n: evs.initial || evs.error ? null : evs.total, noun: ["событие", "события", "событий"] }} onRefresh={() => evs.reload()} refreshing={evs.refreshing}
        report={{ disabled: evs.initial || evs.refreshing || !!evs.error || columns.editing || q !== applied, onClick: () => report({ title: "События смены и сброса пароля", params: { ...columns.values, view: "events", event_kind: kind, q: applied, audit_sort: eventOrder.sort, audit_desc: eventOrder.desc } }) }} />
      <div className="table-scroll">{evs.initial ? <SkelRows cols={5} /> : !evs.items.length ? !evs.error && <Empty icon="history" title="Событий нет">{st.import ? "Под условия отбора событий нет." : "Журналы контроллеров ещё не загружены."}</Empty> : (
        <table className="table"><thead><tr><AuditHeaders columns={EVENT_HEADERS} order={eventOrder} /></tr></thead>
          <tbody>{evs.items.map((e, i) => (
            <tr key={i} className={e.kind === "reset" && e.success ? "row-bad" : ""}><td className="small nowrap">{fmt(e.at)}</td><td>{e.kind === "reset" ? <span className="badge err">Сброс</span> : <span className="badge ok">Смена</span>}<span className="sub small muted">{e.event_id}</span></td>
              <td>{e.target_guid ? <button type="button" className="link-btn strong-link" onClick={() => onOpen(e.target_guid)}>{e.target}</button> : e.target}{e.target_name && <span className="sub">{e.target_name}</span>}</td>
              <td className="small">{e.by || "—"}</td><td className="small mono hide-sm">{e.dc}</td><td>{e.success ? "успешно" : <span className="warn-text">отказ</span>}</td></tr>))}</tbody></table>)}</div>
      <ListFoot list={evs} />
      {toast}
    </>
  );
}

const CATEGORY_OPTIONS = Object.entries(CAT_RU) as [string, string][];
const GROUP_COLUMNS: AuditColumn[] = [
  { key: "group_name", label: "Привилегированная группа" },
  { key: "member_query", label: "Логин или имя" },
  { key: "member_ou", label: "Подразделение (OU)" },
  { key: "member_category", label: "Категория", options: CATEGORY_OPTIONS },
  auditAccountState,
  ...auditLogonColumns,
  { key: "pwd_age_min", end: "pwd_age_max", label: "Дней с изменения пароля", type: "number" },
  { key: "member_pne", label: "Бессрочный пароль", options: [["yes", "Да"], ["no", "Нет"]] },
  { key: "member_protected", label: "Protected Users", options: [["yes", "Входит"], ["no", "Не входит"], ["unknown", "Нет данных"]] },
  { key: "member_change", label: "Изменение", options: [["added", "Добавлена"], ["removed", "Исключена"], ["same", "Без изменений"]] },
];

function groupRows(group: AdGroupMembers) {
  const rows = [...group.members.map((m) => ({ m, ch: m.added ? "added" : "" })), ...group.removed.map((m) => ({ m, ch: "removed" }))];
  if (!group.order) return rows;
  const byId = new Map(rows.map((row) => [row.m.guid, row]));
  return group.order.flatMap((id) => {
    const row = byId.get(id);
    return row ? [row] : [];
  });
}

/** Привилегированные группы: участники (с учётом вложенности и первичной группы) и изменения с предыдущей проверки — кого добавили, кого исключили. */
function GroupsView({ run, include, exclude, excludeOus, setExcludedOus, onOpen, report }: AuditScope & { onOpen: (g: string) => void; report: (r: Report) => void }) {
  const [d, setD] = useState<{ prev: string | null; items: AdGroupMembers[] } | null>(null); const [err, setErr] = useState("");
  const [loading, setLoading] = useState(true);
  const [, setSp] = useSearchParams();
  const columns = useAuditColumns("groups", GROUP_COLUMNS);
  const order = useAuditSort();
  const { sort, desc } = order;
  const [revision, refresh] = useState(0);
  useEffect(() => {
    let active = true;
    setLoading(true); setErr("");
    api.adaudit.groups(run || undefined, include, exclude, { ...columns.values, exclude_ou: excludeOus, sort, desc })
      .then((value) => { if (active) setD(value); })
      .catch((e) => { if (active) setErr((e as ApiError).message); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [run, include, exclude, excludeOus, columns.key, revision, sort, desc]);
  const added = (d?.items ?? []).reduce((n, g) => n + g.members.filter((m) => m.added).length, 0); const removed = (d?.items ?? []).reduce((n, g) => n + g.removed.length, 0);
  return (
    <>
      <FilterBar more={<><ExcludeOuField run={run} include={include} exclude={exclude} excludeOus={excludeOus} setExcludedOus={setExcludedOus} />{columns.controls}</>} moreActive={excludeOus.length + columns.chips.length} chips={[...excludedOuChips(excludeOus, setExcludedOus), ...columns.chips]}
        count={{ n: d && !loading && !err ? (d.items.reduce((n, g) => n + g.members.length + g.removed.length, 0)) : null, noun: ["запись", "записи", "записей"] }}
        onReset={() => setSp((p) => { p.delete("exclude_ou"); columns.clear(p); return p; })} onRefresh={() => refresh((r) => r + 1)} refreshing={loading}
        report={{ disabled: !d || loading || !!err || columns.editing, onClick: () => report({ title: "Привилегированные группы домена", params: { view: "groups", ...columns.values, audit_sort: sort, audit_desc: desc } }) }} />
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {!d && !err && <div className="card"><SkelRows rows={5} cols={5} /></div>}
      {d && <p className="muted small fbar-note">{d.prev ? <>По сравнению с проверкой от {fmtDate(d.prev)}: добавлено <b className={added ? "warn-text" : ""}>{num(added)}</b>, исключено <b>{num(removed)}</b>.</> : "Предыдущей проверки нет: изменения состава не определяются."} Членство учитывает вложенные и первичные группы.</p>}
      {d && (!d.items.length ? <div className="card"><Empty icon="users" title="Участников привилегированных групп нет">Либо группы не прочитаны — см. примечания проверки на вкладке «Обзор».</Empty></div> : d.items.map((g) => (
        <div className="card" key={g.group}>
          <div className="card-head"><h2>{g.group}</h2><span className="badge">{num(g.members.length)}</span>{g.members.some((m) => m.added) && <span className="badge warn">добавлено {g.members.filter((m) => m.added).length}</span>}{g.removed.length > 0 && <span className="badge">исключено {g.removed.length}</span>}</div>
          <div className={`table-scroll flat${loading ? " is-busy" : ""}`} aria-busy={loading}><table className="table compact">
            <thead><tr><AuditHeaders columns={GROUP_HEADERS} order={order} /></tr></thead>
            <tbody>{groupRows(g).map(({ m, ch }) => (
              <tr key={`${ch}${m.guid}`} className={ch === "added" ? "row-warn" : ""}>
                <td><button type="button" className="link-btn strong-link" onClick={() => onOpen(m.guid)}>{m.login}</button>{m.name && m.name !== m.login && <span className="sub">{m.name}</span>}<OuSub ou={m.ou} /></td>
                <td className="small">{m.category_ru}</td>
                <td><AccountState activeState={m.state} /></td>
                <td className="small nowrap">{m.last_logon ? <>{fmtDate(m.last_logon)}<span className="sub">{days(m.idle_days)}</span></> : <span className="muted">не входила</span>}</td>
                <td className="small nowrap">{m.pwd_age !== null ? days(m.pwd_age) : "—"}{m.pne && <span className="sub"><span className="badge err">бессрочный</span></span>}</td>
                <td className="small">{m.protected === null ? "—" : m.protected ? "входит" : <span className="warn-text">не входит</span>}</td>
                <td className="small">{ch === "added" ? <span className="badge warn">добавлена</span> : ch === "removed" ? <span className="badge">исключена</span> : <span className="muted">—</span>}</td>
              </tr>))}</tbody></table></div>
        </div>)))}
    </>
  );
}

const CHANGE_KINDS: AdChangeKind[] = ["priv_add", "priv_del", "new", "removed", "enabled", "disabled", "category", "moved"];
const CHANGE_SHORT: Record<AdChangeKind, string> = { priv_add: "Получили привилегии", priv_del: "Лишились привилегий", new: "Новые", removed: "Удалены", enabled: "Включены снова", disabled: "Отключены", category: "Сменили категорию", moved: "Сменили OU" };

const CHANGE_COLUMNS: AuditColumn[] = [
  { key: "change_query", label: "Логин или имя" },
  { key: "change_ou", label: "Подразделение (OU)" },
  { key: "change_category", label: "Категория", options: CATEGORY_OPTIONS },
  { key: "change_before", label: "Было" },
  { key: "change_after", label: "Стало" },
  auditAccountState,
];

/** Что изменилось с предыдущей проверки: новые и удалённые учётные записи, отключение и включение, категория, подразделение, привилегированные группы. */
function ChangesView({ run, include, exclude, excludeOus, setExcludedOus, onOpen, report }: AuditScope & { onOpen: (g: string) => void; report: (r: Report) => void }) {
  const [d, setD] = useState<{ prev: string | null; counts: Partial<Record<AdChangeKind, number>>; items: AdChange[]; truncated: boolean } | null>(null); const [err, setErr] = useState("");
  const [loading, setLoading] = useState(true);
  const [sp, setSp] = useSearchParams();
  const kind = sp.get("change_kind") ?? "";
  const setKind = (value: string) => setSp((p) => { if (value) p.set("change_kind", value); else p.delete("change_kind"); return p; });
  const columns = useAuditColumns("changes", CHANGE_COLUMNS);
  const order = useAuditSort();
  const { sort, desc } = order;
  const [revision, refresh] = useState(0);
  useEffect(() => {
    let active = true;
    setLoading(true); setErr("");
    api.adaudit.changes(run || undefined, include, exclude, { ...columns.values, change_kind: kind, exclude_ou: excludeOus, sort, desc })
      .then((value) => { if (active) setD(value); })
      .catch((e) => { if (active) setErr((e as ApiError).message); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [run, include, exclude, excludeOus, columns.key, kind, revision, sort, desc]);
  const rows = d?.items ?? [];
  const total = CHANGE_KINDS.reduce((n, k) => n + (d?.counts[k] ?? 0), 0);
  return (
    <>
      <FilterBar primary={<label className="field">Вид изменения<select value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">Все виды</option>{CHANGE_KINDS.map((k) => <option value={k} key={k}>{CHANGE_SHORT[k]}</option>)}</select></label>}
        more={<><ExcludeOuField run={run} include={include} exclude={exclude} excludeOus={excludeOus} setExcludedOus={setExcludedOus} />{columns.controls}</>} moreActive={excludeOus.length + columns.chips.length} chips={[...excludedOuChips(excludeOus, setExcludedOus), ...columns.chips]}
        count={{ n: d && !loading && !err ? total : null, noun: ["изменение", "изменения", "изменений"] }}
        onReset={() => setSp((p) => { p.delete("change_kind"); p.delete("exclude_ou"); columns.clear(p); return p; })}
        onRefresh={() => refresh((r) => r + 1)} refreshing={loading}
        report={{ disabled: !d || loading || !!err || columns.editing, onClick: () => report({ title: "Изменения учётных записей домена с прошлой проверки", params: { view: "changes", ...columns.values, change_kind: kind, audit_sort: sort, audit_desc: desc } }) }} />
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {!d && !err && <div className="card"><SkelRows rows={5} cols={5} /></div>}
      {d && !d.prev && <div className="card"><Empty icon="history" title="Сравнивать не с чем">Это первая проверка домена.</Empty></div>}
      {d?.prev && <>
      <p className="muted small fbar-note">По сравнению с проверкой от {fmtDate(d.prev)}. Учётные записи сопоставляются по objectGUID: переименование — не удаление.{d.truncated || rows.length > 1000 ? " Показано до 1000 записей. Полный перечень — в отчёте." : ""}</p>
      <div className={`table-scroll${loading ? " is-busy" : ""}`} aria-busy={loading}>{!rows.length ? <Empty icon="check" title="Изменений нет">Состав и состояние учётных записей не изменились.</Empty> : (
        <table className="table"><thead><tr><AuditHeaders columns={CHANGE_HEADERS} order={order} /></tr></thead>
          <tbody>{rows.slice(0, 1000).map((x, i) => (
            <tr key={`${x.kind}${x.guid}${i}`} className={x.kind === "priv_add" || (x.kind === "enabled" && x.category === "admin") ? "row-warn" : ""}>
              <td className="small"><span className={`badge ${x.kind === "priv_add" ? "warn" : x.kind === "removed" || x.kind === "disabled" ? "" : "accent"}`}>{x.kind_ru}</span></td>
              <td>{x.kind === "removed" ? <b>{x.login}</b> : <button type="button" className="link-btn strong-link" onClick={() => onOpen(x.guid)}>{x.login}</button>}{x.name && x.name !== x.login && <span className="sub">{x.name}</span>}<OuSub ou={x.ou} /></td>
              <td className="small hide-sm">{x.category_ru}</td><td className="small">{x.before || "—"}</td><td className="small">{x.after || "—"}</td>
              <td className="small hide-md">{x.kind === "removed" ? <span className="muted">нет в каталоге</span> : x.state}</td>
            </tr>))}</tbody></table>)}</div>
      {rows.length > 1000 && <p className="muted small">Показаны первые 1000 строк из {num(rows.length)} — полный перечень в отчёте.</p>}
      </>}
    </>
  );
}

const CATS5: AdCategory[] = ["user", "admin", "service", "temp", "contractor"];

/** Политика проверки: сроки смены пароля по категориям, пороги активности, основание (приказ, требования предприятия). Меняет администратор; применяется со следующей проверки.
 *  Ниже — по какой политике выполнена каждая проверка: сроки могли меняться, и прежние отчёты остаются объяснимыми. */
function PolicyView({ st, onSaved, onReport }: { st: AdState; onSaved: () => void; onReport: (sort: string, desc: boolean) => void }) {
  const cur = st.policy;
  const [f, setF] = useState<AdPolicy>(cur);
  const [edit, setEdit] = useState(false); const [busy, setBusy] = useState(false); const [err, setErr] = useState("");
  const [hist, setHist] = useState<{ id: string; started_at: string; kind_ru: string; by: string; policy: Partial<AdPolicy> }[] | null>(null);
  const order = useAuditSort();
  const columns = [["started_at", "Проверка"], ...CATS5.map((k) => [k, CAT_RU[k], "num"] as const),
    ["inactive_days", "Без входа", "num"], ["policy_note", "Основание"]] as const;
  const sorted = order.sort ? sortLocalRows(hist ?? [], (h) => {
    if (order.sort === "started_at") return h.started_at;
    if (order.sort === "policy_note") return h.policy.policy_note;
    if (order.sort === "inactive_days") return h.policy.inactive_days;
    return h.policy.pwd_days?.[order.sort as AdCategory];
  }, order.desc) : hist ?? [];
  const [toast, show] = useToast();
  useEffect(() => { setF(cur); }, [cur]);
  useEffect(() => { api.adaudit.policies().then((r) => setHist(r.items)).catch(() => setHist([])); }, []);
  const save = async () => {
    setBusy(true); setErr("");
    try { await api.adaudit.savePolicy({ pwd_days: f.pwd_days, inactive_days: f.inactive_days, new_days: f.new_days, grace_days: f.grace_days, protected_users: f.protected_users ?? true, policy_note: (f.policy_note ?? "").trim() });
      show("Политика сохранена: применится со следующей проверки"); setEdit(false); onSaved(); } catch (e) { setErr((e as ApiError).message); }
    setBusy(false);
  };
  const latestPol = st.latest?.policy as Partial<AdPolicy> | undefined;
  const differs = !!latestPol?.pwd_days && (CATS5.some((k) => latestPol.pwd_days?.[k] !== cur.pwd_days[k]) || latestPol.inactive_days !== cur.inactive_days);
  const n = (k: keyof AdPolicy, v: string) => setF({ ...f, [k]: Number(v) });
  return (
    <div className="ada-policy">
      <div className="card">
        <div className="card-head"><h2>Текущая политика</h2><div className="spacer" />{st.can_admin && !edit && <button className="btn mini" onClick={() => setEdit(true)}><Icon name="edit" size={15} />Изменить</button>}</div>
        {differs && <div className="alert warn" role="status"><Icon name="alert" /><div className="alert-body">Политика изменена после последней проверки: новые сроки применятся при следующей проверке. Замечания последней проверки посчитаны по прежней политике (см. историю ниже).</div></div>}
        {!edit ? <dl className="kv">
          {CATS5.map((k) => <div key={k}><dt>Срок смены пароля: {CAT_RU[k].toLowerCase()}</dt><dd><b>{cur.pwd_days[k] ?? "—"}</b> дн.</dd></div>)}
          <div><dt>Неиспользуемая учётная запись</dt><dd>без входа более {cur.inactive_days} дн.</dd></div>
          <div><dt>Недавно созданная</dt><dd>за {cur.new_days} дн.; на первый вход и смену пароля — {cur.grace_days} дн.</dd></div>
          <div><dt>Protected Users для административных</dt><dd>{cur.protected_users === false ? "не требуется" : "требуется"}</dd></div>
          <div><dt>Дополнительные привилегированные группы</dt><dd>{cur.admin_groups?.length ? cur.admin_groups.join(", ") : <span className="muted">нет (только встроенные)</span>}</dd></div>
          <div><dt>Основание</dt><dd>{cur.policy_note || <span className="muted">не указано{st.can_admin ? " — укажите приказ или требования предприятия" : ""}</span>}</dd></div>
        </dl> : <div className="form-stack">
          <div className="cols">{CATS5.map((k) => <label key={k}>Пароль: {CAT_RU[k].toLowerCase()}, суток<input type="number" min={1} max={3650} value={f.pwd_days[k] ?? 90} onChange={(e) => setF({ ...f, pwd_days: { ...f.pwd_days, [k]: Number(e.target.value) } })} /></label>)}</div>
          <div className="cols">
            <label>Неиспользуемая: без входа, суток<input type="number" min={14} max={3650} value={f.inactive_days} onChange={(e) => n("inactive_days", e.target.value)} /></label>
            <label>Недавно созданная: суток<input type="number" min={1} max={365} value={f.new_days} onChange={(e) => n("new_days", e.target.value)} /></label>
            <label>Срок на первый вход, суток<input type="number" min={1} max={365} value={f.grace_days} onChange={(e) => n("grace_days", e.target.value)} /></label>
          </div>
          <label className="check"><input type="checkbox" className="switch" checked={f.protected_users ?? true} onChange={(e) => setF({ ...f, protected_users: e.target.checked })} />Административные учётные записи должны входить в Protected Users</label>
          <label>Основание политики<textarea rows={2} maxLength={1000} value={f.policy_note ?? ""} onChange={(e) => setF({ ...f, policy_note: e.target.value })} placeholder="Например: приказ № 12 от 01.10.2026 — пароль администраторов не реже раза в 90 дней" /><span className="help">Сохраняется в каждой проверке и выводится в шапке отчётов</span></label>
          {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
          <div className="row"><button type="button" className="btn ghost" onClick={() => { setEdit(false); setF(cur); setErr(""); }}>Отмена</button><button type="button" className="btn primary" aria-busy={busy} onClick={() => void save()}>Сохранить</button></div>
        </div>}
        <p className="muted small">{st.can_admin ? "Подключение, расписание и правила классификации — в «Администрирование → Аудит домена»." : "Политику меняет администратор KAV Checker."} Изменения записываются в журнал действий.</p>
      </div>
      <div className="card">
        <div className="card-head"><h2>Политика по проверкам</h2><ReportButton onClick={() => onReport(order.sort, order.desc)} disabled={!hist?.length} /></div>
        {!hist ? <SkelRows rows={3} cols={6} /> : !hist.length ? <p className="muted small">Проверок ещё не было.</p> : (
          <div className="table-scroll flat"><table className="table compact">
            <thead><tr><AuditHeaders columns={columns} order={order} /></tr></thead>
            <tbody>{sorted.map((h) => { const p = h.policy; const prev = hist[hist.indexOf(h) + 1]?.policy; const ch = (k: string) => !!prev?.pwd_days && prev.pwd_days[k] !== p.pwd_days?.[k]; return (
              <tr key={h.id}><td className="small nowrap" data-sort={h.started_at}>{fmt(h.started_at)}<span className="sub small muted">{h.kind_ru}</span></td>
                {CATS5.map((k) => <td key={k} className={`num ${ch(k) ? "warn-text" : ""}`} title={ch(k) ? `было ${prev?.pwd_days?.[k]} дн.` : undefined}>{p.pwd_days?.[k] ?? "—"}</td>)}
                <td className={`num ${prev && prev.inactive_days !== p.inactive_days ? "warn-text" : ""}`}>{p.inactive_days ?? "—"}</td>
                <td className="small" data-sort={p.policy_note}>{p.policy_note || <span className="muted">{p.pwd_days ? "—" : "не сохранялось"}</span>}</td></tr>); })}</tbody></table></div>)}
        <p className="muted small">Цветом выделены значения, изменившиеся по сравнению с предыдущей проверкой. Срок указан в сутках.</p>
      </div>
      {toast}
    </div>
  );
}

function RunsView({ current, include, onPick, onReport }: { current: string; include: boolean; onPick: (id: string, tab?: Tab, filters?: Record<string, string>) => void; onReport: (sort: string, desc: boolean) => void }) {
  const [rows, setRows] = useState<AdRun[] | null>(null);
  useEffect(() => { api.adaudit.runs(include).then((r) => setRows(r.items)).catch(() => setRows([])); }, [include]);
  const order = useAuditSort();
  const columns = [["started_at", "Проверка"], ["kind", "Вид"], ["status", "Состояние"], ["accounts", "Учётных записей", "num"],
    ["findings", "Замечаний", "num"], ["new_since_prev", "Новых", "num hide-sm"], ["fixed_since_prev", "Устранено", "num hide-sm"], ["by", "Запустил", "hide-md"]] as const;
  const statusText = (r: AdRun) => r.status === "ok" ? "выполнена" : r.status === "running" ? "выполняется" : "ошибка";
  const sorted = order.sort ? sortLocalRows(rows ?? [], (r) => {
    if (order.sort === "started_at") return r.started_at;
    if (order.sort === "kind") return r.kind_ru;
    if (order.sort === "status") return statusText(r);
    if (order.sort === "by") return r.by || "по расписанию";
    return (r.stats as Record<string, number>)[order.sort];
  }, order.desc) : rows ?? [];
  if (!rows) return <div className="card"><SkelRows rows={4} cols={6} /></div>;
  return (
    <>
    <FilterBar count={{ n: rows.length, noun: ["проверка", "проверки", "проверок"] }} report={{ onClick: () => onReport(order.sort, order.desc), disabled: !rows.length }} />
    <div className="table-scroll"><table className="table">
      <thead><tr><AuditHeaders columns={columns} order={order} /></tr></thead>
      <tbody>{sorted.map((r) => { const s = r.stats as Record<string, number>; return (
        <tr key={r.id} className={r.id === current ? "sel" : ""}>
          <td data-sort={r.started_at}>{r.status === "ok" ? <button type="button" className="link-btn strong-link" onClick={() => onPick(r.id)}>{fmt(r.started_at)}</button> : fmt(r.started_at)}</td><td className="small">{r.kind_ru}</td>
          <td data-sort={r.status === "ok" ? "выполнена" : r.status === "running" ? "выполняется" : "ошибка"}>{r.status === "ok" ? <span className="badge ok">выполнена</span> : r.status === "running" ? <span className="badge accent">выполняется</span> : <span className="badge err" title={r.message}>ошибка</span>}{r.status === "failed" && <span className="sub small">{r.message}</span>}</td>
          <td className="num">{s.accounts !== undefined && r.status === "ok" ? <CountButton n={s.accounts} label="Учётные записи этой проверки" onClick={() => onPick(r.id, "accounts")} /> : s.accounts ?? "—"}</td><td className="num">{s.findings !== undefined && r.status === "ok" ? <CountButton n={s.findings} label="Все замечания этой проверки" onClick={() => onPick(r.id, "findings", { decision: "all" })} /> : s.findings ?? "—"}</td>
          <td className="num hide-sm">{s.new_since_prev !== undefined && r.status === "ok" ? <CountButton n={s.new_since_prev} label="Новые замечания этой проверки" onClick={() => onPick(r.id, "findings", { decision: "all", fresh: "1" })} /> : s.new_since_prev ?? "—"}</td><td className="num hide-sm">{s.fixed_since_prev !== undefined && r.status === "ok" ? <CountButton n={s.fixed_since_prev} label="Устранённые замечания этой проверки" onClick={() => onPick(r.id, "findings", { gone: "1" })} /> : s.fixed_since_prev ?? "—"}</td><td className="small hide-md">{r.by || "по расписанию"}</td>
        </tr>); })}</tbody>
    </table></div>
    </>
  );
}

/** Карточка учётной записи: выводы сверху (категория, состояние, замечания с решениями), подробности — ниже: пароль, вход, привилегии, события, история по проверкам. */
function AccountPanel({ checks, guid, run, include, exclude, excludeOus, onClose, onChanged, onCatalog, investigate, selected, report, hasKsc }: AuditScope & {
  investigate: (account: AdAccountCard, target: "logons" | "parallel") => void;
  selected?: string; report: (r: Report) => void; hasKsc: boolean; checks: AdState["checks"]; guid: string; onClose: () => void; onChanged: () => void; onCatalog: (guid: string) => void }) {
  const [c, setC] = useState<AdAccountCard | null>(null); const [err, setErr] = useState("");
  const [deciding, setDeciding] = useState<AdFinding | null>(null);
  const [catEdit, setCatEdit] = useState(false); const [newCat, setNewCat] = useState<AdCategory | "">(""); const [note, setNote] = useState("");
  const [toast, show] = useToast();
  const load = useCallback(() => api.adaudit.account(guid, run || undefined, include, exclude, excludeOus).then(data => { setC(data); setErr(""); }).catch((e) => setErr((e as ApiError).message)), [guid, run, include, exclude, excludeOus]);
  useEffect(() => { setC(null); void load(); }, [load]);
  const saveCat = async (cat: AdCategory | null) => { try { await api.adaudit.category(guid, cat, note); show(cat ? "Категория назначена: применится со следующей проверки" : "Категория снова определяется правилами"); setCatEdit(false); void load(); } catch (e) { show((e as ApiError).message, "error"); } };
  const op = c?.pwd_op;
  const chosen = c?.findings.find(f => f.key === selected);
  const findings = chosen && c ? [chosen, ...c.findings.filter(f => f !== chosen)] : c?.findings ?? [];
  const kv = useMemo(() => c && [
    ["Категория", <>{c.category_ru}{c.override && <span className="sub small">назначена вручную: {c.override.by}, {fmtDate(c.override.at)}{c.override.note ? ` — ${c.override.note}` : ""}</span>}<span className="sub small muted">{c.category_basis.join("; ")}</span></>],
    ["Пароль изменён", c.must_change ? <span className="warn-text">не задан пользователем: сменить при следующем входе</span> : c.pwd_last_set ? <>{fmt(c.pwd_last_set)} <span className="muted">({days(c.pwd_age)})</span></> : "неизвестно"],
    ["Срок пароля", <>{c.pne ? <span className="badge err">бессрочный (Password Never Expires)</span> : "ограничен политикой"}{c.pwd_expired && <span className="sub warn-text">срок истёк</span>}</>],
    ["Последняя операция с паролем", op ? <><b className={op.state === "reset" && op.reset_pending ? "bad-text" : ""}>{OP_RU[op.state]}</b>{op.by && <span className="sub small">{op.by}{op.dc ? ` на ${op.dc}` : ""}</span>}<span className="sub small muted">{op.basis}</span></> : "—"],
    ["Последний вход", <>{c.last_logon ? <>{fmt(c.last_logon)} <span className="muted">({days(c.idle_days)} назад)</span></> : "не зафиксирован"}<span className="sub small muted">{SRC_RU[c.last_logon_src]}</span></>],
    ["Создана", c.created ? fmt(c.created) : "—"], ["Срок действия", c.expires ? fmtDate(c.expires) : "не ограничен"],
    ["Привилегированные группы", c.privileged.length ? c.privileged.join(", ") : "нет"], ["Protected Users", c.protected === null ? "не проверялось" : c.protected ? "входит" : "не входит"],
    ["Описание", c.description || <span className="muted">пусто</span>], ["Ответственный (manager)", c.manager || <span className="muted">не указан</span>],
    ["Подразделение, должность", [c.department, c.title].filter(Boolean).join(", ") || "—"], ["Вход разрешён на компьютерах", c.workstations || <span className="muted">не ограничено атрибутом</span>],
    ["Группы", c.groups.length ? <CompactList items={c.groups} max={8} label="группы" /> : "—"], ["Подразделение (OU)", ouLabel(c.ou)], ["DN", <span className="mono small">{c.dn}</span>],
  ] as [string, React.ReactNode][], [c, op]);
  return (
    <Modal side wide title={c?.login ?? "Учётная запись"} lede={c ? `${c.name}${c.upn ? ` · ${c.upn}` : ""}` : undefined} onClose={onClose}>
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {!c && !err && <SkelRows rows={6} cols={2} />}
      {c && <div className="ada-card">
        <div className="vdb-badges"><span className="badge accent">{c.category_ru}</span><AccountState activeState={c.state} />
          {c.spn && <span className="badge">есть SPN</span>}<span className="muted small">по проверке от {fmtDate(c.run.started_at)}</span>
          <div className="spacer" /><button type="button" className="btn mini ghost" onClick={() => onCatalog(c.guid)} title="Свойства и группы учётной записи сейчас — из каталога AD">Открыть в каталоге AD</button>
          {c.enabled && c.category === "user" && <WorkplaceLink className="btn mini ghost" employeeId={c.guid} />}
          <button type="button" className="btn mini ghost" onClick={() => { setCatEdit(!catEdit); setNewCat(c.override?.category ?? ""); setNote(c.override?.note ?? ""); }}>Изменить категорию</button></div>
        {c.guid && <div className="row" role="group" aria-label="Проверить учётную запись">
          <button type="button" className="btn mini" onClick={() => investigate(c, "logons")}><Icon name="history" size={14} />История входов</button>
          {hasKsc && <button type="button" className="btn mini" onClick={() => investigate(c, "parallel")}><Icon name="monitor" size={14} />Сеансы KSC</button>}
          <div className="spacer" />
          <ReportButton title="Все замечания этой учётной записи в выбранной проверке" onClick={() => report({
            title: `Замечания · ${c.login}`, params: { view: "findings", account_guid: c.guid, audit_sort: "severity", audit_desc: true }
          })} />
        </div>}
        {catEdit && <div className="ada-decide">
          <Segmented label="Категория" value={newCat as AdCategory} onChange={(v) => setNewCat(v)} options={(["user", "admin", "service", "temp", "contractor"] as AdCategory[]).map((k) => [k, CAT_RU[k]] as [AdCategory, string])} />
          <label>Основание<input value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} placeholder="например, заявка или служебная записка" /></label>
          <div className="row">{c.override && <button type="button" className="btn ghost" onClick={() => void saveCat(null)}>Вернуть определение по правилам</button>}<div className="spacer" /><button type="button" className="btn primary" disabled={!newCat} onClick={() => void saveCat(newCat as AdCategory)}>Сохранить</button></div></div>}
        <h3 className="vdb-h">Замечания ({c.findings.length})</h3>
        {!c.findings.length ? <p className="muted small">Замечаний нет.</p> : <ul className="ada-cf">{findings.map((f) => (
          <li key={f.key} className={f.code === "reset" ? "bad" : ""}>
            <div className="row">{f === chosen && <span className="badge accent">Выбрано</span>}<SevBadge s={f.severity} /><b>{f.title}</b>{f.status === "review" && <span className="badge">требует проверки</span>}<div className="spacer" /><DecisionBadge d={f.decision} />
              <button type="button" className="btn mini" onClick={() => setDeciding(deciding?.key === f.key ? null : f)}>Решение</button></div>
            <p className="small">{f.basis}</p>
            <Advice code={f.code} checks={checks} />
            <p className="muted small">Впервые обнаружено {fmtDate(f.first_seen)}{f.runs_n > 1 ? `, ${f.runs_n}-я проверка подряд` : ""}{f.decision?.comment ? ` · ${f.decision.comment}` : ""}</p>
            {deciding?.key === f.key && <DecisionForm keys={[f.key]} init={f.decision} onCancel={() => setDeciding(null)} onDone={() => { setDeciding(null); void load(); onChanged(); }} />}
          </li>))}</ul>}
        <h3 className="vdb-h">Сведения</h3>
        <dl className="kv">{kv?.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
        <h3 className="vdb-h">Смена и сброс пароля по журналам ({c.events.length})</h3>
        {!c.events.length ? <p className="muted small">Событий 4723/4724 по этой учётной записи в загруженных журналах нет.</p> : (
          <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Время</th><th>Операция</th><th>Кто</th><th>Результат</th></tr></thead>
            <tbody>{c.events.map((e, i) => <tr key={i} className={e.kind === "reset" && e.success ? "row-bad" : ""}><td className="nowrap small" data-sort={e.at}>{fmt(e.at)}</td><td className="small">{e.kind_ru}</td><td className="small" data-sort={e.by}>{e.by}<span className="sub mono small">{e.dc}</span></td><td className="small">{e.success ? "успешно" : "отказ"}</td></tr>)}</tbody></StaticTable></div>)}
        <h3 className="vdb-h">По проверкам</h3>
        <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Проверка</th><th>Категория</th><th>Пароль изменён</th><th>Последний вход</th><th className="num">Замечаний</th></tr></thead>
          <tbody>{c.history.map((h, i) => <tr key={i}><td className="small nowrap" data-sort={h.at}>{fmtDate(h.at)}<span className="sub small muted">{h.kind_ru}</span></td><td className="small" data-sort={h.category_ru}>{h.category_ru}{!h.enabled && <span className="sub small muted">отключена</span>}</td>
            <td className="small nowrap">{fmtDate(h.pwd_last_set) || "—"}</td><td className="small nowrap">{fmtDate(h.last_logon) || "—"}</td><td className="num">{h.findings}</td></tr>)}</tbody></StaticTable></div>
      </div>}
      {toast}
    </Modal>
  );
}


