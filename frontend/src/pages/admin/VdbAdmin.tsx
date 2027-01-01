import { StaticTable } from "../../components/TableSort";
import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { api, type ApiError, type OvalFeedInfo, type VdbAnalysisItem, type VdbAudit, type VdbJournalItem, type VdbJournalPage, type VdbMapping, type VdbSourceInfo } from "../../api";
import { ConfirmDialog } from "../../components/Dialogs";
import { Icon } from "../../components/Icons";
import { useToast } from "../../components/Toast";
import { Empty, SkelRows } from "../../components/ui";
import { bytes, fmt, num } from "../../util";

const INTERVALS: [number, string][] = [[1, "каждый час"], [6, "каждые 6 часов"], [12, "каждые 12 часов"], [24, "раз в сутки"], [72, "раз в 3 суток"], [168, "раз в неделю"]];
const STATUS: Record<string, [string, string]> = { never: ["не загружался", "warn"], running: ["идёт загрузка", "accent"], ok: ["загружен", "ok"], error: ["ошибка", "err"] };

/** Источники базы уязвимостей: включение, расписание, параметры, ручной запуск, состояние и история загрузок; решения по сопоставлению продуктов. */
export default function VdbAdmin() {
  const [d, setD] = useState<{ items: VdbSourceInfo[]; vulns: number; ecosystems: string[]; storage: { db_bytes: number | null; tmp_bytes: number; free_bytes: number } } | null>(null);
  const [toast, show] = useToast();
  const [err, setErr] = useState("");
  const load = useCallback(() => api.vdb.sources().then((x) => { setD(x); setErr(""); }).catch((e) => setErr((e as ApiError).message)), []);
  useEffect(() => { void load(); }, [load]);
  const busy = d?.items.some((s) => s.status === "running" || s.requested);
  const online = d?.items.filter(s => s.key !== "ovaldb" || String(s.settings.url ?? "").trim()) ?? [];
  useEffect(() => { if (!busy) return; const t = window.setInterval(load, 3000); return () => window.clearInterval(t); }, [busy, load]);
  if (!d) return <div className="card">{err ? <div className="alert error"><Icon name="alert" /><div className="alert-body">{err}</div></div> : <SkelRows rows={4} cols={3} />}</div>;
  return (
    <div className="stack">
      <div className="alert info"><Icon name="info" /><div className="alert-body">В локальной базе <b>{num(d.vulns)}</b> уязвимостей. Загрузкой занимается фоновая служба: ручной запуск ставит источник в очередь, выполнение — в течение минуты.
        При ошибке очередной загрузки остаётся последняя корректная копия; полные выгрузки (CISA KEV, БДУ) заменяют данные только после проверки целостности, предыдущая копия хранится для отката.</div></div>
      <div className="row">
        <button className="btn" disabled={!online.some((s) => s.enabled && s.status !== "running")} onClick={async () => { try { const r = await api.vdb.syncAll(); show(r.queued.length ? `В очередь поставлено источников: ${r.queued.length}` : "Нет включённых источников"); void load(); } catch (e) { show((e as ApiError).message, "error"); } }}><Icon name="refresh" />Обновить все сейчас</button>
        <span className="muted small">Расписание работает само (у каждого источника — свой интервал). Занято базой уязвимостей: <b>{d.storage.db_bytes != null ? bytes(d.storage.db_bytes) : "—"}</b>; временных файлов загрузки: <b>{bytes(d.storage.tmp_bytes)}</b> (удаляются после каждой загрузки); свободно на диске: <b>{bytes(d.storage.free_bytes)}</b>.
          Данные не накапливаются: устаревшие поколения и отозванные записи удаляются, у крупных источников хранится одна копия.</span>{toast}</div>
      <Analysis />
      {online.some((s) => !s.enabled) && <EnableAll items={online} onChanged={load} />}
      {d.items.map((s) => <SourceCard key={s.key} s={s} ecosystems={d.ecosystems} onChanged={load} />)}
      <Mappings />
      <VdbJournalView />
    </div>
  );
}

const AN_STATE: Record<string, [string, string]> = { fresh: ["актуально", "ok"], stale: ["устарело, ждёт пересчёта", "warn"], updating: ["идёт расчёт", "info"], stalled: ["расчёт не обновлялся — возможно завис", "error"], none: ["не подготовлено", "warn"] };
const dt = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString("ru-RU", { dateStyle: "short", timeStyle: "short" }) : "—");
const dur = (s: number | null | undefined) => (s == null ? "—" : s >= 3600 ? `${Math.floor(s / 3600)} ч ${Math.floor((s % 3600) / 60)} мин` : s >= 60 ? `${Math.floor(s / 60)} мин ${s % 60} с` : `${s} с`);
const LEVEL_TONE: Record<string, string> = { info: "info", warn: "warn", error: "error", ok: "ok" };

/** Подготовленные результаты проверки по внешним базам: карточка компьютера и отчёты берут их готовыми; расчёт — в фоне. Здесь видно ход, время, ошибки и запускается аудит применения. */
function Analysis() {
  const [items, setItems] = useState<VdbAnalysisItem[] | null>(null);
  const [audit, setAudit] = useState<VdbAudit | null>(null); const [auditBusy, setAuditBusy] = useState("");
  const [toast, show] = useToast();
  const load = useCallback(() => api.vdb.analysis().then((r) => setItems(r.items)).catch(() => setItems([])), []);
  useEffect(() => { void load(); const t = window.setInterval(load, 5000); return () => window.clearInterval(t); }, [load]);
  if (!items || !items.length) return null;
  const run = async (id?: string) => { try { const r = await api.vdb.analysisRun(id); show(r.queued ? "Пересчёт поставлен в очередь: фоновая служба начнёт его в течение минуты" : "Расчёт уже идёт"); void load(); } catch (e) { show((e as ApiError).message, "error"); } };
  const doAudit = async (id: string) => { setAuditBusy(id); try { setAudit(await api.vdb.auditRun(id)); } catch (e) { show((e as ApiError).message, "error"); } finally { setAuditBusy(""); } };
  return (
    <section className="card" aria-label="Подготовленные результаты проверки по внешним базам">
      <div className="card-head"><h2>Подготовленные результаты проверки</h2></div>
      <p className="muted small">Сопоставление установленного ПО с базами уязвимостей считает фоновая служба отдельным циклом (загрузки источников не ждут расчёта) и сохраняет по каждой версии программ. Карточка компьютера и отчёты показывают готовый результат с отметкой актуальности.
        Пока расчёт не завершён, уязвимости по внешним базам в карточке и отчётах не показываются — это «нет данных», а не «нет уязвимостей».</p>
      <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Источник KSC</th><th>Состояние</th><th>Ход расчёта</th><th>Последний расчёт</th><th className="num">Строк</th><th>Длительность</th><th /></tr></thead><tbody>
        {items.map((a) => { const [label, tone] = AN_STATE[a.state] ?? [a.state, ""]; const p = a.progress; const pct = p && p.total ? Math.min(100, Math.floor((100 * p.done) / p.total)) : 0; return (
          <tr key={a.source_id}>
            <td>{a.source}</td>
            <td><span className={`badge ${tone}`}>{label}</span>{a.next_auto_at && <div className="muted xs">автоматический пересчёт не раньше {dt(a.next_auto_at)} (не чаще раза в {a.min_hours} ч)</div>}{a.error && <div className="muted xs">{a.error}</div>}</td>
            <td style={{ minWidth: 220 }}>{p ? <><div className="progress" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={`Ход расчёта ${a.source}`}><div className="progress-bar" style={{ width: `${pct}%` }} /></div>
              <div className="muted xs">{p.stage || "расчёт"}: {num(p.done)} из {num(p.total)}{p.total ? ` (${pct}%)` : ""} · начат {dt(a.started_at)}{p.eta_s != null ? ` · осталось ≈ ${dur(p.eta_s)}` : ""}{p.at ? ` · ход обновлён ${dt(p.at)}` : ""}</div></> : <span className="muted">—</span>}</td>
            <td>{dt(a.built_at)}</td><td className="num">{num(a.hits)}</td><td>{a.duration_ms ? dur(Math.round(a.duration_ms / 1000)) : "—"}</td>
            <td><div className="an-actions"><button className="btn" onClick={() => doAudit(a.source_id)} aria-busy={auditBusy === a.source_id} disabled={!!auditBusy}>Аудит применения</button>
              <button className="btn" onClick={() => run(a.source_id)} disabled={a.state === "updating"}>Пересчитать</button></div></td></tr>); })}
      </tbody></StaticTable></div>
      <div className="row"><button className="btn" onClick={() => run()}>Пересчитать все</button>{toast}</div>
      {audit && <AuditView a={audit} onClose={() => setAudit(null)} />}
    </section>
  );
}

function AuditView({ a, onClose }: { a: VdbAudit; onClose: () => void }) {
  const lab: Record<string, string> = { ok: "в порядке", info: "справка", warn: "замечание", error: "ошибка" };
  return (
    <div className="stack" role="region" aria-label={`Аудит применения: ${a.source}`}>
      <div className="row"><h3>Аудит применения: {a.source}</h3><div className="spacer" /><span className="muted small">{dt(a.at)} · ошибок {a.counts.error ?? 0}, замечаний {a.counts.warn ?? 0}, в порядке {a.counts.ok ?? 0}</span><button className="btn" onClick={onClose}>Закрыть</button></div>
      <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Проверка</th><th>Итог</th><th>Подробности</th></tr></thead><tbody>
        {a.checks.map((c) => <tr key={c.key}><td>{c.title}</td><td><span className={`badge ${LEVEL_TONE[c.status] ?? ""}`}>{lab[c.status]}</span></td><td>{c.detail}</td></tr>)}
      </tbody></StaticTable></div>
    </div>
  );
}

const LEVELS: [string, string][] = [["", "все"], ["warn,error", "замечания и ошибки"], ["error", "только ошибки"]];

/** Журнал базы уязвимостей: загрузки, расчёты и их ход, решения, аудит и ошибки. Кольцевой (до 10 МБ): старые записи перезаписываются. */
function VdbJournalView() {
  const [level, setLevel] = useState(""); const [kind, setKind] = useState(""); const [q, setQ] = useState(""); const [live, setLive] = useState(true);
  const [page, setPage] = useState<VdbJournalPage | null>(null); const [more, setMore] = useState<VdbJournalItem[]>([]); const [open, setOpen] = useState<number | null>(null); const [err, setErr] = useState("");
  const load = useCallback(() => api.vdb.journal({ level, kind, q, limit: 100 }).then((r) => { setPage(r); setMore([]); setErr(""); }).catch((e) => setErr((e as ApiError).message)), [level, kind, q]);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => { if (!live) return; const t = window.setInterval(load, 8000); return () => window.clearInterval(t); }, [live, load]);
  const items = [...(page?.items ?? []), ...more];
  const last = more.length ? more[more.length - 1].id : page?.items.at(-1)?.id;
  const next = async () => { if (!last) return; const r = await api.vdb.journal({ level, kind, q, limit: 100, before: last }); setMore((m) => [...m, ...r.items]); };
  const pctUsed = page ? Math.min(100, Math.round((100 * page.bytes) / page.limit_bytes)) : 0;
  return (
    <section className="card" aria-label="Журнал базы уязвимостей">
      <div className="card-head"><h2>Журнал</h2><div className="spacer" />{page && <span className="muted small">занято {(page.bytes / 1048576).toFixed(1)} из {(page.limit_bytes / 1048576).toFixed(0)} МБ ({pctUsed}%) · за сутки: ошибок {page.counts_24h.error ?? 0}, замечаний {page.counts_24h.warn ?? 0}</span>}</div>
      <p className="muted small">Загрузки источников, расчёты и их ход, решения по сопоставлению, аудит, ошибки. Журнал кольцевой: при достижении предела старые записи удаляются сами, диск не растёт.</p>
      <div className="jf">
        <label className="small">Уровень <select className="input" value={level} onChange={(e) => setLevel(e.target.value)}>{LEVELS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
        <label className="small">Вид <select className="input" value={kind} onChange={(e) => setKind(e.target.value)}><option value="">все</option>{page?.kinds.map((k) => <option key={k.key} value={k.key}>{k.label}</option>)}</select></label>
        <input className="input jf-q" placeholder="Поиск по тексту" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Поиск по журналу" />
        <label className="small jf-live"><input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} /> обновлять</label>
      </div>
      {err && <div className="alert error"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      <div className="table-scroll" tabIndex={0} role="region" aria-label="События журнала"><StaticTable className="table compact"><thead><tr><th>Время</th><th>Уровень</th><th>Вид</th><th>Источник</th><th>Событие</th></tr></thead><tbody>
        {items.map((e) => (
          <Fragment key={e.id}>
            <tr onClick={() => e.details && setOpen(open === e.id ? null : e.id)} style={{ cursor: e.details ? "pointer" : undefined }}>
              <td className="nowrap">{new Date(e.at).toLocaleString("ru-RU", { dateStyle: "short", timeStyle: "medium" })}</td>
              <td><span className={`badge ${LEVEL_TONE[e.level] ?? ""}`}>{e.level === "error" ? "ошибка" : e.level === "warn" ? "замечание" : "инфо"}</span></td>
              <td>{e.kind_ru}{e.vdb_key ? ` · ${e.vdb_key}` : ""}</td><td>{e.source || "—"}</td>
              <td>{e.message}{e.details ? <span className="muted xs"> · подробности</span> : null}</td></tr>
            {open === e.id && e.details && <tr><td colSpan={5}><pre className="code-block" style={{ whiteSpace: "pre-wrap", margin: 0 }}>{JSON.stringify(e.details, null, 2)}</pre></td></tr>}
          </Fragment>))}
        {!items.length && page && <tr><td colSpan={5} className="muted">Записей нет по выбранным условиям.</td></tr>}
      </tbody></StaticTable></div>
      {(more.length ? more.length >= 100 : page?.next_before) ? <div className="row"><button className="btn" onClick={next}>Показать ещё</button></div> : null}
    </section>
  );
}

/** Включение всех источников одной кнопкой: настройки по умолчанию, первая загрузка ставится в очередь сама (помощник и учётные данные не нужны). */
function EnableAll({ items, onChanged }: { items: VdbSourceInfo[]; onChanged: () => void }) {
  const [busy, setBusy] = useState(false); const [toast, show] = useToast();
  const go = async () => {
    setBusy(true);
    try { for (const s of items.filter((x) => !x.enabled)) await api.vdb.updateSource(s.key, { enabled: true }); show("Источники включены, первая загрузка поставлена в очередь"); onChanged(); }
    catch (e) { show((e as ApiError).message, "error"); } finally { setBusy(false); }
  };
  return <div className="alert warn"><Icon name="database" /><div className="alert-body"><b>Не все источники включены.</b> Включите NVD, OSV, БДУ и CISA KEV одной кнопкой: приложение само выполнит первую загрузку (NVD и OSV — сотни мегабайт, потоком, на небольшом сервере — десятки минут), построит поиск и будет обновлять данные по расписанию.
    <div className="mt-sm"><button className="btn primary" onClick={go} aria-busy={busy}><Icon name="upload" />Включить все источники и загрузить</button></div></div>{toast}</div>;
}

const feedMark = (c: OvalFeedInfo, probe: Record<string, { ok: boolean; error: string; ms: number }> | null, state: Record<string, { definitions: number | null; at: string | null; error: string }>) => {
  const p = probe?.[c.url]; const st = state[c.name];
  return <>{p && <span className={p.ok ? "feed-ok" : "feed-bad"} title={p.error || `ответил за ${p.ms} мс`}> · {p.ok ? "✓ доступен" : `✕ недоступен: ${p.error}`}</span>}
    {st?.error ? <span className="feed-bad"> · ошибка последней загрузки: {st.error}</span> : st?.definitions != null ? <span className="muted small"> · загружено {num(st.definitions)} опр.{st.at ? `, ${dt(st.at)}` : ""}</span> : null}</>;
};
const mb = (b: number) => (b === 0 ? "0" : b >= 1048576 ? `${(b / 1048576).toFixed(b >= 10485760 ? 0 : 1)} МБ` : `${Math.max(1, Math.round(b / 1024))} КБ`);

/** Выбор фидов OVAL галочками: готовый список официальных источников дистрибутивов (искать адреса не нужно) и «свои» фиды. Выбор хранится в настройках источника как список «название — адрес». */
function OvalFeeds({ feeds, state, onChange, onFirst }: { feeds: { name: string; url: string }[]; state: Record<string, { definitions: number | null; at: string | null; error: string }>; onChange: (f: { name: string; url: string }[]) => void; onFirst: () => void }) {
  const [cat, setCat] = useState<OvalFeedInfo[] | null>(null); const [err, setErr] = useState("");
  const [probe, setProbe] = useState<Record<string, { ok: boolean; error: string; ms: number }> | null>(null); const [probing, setProbing] = useState(false);
  const check = async () => { setProbing(true); setErr(""); try { const r = await api.vdb.ovalProbe(); setProbe(Object.fromEntries(r.items.map((x) => [x.url, x]))); } catch (e) { setErr((e as ApiError).message); } finally { setProbing(false); } };
  useEffect(() => { api.vdb.ovalCatalog().then((r) => setCat(r.items)).catch((e) => setErr((e as ApiError).message)); }, []);
  const known = new Set((cat ?? []).map((c) => c.url));
  const chosen = new Set(feeds.map((f) => f.url));
  const custom = feeds.filter((f) => !known.has(f.url));
  const pick = (urls: Set<string>) => { const next = (cat ?? []).filter((c) => urls.has(c.url)).map((c) => ({ name: c.name, url: c.url })); if (next.length && !feeds.length) onFirst(); onChange([...next, ...custom]); };
  const toggle = (c: OvalFeedInfo) => { const u = new Set(chosen); if (u.has(c.url)) u.delete(c.url); else u.add(c.url); pick(u); };
  const groups = [...new Set((cat ?? []).map((c) => c.group))];
  const total = (cat ?? []).filter((c) => chosen.has(c.url)).reduce((a, c) => a + c.size, 0);
  const nSel = (cat ?? []).filter((c) => chosen.has(c.url)).length;
  return (
    <fieldset className="oval-feeds"><legend>Фиды OVAL</legend>
      {err && <div className="alert error"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {cat && <>
        <div className="row wrap">
          <button type="button" className="btn mini" onClick={() => pick(new Set(cat.map((c) => c.url)))}>Выбрать все</button>
          <button type="button" className="btn mini" onClick={() => pick(new Set(cat.filter((c) => c.current).map((c) => c.url)))}>Только актуальные выпуски</button>
          <button type="button" className="btn mini" onClick={() => pick(new Set())} disabled={!nSel}>Снять все</button>
          <button type="button" className="btn mini" onClick={check} aria-busy={probing} disabled={probing}>{probing ? "Проверяем…" : "Проверить доступность"}</button>
          {probe && <button type="button" className="btn mini" onClick={() => pick(new Set(cat.filter((c) => probe[c.url]?.ok).map((c) => c.url)))}>Выбрать только доступные</button>}
          <span className="muted small">Выбрано {nSel} из {cat.length} · ≈ {mb(total)} архивов (в разобранном виде больше)</span>
        </div>
        <div className="oval-groups">
          {groups.map((g) => { const items = cat.filter((c) => c.group === g); const n = items.filter((c) => chosen.has(c.url)).length; return (
            <div key={g} className="oval-group">
              <label className="check oval-g"><input type="checkbox" checked={n === items.length} ref={(el) => { if (el) el.indeterminate = n > 0 && n < items.length; }} onChange={() => { const u = new Set(chosen); items.forEach((c) => (n === items.length ? u.delete(c.url) : u.add(c.url))); pick(u); }} /><span className="check-body"><b>{g}</b> <span className="muted small">({n}/{items.length})</span></span></label>
              {items.map((c) => <label key={c.id} className="check oval-f"><input type="checkbox" checked={chosen.has(c.url)} onChange={() => toggle(c)} /><span className="check-body">{c.name} <span className="muted small">· {mb(c.size)}{c.current ? "" : " · выпуск снят с поддержки"}</span>{feedMark(c, probe, state)}</span></label>)}
            </div>); })}
        </div>
      </>}
      {probe && cat && <div className="muted small" role="status">Доступно с сервера {cat.filter((c) => probe[c.url]?.ok).length} из {cat.length}{cat.some((c) => probe[c.url] && !probe[c.url].ok) ? ". Недоступные фиды отмечены ✕ с причиной: если сервер выходит в интернет через прокси, задайте HTTPS_PROXY для служб; некоторые производители закрывают доступ из ряда стран." : "."}</div>}
      {!cat && !err && <div className="muted small">Загрузка списка…</div>}
      <div className="stack-sm">
        <b className="small">Свои фиды</b>
        {custom.map((f, i) => (
          <div key={i} className="row wrap">
            <label>Название<input value={f.name} maxLength={60} onChange={(e) => onChange(feeds.map((x) => (x === f ? { ...x, name: e.target.value } : x)))} placeholder="например, my-distro" /></label>
            <label>Адрес (https://…, XML, .bz2 или .gz)<input className="mono" value={f.url} onChange={(e) => onChange(feeds.map((x) => (x === f ? { ...x, url: e.target.value } : x)))} /></label>
            <button type="button" className="btn mini ghost danger" aria-label="Удалить фид" onClick={() => onChange(feeds.filter((x) => x !== f))}><Icon name="trash" size={15} /></button>
          </div>))}
        <button type="button" className="btn mini" onClick={() => onChange([...feeds, { name: "", url: "" }])}><Icon name="plus" size={15} />Добавить свой фид</button>
      </div>
      <span className="help">Отметьте дистрибутивы, которые есть в вашей инфраструктуре. Загружаются определения vulnerability/patch с CVE; хранятся отдельно от записей баз уязвимостей и не запускают пересчёт находок по программам. Размер указан для архивов; повторная загрузка идёт условным запросом (изменений нет — файл не скачивается).</span>
    </fieldset>
  );
}

const CHANNEL_NAME: Record<string, string> = { oval: "фиды OVAL", feeds: "ленты JSON 2.0", api: "API", archives: "архивы экосистем", site: "сайт bdu.fstec.ru", file: "файл, загруженный вручную", cisa: "cisa.gov", github: "GitHub cisagov/kev-data", supplement: "дополнения" };
const YEARS: [number, string][] = [[1, "текущий год"], [2, "2 года"], [3, "3 года"], [5, "5 лет"], [10, "10 лет"], [30, "всё (с 2002 года)"]];
const ECO_MB: Record<string, number> = { Debian: 75, Ubuntu: 755, Alpine: 4, "Red Hat": 26, AlmaLinux: 6, "Rocky Linux": 5, SUSE: 46, openSUSE: 21, Linux: 56, Go: 12, PyPI: 35, npm: 209, Maven: 10, NuGet: 3, Packagist: 10, RubyGems: 5, "crates.io": 3 };
const COMMON_ECO = ["Debian", "Ubuntu", "Alpine", "Red Hat", "AlmaLinux", "Rocky Linux", "SUSE", "openSUSE", "Linux", "Go", "PyPI", "npm", "Maven", "NuGet", "Packagist", "RubyGems", "crates.io"];

function SourceCard({ s, ecosystems, onChanged }: { s: VdbSourceInfo; ecosystems: string[]; onChanged: () => void }) {
  const [enabled, setEnabled] = useState(s.enabled); const [hours, setHours] = useState(s.interval_hours); const [st, setSt] = useState<Record<string, unknown>>(s.settings);
  useEffect(() => { setEnabled(s.enabled); }, [s.enabled]);
  const [key, setKey] = useState(""); const [clearKey, setClearKey] = useState(false);
  const [saving, setSaving] = useState(false); const [toast, show] = useToast(); const [confirm, setConfirm] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const dirty = enabled !== s.enabled || hours !== s.interval_hours || JSON.stringify(st) !== JSON.stringify(s.settings) || !!key || clearKey;
  const [label, tone] = STATUS[s.status] ?? [s.status, ""];
  const save = async () => {
    if (ovaldb && url) {
      try {
        const parsed = new URL(url);
        if (parsed.protocol !== "https:" || parsed.username || parsed.password || /[?#]/.test(url)) throw new Error();
      } catch {
        show("Укажите HTTPS-адрес файла без учётных данных, параметров и фрагмента.", "error");
        return;
      }
    }
    setSaving(true);
    try { await api.vdb.updateSource(s.key, { enabled, interval_hours: hours, settings: st, ...(key ? { api_key: key } : clearKey ? { api_key: "" } : {}) }); setKey(""); setClearKey(false); show("Настройки источника сохранены"); onChanged(); }
    catch (e) { show((e as ApiError).message, "error"); } finally { setSaving(false); }
  };
  const run = async () => { try { await api.vdb.sync(s.key); show("Загрузка поставлена в очередь"); onChanged(); } catch (e) { show((e as ApiError).message, "error"); } };
  const [uploading, setUploading] = useState(false);
  const source = s.key;
  const json = source === "eol" || source === "kev";
  const ovaldb = source === "ovaldb";
  const url = String(st.url ?? "").trim();
  const upload = async (f: File | undefined) => {
    if (!f || !s.upload || uploading || (source !== "bdu" && !json && !ovaldb)) return;
    if (ovaldb && f.size > 128 * 1024 * 1024) { show("Файл больше 128 МБ", "error"); return; }
    if (json && f.size > 16 * 1024 * 1024) { show("Файл больше 16 МБ", "error"); return; }
    setUploading(true);
    try {
      const r = await api.vdb.upload(f, source);
      show(`Файл получен (${Math.round(r.bytes / 1024)} КБ), разбор поставлен в очередь`); onChanged();
    } catch (e) { show((e as ApiError).message, "error"); }
    finally { setUploading(false); }
  };
  const set = (k: string, v: unknown) => setSt({ ...st, [k]: v });
  const eco = (st.ecosystems as string[] | undefined) ?? [];
  return (
    <section className="card vdb-source">
      <div className="card-head"><h2>{s.title}</h2><span className={`badge ${tone}`}>{s.enabled || ovaldb ? label : "выключен"}</span><div className="spacer" />
        <a className="small" href={s.url} target="_blank" rel="noopener noreferrer">{s.url.replace("https://", "")}<Icon name="external" size={12} className="ext" /></a></div>
      <p className="muted small">{s.terms}</p>
      <div className="vdb-state">
        <div><span className="l">Последняя успешная загрузка</span><b>{s.last_ok_at ? fmt(s.last_ok_at) : "—"}</b></div>
        <div><span className="l">Записей</span><b>{num(s.records)}</b></div>
        <div><span className="l">Длительность</span><b>{s.last_duration_ms != null ? `${(s.last_duration_ms / 1000).toFixed(1)} с` : "—"}</b></div>
        <div><span className="l">Канал</span><b>{s.channel ? CHANNEL_NAME[s.channel] ?? s.channel : "—"}</b></div>
        <div><span className="l">Режим</span><b>{s.mode === "full" ? "полная выгрузка, замена после проверки" : "первая загрузка — замена после проверки, затем только изменения"}</b></div>
      </div>
      {s.status === "running" && <div className="alert info" role="status"><span className="spin accent" /><div className="alert-body"><b>Этап:</b> {s.progress ?? "Выполняется загрузка…"}{s.last_started_at && <span className="muted small"> · идёт {Math.max(0, Math.round((Date.now() - new Date(s.last_started_at).getTime()) / 1000))} с</span>}</div></div>}
      {s.requested && s.status !== "running" && <div className={`alert ${s.requested_at && Date.now() - new Date(s.requested_at).getTime() > 600000 ? "warn" : "info"}`} role="status"><Icon name="clock" /><div className="alert-body">Загрузка в очереди{s.requested_at ? ` с ${dt(s.requested_at)}` : ""}: фоновая служба начнёт её в течение минуты.
          {s.requested_at && Date.now() - new Date(s.requested_at).getTime() > 600000 ? " Ожидание дольше обычного — проверьте журнал ниже: возможно, служба перезапускается или недоступна." : ""}</div></div>}
      {s.attempts.length > 0 && <details className="disclosure" open={!!s.last_error}><summary>Попытки последней загрузки ({s.attempts.length})</summary>
        <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Канал</th><th>Результат</th><th className="num">Записей</th><th className="num">с</th><th>Причина</th></tr></thead>
          <tbody>{s.attempts.map((a, i) => <tr key={i}><td>{a.title}</td><td>{a.ok ? <span className="badge ok">успех</span> : <span className="badge err">ошибка</span>}</td><td className="num">{num(a.records)}</td><td className="num">{(a.ms / 1000).toFixed(1)}</td><td className="small">{a.error || "—"}</td></tr>)}</tbody></StaticTable></div>
        <p className="muted small">Каналы пробуются по порядку: при ошибке первого загрузка продолжается вторым; действующая база заменяется только после полной проверки.</p></details>}
      {s.last_error && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body"><b>Последняя ошибка:</b> {s.last_error}{s.records > 0 && <> Используется последняя корректная копия ({num(s.records)} записей).</>}</div></div>}
      <div className="form">
        <div className="cols">
          <label className="check"><input type="checkbox" className="switch" checked={enabled} disabled={ovaldb && !url} onChange={(e) => setEnabled(e.target.checked)} /><span className="check-body">{ovaldb ? "Обновлять по расписанию" : "Использовать источник"}</span></label>
          <label>Обновлять<select value={hours} disabled={ovaldb && !url} onChange={(e) => setHours(Number(e.target.value))}>{INTERVALS.map(([h, l]) => <option key={h} value={h}>{l}</option>)}{!INTERVALS.some(([h]) => h === hours) && <option value={hours}>каждые {hours} ч</option>}</select></label>
        </div>
        {ovaldb && <label>Адрес выгрузки OVALdb (необязательно)
          <input type="url" className="mono" autoComplete="off" value={String(st.url ?? "")} onChange={(e) => {
            set("url", e.target.value);
            if (!e.target.value.trim()) setEnabled(false);
          }} />
          <span className="help">Для автоматической загрузки укажите HTTPS-адрес файла без логина, пароля, параметров и фрагмента. Без адреса загрузите OVAL Definitions XML до 128 МБ вручную. Сверка по CVE носит справочный характер.</span>
        </label>}
        {s.key === "nvd" && <div className="cols">
          <label>Глубина истории<select value={Number(st.years_back ?? 3)} onChange={(e) => set("years_back", Number(e.target.value))}>{YEARS.map(([y, l]) => <option key={y} value={y}>{l}</option>)}</select>
            <span className="help">Первая загрузка — официальные ленты по годам (потоком, без сотен тысяч запросов): год ≈ 25–30 МБ в сжатом виде; файл скачивается, проверяется по контрольной сумме NIST, разбирается потоком (память не растёт с размером) и сразу удаляется. Более старые эксплуатируемые CVE догружаются по одной. Глубину можно увеличить позже: недостающие годы будут добавлены.</span></label>
          <label>Ключ API NVD (запасной канал) {s.secret_set && !clearKey && <span className="badge ok">задан</span>}<input type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} placeholder={s.secret_set ? "оставьте пустым, чтобы не менять" : "необязательно"} />
            <span className="help">Нужен только запасному каналу API 2.0: без ключа NVD разрешает 5 запросов за 30 секунд, с ключом — 50. {s.secret_set && <button type="button" className="link-btn" onClick={() => setClearKey(!clearKey)}>{clearKey ? "Не удалять ключ" : "Удалить ключ"}</button>}</span></label></div>}
        {s.key === "osv" && <>
          <fieldset className="qr-sections"><legend>Экосистемы OSV</legend><div className="row wrap">{[...COMMON_ECO.filter((e) => ecosystems.includes(e)), ...ecosystems.filter((e) => !COMMON_ECO.includes(e))].map((e) => <label key={e} className="check"><input type="checkbox" checked={eco.includes(e)} disabled={!!st.all_ecosystems}
            onChange={(ev) => set("ecosystems", ev.target.checked ? [...eco, e] : eco.filter((x) => x !== e))} />{e}{ECO_MB[e] && <span className="muted small"> {ECO_MB[e]} МБ</span>}</label>)}</div>
            <span className="help">Для каждой выбранной экосистемы скачивается архив (Debian ≈ 80 МБ), затем — только изменённые записи (modified_id.csv). Linux-пакеты сверяются с исправлениями дистрибутива, включая переносимые. Архив удаляется сразу после разбора; на диске нужно места не меньше размера самого большого архива.</span></fieldset>
          <label className="check"><input type="checkbox" className="switch" checked={!!st.all_ecosystems} onChange={(e) => set("all_ecosystems", e.target.checked)} /><span className="check-body">Вся база OSV одним архивом (≈ 2,8 ГБ; нужно не менее 4 ГБ свободного места, загрузка и разбор — около часа)</span></label>
        </>}
        {s.key === "oval" && <>
          <OvalFeeds feeds={((st.feeds as { name: string; url: string }[] | undefined) ?? [])} state={s.feed_state ?? {}} onChange={(f) => set("feeds", f)} onFirst={() => { if (!enabled) setEnabled(true); }} />
        </>}
        {json && s.upload && <p className="muted small">Для сервера без доступа в интернет перенесите <a href={source === "kev" ? "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" : "https://endoflife.date/api/v1/products/full"} target="_blank" rel="noopener noreferrer">полный JSON {source === "kev" ? "CISA KEV" : "endoflife.date"}</a> с другого компьютера. Размер до 16 МБ. Проверка файла проходит в фоне, расписание сохраняется.</p>}
        {s.key === "bdu" && <>
          <label>Адрес XML-выгрузки<input className="mono" value={String(st.url ?? "")} onChange={(e) => set("url", e.target.value)} /><span className="help">Если сервер не имеет доступа к сайту БДУ, скачайте выгрузку вручную и загрузите файл ниже.</span></label>
          <label className="check"><input type="checkbox" className="switch" checked={st.verify_tls !== false} onChange={(e) => set("verify_tls", e.target.checked)} /><span className="check-body">Проверять сертификат сайта</span></label>
          <label className="check"><input type="checkbox" className="switch" checked={st.builtin_ca !== false} onChange={(e) => set("builtin_ca", e.target.checked)} disabled={st.verify_tls === false} /><span className="check-body">Доверять корневому и промежуточному сертификатам Минцифры России (поставляются с приложением; применяются только к этому источнику)</span></label>
          <p className="muted small">Сертификат bdu.fstec.ru выдан удостоверяющим центром Минцифры, которого нет в системных хранилищах, а сервер не присылает промежуточный сертификат — без этих сертификатов проверка TLS не проходит. Дополнительные сертификаты можно добавить в «LDAPS → Сертификаты CA». Сайт может быть недоступен из-за границы: тогда скачайте файл на другом компьютере и загрузите его кнопкой ниже.</p>
        </>}
        <div className="form-actions">
          <button type="button" className="btn primary" onClick={save} aria-busy={saving} disabled={!dirty}><span>Сохранить</span></button>
          <button type="button" className="btn" onClick={run} disabled={s.status === "running" || s.requested || uploading || (ovaldb && (!url || dirty))}><Icon name="refresh" />Обновить сейчас</button>
          {s.upload && <><input ref={file} type="file" accept={json ? ".json,application/json" : ovaldb ? ".xml" : ".xml,.zip"} hidden onChange={(e) => { void upload(e.target.files?.[0]); e.target.value = ""; }} />
            <button type="button" className="btn" onClick={() => file.current?.click()} disabled={s.status === "running" || s.requested || uploading} aria-busy={uploading}><Icon name="upload" />{json ? "Загрузить JSON" : ovaldb ? "Загрузить XML" : "Загрузить файл выгрузки"}</button></>}
          {s.can_restore && <button type="button" className="btn ghost" onClick={() => setConfirm(true)}>Вернуть предыдущую копию</button>}
          {dirty && <span className="badge warn">есть несохранённые изменения</span>}
        </div>
      </div>
      {s.runs.length > 0 && <details className="disclosure"><summary>История загрузок</summary>
        <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Начало</th><th>Запуск</th><th>Канал</th><th>Результат</th><th className="num">Получено</th><th className="num">Изменено</th><th className="num">с</th></tr></thead>
          <tbody>{s.runs.map((r, i) => <tr key={i}><td className="nowrap">{fmt(r.started_at)}</td><td>{{ schedule: "по расписанию", manual: "вручную", file: "из файла" }[r.trigger] ?? r.trigger}</td><td className="small">{r.channel ? CHANNEL_NAME[r.channel] ?? r.channel : "—"}</td>
            <td>{r.status === "ok" ? <span className="badge ok">успех</span> : r.status === "running" ? <span className="badge accent">идёт</span> : <span className="badge err" title={r.error ?? ""}>ошибка</span>}{r.error && <span className="sub small">{r.error.slice(0, 120)}</span>}</td>
            <td className="num">{num(r.fetched)}</td><td className="num">{num(r.changed)}</td><td className="num">{r.duration_ms != null ? (r.duration_ms / 1000).toFixed(1) : "—"}</td></tr>)}</tbody></StaticTable></div></details>}
      {confirm && <ConfirmDialog title="Вернуть предыдущую копию?" confirmLabel="Вернуть" danger={false} body={<p>Действующие данные источника «{s.title}» будут заменены предыдущей полной копией; текущая останется как резервная.</p>}
        onClose={() => setConfirm(false)} onConfirm={async () => { try { await api.vdb.restore(s.key); show("Предыдущая копия возвращена"); onChanged(); } catch (e) { show((e as ApiError).message, "error"); } }} />}
      {toast}
    </section>
  );
}

function Mappings() {
  const [items, setItems] = useState<VdbMapping[] | null>(null);
  const [toast, show] = useToast();
  const load = useCallback(() => api.vdb.mappings().then((r) => setItems(r.items)).catch(() => setItems([])), []);
  useEffect(() => { void load(); }, [load]);
  const [f, setF] = useState({ vendor: "", product: "", catalog: "", action: "map" as "map" | "exclude" });
  const [sug, setSug] = useState<{ key: string; name: string; publisher: string }[]>([]);
  useEffect(() => { const t = window.setTimeout(() => { if (f.catalog.length > 1) api.vdb.suggest(f.catalog).then((r) => setSug(r.items)).catch(() => setSug([])); else setSug([]); }, 250); return () => window.clearTimeout(t); }, [f.catalog]);
  const add = async () => { try { await api.vdb.addMapping({ vendor_key: f.vendor, product: f.product, catalog_key: f.catalog, action: f.action }); setF({ ...f, vendor: "", product: "", catalog: "" }); show("Решение сохранено"); void load(); } catch (e) { show((e as ApiError).message, "error"); } };
  return (
    <section className="card">
      <div className="card-head"><h2>Сопоставление продуктов</h2></div>
      <p className="muted small">Автоматическое сопоставление ищет продукт по названию и производителю. Здесь можно указать, что продукт из базы уязвимостей — это продукт каталога (например, oracle / jre → Java), или исключить ложное совпадение. Решения сохраняются при обновлении базы и приложения; результаты пересчитываются автоматически.</p>
      <div className="form"><div className="cols vdb-map-form">
        <label>Производитель (CPE)<input className="mono" value={f.vendor} onChange={(e) => setF({ ...f, vendor: e.target.value })} placeholder="oracle" /></label>
        <label>Продукт (CPE или пакет)<input className="mono" value={f.product} onChange={(e) => setF({ ...f, product: e.target.value })} placeholder="jre" /></label>
        <label>Продукт каталога<input value={f.catalog} onChange={(e) => setF({ ...f, catalog: e.target.value })} list="vdb-sug" placeholder="ключ или название" /><datalist id="vdb-sug">{sug.map((x) => <option key={x.key} value={x.key}>{x.name}</option>)}</datalist></label>
        <label>Действие<select value={f.action} onChange={(e) => setF({ ...f, action: e.target.value as "map" | "exclude" })}><option value="map">Считать этим продуктом</option><option value="exclude">Исключить как ложное</option></select></label></div>
        <div className="form-actions"><button type="button" className="btn" onClick={add} disabled={!f.product.trim() || !f.catalog.trim()}><Icon name="plus" />Добавить</button></div></div>
      <div className="table-scroll" tabIndex={0} role="region" aria-label="Сопоставление продуктов">
        {!items ? <SkelRows rows={3} cols={4} /> : (
          <StaticTable className="table compact"><thead><tr><th>Производитель / продукт</th><th>Действие</th><th>Продукт каталога</th><th className="hide-sm">Кто и когда</th><th><span className="sr-only">Удалить</span></th></tr></thead>
            <tbody>{items.map((m) => <tr key={m.id}><td className="mono">{m.vendor_key || "*"} / {m.product_key}</td><td>{m.action === "map" ? <span className="badge ok">считать</span> : <span className="badge warn">исключить</span>}</td><td className="mono">{m.catalog_key}</td>
              <td className="small hide-sm">{m.created_by} · {fmt(m.created_at)}</td><td className="actions"><button className="btn mini ghost icon" aria-label="Удалить решение" onClick={async () => { if (!window.confirm("Удалить решение о сопоставлении?")) return; try { await api.vdb.removeMapping(m.id); void load(); } catch (x) { window.alert((x as Error).message); } }}><Icon name="trash" size={15} /></button></td></tr>)}
              {!items.length && <tr><td colSpan={5}><Empty icon="sliders" title="Решений нет">Сопоставление работает автоматически; добавляйте решения, если находите ложные или пропущенные совпадения.</Empty></td></tr>}</tbody></StaticTable>)}
      </div>
      {toast}
    </section>
  );
}
