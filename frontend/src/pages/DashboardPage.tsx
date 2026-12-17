import { StaticTable } from "../components/TableSort";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, isSecurity, type ApiError, type Job, type OvLicenseGroup, type OvMetric, type Overview, type OvSource } from "../api";
import { NoSource, type Ctx } from "../App";
import { HBars, Trend } from "../components/Charts";
import { CountButton, ReportButton } from "../components/FilterBar";
import { HostsDrawer, type DrawerHost, type PanelQuery } from "../components/HostsDrawer";
import { Icon } from "../components/Icons";
import { usePanel, type Chunk } from "../components/Infinite";
import { QuickReportPanel } from "../components/QuickReport";
import { PageHead, Segmented, Spectrum } from "../components/ui";
import { fmt, fmtDate, num } from "../util";

export const JOB_STATUS: Record<string, [string, string]> = { queued: ["в очереди", ""], running: ["формируется", "accent"], done: ["готов", "ok"], failed: ["ошибка", "err"], cancelled: ["отменён", "warn"] };

const PERIODS = [7, 30, 60, 90];
const NO_DATA = <span className="empty-v">Нет данных</span>;
function pct(n: number, of: number) {
  const value = Math.round(100 * n / of);
  if (!value && n > 0) return "<1%";
  if (value === 100 && n < of) return ">99%";
  return `${value}%`;
}

interface Row { key: string; label: string; value: number | null; metric?: OvMetric; hint?: string; tone?: "bad" | "warn" | "ok"; to?: string; text?: string; base?: number; swatch?: string }

/** Показатель в карточке: число открывает боковую панель с устройствами, ссылка — раздел; нет достоверных данных — «Нет данных». */
function KpiRow({ r, onOpen, big, loading }: { r: Row; onOpen: (m: OvMetric, label: string) => void; big?: boolean; loading?: boolean }) {
  const val = r.text ?? (r.value === null ? null : num(r.value));
  const body = (
    <>
      {r.swatch && <i className="ov-swatch" aria-hidden style={{background: r.swatch}} />}
      <span className="kpi-l">{r.label}{r.hint && <span className="kpi-h">{r.hint}</span>}</span>
      {r.value !== null && !!r.base && <span className="ov-fraction" aria-hidden>
        <span className="ov-meter"><i className={r.tone} style={{width: `${Math.min(100, 100 * r.value / r.base)}%`, minWidth: r.value > 0 ? 1 : 0}} /></span>
        {pct(r.value, r.base)}
      </span>}
      <span className={`kpi-v ${r.tone ? `t-${r.tone}` : ""} ${r.value === 0 && r.tone ? "zero" : ""}`}>{val === null ? (loading ? <span className="skel skel-v" /> : NO_DATA) : val}</span>
    </>
  );
  if (r.metric && (r.value || (r.metric === "kes_patch" && !loading))) return <li><button type="button" className={`kpi ${big ? "kpi-big" : ""}`} onClick={() => onOpen(r.metric!, r.label)} aria-label={`${r.label}: ${val ?? "Нет данных"}. Показать устройства`} aria-description={[r.hint, r.base && r.value !== null ? pct(r.value, r.base) : null].filter(Boolean).join(" ")}>{body}</button></li>;
  if (r.to && r.value !== null) return <li><Link className={`kpi ${big ? "kpi-big" : ""}`} to={r.to}>{body}</Link></li>;
  return <li><div className={`kpi static ${big ? "kpi-big" : ""}`}>{body}</div></li>;
}

function KpiCard({ title, sub, rows, onOpen, children, big, loading }: { title: string; sub?: string; rows: Row[]; onOpen: (m: OvMetric, label: string) => void; children?: React.ReactNode; big?: boolean; loading?: boolean }) {
  return (
    <section className="ov-card" aria-label={title}>
      <header className="ov-head"><h2>{title}</h2>{sub && <span>{sub}</span>}</header>
      <ul className="kpi-list">{rows.map((r, i) => <KpiRow key={r.key} r={r} onOpen={onOpen} big={big && i === 0} loading={loading} />)}</ul>
      {children}
    </section>
  );
}

const STATE_RU: Record<OvLicenseGroup["state"], string> = { active: "действует", expiring: "скоро истекает", expired: "истекла", unknown: "срок не указан", perpetual: "бессрочная" };

function KesPatchHelp() {
  return <details className="ov-method">
    <summary className="row"><Icon name="info" size={14} />Проверка конфликта KES</summary>
    <div className="ov-method-body">
      <p>Показатель учитывает события KSC за выбранный период. В группе Defender показываются события несовместимости, в которых назван этот продукт. Проверьте результат последней установки на устройстве и список приложений в журнале KES.</p>
      <p>Проверьте режим Defender в PowerShell <code>Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled</code>.</p>
      <p><b>Windows 10 и 11.</b> Проверьте регистрацию KES в «Безопасности Windows» и режим Defender. Параметр <code>DisableAntiSpyware</code> устарел для современных систем. <a href="https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/security-malware-windows-defender-disableantispyware" target="_blank" rel="noopener noreferrer">Документация Microsoft</a></p>
      <p><b>Windows Server.</b> Для серверов под управлением Defender for Endpoint проверьте возможность пассивного режима. Если конфликт подтверждён, KES работает и удаление согласовано, на Windows Server 2019 и новее доступна команда <code>Uninstall-WindowsFeature -Name Windows-Defender</code>. После удаления требуется перезагрузка.</p>
      <p><a href="https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility" target="_blank" rel="noopener noreferrer">Совместимость антивирусов по документации Microsoft</a></p>
    </div>
  </details>;
}

const KIND_METRICS: OvMetric[] = ["servers", "workstations"];

export function OverviewHostsDrawer({ ctx, source, days, metric, title, canReport, onClose }: {
  ctx: Ctx; source?: OvSource; days: number; metric: OvMetric; title: string; canReport: boolean; onClose: () => void;
}) {
  const [report, setReport] = useState<PanelQuery | null>(null);
  const multiSource = !source && ctx.all;
  const scope = source?.id ?? (multiSource ? "all" : ctx.current?.id);
  const sourceIds = multiSource ? ctx.sources.map((s) => s.id) : scope ? [scope] : [];
  const scopeKey = sourceIds.join(",");
  if (!scope) return null;
  return <>
    <HostsDrawer title={title} lede={<>{[source?.name ?? (multiSource ? "Все источники" : ctx.current?.name), metric === "total" || metric === "never" ? "" : `период ${days} сут`].filter(Boolean).join(" · ")}
      {metric === "other_os" && <><br />По названию ОС не видно, сервер это или рабочая станция. {ctx.me.user.is_admin ? <><Link to="/inventory/settings?tab=names">Задать правило по имени</Link></> : "Администратор может задать правило по имени."}</>}</>}
      foot={source?.snapshot ? `Число в таблице источников сохранено по состоянию на ${fmt(source.synced_at)}. Здесь показана актуальная выборка этого источника.` : undefined}
      listKey={`ov:${scopeKey}:${metric}`} deps={[metric, days, scopeKey]} search="Имя компьютера или адрес" multiSource={multiSource} activityDays={days}
      sortKeys={{ name: "name", os: "os", group: "group", online: "online", source: "source", last_connected: "last_connected" }}
      fetchPage={async (offset, limit, q) => {
        const r = await api.overviewHosts(metric, days, offset, limit, q.q, q.sort, q.desc, scope);
        return { items: r.items.map((h) => ({ ...h, id: `${h.source_id}:${h.host_id}`, source_id: multiSource || (source && source.id !== ctx.current?.id) ? h.source_id : undefined,
          days_since_connection: h.days_since_connection ?? undefined,
          hostNote: h.kind_rule && KIND_METRICS.includes(metric) ? <span className="sub">по правилу имени <span className="mono">{h.kind_rule}</span></span> : h.patch_issue && <span className="sub" title={h.patch_issue.evidence}>
            {h.patch_issue.classification === "confirmed" ? "Конфликт с Defender" : "Причина требует проверки"}
            {h.patch_issue.at && <span className="sub">Событие {fmt(h.patch_issue.at)}</span>}
          </span> })), total: r.total,
          sourceErrors: r.errors?.map(({ name, error }) => error ? `${name} — ${error}` : name) } as Chunk<DrawerHost>;
      }}
      report={canReport ? { onClick: setReport } : null} onClose={onClose} />
    {report && <QuickReportPanel kind="quick_overview" title={`Сводка: ${title}`} options={{ scope: false }}
      params={{ days, metric, q: report.q, host_sort: report.sort, host_desc: report.desc }} sourceIds={sourceIds} activityDays={days} canReport={canReport} onClose={() => setReport(null)} />}
  </>;
}

function useKrbtgtSignal(userId: string | null, refresh: number): Row | null {
  const [state, setState] = useState<{ userId: string; data?: Awaited<ReturnType<typeof api.adaudit.krbtgt>> }>();
  useEffect(() => {
    if (!userId) return;
    let active = true;
    api.adaudit.krbtgt().then((data) => { if (active) setState({ userId, data }); })
      .catch(() => { if (active) setState({ userId }); });
    return () => { active = false; };
  }, [userId, refresh]);
  const data = state?.userId === userId ? state?.data : undefined;
  const health = data?.krbtgt;
  if (!data?.run_id || health?.status !== "overdue" || health.age_days === null) return null;
  return {
    key: "krbtgt",
    label: "Пароль KRBTGT",
    value: health.age_days,
    text: `${num(health.age_days)} дн.`,
    tone: "bad",
    hint: [health.password_set_at ? `смена ${fmtDate(health.password_set_at)}` : "", data.domain].filter(Boolean).join(" · "),
    to: `/adaudit?run=${encodeURIComponent(data.run_id)}&tab=findings&code=krbtgt_overdue`,
  };
}

export default function DashboardPage({ ctx }: { ctx: Ctx }) {
  const [days, setDays] = useState<number>(() => { try { const v = Number(localStorage.getItem("kc:ov-days")); return PERIODS.includes(v) ? v : 30; } catch { return 30; } });
  const scope = ctx.all ? "all" : ctx.current?.id;
  const scopeKey = ctx.all ? ctx.sources.map((s) => s.id).sort().join(",") : scope;
  const request = useRef(0);
  const [answer, setAnswer] = useState<{ key: string | undefined; days: number; data: Overview } | null>(null);
  const d = answer?.key === scopeKey && answer?.days === days ? answer.data : null;
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [panel, setPanel] = usePanel<{ metric: OvMetric; title: string; days?: number; source?: OvSource }>("overview");
  const [report, setReport] = useState(false);
  const [recent, setRecent] = useState<Job[]>([]);
  const [domainRefresh, setDomainRefresh] = useState(0);
  const krbtgt = useKrbtgtSignal(isSecurity(ctx.me.user.role) ? ctx.me.user.id : null, domainRefresh);
  const canReport = ctx.me.user.role !== "viewer";
  const load = useCallback(async (refresh = false) => {
    if (!scope) return;
    const seq = ++request.current;
    setBusy(true);
    setErr("");
    try {
      const data = await api.overview(days, refresh, scope);
      if (request.current === seq) setAnswer({ key: scopeKey, days, data });
    } catch (e) {
      if (request.current === seq) setErr((e as ApiError).message);
    } finally {
      if (request.current === seq) setBusy(false);
    }
  }, [scope, scopeKey, days]);
  useEffect(() => { void load(); return () => { request.current += 1; }; }, [load]);
  useEffect(() => { api.reports.list(!ctx.all).then((r) => setRecent(r.items.slice(0, 4))).catch(() => setRecent([])); }, [ctx.all]);
  const pick = (v: number) => { setDays(v); try { localStorage.setItem("kc:ov-days", String(v)); } catch { /* не запомнится */ } };
  const open = useCallback((metric: OvMetric, title: string, days?: number, source?: OvSource) => setPanel({ metric, title, days, source }), [setPanel]);
  const count = (value: number | undefined, metric: OvMetric, label: string, days?: number, source?: OvSource) =>
    value == null ? num(null) : <CountButton n={value} onClick={() => open(metric, label, days, source)} label={source ? `${source.name} · ${label}` : label} />;
  const multi = ctx.all;
  const t = d?.totals ?? null;
  const sec = d?.security;
  const lic = d?.licenses.totals;
  const eol = sec?.eol;
  const kesPatch = sec?.kes_patch;

  const structure: { key: OvMetric; label: string; value: number; tone?: "muted" }[] = ([
    { key: "servers", label: "Активные серверы", value: t?.servers ?? 0 },
    { key: "workstations", label: "Активные рабочие станции", value: t?.workstations ?? 0 },
    { key: "mobile", label: "Активные мобильные устройства", value: t?.mobile ?? 0 },
    { key: "other_os", label: "Тип не определён", value: t?.other_os ?? 0 },
    { key: "inactive", label: "Неактивные компьютеры", value: t?.inactive ?? 0, tone: "muted" as const },
  ] as const).filter(s => (s.key !== "other_os" && s.key !== "mobile") || s.value > 0);
  const segments = structure.filter(s => s.value > 0);
  const infra: Row[] = [
    { key: "active", label: `Активные за ${days} сут`, value: t ? t.active : null, metric: "active", hint: "От всего парка KSC", base: t?.total },
    ...structure.map((s): Row => ({
      key: s.key, label: s.label, value: t ? s.value : null, metric: s.key, tone: s.tone && "warn",
      swatch: s.value ? s.tone ? "var(--line-strong)" : `var(--sp-${segments.indexOf(s)})` : undefined,
    })),
    { key: "never", label: "Агент ни разу не подключался", value: t?.never ?? null, metric: "never" },
    { key: "total", label: "Всего объектов в KSC", value: t ? t.total : null, metric: "total" },
  ];
  const prot: Row[] = [
    { key: "protected", label: "Защищены", value: t ? t.protected : null, metric: "protected", tone: "ok", hint: "От числа активных" },
    { key: "av", label: "Защита установлена", value: t ? t.av_installed : null, metric: "av_installed" },
    { key: "noav", label: "Без защиты", value: t ? t.no_av : null, metric: "no_av", tone: "bad" },
    { key: "rtp", label: "Защита не работает", value: t ? t.rtp_off : null, metric: "rtp_off", tone: "bad", hint: "KSC сообщает остановку" },
    { key: "bases", label: "Устаревшие базы", value: t ? t.bases_old : null, metric: "bases_old", tone: "warn", hint: "По дате баз" },
    { key: "offline", label: "Нет связи", value: t ? t.offline ?? null : null, metric: "offline", tone: "warn", hint: "Защита может работать" },
    { key: "unknown", label: "Состояние неизвестно", value: t ? t.unknown ?? null : null, metric: "unknown", tone: "warn", hint: "Возможно, ПК выключен" },
    { key: "stale", label: "Давно нет сведений", value: t ? t.stale_info : null, metric: "stale_info", tone: "warn" },
  ];
  const secRows: Row[] = [
    { key: "vhosts", label: "ПК с критическими уязвимостями", value: sec?.hosts_crit ?? null, metric: "crit_vuln", tone: "bad",
      hint: sec?.ext_crit_hosts != null ? `KSC · Отдельно по внешним базам ${num(sec.ext_crit_hosts)}` : "По данным KSC" },
    ...(krbtgt ? [krbtgt] : []),
    { key: "kes-patch", label: "Ошибки обновления KES", metric: "kes_patch",
      value: kesPatch ? kesPatch.confirmed + kesPatch.possible : null,
      hint: kesPatch ? `Defender ${num(kesPatch.confirmed)} · Без уточнения ${num(kesPatch.possible)}` : undefined,
      tone: "warn" },
    { key: "vulns", label: "Критические уязвимости", value: sec?.vulns ?? null, to: "/vulnerabilities", tone: sec?.vulns ? "bad" : undefined, hint: "найдены KSC" },
    { key: "eolos", label: "Устаревшие ОС (EOL)", value: eol && !eol.excluded && eol.os_devices !== undefined ? eol.os_devices : null, metric: "eol_os", tone: eol?.os_devices ? "bad" : undefined, hint: eol?.os_items ? `версий ОС: ${num(eol.os_items)}` : undefined },
    { key: "eolapp", label: "Программы без поддержки", value: eol && !eol.excluded && eol.app_items !== undefined ? eol.app_items : null, to: "/eol", tone: eol?.app_items ? "warn" : undefined, hint: "продуктов и версий" },
    { key: "app-devices", label: "ПК с программами без поддержки", value: eol?.excluded ? null : eol?.app_devices ?? null, metric: "eol_apps", tone: "warn" },
    { key: "pentest", label: "Результаты Pentest", value: d?.pentest ? d.pentest.jobs : null, to: "/pentest", hint: d?.pentest ? `находок: ${num(d.pentest.findings)}${d.pentest.confirmed ? `, подтверждено: ${num(d.pentest.confirmed)}` : ""}` : undefined },
  ];

  if (!ctx.current) return <section className="ov"><NoSource ctx={ctx} />
    {krbtgt && <KpiCard title="Безопасность" rows={[krbtgt]} onOpen={open} />}
  </section>;
  const okSources = d?.sources.filter((s) => !s.duplicate_of) ?? [];
  const lede = (
    <span className="src-line">
      {multi ? <b>Все источники · {d ? d.scope.sources : ctx.sources.length}</b> : <b>{ctx.current.name}</b>}
      {d?.generated_at && <span>Показатели на {fmt(d.generated_at)}</span>}
    </span>
  );
  const selectedPeriod = d?.periods.find(p => p.days === days);
  const periodBars = d?.periods.map((p) => ({ key: String(p.days), label: `${p.days} дней`, value: p.connected, tone: p.days === days ? "protection" : "none", hint: `${num(p.connected)} подключались к KSC за ${p.days} сут` })) ?? [];
  return (
    <section className="ov">
      <PageHead title="Обзор" lede={lede}>
        <Segmented<string> label="Период активности" value={String(days)} onChange={(v) => pick(Number(v))} options={PERIODS.map((p) => [String(p), `${p} дн.`, `Активные за ${p} суток`] as [string, string, string])} />
        <button className="btn" onClick={() => { void load(true); setDomainRefresh((n) => n + 1); }} disabled={busy} aria-busy={busy}><Icon name="refresh" /><span>Обновить</span></button>
        {canReport && <ReportButton onClick={() => setReport(true)} title="Сформировать отчёт «Сводка инфраструктуры» с текущим периодом и источниками" />}
      </PageHead>
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}{d ? " Показаны данные последней успешной загрузки." : " Нажмите «Обновить», чтобы повторить запрос."}</div></div>}
      {d && d.scope.ok === 0 && <div className="alert warn" role="status"><Icon name="alert" /><div className="alert-body">Данные источников сейчас недоступны{d.sources[0]?.error ? `: ${d.sources[0].error}` : ""}. Показатели, которым нужен KSC, не рассчитаны.</div></div>}
      {d && d.scope.ok > 0 && d.scope.ok < d.scope.sources && <div className="alert warn" role="status"><Icon name="alert" /><div className="alert-body">Данные KSC неполные. Получены {num(d.scope.ok)} из {num(d.scope.sources)} источников.</div></div>}
      {d && Object.keys(d.scope.duplicates).length > 0 && <div className="alert info" role="status"><Icon name="info" /><div className="alert-body">Подключение к одному и тому же KSC добавлено дважды ({Object.entries(d.scope.duplicates).map(([, o]) => o).join(", ")}): в итоги оно входит один раз.</div></div>}

      <div className="ov-board">
        <KpiCard title="Инфраструктура" sub={multi ? "все источники" : undefined} rows={infra} onOpen={open} big loading={!d && !err}>
          {t && t.total > 0 && <div className="ov-composition">
            <Spectrum label="Структура объектов KSC" segs={segments} onToggle={(k) => open(k as OvMetric, d?.labels[k] ?? structure.find(s => s.key === k)?.label ?? k)} legend={false} />
            {d?.extra && <p className="ov-foot">Из {num(t.total)} объектов агент установлен на {count(d.extra.agent_installed, "agent_installed", "Компьютеры с установленным Агентом администрирования")}, защита — на {count(d.extra.av_any, "av_any", "Компьютеры с установленной защитой среди всех объектов")}.</p>}
          </div>}
        </KpiCard>
        <KpiCard title="Антивирусная защита" sub={`за ${days} сут`} rows={prot.map(r => ({ ...r, base: t?.active }))} onOpen={open} big loading={!d && !err}>
          {t && !multi && <p className="ov-foot">Состояние защиты отдельно: <Link to="/protection?kind=server">серверы</Link> · <Link to="/protection?kind=workstation">рабочие станции</Link></p>}
        </KpiCard>
        <KpiCard title="Безопасность" rows={secRows} onOpen={open} big loading={!d && !err}>
          {kesPatch?.incomplete && <p className="ov-note" role="status">Данные об ошибках обновления получены не из всех источников.</p>}
          {!!sec?.snapshot_missing && sec.vulns !== null && <p className="ov-note">Нет расчёта зон для источников: {num(sec.snapshot_missing)}. Данные об уязвимостях неполные.</p>}
          {!!eol?.not_ready && <p className="ov-note">EOL рассчитан не для всех источников. Пропущено: {num(eol.not_ready)}.</p>}
          <KesPatchHelp />
          {sec && sec.vulns === null && <p className="ov-note">Данные об уязвимостях появятся после первого расчёта зон (ночью или в «Зонах ответственности»).</p>}
          {eol?.excluded && <p className="ov-note">EOL исключён из аналитики в настройках.</p>}
        </KpiCard>
        <section className="ov-card ov-trend" aria-label="Динамика активности">
          <header className="ov-head"><h2>Динамика активности</h2><span>окно активности {days} сут</span></header>
          {d ? <Trend key={days} points={d.trend.points} since={d.trend.since} label={`Активные компьютеры за ${days} суток по датам`} /> : <p className="trend-empty">{err ? "Нет данных" : "Загрузка…"}</p>}
        </section>
        <section className="ov-card" aria-label="Активность по периодам">
          <header className="ov-head"><h2>Активность по периодам</h2><span>подключались к KSC</span></header>
          {!d && !err ? <span className="skel skel-text" style={{ width: "80%" }} /> : d?.periods.length ? <HBars label="Активные компьютеры по периодам" rows={periodBars} selected={String(days)} onSelect={(k) => pick(Number(k))} /> : <p className="trend-empty">Нет данных</p>}
          {selectedPeriod && <div className="ov-period-detail" title="Видимость измеряется отдельно от подключения агента. Для показателя «Защищены» нужны также актуальные базы.">
            <p className="ov-foot">За {days} сут · без учёта давности баз</p>
            <dl>
              <div><dt>Видны в сети</dt><dd>{count(selectedPeriod.visible, "visible", `Видны в сети за ${days} сут`, days)}</dd></div>
              <div><dt>Защита работает</dt><dd>{count(selectedPeriod.av_running, "av_running", `Защита работает среди активных за ${days} сут`, days)}</dd></div>
            </dl>
          </div>}

        </section>
        <section className="ov-card" aria-label="Лицензирование">
          <header className="ov-head"><h2>Лицензирование</h2><span>Kaspersky</span></header>
          {!d && !err ? <div className="stack tight">{[70, 55, 60].map((w) => <span key={w} className="skel skel-text" style={{ width: `${w}%` }} />)}</div> : !lic || lic.groups === 0 ? (
            <div className="ov-empty"><b>Нет данных</b><span>KSC не передал сведения о лицензиях или они ещё не прочитаны.{ctx.me.user.is_admin ? <> Можно <Link to="/admin?tab=licenses">внести лицензии вручную</Link>.</> : " Обратитесь к администратору."}</span></div>
          ) : (
            <>
              <ul className="kpi-list">
                <KpiRow r={{ key: "limit", label: "Лимит действующих лицензий", value: lic.limit, hint: lic.shared ? `Общих пулов без повторов: ${lic.shared}` : undefined }} onOpen={open} />
                <KpiRow r={{ key: "used", label: "Использовано", value: lic.used, hint: lic.used === null ? "KSC не сообщает использование" : !lic.complete ? "известно не по всем действующим" : undefined }} onOpen={open} />
                <KpiRow r={{ key: "free", label: "Свободно", value: lic.free, tone: lic.free === 0 ? "bad" : undefined, hint: lic.free === null && lic.valid > 0 ? "использование известно не по всем действующим" : undefined }} onOpen={open} />
                {lic.unknown > 0 && <KpiRow r={{ key: "unk", label: "Срок не указан", value: lic.unknown_limit ?? lic.unknown, tone: "warn", hint: `лицензий: ${lic.unknown}; в лимит действующих не входят` }} onOpen={open} />}
                <KpiRow r={{ key: "exp", label: "Ближайший срок", value: lic.next_expiry || lic.expired ? 0 : null, text: lic.next_expiry ? fmtDate(lic.next_expiry) : lic.expired ? "истёк" : undefined, tone: lic.expired ? "bad" : lic.expiring ? "warn" : undefined, hint: lic.expired ? `истекло: ${lic.expired}${lic.expired_limit ? ` (лимит ${num(lic.expired_limit)})` : ""}` : lic.expiring ? `скоро истекает: ${lic.expiring}` : undefined }} onOpen={open} />
                <KpiRow r={{ key: "share", label: "Доля использования", value: lic.share, text: lic.share === null ? undefined : `${lic.share}%`, tone: lic.share !== null && lic.share >= 95 ? "bad" : lic.share !== null && lic.share >= 85 ? "warn" : undefined }} onOpen={open} />
              </ul>
              {lic.share !== null && <div className="lic-bar" role="img" aria-label={`Использовано ${lic.share}% лицензий`}><i style={{ width: `${Math.min(100, lic.share)}%` }} className={lic.share >= 95 ? "bad" : lic.share >= 85 ? "warn" : ""} /></div>}
              <details className="ov-more">
                <summary>Лицензии по продуктам и источникам ({d!.licenses.groups.length})</summary>
                <div className="table-scroll"><StaticTable className="table compact">
                  <thead><tr><th>Продукт</th><th className="num">Лимит</th><th className="num">Занято</th><th>Срок</th><th>Источник</th></tr></thead>
                  <tbody>{d!.licenses.groups.map((g) => (
                    <tr key={g.key}><td data-sort={g.product}>{g.product}{g.shared && <span className="badge accent" title="Общий пул: лимит учтён один раз, использование — сумма по серверам">общий пул</span>}{g.origin.includes("manual") && <span className="badge" title="Внесено администратором вручную">вручную</span>}
                      {g.notes.map((n) => <span key={n} className="sub">{n}</span>)}</td>
                      <td className="num">{g.limit === null ? "—" : num(g.limit)}</td><td className="num">{g.used === null ? "—" : num(g.used)}</td>
                      <td data-sort={g.expires_at} className={`small ${g.state === "expired" ? "bad-text" : g.state === "expiring" ? "warn-text" : ""}`}>{g.expires_at ? fmtDate(g.expires_at) : "—"}<span className="sub">{STATE_RU[g.state]}</span></td>
                      <td className="small">{g.sources.map((s) => s.name).join(", ")}</td></tr>))}</tbody>
                </StaticTable></div>
              </details>
            </>)}
          {t?.license_expired != null && <ul className="kpi-list ov-expiry">
            <KpiRow r={{ key: "license_expired", label: "ПК с истёкшей лицензией", value: t.license_expired, metric: "license_expired", tone: "bad", hint: "Среди активных по статусу KSC" }} onOpen={open} />
          </ul>}
        </section>
      </div>

      <section className="ov-card ov-sources" aria-label="Источники данных">
        <header className="ov-head">
          <h2>Источники данных</h2>
          {ctx.sources.length > 1 && <Segmented<string> label="Источник" value={multi ? "all" : ctx.current.id} onChange={(v) => ctx.setScope(v)} options={[["all", "Все", "Все источники"], ...ctx.sources.map((s) => [s.id, s.name, s.name] as [string, string, string])]} />}
          <span className="spacer" />
          <details className="ov-method">
            <summary>Как считается</summary>
            <div className="ov-method-body">
              <p><b>Активный компьютер</b> — Агент администрирования подключался к Серверу администрирования за выбранный период (поле <code>tmLastNagentConnected</code>). Это единственный признак активности.</p>
              <p>Отдельно и независимо считаются: <b>виден в сети</b> (последняя видимость), <b>Агент установлен</b>, <b>защитный продукт установлен</b>, <b>защита работает</b> (постоянная защита и состояние продукта) и <b>лицензия</b> (по данным KSC). Один признак не подменяет другой.</p>
              <p><b>Сервер / станция</b> — по правилу имени компьютера, а если правила нет — по названию ОС. Если KSC передаёт только общее название «Linux», тип без правила остаётся неопределённым.{ctx.me.user.is_admin && <> Правила задаются в <Link to="/inventory/settings?tab=names">именах компьютеров</Link>.</>}</p>
              <p><b>Связь и защита</b> — независимые признаки. «Нет связи» — активные за период компьютеры, которых KSC сейчас не видит; это не значит, что защита остановлена. «Защита не работает» — KSC сообщает остановку, приостановку или сбой (у компьютера не на связи учитываются только приостановка и сбой). Если отчёт компьютера без связи похож на остановку — это «Состояние неизвестно»: так выглядит и обычное выключение. «Устаревшие базы» считаются по фактической дате баз. «Без защиты» — KSC сообщает отсутствие антивируса.</p>
              <p><b>Лицензии</b>: ключи не хранятся; один ключ на нескольких KSC (общий пул) считается один раз — лимит общий, использование суммируется. «Лимит действующих лицензий» — только лицензии, действующие сегодня (включая бессрочные); истёкшие остаются в списке, но в сумму не входят, лицензии без указанного срока показаны отдельно. «Свободно» считается, только если использование известно по всем действующим. Объединить лицензии вручную может администратор.</p>
              {d && <StaticTable className="table compact"><caption className="sr-only">Признаки по периодам</caption><thead><tr><th>Период</th><th className="num">Подключались</th><th className="num">Видны в сети</th><th className="num">Защита установлена</th><th className="num">Защита работает</th></tr></thead>
                <tbody>{d.periods.map((p) => <tr key={p.days}><td>{p.days} сут</td><td className="num">{count(p.connected, "active", `Подключались за ${p.days} сут`, p.days)}</td><td className="num">{count(p.visible, "visible", `Видны в сети за ${p.days} сут`, p.days)}</td><td className="num">{count(p.av_installed, "av_installed", `Защита установлена среди активных за ${p.days} сут`, p.days)}</td><td className="num">{count(p.av_running, "av_running", `Защита работает среди активных за ${p.days} сут`, p.days)}</td></tr>)}</tbody></StaticTable>}
            </div>
          </details>
        </header>
        <div className="table-scroll"><StaticTable className="table compact ov-table">
          <thead><tr><th>Источник</th><th className="num">Всего</th><th className="num">Активные</th><th className="num">Серверы</th><th className="num">Станции</th><th className="num">Защищены</th><th className="num">Без защиты</th><th>Лицензии</th><th>Синхронизация</th></tr></thead>
          <tbody>{!d ? <tr><td colSpan={9}>{err ? NO_DATA : <span className="skel skel-text" style={{ width: "60%" }} />}</td></tr> : d.sources.map((s) => {
            const l = s.license;
            const sourceCount = (metric: OvMetric, label: string) => count(s[metric], metric, label, days, s);
            return (
              <tr key={s.id} className={s.duplicate_of ? "muted" : ""}>
                <td>{s.duplicate_of ? <b>{s.name}</b> : <button type="button" className="link-btn strong-link" onClick={() => ctx.setScope(s.id)} title="Показать главную для этого источника">{s.name}</button>}{s.ksc_version && <span className="sub">KSC {s.ksc_version}</span>}{s.duplicate_of && <span className="sub">повторное подключение «{s.duplicate_of}»: в итоги не входит</span>}</td>
                {s.error || s.duplicate_of ? <td colSpan={6} className={s.error ? "bad-text small" : "small"}>{s.error ? `Нет данных: ${s.error}` : ""}</td> : (<>
                  <td className="num">{sourceCount("total", "Всего объектов")}</td><td className="num">{sourceCount("active", "Активные компьютеры")}</td><td className="num">{sourceCount("servers", "Активные серверы")}</td><td className="num">{sourceCount("workstations", "Активные станции")}</td>
                  <td className="num">{sourceCount("protected", "Защищены")}</td><td className={`num ${s.no_av ? "bad-text" : ""}`}>{sourceCount("no_av", "Без защиты")}</td></>)}
                <td className="small">{l && l.limit !== null ? <>{l.used === null ? "—" : num(l.used)} / {num(l.limit)}{l.free !== null && <span className="sub">свободно {num(l.free)}</span>}</> : <span className="muted">нет данных</span>}</td>
                <td className="small nowrap">{s.synced_at ? fmt(s.synced_at) : <span className="muted">—</span>}{s.snapshot && <span className="sub">срез, источник вне выбора</span>}</td>
              </tr>); })}</tbody>
        </StaticTable></div>
        {okSources.length > 0 && <p className="ov-foot">Лицензии по источникам показаны раздельно; в карточке «Лицензирование» общие пулы суммируются без двойного счёта.</p>}
      </section>

      {recent.length > 0 && (
        <nav className="ov-recent" aria-label="Последние отчёты"><span className="muted small">Последние отчёты</span>
          {recent.map((r) => { const [l, c] = JOB_STATUS[r.status] ?? [r.status, ""]; return <Link key={r.id} to={`/reports/${r.id}`} className="ov-rep" title={`${l}, ${fmt(r.created_at)}`}><span className={`dot ${c === "ok" ? "ok" : c === "err" ? "bad" : "off"}`} aria-hidden />{r.title}</Link>; })}
          <Link className="small" to="/reports">Все отчёты</Link></nav>)}

      {panel && <OverviewHostsDrawer key={`${panel.source?.id ?? scopeKey}:${panel.metric}:${panel.days ?? days}`} ctx={ctx} source={panel.source} days={panel.days ?? days} metric={panel.metric} title={panel.title}
        canReport={canReport} onClose={() => setPanel(null)} />}
      {report && <QuickReportPanel kind="quick_overview" title="Сводка инфраструктуры"
        lede="Активные компьютеры, серверы и станции, защита, лицензии и источники данных — с условиями главной страницы" options={{ scope: false }}
        params={{ days }} sourceIds={multi ? ctx.sources.map((s) => s.id) : [ctx.current.id]}
        activityDays={days} canReport={canReport} onClose={() => setReport(false)} />}
      <p className="sr-only" role="status">{d ? `Активных компьютеров за ${days} суток: ${d.totals?.active ?? "нет данных"}` : busy ? "Загрузка" : ""}</p>
    </section>
  );
}
