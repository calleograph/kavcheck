import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, isAnalyst, type DetectionCategory, type DetectionSummary } from "../api";
import type { Ctx } from "../App";
import { DetectionDonut } from "../components/Charts";
import { DeviceLink } from "../components/EolBits";
import { FilterBar } from "../components/FilterBar";
import { Icon } from "../components/Icons";
import { buildQuickReport, downloadReport, QuickReportPanel } from "../components/QuickReport";
import { Empty, SkelRows } from "../components/ui";
import { num, plural } from "../util";

const PERIODS = [
  ["week", "Отчётная неделя"], ["rolling_week", "Последние 7 суток"], ["month", "Последний месяц"],
  ["ten_years", "Последние 10 лет"], ["custom", "Свой период"],
];
const moscow = new Intl.DateTimeFormat("ru-RU", { timeZone: "Europe/Moscow", dateStyle: "short", timeStyle: "short" });
const stamp = (iso: string) => moscow.format(new Date(iso));
const localInput = (ms: number) => new Date(ms + 3 * 3600_000).toISOString().slice(0, 16);
const pct = new Intl.NumberFormat("ru-RU", { style: "percent", maximumFractionDigits: 1 });

function Coverage({ data }: { data: DetectionSummary }) {
  return <details className="disclosure mt">
    <summary>Охват источников · {num(data.coverage.filter((s) => s.complete).length)} из {num(data.coverage.length)}</summary>
    <ul className="rows">{data.coverage.map((s) => <li key={s.source_id}><div className="r-main"><b>{s.source_name}</b>
      <span className="r-sub">{s.from_at && s.until_at ? `Проверен период ${stamp(s.from_at)} — ${stamp(s.until_at)} МСК` : "Сбор ещё не завершён"}</span>
      {s.error && <span className="r-sub warn-text">{s.error}</span>}</div>
      <span className={`badge ${s.complete ? "ok" : "warn"}`}>{s.complete ? "Проверен" : "Неполные данные"}</span>
    </li>)}</ul>
    <p className="muted small">Расчёт использует доступную историю KSC и архив KAV Checker. События, удалённые в KSC до первого сбора, восстановить нельзя.</p>
  </details>;
}

export function DetectionAnalytics({ ctx }: { ctx: Ctx }) {
  const [sp, setSp] = useSearchParams();
  const choice = sp.get("period") || "week";
  const period = PERIODS.some(([k]) => k === choice) ? choice : "week";
  const group = sp.get("ksc_group") || "";
  const category = (sp.get("category") || "") as DetectionCategory | "";
  const scope = sp.get("det_source") || (ctx.all ? "all" : ctx.current!.id);
  const from = sp.get("from") || "", until = sp.get("until") || "";
  const start = from ? `${from}+03:00` : "", end = until ? `${until}+03:00` : "";
  const valid = period !== "custom" || Date.parse(start) < Date.parse(end);
  const [revision, refresh] = useState(0);
  const requestKey = JSON.stringify([period, start, end, group, category, scope, revision]);
  const [answer, setAnswer] = useState<{ key: string; data?: DetectionSummary; error?: string }>();
  const [report, setReport] = useState(false);
  const [download, setDownload] = useState<{ key: string; busy: boolean; message?: string; error?: string }>();
  const data = answer?.key === requestKey ? answer.data : undefined;
  const error = answer?.key === requestKey ? answer.error : undefined;
  const canReport = isAnalyst(ctx.me.user.role);
  const set = (changes: Record<string, string>) => setSp((next) => {
    for (const [k, v] of Object.entries(changes)) { if (v) next.set(k, v); else next.delete(k); }
    return next;
  });

  useEffect(() => {
    if (!valid) return;
    let active = true;
    const range: Record<string, string> = period === "custom" ? { start, end } : { period };
    api.events.detections({ ...range, category, group }, scope)
      .then((result) => { if (active) setAnswer({ key: requestKey, data: result }); })
      .catch((e: Error) => { if (active) setAnswer({ key: requestKey, error: e.message }); });
    return () => { active = false; };
  }, [valid, period, start, end, category, group, scope, requestKey]);

  const choosePeriod = (next: string) => {
    if (next === "custom" && (!from || !until)) {
      const now = Date.now();
      set({ period: next, from: localInput(data ? Date.parse(data.start) : now - 7 * 86400_000),
        until: localInput(data ? Date.parse(data.end) : now) });
    } else set({ period: next });
  };
  const reportParams = data ? { start: data.start, end: data.end, snapshot: data.snapshot, category, ksc_group: group } : {};
  const sourceIds = data?.coverage.map((s) => s.source_id) || [];
  const canExport = !!data && sourceIds.length > 0 && (data.complete || data.total > 0);
  const saveExcel = async () => {
    if (!canExport || download?.busy) return;
    const message = (value: string) => setDownload({ key: requestKey, busy: true, message: value });
    message("Готовим Excel…");
    try {
      const id = await buildQuickReport("quick_detections", reportParams, sourceIds, message);
      downloadReport(id, "xlsx");
      setDownload({ key: requestKey, busy: false, message: "Файл сформирован и доступен в разделе «Отчёты»." });
    } catch (e) { setDownload({ key: requestKey, busy: false, error: (e as Error).message }); }
  };
  const categoryOptions = data?.categories ?? answer?.data?.categories ?? [];
  const categoryLabel = categoryOptions.find((c) => c.key === category)?.label ?? category;
  const totalTop = data?.top.reduce((sum, row) => sum + row.count, 0) ?? 0;
  return <div className="detections">
    <FilterBar primary={<>
      <label className="field">Период<select aria-label="Период" value={period} onChange={(e) => choosePeriod(e.target.value)}>
        {PERIODS.map(([k, name]) => <option key={k} value={k}>{name}</option>)}</select></label>
      {period === "custom" && <>
        <label className="field">С · МСК<input aria-label="С · МСК" type="datetime-local" value={from} onChange={(e) => set({ from: e.target.value })} /></label>
        <label className="field">До · МСК<input aria-label="До · МСК" type="datetime-local" value={until} onChange={(e) => set({ until: e.target.value })} /></label>
      </>}
      <label className="field">Источник отчёта<select aria-label="Источник отчёта" value={scope} onChange={(e) => set({ det_source: e.target.value, ksc_group: "" })}>
        <option value="all">Все доступные источники</option>{ctx.sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
    </>} more={<>
      <label className="field">Группа KSC<select aria-label="Группа KSC" value={group} onChange={(e) => set({ ksc_group: e.target.value })}>
        <option value="">Все группы</option>{[...new Set([...(data?.groups ?? []), ...(group ? [group] : [])])].map((g) => <option key={g}>{g}</option>)}</select></label>
      <label className="field">Вид срабатывания<select aria-label="Вид срабатывания" value={category} onChange={(e) => set({ category: e.target.value })}>
        <option value="">Все виды</option>{categoryOptions.map((c) => <option key={c.key} value={c.key}>{c.label}</option>)}</select></label>
    </>} moreActive={Number(!!group) + Number(!!category)} chips={[
      ...(group ? [{ id: "group", label: `Группа KSC · ${group}`, onRemove: () => set({ ksc_group: "" }) }] : []),
      ...(category ? [{ id: "category", label: categoryLabel, onRemove: () => set({ category: "" }) }] : []),
    ]} onReset={() => set({ ksc_group: "", category: "" })} onRefresh={() => refresh((n) => n + 1)} refreshing={valid && !data && !error}
      extra={canReport && <button type="button" className="btn mini" disabled={!canExport || download?.busy} onClick={saveExcel}><Icon name="download" size={15} />Скачать Excel</button>}
      report={canReport ? { onClick: () => setReport(true), disabled: !canExport } : null} />
    {!valid && <p className="alert warn" role="alert">Укажите начало и конец периода. Конец должен быть позже начала.</p>}
    {error && <p className="alert error" role="alert">{error}</p>}
    {download && (download.key === requestKey || download.busy || download.error) && <p className={`alert ${download.error ? "error" : "info"}`} role="status">
      {download.busy && <span className="spin" />}{download.error || (download.key !== requestKey ? "Формируется Excel по ранее выбранным условиям." : download.message)}</p>}
    {valid && !data && !error && <div className="card" aria-label="Загрузка статистики"><SkelRows cols={3} rows={5} /></div>}
    {data && <>
      <div className="card detection-period"><b>{PERIODS.find(([key]) => key === period)?.[1]}</b>
        <span>{stamp(data.start)} — {stamp(data.end)} МСК</span><span className="muted small">Конец периода не включён</span></div>
      {!data.complete && <div className="alert warn" role="status"><Icon name="alert" /><div className="alert-body">Не все источники проверены за весь период. Показаны сохранённые обнаружения. Подробности — в охвате источников.</div></div>}
      <div className="detection-grid">
        <div className="card detection-breakdown"><h2>Виды срабатываний</h2>
          <DetectionDonut categories={data.categories} selected={category} onSelect={(key) => set({ category: key === category ? "" : key })} />
          <dl className="detection-stats">
            <div><dt>Всего срабатываний</dt><dd>{num(data.total)}</dd></div>
            <div><dt>Устройств</dt><dd>{num(data.devices)}</dd></div>
            <div><dt>На ПК из топ-10</dt><dd>{data.total ? pct.format(totalTop / data.total) : "—"}</dd></div>
          </dl>
          <Coverage data={data} />
        </div>
        <div className="card flush detection-top"><div className="card-head"><h2>Топ-10 ПК</h2>
          <span className="muted small">{num(totalTop)} {plural(totalTop, "срабатывание", "срабатывания", "срабатываний")}</span></div>
          {data.top.length ? <div className="table-scroll"><table className="table compact"><thead><tr><th scope="col" className="num">Место</th><th scope="col">Устройство</th><th scope="col" className="num">Количество</th></tr></thead>
            <tbody>{data.top.map((h, i) => <tr key={`${h.source_id}:${h.host_id}`}>
              <td className="num muted">{i + 1}</td><td><DeviceLink sourceId={h.source_id} hostId={h.host_id} name={h.device || `ID ${h.host_id}`} />
                <span className="sub">{h.source_name}</span></td><td className="num" title={`${pct.format(h.count / data.total)} срабатываний выборки`}><b>{num(h.count)}</b>
                  <span className="hb-track" aria-hidden><i className="tone-protection" style={{ width: `${h.count / data.top[0].count * 100}%` }} /></span></td>
            </tr>)}</tbody></table></div> :
            <Empty icon={data.complete ? "checkCircle" : "clock"} title={data.complete ? "Срабатываний нет" : "Нет сохранённых обнаружений"}>
              {data.complete ? "За выбранный период и область ни одного обнаружения." : "Сбор не подтверждает отсутствие срабатываний."}</Empty>}
        </div>
      </div>
      {report && <QuickReportPanel kind="quick_detections" title="Топ-10 ПК по срабатываниям" params={reportParams} sourceIds={sourceIds} activityDays={0}
        options={{ scope: false }} canReport={canReport} onClose={() => setReport(false)} />}
    </>}
  </div>;
}
