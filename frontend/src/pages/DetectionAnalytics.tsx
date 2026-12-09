import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, isAnalyst, type DetectionCategory, type DetectionEvent, type DetectionSummary } from "../api";
import type { Ctx } from "../App";
import { DetectionDonut } from "../components/Charts";
import { Modal } from "../components/Dialogs";
import { DeviceLink } from "../components/EolBits";
import { ExpandCell, ExpandedRow, ExpandTh, SafeText, useExpanded, XGrid, XItem } from "../components/ExpandRow";
import { CountButton, FilterBar, FilterRange } from "../components/FilterBar";
import { Icon } from "../components/Icons";
import { ListFoot, useInfinite, useKept, usePanel, VirtualRows } from "../components/Infinite";
import { buildQuickReport, downloadReport, QuickReportPanel } from "../components/QuickReport";
import { StaticTable } from "../components/TableSort";
import { Empty, SkelRows, SortTh, ToTop } from "../components/ui";
import { maskSecrets, num, plural } from "../util";

const PERIODS = [
  ["week", "Отчётная неделя"], ["rolling_week", "Последние 7 суток"], ["month", "Последний месяц"],
  ["ten_years", "Последние 10 лет"], ["custom", "Свой период"],
];
const moscow = new Intl.DateTimeFormat("ru-RU", { timeZone: "Europe/Moscow", dateStyle: "short", timeStyle: "short" });
const stamp = (iso: string) => moscow.format(new Date(iso));
const localInput = (ms: number) => new Date(ms + 3 * 3600_000).toISOString().slice(0, 16);
const pct = new Intl.NumberFormat("ru-RU", { style: "percent", maximumFractionDigits: 1 });
type RankingHost = DetectionSummary["top"][number];
type Selection = {
  start: string; end: string; snapshot: DetectionSummary["snapshot"]; sourceIds: string[]; scope: string;
  group: string; category: string; categoryLabel: string; count: number; host?: RankingHost; ranking?: Record<string, string>;
};

const DETAIL_LABELS = { row_device: "Устройство", detection_q: "Обнаружение", action_q: "Действие", event_from: "Время с", event_to: "Время по" };
const RANK_LABELS = { device_q: "Устройство", count_min: "Срабатываний от", count_max: "Срабатываний до" };

function DetectionDetails({ selection, listKey, canReport, onClose }: { selection: Selection; listKey: string; canReport: boolean; onClose: () => void }) {
  const { start, end, scope, snapshot, sourceIds, group, category, categoryLabel, count, host, ranking } = selection;
  const target = host ? { host_id: host.host_key ?? String(host.host_id) } : { top_only: true };
  const subject = host ? `${host.device || `ID ${target.host_id}`} · ${host.source_name}` : "ПК из топ-10";
  const title = `Срабатывания · ${subject}`;
  const lede = [`${stamp(start)} — ${stamp(end)} МСК`, group, categoryLabel].filter(Boolean).join(" · ");
  const scroll = useRef<HTMLDivElement>(null);
  const exp = useExpanded();
  const [report, setReport] = useState(false);
  const [{ sort, desc }, setOrder] = useState({ sort: "at", desc: true });
  const sortBy = (key: string) => setOrder({ sort: key, desc: key === sort ? !desc : key === "at" });
  const order = { detection_sort: sort, detection_desc: desc };
  const [fields, setFields] = useState<Record<string, string>>({});
  const [applied, setApplied] = useState<Record<string, string>>({});
  const setField = (key: string, value: string) => setFields((current) => ({ ...current, [key]: value }));
  useEffect(() => {
    const timer = window.setTimeout(() => setApplied(Object.fromEntries(Object.entries(fields).filter(([, value]) => value))), 300);
    return () => window.clearTimeout(timer);
  }, [fields]);
  const chips = Object.entries(DETAIL_LABELS).filter(([key]) => fields[key]).map(([key, label]) => ({
    id: key, label: `${label}: ${fields[key]}`, onRemove: () => setField(key, ""),
  }));
  const closeReport = useCallback(() => setReport(false), []);
  const list = useInfinite<DetectionEvent & { id: string }>(listKey, [selection, applied, sort, desc], async (offset, limit) => {
    const page = await api.events.detectionDetails({ ...ranking, ...applied, ...order, start, end, snapshot, group, category, ...target, offset, limit }, scope);
    return { ...page, items: page.items.map((event) => ({ ...event, id: `${event.source_id}:${event.host_id}:${event.event_id}:${event.found_at}` })) };
  }, 50);
  return <>
    <Modal side title={title} lede={lede} onClose={onClose} scrollRef={scroll}>
      <FilterBar more={<>
        {(["row_device", "detection_q", "action_q"] as const).filter((key) => !host || key !== "row_device").map((key) =>
          <label key={key} className="field">{DETAIL_LABELS[key]}<input value={fields[key] || ""} maxLength={200} onChange={(e) => setField(key, e.target.value)} /></label>)}
        <FilterRange type="date" label="Время события (МСК)" from={fields.event_from || ""} to={fields.event_to || ""}
          onFrom={(v) => setField("event_from", v)} onTo={(v) => setField("event_to", v)} />
      </>} moreActive={chips.length} chips={chips} onReset={() => setFields({})}
        count={{ n: list.initial ? (chips.length ? null : count) : list.total, noun: ["срабатывание", "срабатывания", "срабатываний"] }}
        report={canReport ? { onClick: () => setReport(true), disabled: list.initial || list.refreshing, title: "Сформировать отчёт по срабатываниям из этого списка" } : null} />
      {list.initial ? <SkelRows rows={6} cols={4} /> : list.items.length ? <div className="table-scroll"><table className="table compact virt detection-events">
        <thead><tr><ExpandTh /><SortTh k="at" label="Время · МСК" className="event-time" sort={sort} desc={desc} onSort={sortBy} />
          {!host && <SortTh k="device" label="Устройство" className="event-device" sort={sort} desc={desc} onSort={sortBy} />}
          <SortTh k="threat" label="Обнаружение" sort={sort} desc={desc} onSort={sortBy} />
          <SortTh k="action" label="Действие" className="event-action" sort={sort} desc={desc} onSort={sortBy} /></tr></thead>
        <VirtualRows group list={list} colSpan={host ? 4 : 5} estimate={56} scrollEl={scroll} row={(event) => <>
          <tr><ExpandCell id={event.id} open={exp.has(event.id)} onToggle={() => exp.toggle(event.id)} label={maskSecrets(event.threat) || stamp(event.found_at)} />
            <td className="small"><time dateTime={event.found_at}>{stamp(event.found_at)}</time></td>
            {!host && <td><DeviceLink sourceId={event.source_id} hostId={event.host_id} name={event.device || `ID ${event.host_id}`} /><span className="sub">{event.source_name}</span></td>}
            <td><b>{maskSecrets(event.threat) || "—"}</b><span className="sub">{event.type_name || event.category_label}</span></td>
            <td>{maskSecrets(event.action) || "—"}</td>
          </tr>
          <ExpandedRow id={event.id} open={exp.has(event.id)} colSpan={host ? 4 : 5}>
            <XGrid>
              {event.object && <XItem wide label="Файл или адрес"><SafeText text={event.object} /></XItem>}
              <XItem label="Вид срабатывания">{event.category_label}</XItem>
              <XItem label="Учётная запись">{maskSecrets(event.account)}</XItem>
              <XItem label="Приложение">{maskSecrets([event.product, event.product_version].filter(Boolean).join(" · "))}</XItem>
              <XItem label="Группа KSC">{event.group}</XItem>
              <XItem label="IP-адрес">{event.ip}</XItem>
              <XItem label="Код события обработки">{maskSecrets(event.result_event)}</XItem>
              <XItem label="ID обнаружения">{event.event_id}</XItem>
            </XGrid>
          </ExpandedRow>
        </>} />
      </table></div> : list.error ? <div className="alert error" role="alert">
        <div className="alert-body">{list.error}</div><button type="button" className="btn mini" onClick={list.reload}>Повторить</button>
      </div> : <Empty icon="checkCircle" title="Срабатывания не найдены" />}
      {list.items.length > 0 && <ListFoot list={list} scrollEl={scroll} />}
      <ToTop target={scroll} after={700} />
    </Modal>
    {report && <QuickReportPanel kind="quick_detections" title={title} lede={lede} params={{ ...ranking, ...applied, ...order, start, end, snapshot, category, ksc_group: group, ...target }}
      sourceIds={sourceIds} activityDays={0} options={{ scope: false }} canReport={canReport} onClose={closeReport} />}
  </>;
}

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
  const [rankInput, setRankInput] = useKept<Record<string, string>>("detection.ranking.filters", {});
  const [ranking, setRanking] = useState(rankInput);
  const setRank = (key: string, value: string) => setRankInput((current) => ({ ...current, [key]: value }));
  useEffect(() => {
    const id = window.setTimeout(() => setRanking(Object.fromEntries(Object.entries(rankInput).filter(([, value]) => value))), 300);
    return () => window.clearTimeout(id);
  }, [rankInput]);
  const rankingChips = Object.entries(RANK_LABELS).filter(([key]) => rankInput[key]).map(([key, label]) => ({
    id: key, label: `${label}: ${rankInput[key]}`, onRemove: () => setRank(key, ""),
  }));
  const [revision, refresh] = useState(0);
  const requestKey = JSON.stringify([period, start, end, group, category, scope, revision, ranking]);
  const [answer, setAnswer] = useState<{ key: string; data?: DetectionSummary; error?: string }>();
  const [report, setReport] = useState(false);
  const [details, setDetails] = usePanel<Selection>(`detection-details:${ctx.me.user.id}`);
  const closeDetails = useCallback(() => setDetails(null), [setDetails]);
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
    api.events.detections({ ...range, ...ranking, category, group }, scope)
      .then((result) => { if (active) setAnswer({ key: requestKey, data: result }); })
      .catch((e: Error) => { if (active) setAnswer({ key: requestKey, error: e.message }); });
    return () => { active = false; };
  }, [valid, period, start, end, category, group, scope, requestKey, ranking]);

  const choosePeriod = (next: string) => {
    if (next === "custom" && (!from || !until)) {
      const now = Date.now();
      set({ period: next, from: localInput(data ? Date.parse(data.start) : now - 7 * 86400_000),
        until: localInput(data ? Date.parse(data.end) : now) });
    } else set({ period: next });
  };
  const reportParams = data ? { start: data.start, end: data.end, snapshot: data.snapshot, category, ksc_group: group, ...ranking } : {};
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
  const showDetails = (host?: RankingHost) => {
    if (!data) return;
    const { start, end, snapshot } = data;
    setDetails({ start, end, scope: host?.source_id ?? scope,
      snapshot: host ? { [host.source_id]: snapshot[host.source_id] } : snapshot,
      sourceIds: host ? [host.source_id] : sourceIds, group, category, categoryLabel, count: host?.count ?? totalTop, host, ranking });
  };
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
      <label className="field">Устройство<input value={rankInput.device_q || ""} maxLength={200} onChange={(e) => setRank("device_q", e.target.value)} /></label>
      <FilterRange type="number" label="Срабатываний на устройстве" min={0} from={rankInput.count_min || ""} to={rankInput.count_max || ""}
        onFrom={(v) => setRank("count_min", v)} onTo={(v) => setRank("count_max", v)} />
    </>} moreActive={Number(!!group) + Number(!!category) + rankingChips.length} chips={[...rankingChips,
      ...(group ? [{ id: "group", label: `Группа KSC · ${group}`, onRemove: () => set({ ksc_group: "" }) }] : []),
      ...(category ? [{ id: "category", label: categoryLabel, onRemove: () => set({ category: "" }) }] : []),
    ]} onReset={() => { set({ ksc_group: "", category: "" }); setRankInput({}); }} onRefresh={() => refresh((n) => n + 1)} refreshing={valid && !data && !error}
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
          <span className="muted small"><CountButton n={totalTop} label="Открыть срабатывания всех ПК из топ-10" onClick={() => showDetails()} /> {plural(totalTop, "срабатывание", "срабатывания", "срабатываний")}</span></div>
          {data.top.length ? <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th scope="col" className="num">Место</th><th scope="col">Устройство</th><th scope="col" className="num">Количество</th></tr></thead>
            <tbody>{data.top.map((h, i) => <tr key={`${h.source_id}:${h.host_key ?? h.host_id}`}>
              <td className="num muted">{i + 1}</td><td data-sort={h.device || String(h.host_id)}><DeviceLink sourceId={h.source_id} hostId={h.host_key ?? h.host_id} name={h.device || `ID ${h.host_key ?? h.host_id}`} />
                <span className="sub">{h.source_name}</span></td><td className="num" data-sort={h.count} title={`${pct.format(h.count / data.total)} срабатываний выборки`}>
                  <CountButton n={h.count} label={`Открыть срабатывания ${h.device || `ID ${h.host_key ?? h.host_id}`}`} onClick={() => showDetails(h)} />
                  <span className="hb-track" aria-hidden><i className="tone-protection" style={{ width: `${h.count / data.top[0].count * 100}%` }} /></span></td>
            </tr>)}</tbody></StaticTable></div> :
            <Empty icon={data.complete ? "checkCircle" : "clock"} title={data.complete ? "Срабатываний нет" : "Нет сохранённых обнаружений"}>
              {data.complete ? "За выбранный период и область ни одного обнаружения." : "Сбор не подтверждает отсутствие срабатываний."}</Empty>}
        </div>
      </div>
      {report && <QuickReportPanel kind="quick_detections" title="Топ-10 ПК по срабатываниям" params={reportParams} sourceIds={sourceIds} activityDays={0}
        options={{ scope: false }} canReport={canReport} onClose={() => setReport(false)} />}
    </>}
    {details && <DetectionDetails key={JSON.stringify(details)} selection={details} listKey={`detection-details:${ctx.me.user.id}:${JSON.stringify(details)}`}
      canReport={canReport} onClose={closeDetails} />}
  </div>;
}
