import { StaticTable } from "../../components/TableSort";
import { AdminReportButton } from "../../components/QuickReport";
import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type ApiError, type CompRow, type CompStatus, type CompTable } from "../../api";
import { useColumnFilters } from "../../components/ColumnFilters";
import { Modal } from "../../components/Dialogs";
import { FilterBar } from "../../components/FilterBar";
import { Icon } from "../../components/Icons";
import { useToast } from "../../components/Toast";
import { Empty, SkelRows } from "../../components/ui";
import { maskMatcher } from "../../mask";
import { fmt, fmtDate } from "../../util";

const TONE: Record<CompStatus, string> = { current: "ok", update: "warn", deferred: "warn", incompatible: "err", review: "warn", unknown: "", unavailable: "" };
const DEC_RU: Record<string, string> = { ok: "обновлять по выпускам KAV Checker", deferred: "обновление отложено", incompatible: "несовместимо", review: "требует проверки" };

/** Реестр компонентов: установленная и доступная версии, статус и решение разработчика. Версии проверяются в фоне и берутся из кэша; ничего не обновляется отсюда. */
export default function ComponentsAdmin() {
  const [d, setD] = useState<CompTable | null>(null);
  const [err, setErr] = useState("");
  const [open, setOpen] = useState<CompRow | null>(null);
  const [filter, setFilter] = useState("");
  const [q, setQ] = useState("");
  const [, setParams] = useSearchParams();
  const allGroups = [...new Set(d?.items.map((r) => r.group))];
  const cols = useColumnFilters("components", [
    { key: "group", label: "Группа", options: allGroups.map((g) => [g, g]) },
    { key: "running", label: "Работает", options: [["yes", "Да"], ["no", "Нет"], ["unknown", "Нет данных"]] },
    { key: "installed", label: "Установленная версия" }, { key: "latest", label: "Доступная версия" }, { key: "why", label: "Пояснение к статусу" },
  ]);
  const [toast, show] = useToast();
  const load = useCallback(() => api.admin.components().then(setD).catch((e) => setErr((e as ApiError).message)), []);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => { if (d?.requested) { const t = window.setTimeout(() => void load(), 6000); return () => window.clearTimeout(t); } }, [d, load]);
  if (!d) return err ? <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div> : <SkelRows rows={6} cols={5} />;
  const hit = maskMatcher(q);
  const installed = maskMatcher(String(cols.values.installed ?? "")), latest = maskMatcher(String(cols.values.latest ?? "")), why = maskMatcher(String(cols.values.why ?? ""));
  const running = cols.values.running === "yes" ? true : cols.values.running === "no" ? false : null;
  const rows = d.items.filter((r) => (!filter || r.status === filter) && (!cols.values.group || r.group === cols.values.group)
    && (!cols.values.running || r.running === running) && (!hit || hit(r.title, r.purpose))
    && (!installed || installed(r.installed)) && (!latest || latest(r.latest)) && (!why || why(r.why)));
  const groups = [...new Set(rows.map((r) => r.group))];
  return (
    <div className="stack">
      <section className="card">
        <div className="pt-sum">
          {(Object.keys(d.counts) as CompStatus[]).filter((k) => d.counts[k] > 0).map((k) => <div key={k} className={k === "update" || k === "incompatible" ? "bad" : ""}><b>{d.counts[k]}</b><span>{d.items.find((r) => r.status === k)?.status_ru}</span></div>)}
        </div>
        <p className="muted small mt">Проверка доступных версий: {d.checked_at ? fmt(d.checked_at) : "ещё не выполнялась"} (в фоне, каждые {d.interval_hours} ч; страница внешние сервисы не опрашивает). Реестр рассмотрен для выпуска {d.reviewed_for} ({fmtDate(d.reviewed_at)}).{" "}
          <button type="button" className="link-btn" disabled={d.requested} onClick={async () => { try { await api.admin.checkComponents(); show("Проверка запрошена"); void load(); } catch (e) { setErr((e as ApiError).message); } }}>{d.requested ? "Проверка выполняется…" : "Проверить сейчас"}</button></p>
        <div className="toolbar"><label className="small">Проверять версии <select value={d.interval_hours} aria-label="Как часто проверять версии" className="w-auto" onChange={async (e) => { try { await api.admin.saveSettings("general", { ...(await api.admin.settings("general")), components_check_hours: Number(e.target.value) }); show("Интервал сохранён"); void load(); } catch (x) { setErr((x as ApiError).message); } }}>{[1, 3, 6, 12, 24, 72].map((h) => <option key={h} value={h}>{h === 24 ? "раз в сутки" : h === 72 ? "раз в 3 суток" : h === 1 ? "каждый час" : `каждые ${h} ч`}</option>)}</select></label></div>
        {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      </section>
      <FilterBar search={{ value: q, onChange: setQ, placeholder: "Название или назначение", label: "Поиск компонентов" }}
        primary={<select value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Статус" className="w-auto"><option value="">Все статусы</option>
          {(Object.keys(d.counts) as CompStatus[]).filter((k) => d.counts[k] > 0).map((k) => <option key={k} value={k}>{d.items.find((r) => r.status === k)?.status_ru}</option>)}
        </select>}
        more={cols.controls} moreActive={cols.chips.length} chips={[...cols.chips,
          ...(q ? [{ id: "q", label: `Поиск: ${q}`, onRemove: () => setQ("") }] : []),
          ...(filter ? [{ id: "status", label: d.items.find((r) => r.status === filter)?.status_ru ?? filter, onRemove: () => setFilter("") }] : [])]}
        onReset={() => { setQ(""); setFilter(""); setParams((p) => { cols.clear(p); return p; }, { replace: true }); }}
        count={{ n: rows.length, noun: ["компонент", "компонента", "компонентов"] }} onRefresh={load}
        extra={<AdminReportButton view="components" title="компоненты" className="btn primary mini report-btn" disabled={cols.editing}
          params={{ q, status: filter, component_columns: cols.values }} />} />
      {rows.length === 0 && <Empty icon="search" title="Компонентов по этим условиям нет" />}
      {groups.map((g) => (
        <section key={g} className="card"><h2>{g}</h2>
          <div className="table-scroll"><StaticTable className="table compact"><thead><tr><th>Компонент</th><th>Работает</th><th>Установлена</th><th>Доступна</th><th>Статус</th></tr></thead>
            <tbody>{rows.filter((r) => r.group === g).map((r) => (
              <tr key={r.key} className="clickable" tabIndex={0} onClick={() => setOpen(r)} onKeyDown={(e) => { if (e.key === "Enter") setOpen(r); }}>
                <td><b>{r.title}</b><span className="sub">{r.purpose}</span></td>
                <td>{r.running === null ? "—" : r.running ? <span className="badge ok">да</span> : <span className="badge warn">нет</span>}</td>
                <td className="mono small">{r.installed ?? "—"}</td><td className="mono small">{r.latest ?? "—"}</td>
                <td><span className={`badge ${TONE[r.status]}`}>{r.status_ru}</span>{r.status === "deferred" && r.why && <span className="sub small">{r.why.slice(0, 90)}{r.why.length > 90 ? "…" : ""}</span>}</td></tr>))}</tbody></StaticTable></div>
        </section>))}
      {open && (
        <Modal title={open.title} side lede={open.purpose} onClose={() => setOpen(null)}>
          <dl className="kv">
            <div><dt>Установленная версия</dt><dd className="mono">{open.installed ?? "неизвестна"}</dd></div>
            <div><dt>Проверена в этом выпуске</dt><dd className="mono">{open.verified ?? "—"}</dd></div>
            <div><dt>Доступная версия</dt><dd className="mono">{open.latest ?? "—"}{open.latest_url && <> · <a href={open.latest_url} target="_blank" rel="noopener noreferrer">страница выпуска</a></>}{open.published_at && ` · ${fmtDate(open.published_at)}`}</dd></div>
            <div><dt>Проверка обновлений</dt><dd>{open.checked_at ? fmt(open.checked_at) : "не выполнялась"}{open.check_error && <span className="sub bad-text">{open.check_error}</span>}</dd></div>
            <div><dt>Статус</dt><dd><span className={`badge ${TONE[open.status]}`}>{open.status_ru}</span></dd></div>
            <div><dt>Решение разработчика</dt><dd>{DEC_RU[open.decision.status] ?? open.decision.status}{open.decision.reason && <span className="sub">Причина: {open.decision.reason}</span>}{open.decision.note && <span className="sub">{open.decision.note}</span>}</dd></div>
            <div><dt>Совместимость</dt><dd>{open.compat || "—"}{open.branch && <span className="sub">Совместимая ветка: {open.branch}.x</span>}</dd></div>
            <div><dt>Известные ограничения</dt><dd>{open.limits || "нет"}</dd></div>
            <div><dt>Release Notes</dt><dd><a href={open.release_notes} target="_blank" rel="noopener noreferrer">Официальные заметки о выпусках</a></dd></div>
          </dl>
          <p className="pt-note">Обновление компонентов приложения выполняется только проверенным выпуском KAV Checker. Сигнатуры и разрешённые шаблоны Nuclei обновляются отдельно по модели проверки и утверждения.</p>
        </Modal>)}
      {toast}
    </div>
  );
}
