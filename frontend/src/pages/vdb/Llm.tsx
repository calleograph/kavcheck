import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { api, type ApiError, type LlmBulletin, type VdbLookup } from "../../api";
import { Icon } from "../../components/Icons";
import { ReportButton } from "../../components/FilterBar";
import { catalogProductHref } from "../../components/VdbBits";

/** Какие задачи модели настроены: кнопки показываются только для них. */
export function useLlmTasks() {
  const [t, setT] = useState<Record<string, boolean>>({});
  useEffect(() => { api.llm.tasks().then(setT).catch(() => undefined); }, []);
  return t;
}

export function Explain({ id }: { id: string }) {
  const [r, setR] = useState<{ text: string; model: string } | null>(null); const [busy, setBusy] = useState(false); const [err, setErr] = useState("");
  useEffect(() => { setR(null); setErr(""); }, [id]);
  const run = async () => { setBusy(true); setErr(""); try { setR(await api.llm.explain(id)); } catch (e) { setErr((e as ApiError).message); } finally { setBusy(false); } };
  return (
    <div className="mt">
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {r ? <><p className="small pt-pre">{r.text}</p><p className="muted small">Объяснение модели {r.model}. Модель может ошибаться: проверяйте по первоисточникам.</p></>
        : <button type="button" className="btn mini" disabled={busy} onClick={() => void run()}>{busy ? <span className="spin" /> : null}Объяснить по-русски</button>}
    </div>
  );
}

type Row = { id: string; data?: VdbLookup; error?: string };
const hits = (d?: VdbLookup) => (d?.infrastructure?.matches ?? []).filter((m) => m.status !== "fixed" && m.hosts > 0);
const info = (r: Row) => {
  const d = r.data; const score = d?.live?.cvss?.primary.score ?? d?.local?.score ?? null;
  return { score, kev: !!(d?.local?.exploited || d?.live?.exploited), title: d?.live?.title || d?.local?.title || "", key: d?.local?.key ?? d?.live?.key ?? r.id };
};
const cell = (v: unknown) => { const s = String(v ?? "").replace(/^[=+\-@\t\r]/, "'$&"); return `"${s.replace(/"/g, '""')}"`; };

/** «Разбор новости»: номера CVE находит программа, сведения берутся из локальной базы и первоисточников, компьютеры — по каталогу программ. Модель только пересказывает и называет продукты из текста. */
export function Bulletin({ sourceId, sourceName, onReport }: { sourceId?: string; sourceName: string; onReport: (keys: string[]) => void }) {
  const [text, setText] = useState(""); const [b, setB] = useState<LlmBulletin | null>(null); const [rows, setRows] = useState<Row[]>([]); const [busy, setBusy] = useState(false); const [err, setErr] = useState("");
  const tasks = useLlmTasks();
  const run = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(""); setB(null); setRows([]);
    try {
      const out = await api.llm.bulletin(text); setB(out); setRows(out.cves.map((id) => ({ id })));
      for (const id of out.cves) {                               // по одной: внешние базы ограничивают частоту запросов
        const got = await api.vdb.lookup(id, false, sourceId).then((data) => ({ id, data })).catch((x) => ({ id, error: (x as ApiError).message }));
        setRows((all) => all.map((r) => (r.id === id ? got : r)));
      }
    } catch (x) { setErr((x as ApiError).message); } finally { setBusy(false); }
  };
  const csv = () => {
    const lines = [["CVE", "CVSS", "Эксплуатируется", "Название", "Программа", "Версия", "Результат", "Компьютеров", "Источник KSC"]];
    for (const r of rows) {
      const i = info(r); const m = hits(r.data);
      for (const x of m.length ? m : [null]) lines.push([i.key, String(i.score ?? ""), i.kev ? "да" : "", i.title, x?.product ?? "", x?.version ?? "", x?.status_ru ?? (r.error ? `ошибка: ${r.error}` : "совпадений не найдено"), String(x?.hosts ?? 0), sourceName]);
    }
    const url = URL.createObjectURL(new Blob(["﻿" + lines.map((l) => l.map(cell).join(";")).join("\r\n")], { type: "text/csv;charset=utf-8" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: "razbor-novosti.csv" }); a.click(); URL.revokeObjectURL(url);
  };
  const local = rows.filter((r) => r.data?.local).map((r) => r.data!.local!.key);
  return (
    <div className="stack">
      <form className="card form" onSubmit={run}>
        <label className="field">Текст новости или бюллетеня<textarea rows={7} maxLength={20000} value={text} onChange={(e) => setText(e.target.value)} required placeholder="Вставьте текст целиком: номера CVE и названия программ будут найдены в нём" spellCheck={false} /></label>
        <p className="muted small">{tasks.bulletin ? "Текст уйдёт в настроенную языковую модель (пароли и ключи вырезаются): она перескажет суть и назовёт программы. Не вставляйте внутреннюю переписку, если модель внешняя."
          : "Языковая модель не настроена: будут найдены только номера CVE. Подключить — «Администрирование → Языковая модель»."}</p>
        <div className="row"><button className="btn primary" disabled={busy || text.trim().length < 3}>{busy ? <span className="spin" /> : <Icon name="search" size={15} />}Разобрать и проверить у нас</button></div>
      </form>
      {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
      {b?.error && <div className="alert warn" role="status"><Icon name="alert" /><div className="alert-body">Модель не ответила: {b.error}. Номера CVE найдены без неё.</div></div>}
      {b?.summary && <div className="card"><h2>Суть</h2><p className="pt-pre">{b.summary}</p><p className="muted small">Пересказ модели {b.model}: проверяйте по первоисточникам.</p></div>}
      {b && b.products.length > 0 && <div className="card"><h2>Программы, названные в тексте</h2><ul className="xlist">{b.products.map((p) => <li key={p.name}><Link to={`/software?q=${encodeURIComponent(p.name)}`}>{p.name} — посмотреть, где установлена</Link>{p.versions && <span className="muted"> · по тексту: {p.versions}</span>}</li>)}</ul></div>}
      {b && !b.cves.length && <p className="muted">Номеров CVE в тексте нет.{b.products.length ? " Проверьте программы из списка выше: применимость по версии оцените вручную." : ""}</p>}
      {rows.length > 0 && <div className="card">
        <div className="card-head"><h2>Что это значит для «{sourceName}»</h2><div className="spacer" />
          {local.length > 0 && <ReportButton title="Отчёт по уязвимостям из локальной базы: источники и компьютеры" onClick={() => onReport(local)} />}
          <button type="button" className="btn mini" disabled={busy} onClick={csv}><Icon name="file" size={15} />Скачать CSV</button></div>
        <div className="table-scroll"><table className="table compact">
          <thead><tr><th>CVE</th><th className="num">CVSS</th><th>Что это</th><th>Затронутые программы у нас</th></tr></thead>
          <tbody>{rows.map((r) => { const i = info(r); const m = hits(r.data); return (
            <tr key={r.id}>
              <td className="nowrap"><Link className="mono strong-link" to={`/vdb?tab=search&q=${r.id}&v=${r.id}`}>{r.id}</Link>{i.kev && <span className="sub bad-text">эксплуатируется</span>}</td>
              <td className="num">{i.score ?? "—"}</td>
              <td className="small">{r.error ? <span className="bad-text">{r.error}</span> : r.data ? i.title || "описания пока нет" : <span className="spin sm" />}{r.data && !r.data.local && <span className="sub">нет в локальной базе, сведения из первоисточников</span>}{tasks.cve_explain && r.data && <Explain id={r.id} />}</td>
              <td className="small">{!r.data ? "" : !r.data.infrastructure ? "источник KSC не выбран" : !r.data.infrastructure.catalog ? "каталог программ не построен" : !m.length ? <span className="muted">совпадений не найдено</span>
                : <ul className="xlist">{m.slice(0, 8).map((x, n) => <li key={n}><Link to={catalogProductHref(x.product_key, sourceId, x.version)}>{x.product} {x.version}</Link>: {x.hosts} комп. <span className="muted">({x.status_ru})</span></li>)}{m.length > 8 && <li className="muted">ещё {m.length - 8} — все в CSV</li>}</ul>}</td>
            </tr>); })}</tbody>
        </table></div>
        <p className="muted small">«Совпадений не найдено» не доказывает отсутствие уязвимости: проверяются программы из каталога KSC и известные диапазоны версий.</p>
      </div>}
    </div>
  );
}
