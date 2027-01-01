import { useCallback, useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type ApiError, type AskMessage, type AskSessionRow, type AskTable } from "../api";
import { Icon } from "../components/Icons";
import { PageHead } from "../components/ui";

const EXAMPLES = ["Какой компьютер у сотрудника …?", "Что такое CVE-2026-… и какие компьютеры ей подвержены?", "Что проверить и как защититься, пока нет обновления?", "На каких компьютерах стоит старый Chrome?"];
const cell = (v: unknown) => { const s = String(v ?? "").replace(/^[=+\-@\t\r]/, "'$&"); return `"${s.replace(/"/g, '""')}"`; };

function csv(t: AskTable) {
  const url = URL.createObjectURL(new Blob(["﻿" + [t.columns, ...t.rows].map((r) => r.map(cell).join(";")).join("\r\n")], { type: "text/csv;charset=utf-8" }));
  Object.assign(document.createElement("a"), { href: url, download: t.total > t.rows.length ? `kav-checker-частично-${t.rows.length}-из-${t.total}.csv` : "kav-checker.csv" }).click();
  URL.revokeObjectURL(url);
}

/** Данные, по которым составлен ответ: берутся из программы, а не из модели. */
function Data({ t }: { t: AskTable }) {
  return (
    <details className="disclosure">
      <summary>{t.title} · {t.total}{t.total > t.rows.length ? `, показано ${t.rows.length}` : ""}</summary>
      {t.rows.length === 0 ? <p className="muted small">Ничего не найдено.</p> : <>
        <div className="table-scroll"><table className="table compact">
          <thead><tr>{t.columns.map((c) => <th key={c}>{c}</th>)}</tr></thead>
          <tbody>{t.rows.map((r, i) => <tr key={i}>{r.map((v, j) => <td key={j} className="small">{j === 0 && t.links[i] ? <Link to={t.links[i]}>{v}</Link> : v}</td>)}</tr>)}</tbody>
        </table></div>
        <button type="button" className="btn mini" onClick={() => csv(t)}><Icon name="file" size={15} />Скачать CSV</button>
      </>}
    </details>
  );
}

export default function AskPage() {
  const [sp, setSp] = useSearchParams();
  const current = sp.get("s") ?? "";
  const [list, setList] = useState<AskSessionRow[]>([]); const [messages, setMessages] = useState<AskMessage[]>([]);
  const [text, setText] = useState(""); const [busy, setBusy] = useState(""); const [err, setErr] = useState("");
  const [ready, setReady] = useState<boolean | null>(null);
  const loaded = useRef(""); const end = useRef<HTMLDivElement>(null);
  const refresh = useCallback(() => api.ask.sessions().then((r) => setList(r.items)).catch((e) => setErr((e as ApiError).message)), []);
  useEffect(() => { void refresh(); api.llm.tasks().then((t) => setReady(!!t.ask)).catch(() => setReady(false)); }, [refresh]);
  useEffect(() => {
    if (current === loaded.current) return;
    loaded.current = current; setMessages([]); setErr("");
    if (current) api.ask.session(current).then((s) => { if (loaded.current === current) setMessages(s.messages); }).catch((e) => setErr((e as ApiError).message));
  }, [current]);
  useEffect(() => { end.current?.scrollIntoView({ block: "nearest" }); }, [messages.length, busy]);
  const open = (id: string) => setSp(id ? { s: id } : {});
  const send = async (e?: FormEvent) => {
    e?.preventDefault();
    const q = text.trim(), from = current;
    if (q.length < 2 || busy) return;
    setBusy(q); setErr(""); setText("");
    try {
      const r = await api.ask.send(q, from || undefined);
      if (loaded.current === from) { loaded.current = r.session_id; setMessages((m) => [...m, ...r.messages]); if (!from) setSp({ s: r.session_id }, { replace: true }); }
      void refresh();
    } catch (x) { setErr((x as ApiError).message); setText(q); } finally { setBusy(""); }
  };
  const key = (e: KeyboardEvent) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); void send(); } };
  const remove = async (id: string) => { try { await api.ask.remove(id); if (id === current) open(""); await refresh(); } catch (x) { setErr((x as ApiError).message); } };
  return (
    <section>
      <PageHead title="Спросить у KAV Checker" lede="Вопрос обычными словами о компьютерах, людях, программах и уязвимостях. Данные программа ищет сама, с вашими правами; модель складывает из них ответ." />
      <div className="ask">
        <aside className="card ask-list" aria-label="Разговоры">
          <button type="button" className="btn primary" onClick={() => open("")}><Icon name="plus" size={15} />Новый разговор</button>
          <ul>{list.map((s) => <li key={s.id} className={s.id === current ? "active" : ""}>
            <button type="button" className="ask-title" aria-current={s.id === current} onClick={() => open(s.id)}>{s.title}</button>
            <button type="button" className="btn mini ghost icon" aria-label={`Удалить разговор «${s.title}»`} title="Удалить" onClick={() => { if (window.confirm(`Удалить разговор «${s.title}»? Вернуть его нельзя.`)) void remove(s.id); }}><Icon name="trash" size={14} /></button>
          </li>)}</ul>
          <p className="muted small">Разговоры видите только вы. Хранятся 90 дней.</p>
        </aside>
        <div className="card ask-main">
          {ready === false && <div className="alert warn" role="status"><Icon name="alert" /><div className="alert-body">Языковая модель не подключена: администратору нужно настроить «Администрирование → Языковая модель (LLM)».</div></div>}
          {!messages.length && !busy && <div className="muted"><p>Например:</p><ul className="xlist">{EXAMPLES.map((x) => <li key={x}><button type="button" className="btn mini ghost" onClick={() => setText(x)}>{x}</button></li>)}</ul></div>}
          <div aria-live="polite">
            {messages.map((m) => <article key={m.id} className={`ask-msg ${m.role}`}>
              <h3 className="muted small">{m.role === "user" ? "Вы" : "KAV Checker"}</h3>
              <p className="pt-pre">{m.text}</p>
              {m.tables.map((t, i) => <Data key={i} t={t} />)}
              {m.role === "assistant" && <p className="muted small">Ответ модели {m.model}. Проверяйте по таблицам выше: модель может ошибаться.</p>}
            </article>)}
            {busy && <><article className="ask-msg user"><h3 className="muted small">Вы</h3><p className="pt-pre">{busy}</p></article><p className="muted small"><span className="spin sm" /> Ищу в данных и составляю ответ. Это может занять пару минут.</p></>}
          </div>
          {err && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{err}</div></div>}
          <div ref={end} />
          <form className="ask-form" onSubmit={send}>
            <textarea aria-label="Вопрос" rows={3} maxLength={4000} value={text} onChange={(e) => setText(e.target.value)} onKeyDown={key} placeholder="Ваш вопрос… Enter — отправить, Shift+Enter — новая строка" />
            <button className="btn primary" disabled={!!busy || text.trim().length < 2 || ready === false}>Спросить</button>
          </form>
        </div>
      </div>
    </section>
  );
}
