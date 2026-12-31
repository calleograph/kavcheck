import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type ApiError, type LlmData, type LlmProfile, type LlmStats, type LlmTestResult } from "../../api";
import { ConfirmDialog } from "../../components/Dialogs";
import { Icon } from "../../components/Icons";
import { StaticTable } from "../../components/TableSort";
import { Empty, SkelRows, Tabs } from "../../components/ui";

const TABS = [{ id: "assign", label: "Назначения" }, { id: "conn", label: "Подключения" }, { id: "stats", label: "Статистика" }, { id: "diag", label: "Диагностика" }];
const TYPES = { openai_compatible: "OpenAI-совместимый (DeepSeek, vLLM, Ollama, LM Studio, шлюз)", openai: "OpenAI", anthropic: "Anthropic" };
const fmt = (s: string) => new Date(s).toLocaleString("ru-RU");

const Err = ({ text }: { text: string }) => text ? <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{text}</div></div> : null;
const Result = ({ r }: { r: LlmTestResult }) => <p className={`small ${r.ok ? "ok-text" : "bad-text"}`} role="status">{r.ok ? "✓ " : "✗ "}{r.message} ({r.ms} мс)</p>;

/** Администрирование → Языковая модель (LLM): подключил модель один раз — ею пользуются все функции; в «Назначениях» можно дать задаче свою. */
export default function LlmAdmin() {
  const [tab, setTab] = useState("assign");
  const [data, setData] = useState<LlmData | null>(null); const [err, setErr] = useState("");
  const load = useCallback(() => api.llm.profiles().then((d) => { setData(d); setErr(""); }).catch((e) => setErr((e as ApiError).message)), []);
  useEffect(() => { void load(); }, [load]);
  return (
    <div className="stack">
      <p className="muted small">Помогает разбирать новости об уязвимостях, объяснять CVE и разбирать находки Pentest. Ответ модели — совет: цифры, списки компьютеров и уверенность находок считает программа по своим данным. Пока подключений нет, наружу ничего не уходит.</p>
      <Tabs label="Разделы языковой модели" value={tab} onChange={setTab} items={TABS} />
      <Err text={err} />
      {!data ? (!err && <SkelRows rows={3} cols={3} />) : tab === "assign" ? <Assign data={data} reload={load} go={setTab} /> : tab === "conn" ? <Connections data={data} reload={load} /> : tab === "stats" ? <Stats /> : <Diag data={data} />}
    </div>
  );
}

function Assign({ data, reload, go }: { data: LlmData; reload: () => Promise<void>; go: (t: string) => void }) {
  const [err, setErr] = useState("");
  const save = async (patch: Record<string, unknown>) => { setErr(""); try { await api.admin.saveSettings("llm", patch as never); await reload(); } catch (e) { setErr((e as ApiError).message); } };
  const picks = Object.fromEntries(Object.entries(data.tasks).map(([k, t]) => [k, t.pick]));
  return (
    <div className="card form">
      <h2>Какая модель для какой задачи</h2>
      <Err text={err} />
      {!data.items.length && <p className="small">Подключений пока нет. <button type="button" className="btn mini" onClick={() => go("conn")}>Добавить подключение</button></p>}
      <label className="check"><input type="checkbox" checked={data.enabled} onChange={(e) => void save({ enabled: e.target.checked })} />Использовать языковую модель в программе</label>
      <div className="table-scroll"><table className="table compact">
        <thead><tr><th>Задача</th><th>Модель</th><th>Сейчас работает</th></tr></thead>
        <tbody>{Object.entries(data.tasks).map(([k, t]) => (
          <tr key={k}><th scope="row">{t.title}</th>
            <td><select aria-label={`Модель для задачи «${t.title}»`} value={t.pick} onChange={(e) => void save({ tasks: { ...picks, [k]: e.target.value } })}>
              <option value="default">Подключение по умолчанию</option>
              {data.items.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
              <option value="off">Не использовать</option></select></td>
            <td>{t.profile ? <>{t.profile}<span className="sub mono small">{t.model}</span></> : <span className="muted">выключено</span>}</td></tr>))}</tbody>
      </table></div>
    </div>
  );
}

interface Edit { id?: string; name: string; config: LlmProfile["config"]; key: string; clear: boolean; keySet: boolean; headers: string; headerNames: string[] }
const NEW: LlmProfile["config"] = { type: "openai_compatible", base_url: "", model: "", temperature: 0.1, send_temperature: true, supports_system: true, max_tokens: 2000, timeout_s: 120, verify_tls: true, internal: false };
const toEdit = (p?: LlmProfile): Edit => ({ id: p?.id, name: p?.name ?? "", config: { ...NEW, ...p?.config }, key: "", clear: false, keySet: p?.key_set ?? false, headers: "", headerNames: p?.header_names ?? [] });

function Connections({ data, reload }: { data: LlmData; reload: () => Promise<void> }) {
  const [edit, setEdit] = useState<Edit | null>(null); const [del, setDel] = useState<LlmProfile | null>(null);
  const [tests, setTests] = useState<Record<string, LlmTestResult | "run">>({}); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const act = async (f: () => Promise<unknown>) => { setBusy(true); setErr(""); try { await f(); await reload(); } catch (e) { setErr((e as ApiError).message); } finally { setBusy(false); } };
  const test = async (id: string) => { setTests((t) => ({ ...t, [id]: "run" })); try { const r = await api.llm.test({ profile: id }); setTests((t) => ({ ...t, [id]: r })); } catch (e) { setTests((t) => ({ ...t, [id]: { ok: false, message: (e as ApiError).message, ms: 0, model: "", url: "" } })); } };
  if (edit) {
    const c = edit.config; const set = (p: Partial<LlmProfile["config"]>) => setEdit({ ...edit, config: { ...c, ...p } });
    const save = (e: FormEvent) => {
      e.preventDefault();
      const headers = Object.fromEntries(edit.headers.split("\n").map((l) => l.split(/:(.*)/s).map((x) => x?.trim())).filter(([k, v]) => k && v));
      const body = { name: edit.name, config: c, ...(edit.clear ? { key: "" } : edit.key ? { key: edit.key } : {}), ...(edit.headers.trim() ? { headers: edit.headers.trim() === "-" ? {} : headers } : {}) };
      void act(async () => { await api.llm.save(edit.id, body); setEdit(null); });
    };
    return (
      <form className="card form" onSubmit={save}>
        <h2>{edit.id ? "Изменение подключения" : "Новое подключение"}</h2>
        <Err text={err} />
        <div className="qr-fields">
          <label className="field">Название<input value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} required maxLength={120} placeholder="Своя модель" /></label>
          <label className="field">Тип<select value={c.type} onChange={(e) => { const type = e.target.value as typeof c.type; set({ type, send_temperature: type !== "anthropic" }); }}>{Object.entries(TYPES).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
          <label className="field">Адрес API<input className="mono" value={c.base_url} onChange={(e) => set({ base_url: e.target.value })} placeholder={c.type === "openai_compatible" ? "https://api.deepseek.com/v1" : "стандартный адрес"} spellCheck={false} /><span className="muted small">своя модель в сети: http://сервер:11434/v1</span></label>
          <label className="field">Модель<input className="mono" value={c.model} onChange={(e) => set({ model: e.target.value })} required spellCheck={false} placeholder="deepseek-chat" /></label>
          <label className="field">Ключ API<input type="password" autoComplete="off" value={edit.key} disabled={edit.clear} onChange={(e) => setEdit({ ...edit, key: e.target.value })} placeholder={edit.keySet ? "задан — оставьте пустым, чтобы не менять" : "если нужен"} /></label>
          <label className="field">Предел ответа, токенов<input type="number" min={100} max={64000} value={c.max_tokens} onChange={(e) => set({ max_tokens: Number(e.target.value) })} /></label>
          <label className="field">Ожидание ответа, с<input type="number" min={10} max={280} value={c.timeout_s} onChange={(e) => set({ timeout_s: Number(e.target.value) })} /></label>
          <label className="field">Температура<input type="number" min={0} max={2} step={0.1} value={c.temperature} disabled={!c.send_temperature} onChange={(e) => set({ temperature: Number(e.target.value) })} /></label>
        </div>
        <label className="field">Дополнительные заголовки («Имя: значение», по одному в строке)<textarea className="mono" rows={2} value={edit.headers} onChange={(e) => setEdit({ ...edit, headers: e.target.value })} spellCheck={false}
          placeholder={edit.headerNames.length ? `заданы: ${edit.headerNames.join(", ")} — пусто: не менять, «-»: удалить` : "обычно не нужны"} /></label>
        {edit.keySet && <label className="check"><input type="checkbox" checked={edit.clear} onChange={(e) => setEdit({ ...edit, clear: e.target.checked })} />Удалить сохранённый ключ</label>}
        <label className="check"><input type="checkbox" checked={c.send_temperature} onChange={(e) => set({ send_temperature: e.target.checked })} />Передавать температуру (часть новых моделей её не принимает)</label>
        {c.type !== "anthropic" && <label className="check"><input type="checkbox" checked={c.supports_system} onChange={(e) => set({ supports_system: e.target.checked })} />Модель принимает системное сообщение</label>}
        <label className="check"><input type="checkbox" checked={c.verify_tls} onChange={(e) => set({ verify_tls: e.target.checked })} />Проверять сертификат сервера</label>
        <label className="check"><input type="checkbox" checked={c.internal} onChange={(e) => set({ internal: e.target.checked })} />Модель внутри нашей сети: в чате не скрывать имена компьютеров, IP, логины и ФИО</label>
        <div className="row"><button className="btn primary" disabled={busy}>{busy ? <span className="spin" /> : null}Сохранить</button><button type="button" className="btn ghost" onClick={() => setEdit(null)}>Отмена</button></div>
      </form>
    );
  }
  return (
    <div className="card">
      <div className="card-head"><h2>Подключения</h2><div className="spacer" /><button type="button" className="btn primary" onClick={() => { setErr(""); setEdit(toEdit()); }}><Icon name="plus" size={15} />Добавить подключение</button></div>
      <Err text={err} />
      {!data.items.length ? <Empty icon="sliders" title="Подключений пока нет">Нужны адрес API, название модели и ключ (для своей модели в сети ключ может не понадобиться).</Empty> : (
        <div className="table-scroll"><table className="table compact">
          <thead><tr><th>По умолчанию</th><th>Подключение</th><th>Адрес</th><th>Действия</th></tr></thead>
          <tbody>{data.items.map((p) => { const t = tests[p.id]; return (
            <tr key={p.id}>
              <td><input type="radio" name="llm-default" checked={p.is_default} onChange={() => void act(() => api.llm.setDefault(p.id))} aria-label={`Сделать «${p.name}» подключением по умолчанию`} /></td>
              <td><b>{p.name}</b><span className="sub mono small">{p.config.model}</span></td>
              <td className="small">{p.config.base_url}<span className="sub">{p.key_set ? "ключ задан" : "без ключа"}</span></td>
              <td><div className="row tight">
                <button type="button" className="btn mini" disabled={t === "run"} onClick={() => void test(p.id)}>{t === "run" ? <span className="spin" /> : null}Проверить</button>
                <button type="button" className="btn mini" onClick={() => { setErr(""); setEdit(toEdit(p)); }}>Изменить</button>
                <button type="button" className="btn mini ghost" onClick={() => { setErr(""); setEdit({ ...toEdit(p), id: undefined, name: `${p.name} (копия)`, keySet: false, headerNames: [] }); }}>Копия</button>
                <button type="button" className="btn mini ghost danger" onClick={() => setDel(p)}>Удалить</button></div>
                {t && t !== "run" && <Result r={t} />}</td>
            </tr>); })}</tbody>
        </table></div>)}
      {del && <ConfirmDialog title="Удалить подключение?" confirmLabel="Удалить" onClose={() => setDel(null)} body={<p>«{del.name}» будет удалено вместе с ключом. Задачи, которым оно было назначено, перейдут на подключение по умолчанию.</p>}
        onConfirm={async () => { await api.llm.remove(del.id); await reload(); }} />}
    </div>
  );
}

function Stats() {
  const [days, setDays] = useState(30); const [s, setS] = useState<LlmStats | null>(null); const [err, setErr] = useState("");
  useEffect(() => { api.llm.stats(days).then(setS).catch((e) => setErr((e as ApiError).message)); }, [days]);
  return (
    <div className="card">
      <div className="card-head"><h2>Статистика запросов</h2><div className="spacer" /><select aria-label="Период" value={days} onChange={(e) => setDays(Number(e.target.value))}><option value={7}>7 дней</option><option value={30}>30 дней</option><option value={90}>90 дней</option><option value={0}>всё время</option></select></div>
      <Err text={err} />
      {!s ? !err && <SkelRows rows={3} cols={4} /> : !s.items.length ? <Empty icon="sliders" title="Запросов за период не было" /> : (<>
        <div className="table-scroll"><StaticTable className="table compact">
          <thead><tr><th>Задача</th><th>Модель</th><th>Подключение</th><th className="num">Запросов</th><th className="num">Ошибок</th><th className="num">Среднее время, с</th><th className="num">Отправлено, знаков</th><th className="num">Получено, знаков</th><th>Последний</th></tr></thead>
          <tbody>{s.items.map((x) => <tr key={`${x.task}|${x.model}|${x.profile}`}><td>{x.task}</td><td className="mono small">{x.model}</td><td>{x.profile}</td><td className="num">{x.calls}</td><td className="num">{x.failed}</td>
            <td className="num" data-sort={x.avg_ms}>{(x.avg_ms / 1000).toFixed(1)}</td><td className="num">{x.chars_in}</td><td className="num">{x.chars_out}</td><td className="small" data-sort={x.last}>{fmt(x.last)}</td></tr>)}</tbody>
        </StaticTable></div>
        {s.errors.length > 0 && <><h3>Последние ошибки</h3><ul className="xlist">{s.errors.map((e, i) => <li key={i} className="small">{fmt(e.at)} · {e.task} · <span className="mono">{e.model}</span>: {e.error}</li>)}</ul></>}
      </>)}
      <p className="muted small">Тексты запросов и ответов не сохраняются.</p>
    </div>
  );
}

function Diag({ data }: { data: LlmData }) {
  const [target, setTarget] = useState(`task:${Object.keys(data.tasks)[0]}`);
  const [r, setR] = useState<LlmTestResult | null>(null); const [busy, setBusy] = useState(false); const [err, setErr] = useState("");
  const run = async () => { setBusy(true); setErr(""); setR(null); const [kind, id] = target.split(":"); try { setR(await api.llm.test(kind === "task" ? { task: id } : { profile: id })); } catch (e) { setErr((e as ApiError).message); } finally { setBusy(false); } };
  return (
    <div className="card form">
      <h2>Диагностика</h2>
      <p className="muted small">Отправляется только служебная фраза. Ключи в ответе не показываются.</p>
      <div className="row"><select aria-label="Что проверить" value={target} onChange={(e) => { setTarget(e.target.value); setR(null); }}>
        {Object.entries(data.tasks).map(([k, t]) => <option key={k} value={`task:${k}`}>Задача: {t.title}</option>)}
        {data.items.map((p) => <option key={p.id} value={`profile:${p.id}`}>Подключение: {p.name}</option>)}</select>
        <button type="button" className="btn primary" disabled={busy} onClick={() => void run()}>{busy ? <span className="spin" /> : null}Проверить</button></div>
      <Err text={err} />
      {r && <>{r.model && <p className="small">Вызвана модель <b className="mono">{r.model}</b> по адресу <span className="mono">{r.url}</span></p>}<Result r={r} /></>}
    </div>
  );
}
