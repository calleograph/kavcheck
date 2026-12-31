import { useEffect, useState, type FormEvent } from "react";
import { api, type ApiError } from "../../api";
import { Icon } from "../../components/Icons";
import { SkelRows } from "../../components/ui";

type S = { enabled: boolean; base_url: string; model: string; verify_tls: boolean; timeout_s: number; api_key_set: boolean };

/** Подключение языковой модели (OpenAI-совместимый API) для разбора находок. Ключ хранится зашифрованным и не показывается. */
export default function LlmAdmin() {
  const [v, setV] = useState<S | null>(null); const [key, setKey] = useState(""); const [clear, setClear] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; message: string } | null>(null); const [busy, setBusy] = useState(false);
  useEffect(() => { api.admin.settings("llm").then((x) => setV(x as unknown as S)).catch((e) => setMsg({ ok: false, message: (e as ApiError).message })); }, []);
  if (!v) return <div className="card">{msg ? <div className="alert error"><Icon name="alert" /><div className="alert-body">{msg.message}</div></div> : <SkelRows rows={3} cols={2} />}</div>;
  const set = (p: Partial<S>) => setV({ ...v, ...p });
  const run = async (test: boolean) => {
    setBusy(true); setMsg(null);
    try {
      const { api_key_set: _, ...body } = v;
      const saved = await api.admin.saveSettings("llm", { ...body, ...(clear ? { api_key: "" } : key ? { api_key: key } : {}) }) as unknown as S;
      setV(saved); setKey(""); setClear(false);
      setMsg(test ? await api.admin.llmTest() : { ok: true, message: "Подключение сохранено." });
    } catch (e) { setMsg({ ok: false, message: (e as ApiError).message }); } finally { setBusy(false); }
  };
  return (
    <form className="card form" onSubmit={(e: FormEvent) => { e.preventDefault(); void run(false); }}>
      <h2>Языковая модель (LLM)</h2>
      <p className="muted small">Помогает разбирать находки: признаки ложного срабатывания, как проверить вручную, план устранения. Ответ модели — только совет: критичность и уверенность находок не меняются.
        IP-адреса и имена узлов заменяются обозначениями, пароли и ключи вырезаются; перед отправкой виден весь текст запроса. Описания уязвимостей, продукты, версии, порты и ответы сервисов при этом уходят на указанный сервер.</p>
      <label className="check"><input type="checkbox" checked={v.enabled} onChange={(e) => set({ enabled: e.target.checked })} />Разрешить разбор находок языковой моделью</label>
      <div className="qr-fields">
        <label className="field">Адрес API (OpenAI-совместимый)<input className="mono" value={v.base_url} onChange={(e) => set({ base_url: e.target.value })} placeholder="https://api.deepseek.com/v1" spellCheck={false} /><span className="muted small">своя модель в сети: http://сервер:11434/v1</span></label>
        <label className="field">Модель<input className="mono" value={v.model} onChange={(e) => set({ model: e.target.value })} placeholder="deepseek-chat" spellCheck={false} /></label>
        <label className="field">Ключ API<input type="password" autoComplete="off" value={key} disabled={clear} onChange={(e) => setKey(e.target.value)} placeholder={v.api_key_set ? "задан — оставьте пустым, чтобы не менять" : "если нужен"} /></label>
        <label className="field">Ожидание ответа, с<input type="number" min={10} max={280} value={v.timeout_s} onChange={(e) => set({ timeout_s: Number(e.target.value) })} /></label>
      </div>
      {v.api_key_set && <label className="check"><input type="checkbox" checked={clear} onChange={(e) => setClear(e.target.checked)} />Удалить сохранённый ключ</label>}
      <label className="check"><input type="checkbox" checked={v.verify_tls} onChange={(e) => set({ verify_tls: e.target.checked })} />Проверять сертификат сервера</label>
      {msg && <div className={`alert ${msg.ok ? "ok" : "error"}`} role="status"><Icon name={msg.ok ? "check" : "alert"} /><div className="alert-body">{msg.message}</div></div>}
      <div className="row"><button className="btn primary" disabled={busy}>{busy ? <span className="spin" /> : null}Сохранить</button>
        <button type="button" className="btn" disabled={busy} onClick={() => void run(true)}>Сохранить и проверить подключение</button></div>
    </form>
  );
}
