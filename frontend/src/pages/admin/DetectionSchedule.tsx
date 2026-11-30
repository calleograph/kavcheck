import { useEffect, useRef, useState } from "react";
import { api, type ApiError, type DetectionLetter, type DetectionMailOptions, type Schedule, type SourceRef } from "../../api";
import { Modal } from "../../components/Dialogs";
import { Icon } from "../../components/Icons";

export const detectionTitle = "Недельный отчёт по срабатываниям";

export function DetectionSchedule({ schedule, sources, onClose, onSaved }: {
  schedule: Schedule | null; sources: SourceRef[]; onClose: () => void; onSaved: () => void;
}) {
  const stored = schedule?.filters as Partial<DetectionMailOptions> | undefined;
  const [name, setName] = useState(schedule?.name ?? detectionTitle);
  const [enabled, setEnabled] = useState(schedule?.enabled ?? false);
  const [sourceIds, setSources] = useState(stored?.source_ids ?? sources.map(s => s.id));
  const [group, setGroup] = useState(stored?.group ?? "");
  const [personal, setPersonal] = useState((stored?.personal_groups ?? []).join("\n"));
  const [recipients, setRecipients] = useState<string[]>(stored?.recipients ?? [""]);
  const [letter, setLetter] = useState<(DetectionLetter & { complete: boolean }) | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const scopeGeneration = useRef(0);
  useEffect(() => { ++scopeGeneration.current; setLetter(null); }, [sourceIds, group, personal]);
  const options = (): DetectionMailOptions => ({ source_ids: sourceIds, group: group.trim(), personal_groups: personal.split("\n").map(s => s.trim()).filter(Boolean), recipients: recipients.map(s => s.trim()).filter(Boolean) });
  const preview = async () => {
    setBusy(true); setError(""); const version = scopeGeneration.current;
    try { const result = await api.admin.mail.detectionPreview({ ...options(), recipients: [] }); if (version === scopeGeneration.current) setLetter(result); }
    catch (e) { setError((e as ApiError).message); } finally { setBusy(false); }
  };
  const save = async () => {
    setBusy(true); setError("");
    const body = { name: name.trim(), enabled, report_type: "detections", detection: options() };
    try { if (schedule) await api.admin.mail.updateSchedule(schedule.id, body); else await api.admin.mail.createSchedule(body); onSaved(); }
    catch (e) { setError((e as ApiError).message); setBusy(false); }
  };
  return <Modal title={detectionTitle} onClose={onClose} wide lede="Каждый понедельник в 10:00 МСК — топ-10 в письме и полный рейтинг с деталями в Excel."
    footer={<><button className="btn ghost" onClick={onClose}>Отмена</button><button className="btn primary" onClick={save} disabled={busy || !name.trim() || !sourceIds.length || !recipients.some(r => r.trim())}>Сохранить</button></>}>
    <div className="form">
      <div className="cols"><label>Название<input maxLength={160} value={name} onChange={e => setName(e.target.value)} /></label>
        <label className="check"><input type="checkbox" className="switch" checked={enabled} onChange={e => setEnabled(e.target.checked)} />Автоматическая отправка</label></div>
      <h3>Источники KSC</h3>
      <div className="check-grid">{sources.map(s => <label className="check" key={s.id}>
        <input type="checkbox" checked={sourceIds.includes(s.id)} onChange={() => setSources(sourceIds.includes(s.id) ? sourceIds.filter(id => id !== s.id) : [...sourceIds, s.id])} />{s.name}</label>)}</div>
      <div className="cols"><label>Группа устройств KSC<input value={group} maxLength={300} onChange={e => setGroup(e.target.value)} placeholder="Все группы" /><span className="help">Точное имя группы в сохранённых обнаружениях.</span></label>
        <label>Группы личных ПК<textarea rows={2} value={personal} onChange={e => setPersonal(e.target.value)} placeholder="По одному имени на строку" /></label></div>
      <h3>Получатели</h3>
      <span className="help">Почта активного пользователя KAV Checker с ролью аналитика или выше и доступом ко всем выбранным источникам.</span>
      {recipients.map((address, i) => <div className="row" key={i}>
        <input className="grow" type="email" aria-label={`Адрес получателя ${i + 1}`} value={address} onChange={e => setRecipients(recipients.map((r, n) => n === i ? e.target.value : r))} />
        <button type="button" className="btn mini ghost icon" aria-label={`Удалить получателя ${i + 1}`} onClick={() => setRecipients(recipients.filter((_, n) => n !== i))}><Icon name="trash" size={15}/></button>
      </div>)}
      <div className="form-actions"><button className="btn mini" onClick={() => setRecipients([...recipients, ""])} disabled={recipients.length >= 100}><Icon name="plus" size={15}/>Получатель</button>
        <button className="btn" onClick={preview} disabled={busy || !sourceIds.length}>Предпросмотр письма</button></div>
      {letter && <section aria-live="polite"><h3>{letter.subject}</h3>{!letter.complete && <p className="warn-text">Данные за неделю неполны. Письмо будет ждать успешного сбора.</p>}<p className="inv-note">{letter.text}</p></section>}
      {error && <div className="alert error" role="alert">{error}</div>}
    </div>
  </Modal>;
}
