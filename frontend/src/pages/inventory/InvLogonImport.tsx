import { useState } from "react";
import { ApiError, type SourceRef } from "../../api";
import { Modal } from "../../components/Dialogs";
import { Icon } from "../../components/Icons";
import { num } from "../../util";
import { inv, type LogonImportResult } from "./invApi";

export function InvLogonImport({ sources, preferred, onClose }: { sources: SourceRef[]; preferred?: string; onClose: () => void }) {
  const [source, setSource] = useState(sources.find((s) => s.id === preferred)?.id ?? (sources.length === 1 ? sources[0].id : ""));
  const [from, setFrom] = useState("");
  const [until, setUntil] = useState("");
  const [file, setFile] = useState<File>();
  const [complete, setComplete] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<LogonImportResult>();

  const upload = async () => {
    if (!source || !file || !complete || busy) return;
    setError("");
    const start = Date.parse(from), end = Date.parse(until);
    if (!(start < end)) { setError("Начало периода должно быть раньше окончания."); return; }
    setBusy(true);
    try { setResult(await inv.logonImport(source, new Date(start).toISOString(), new Date(end).toISOString(), file)); }
    catch (e) {
      if (e instanceof ApiError && e.status === 413) setError("Файл больше 8 МБ. Разделите выгрузку по компьютерам, сохранив полный период.");
      else if (e instanceof TypeError) setError("Нет связи с сервером KAV Checker. Повторите загрузку.");
      else setError((e as Error).message);
    }
    finally { setBusy(false); }
  };

  return <Modal title="Загрузить журнал входов" onClose={busy ? () => undefined : onClose} guard={!busy && !result}
    lede={result ? undefined : "Используйте выгрузку событий успешного входа Windows 4624 в формате XML. Для автоназначения нужен полный журнал за 21 день или больше."}
    footer={result ? <button className="btn primary" onClick={onClose}>Готово</button> : <>
      <button className="btn" onClick={onClose} disabled={busy}>Отмена</button>
      <button form="inv-logon-import" type="submit" className="btn primary" aria-busy={busy} disabled={busy || !source || !from || !until || !file || !complete}>Загрузить</button>
    </>}>
    {result ? <div role="status">
      <div className="row wrap">
        <span>События входа в файле <b>{num(result.events)}</b></span>
        <span>Компьютеры с загруженным журналом <b>{num(result.hosts)}</b></span>
        <span>Компьютеры без совпадения <b>{num(result.unmatched)}</b></span>
        {result.skipped > 0 && <span>Уже есть более свежие данные <b>{num(result.skipped)}</b></span>}
      </div>
      {result.hosts > 0 && <p className="muted small">Журнал будет учтён при ближайшей фоновой проверке владельцев.</p>}
      {result.hosts === 0 && result.unmatched > 0 && <p className="muted small">Проверьте, что выбран нужный источник KSC и компьютеры есть в его снимке.</p>}
    </div> : <form id="inv-logon-import" onSubmit={(e) => { e.preventDefault(); void upload(); }}>
      <label className="field">Источник KSC<select value={source} required disabled={busy} onChange={(e) => { setSource(e.target.value); setComplete(false); }}>
        <option value="">Выберите источник</option>{sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
      </select></label>
      <fieldset className="group">
        <legend>Период журнала</legend>
        <div className="cols">
          <label className="field">С<input type="datetime-local" value={from} required disabled={busy} onChange={(e) => { setFrom(e.target.value); setComplete(false); }} /></label>
          <label className="field">До (не включая)<input type="datetime-local" value={until} required disabled={busy} onChange={(e) => { setUntil(e.target.value); setComplete(false); }} /></label>
        </div>
        <div className="help">Время указывается в часовом поясе браузера.</div>
      </fieldset>
      <label className="field">Файл XML<input type="file" accept=".xml,application/xml,text/xml" required disabled={busy} onChange={(e) => { setFile(e.target.files?.[0]); setComplete(false); }} /><span className="help">До 8 МБ</span></label>
      <label className="check"><input type="checkbox" required checked={complete} disabled={busy} onChange={(e) => setComplete(e.target.checked)} />Файл содержит все события входа за указанный период для выгруженных компьютеров</label>
      {error && <div className="alert error" role="alert"><Icon name="alert" /><div className="alert-body">{error}</div></div>}
    </form>}
  </Modal>;
}
