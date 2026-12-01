import { useEffect, useState } from "react";
import { api, type AdUserRow, type ApiError, type DevUser } from "../api";
import { inv } from "../pages/inventory/invApi";
import { Modal } from "./Dialogs";
import { who } from "./HostPeople";
import { Icon } from "./Icons";
import { useToast } from "./Toast";

type Candidate = { ad_ref: string } | { session: { login: string; domain: string } };
type Choice = { candidate: Candidate; label: string };
type Props = {
  assetId: number;
  sid?: string;
  hid?: number;
  current?: DevUser[];
  owner?: string;
  version?: number;
  canAssign: boolean;
  onAssigned?: () => void;
};

export default function HostOwnerActions({ sid, hid, assetId, current, owner, version, canAssign, onAssigned }: Props) {
  const [dialog, setDialog] = useState<"ad" | "session" | null>(null);
  const [choice, setChoice] = useState<Choice | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [toast, show] = useToast();
  if (!canAssign) return null;
  const sessions = sid && hid != null ? (current ?? []).filter((u) => u.now && u.kind === "user" && u.resolved && u.identity_verified && u.domain && u.login) : [];
  const sessionChoice = (u: DevUser): Choice => ({ candidate: { session: { login: u.login, domain: u.domain } }, label: who(u) });
  const open = (value: "ad" | "session", selected: Choice | null = null) => {
    setChoice(selected);
    setError("");
    setDialog(value);
  };
  const save = async (item: Choice) => {
    setBusy(true);
    setError("");
    try {
      const result = await inv.setOwner(assetId, { ...item.candidate, version, replace: Boolean(owner) });
      setDialog(null);
      show(`Владелец назначен · ${result.owner}`);
      onAssigned?.();
    } catch (e) {
      setError((e as ApiError).message);
    } finally {
      setBusy(false);
    }
  };
  const fromSession = () => {
    const only = sessions.length === 1 ? sessionChoice(sessions[0]) : null;
    if (only && !owner) void save(only);
    else open("session", only);
  };
  return <>
    <div className="row mt-sm">
      {!!sessions.length && <button className="btn mini" type="button" disabled={busy} onClick={fromSession}>
        <Icon name="check" size={14} />{sessions.length > 1 ? "Выбрать из сеансов" : owner ? "Заменить владельца" : "Назначить владельцем"}
      </button>}
      <button className="btn mini" type="button" disabled={busy} onClick={() => open("ad")}><Icon name="search" size={14} />Найти в AD</button>
    </div>
    {!dialog && error && <p className="field-err" role="alert">{error}</p>}
    {dialog && <Modal title={dialog === "ad" ? "Найти владельца в AD" : "Назначить владельца из сеанса"}
      onClose={() => { if (!busy) { setDialog(null); setError(""); } }}
      footer={<button className="btn primary" type="button" disabled={!choice || busy} aria-busy={busy}
        onClick={() => { if (choice) void save(choice); }}>{owner ? "Заменить владельца" : "Назначить владельца"}</button>}>
      {owner && <p className="muted small">Текущий владелец · {owner}</p>}
      {dialog === "ad" ? <DirectoryPicker selected={choice} onSelect={setChoice} disabled={busy} /> : (
        <fieldset className="qr-fields" aria-label="Доменный сеанс">
          {sessions.map((u) => <label className="check" key={who(u)}><input type="radio" name="owner-session"
            checked={choice?.label === who(u)} disabled={busy} onChange={() => setChoice(sessionChoice(u))} />{who(u)}</label>)}
        </fieldset>
      )}
      {error && <p className="field-err" role="alert">{error}</p>}
    </Modal>}
    {toast}
  </>;
}

function DirectoryPicker({ selected, onSelect, disabled }: { selected: Choice | null; onSelect: (choice: Choice | null) => void; disabled: boolean }) {
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<AdUserRow[] | null>(null);
  const [more, setMore] = useState(false);
  const [error, setError] = useState("");
  const searchable = (query.match(/[\p{L}\p{N}]/gu) ?? []).length >= 3;
  useEffect(() => {
    if (!searchable) return;
    let live = true;
    const timer = window.setTimeout(() => {
      api.ad.users(query.trim()).then((r) => {
        if (live) { setItems(r.items.filter((u) => !u.disabled)); setMore(r.truncated || r.has_more); }
      }).catch((e) => { if (live) setError((e as ApiError).message); });
    }, 250);
    return () => { live = false; window.clearTimeout(timer); };
  }, [query, searchable]);
  return <div className="stack">
    <label className="field">Фамилия, ФИО или логин
      <input value={query} disabled={disabled} maxLength={200} autoFocus onChange={(e) => {
        setQuery(e.target.value); setItems(null); setError(""); setMore(false); onSelect(null);
      }} />
    </label>
    {error ? <p className="field-err" role="alert">{error}</p> : !searchable ? <p className="muted small">Введите от трёх букв или цифр.</p>
      : !items ? <p className="muted small" role="status">Поиск в Active Directory…</p>
        : !items.length ? <p className="muted small">{more ? "Уточните запрос." : "Действующие учётные записи не найдены."}</p> : <>
          <ul className="rows">{items.map((u) => <li key={u.ref}>
            <label className="check grow"><input type="radio" name="owner-ad" disabled={disabled} checked={selected !== null && "ad_ref" in selected.candidate && selected.candidate.ad_ref === u.ref}
              onChange={() => onSelect({ candidate: { ad_ref: u.ref }, label: u.name || u.upn || u.login })} />
              <span><b>{u.name || u.login}</b><span className="sub">{[u.upn || u.login, u.department].filter(Boolean).join(" · ")}</span></span></label>
          </li>)}</ul>
          {more && <p className="muted small">Уточните запрос, чтобы увидеть нужную запись.</p>}
        </>}
  </div>;
}
