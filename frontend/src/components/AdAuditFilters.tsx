import { useEffect, useState } from "react";
import { api, type AdGroupOption, type AdGroupOptions } from "../api";
import { num } from "../util";
import { FilterBar, type FilterChip } from "./FilterBar";
import { SkelRows } from "./ui";

export const MAX_EXCLUDED_GROUPS = 16;
const MEMBERSHIP_NOTE = {
  complete: "",
  partial: "Снимок членства неполный. Учётные записи с неподтверждённым членством остаются в выборке.",
  legacy: "В этой проверке сохранено прямое членство по названиям групп. Для учёта вложенных и первичных групп запустите новую проверку.",
};

function GroupPicker({ run, selected, onPick }: { run: string; selected: readonly string[]; onPick: (option: AdGroupOption) => void }) {
  const [query, setQuery] = useState("");
  const [retry, setRetry] = useState(0);
  const key = query.trim();
  const [reply, setReply] = useState<{ search: string; value?: AdGroupOptions }>();
  const ready = reply?.search === key;
  const result = ready ? reply.value : undefined;
  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(() => {
      api.adaudit.groupOptions(run, key)
        .then((value) => { if (active) setReply({ search: key, value }); })
        .catch(() => { if (active) setReply({ search: key }); });
    }, key ? 250 : 0);
    return () => { active = false; window.clearTimeout(timer); };
  }, [run, key, retry]);
  return (
    <div className="wide ada-group-picker" aria-busy={!ready}>
      <label className="field">Найти группу в проверке
        <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Название или путь группы" maxLength={200} />
      </label>
      <p className="small muted">Членство в любой отмеченной группе исключает учётную запись из списков, сводки и отчётов проверки.</p>
      {!ready ? <SkelRows rows={2} cols={2} /> : !result ? (
        <p className="small">Не удалось загрузить группы. <button type="button" className="link-btn" onClick={() => { setReply(undefined); setRetry(retry + 1); }}>Повторить</button></p>
      ) : <>
        {MEMBERSHIP_NOTE[result.membership] && <p className="small warn-text">{MEMBERSHIP_NOTE[result.membership]}</p>}
        {!result.items.length ? <p className="small muted">{key ? "По этому запросу групп нет." : "В проверке нет сведений о группах."}</p> : (
          <ul className="ada-group-options" aria-label="Группы проверки">
            {result.items.map((g) => {
              const checked = selected.includes(g.key);
              return <li key={g.key}>
                <label className="check"><input type="checkbox" checked={checked} disabled={!checked && selected.length >= MAX_EXCLUDED_GROUPS} onChange={() => onPick(g)} />
                  <span><b>{g.name}</b>{g.dn && <span className="sub small muted">{g.dn}</span>}</span>
                </label>
              </li>;
            })}
          </ul>
        )}
        {result.total > result.items.length && <p className="small muted">Показано {num(result.items.length)} из {num(result.total)} групп. Уточните поиск.</p>}
        {selected.length >= MAX_EXCLUDED_GROUPS && <p className="small muted">Выбрано максимально возможное число групп · {MAX_EXCLUDED_GROUPS}</p>}
      </>}
    </div>
  );
}

export function AdAuditFilters({ run, include, onInclude, groups, onGroups, overview }: {
  overview?: { field: React.ReactNode; chips: FilterChip[]; reset: () => void; report: () => void };
  run: string; include: boolean; onInclude: (v: boolean) => void; groups: readonly string[]; onGroups: (v: readonly string[]) => void;
}) {
  const [known, setKnown] = useState<Record<string, AdGroupOption>>({});
  const [resolved, setResolved] = useState<{ run: string; data: AdGroupOptions }>();
  useEffect(() => {
    if (!run || !groups.length) return;
    let active = true;
    api.adaudit.groupOptions(run, undefined, groups, 1)
      .then((data) => { if (active) setResolved({ run, data }); })
      .catch(() => { if (active) setResolved(undefined); });
    return () => { active = false; };
  }, [run, groups]);
  const membership = resolved?.run === run ? resolved.data.membership : undefined;
  const labels = resolved?.run === run ? resolved.data.selected : undefined;
  const byKey = new Map(labels?.map((row) => [row.key, row]));
  const remove = (key: string) => onGroups(groups.filter((k) => k !== key));
  const add = (g: AdGroupOption) => {
    if (groups.includes(g.key)) remove(g.key);
    else {
      setKnown((before) => ({ ...before, [g.key]: g }));
      onGroups([...groups, g.key]);
    }
  };
  return (
    <FilterBar primary={<><label className="check"><input type="checkbox" className="switch" checked={include} onChange={(e) => onInclude(e.target.checked)} />Включить неактивные учётные записи</label>{overview?.field}</>}
      more={run ? <GroupPicker key={run} run={run} selected={groups} onPick={add} /> : undefined}
      moreLabel="Исключить группы" moreActive={groups.length}
      chips={[...overview?.chips ?? [], ...groups.map((key) => {
        const row = byKey.get(key) ?? known[key];
        const name = row?.missing ? known[key]?.name ?? (key.startsWith("name:") ? key.slice(5) : "Недоступная группа") :
          row?.name ?? (key.startsWith("name:") ? key.slice(5) : "Выбранная группа");
        return { id: key, label: `Исключена: ${name}${row?.missing ? " (нет в проверке)" : ""}`, onRemove: () => remove(key) };
      })]}
      report={overview && { onClick: overview.report }}
      extra={groups.length > 0 && membership && membership !== "complete" ? <span className="badge warn" title={MEMBERSHIP_NOTE[membership]}>{membership === "legacy" ? "Только прямое членство" : "Членство неполное"}</span> : undefined}
      onReset={overview?.reset ?? (() => onGroups([]))} />
  );
}
