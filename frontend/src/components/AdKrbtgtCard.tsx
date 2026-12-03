import { Link } from "react-router-dom";
import type { AdKrbtgt } from "../api";
import { fmtDate, num, plural } from "../util";
import { ReportButton } from "./FilterBar";

const HEALTH = {
  overdue: { tone: "err", label: "Требует внимания" },
  ok: { tone: "ok", label: "В пределах порога" },
  unknown: { tone: "", label: "Нет данных" },
};

export function AdKrbtgtCard({ value, onReport, runAt, auditHref, domain }: { value: AdKrbtgt; onReport: () => void; runAt?: string | null; auditHref?: string; domain?: string }) {
  const health = HEALTH[value.status];
  return (
    <div className="card ada-krbtgt">
      <div className="card-head">
        <h2>Пароль KRBTGT</h2>
        <span className={`badge ${health.tone}`}>{health.label}</span>
        <div className="spacer" />
        {auditHref && <Link className="btn mini" to={auditHref}>Открыть аудит</Link>}
        <ReportButton onClick={onReport} title="Сформировать отчёт по паролю KRBTGT" />
      </div>
      <dl className="ada-krbtgt-values">
        <div><dt>Последняя смена</dt><dd>{value.password_set_at ? <time dateTime={value.password_set_at}>{fmtDate(value.password_set_at)}</time> : "Дата неизвестна"}</dd></div>
        <div><dt>Давность на дату проверки</dt><dd className={value.status === "overdue" ? "bad-text" : ""}>{value.age_days === null ? "—" : <b>{num(value.age_days)} {plural(value.age_days, "день", "дня", "дней")}</b>}</dd></div>
        <div><dt>Порог</dt><dd>{num(value.threshold_days)} дней</dd></div>
        {runAt && <div><dt>Проверено</dt><dd><time dateTime={runAt}>{fmtDate(runAt)}</time></dd></div>}
        {domain && <div><dt>Домен проверки</dt><dd>{domain}</dd></div>}
      </dl>
    </div>
  );
}
