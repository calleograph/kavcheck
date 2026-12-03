import { useColumnFilters, type ColumnFilter } from "./ColumnFilters";

export type AuditColumn = ColumnFilter;
export function useAuditColumns(scope: string, fields: AuditColumn[]) {
  return useColumnFilters(`ada_${scope}`, fields);
}

export const auditAccountState: AuditColumn = { key: "account_state", label: "Состояние", options: [
  ["enabled", "Активна"], ["disabled", "Отключена"], ["locked", "Заблокирована"], ["expired", "Истёк срок действия"],
] };
export const auditLogonColumns: AuditColumn[] = [
  { key: "logon_from", end: "logon_to", label: "Последний вход", type: "date" },
  { key: "logon_missing", label: "Дата последнего входа", options: [["true", "Нет данных"]] },
];
export const auditAccountColumns: AuditColumn[] = [
  auditAccountState,
  { key: "pwd_from", end: "pwd_to", label: "Пароль изменён", type: "date" },
  { key: "pwd_status", label: "Состояние пароля", options: [["pne", "Бессрочный"], ["must_change", "Сменить при входе"], ["unknown", "Дата изменения неизвестна"]] },
  ...auditLogonColumns,
  { key: "created_from", end: "created_to", label: "Дата создания", type: "date" },
  { key: "findings_min", end: "findings_max", label: "Количество замечаний", type: "number" },
];
export const auditFindingColumns: AuditColumn[] = [
  { key: "finding_basis", label: "Название или основание замечания" },
  { key: "found_from", end: "found_to", label: "Обнаружено", type: "date" },
  { key: "runs_min", end: "runs_max", label: "Проверок подряд", type: "number" },
  { key: "decision_owner", label: "Ответственный за устранение" },
];
export const auditEventColumns: AuditColumn[] = [
  { key: "event_from", end: "event_to", label: "Дата события", type: "date" },
  { key: "event_account", label: "Учётная запись" },
  { key: "event_actor", label: "Кто выполнил" },
  { key: "event_dc", label: "Контроллер" },
  { key: "event_success", label: "Результат", options: [["true", "Успешно"], ["false", "Отказ"]] },
];
