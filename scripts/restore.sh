#!/usr/bin/env bash
# restore.sh — восстановление внутренней базы из резервной копии (pg_restore) в ЧИСТУЮ базу. Приложение останавливается на время восстановления.
#   scripts/restore.sh <файл.dump> [--env FILE] [--yes]
# Порядок: копия текущей базы (метка pre-restore) → текущая база переименовывается в <имя>_before_restore_<время> (сохраняется для разбора) →
# создаётся пустая база, в неё восстанавливается копия → при ошибке всё возвращается как было. Хранятся две последние отложенные базы.
# Восстановление поверх существующей базы (pg_restore --clean) не используется: таблицы более новой версии мешают удалить старые, и база получается смешанной.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
FILE=""; YES=0
while [ $# -gt 0 ]; do case "$1" in --env) ENV_FILE="$2"; shift 2 ;; --yes|-y) YES=1; shift ;; *) FILE="$1"; shift ;; esac; done
[ -f "$FILE" ] || die "Укажите файл резервной копии (.dump)"
load_env; validate_project_name; require_vars POSTGRES_USER POSTGRES_DB DATA_ROOT
take_lock
backup_key_matches "$FILE" || die "Восстановление остановлено до изменения базы"
exec 7<"$FILE"
if [ "$YES" -ne 1 ]; then read -r -p "Восстановить базу из $FILE? Текущие данные будут ЗАМЕНЕНЫ (прежняя база сохранится под другим именем). [y/N] " a; [ "$a" = y ] || die "Отменено."; fi
action_reset
postgres_prepare || die "Образ PostgreSQL не получен. $(diag_advice "$HUB_CODE")"
dc up -d postgres >/dev/null && wait_healthy 60 postgres || die "PostgreSQL не запустился перед восстановлением"
heartbeat_start "копия текущей базы"
"$SCRIPTS_DIR/backup.sh" --env "$ENV_FILE" --label pre-restore >/dev/null && heartbeat_stop && ok "Перед восстановлением снята копия текущей базы (метка pre-restore)" || { heartbeat_stop; die "Не удалось снять копию текущей базы — восстановление не начато"; }
restore_verified_db "$FILE" before_restore migrate || {
  [ "$?" -ne 2 ] || die "Восстановление не выполнено. Приложение остановлено до проверки базы."
  dc up -d >/dev/null || die "Прежняя база на месте. Не удалось запустить сервисы."
  die "Восстановление не выполнено. Сервисы запущены с прежней базой."
}
# Удалять только отложенные базы этой установки с точной отметкой времени.
for kind in before_restore failed; do
  if ! dc exec -T postgres psql -X -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 -v prefix="${POSTGRES_DB}_${kind}_" <<'SQL'
SELECT format('DROP DATABASE %I', datname)
FROM pg_database
WHERE starts_with(datname, :'prefix')
  AND substr(datname, length(:'prefix') + 1) ~ '^[0-9]{14}$'
ORDER BY datname DESC OFFSET 2
\gexec
SQL
  then
    warn "Не удалось очистить старые отложенные базы ($kind). Проверьте PostgreSQL после запуска."
  fi
done
dc up -d >/dev/null
wait_healthy 180 backend web || die "База восстановлена, но сервисы не прошли проверку работоспособности. Проверьте журнал."
ok "База восстановлена из $FILE; сервисы запущены. Прежняя база сохранена (см. журнал выше)."
