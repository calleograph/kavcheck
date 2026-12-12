#!/usr/bin/env bash
# backup.sh — резервная копия внутренней базы KAV Checker (pg_dump, custom format) и .env. Подготовленные данные зон (таблицы zc_*, сотни мегабайт на крупных источниках) в копию не входят:
# они производные от KSC и восстанавливаются расчётом (worker запускает его сам, если данных нет).
#   scripts/backup.sh [--env FILE] [--keep N] [--label ТЕКСТ]
# Результат: ${BACKUP_DIR:-$DATA_ROOT/backups}/<проект>-db-<время>[-label].dump и <проект>-env-<время>.bak (600). Хранятся N последних (по умолчанию 14).
# Базы KSC не затрагиваются.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
KEEP=14; LABEL=""
while [ $# -gt 0 ]; do case "$1" in --env) ENV_FILE="$2"; shift 2 ;; --keep) KEEP="$2"; shift 2 ;; --label) LABEL="-$2"; shift 2 ;; *) die "Неизвестный аргумент: $1" ;; esac; done
[[ "$KEEP" =~ ^[0-9]*[1-9][0-9]*$ ]] || die "--keep должен быть положительным целым числом"
load_env; validate_project_name; require_vars DATA_ROOT POSTGRES_USER POSTGRES_DB
BACKUP_DIR="${BACKUP_DIR:-$DATA_ROOT/backups}"; mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR" 2>/dev/null || true
# Метка общая для дампа и .env, в том числе у одновременных запросов с разными label.
exec 6<"$BACKUP_DIR"; flock -x 6
while :; do
  TS="$(date +%Y%m%d-%H%M%S)"
  ENV_COPY="$BACKUP_DIR/${COMPOSE_PROJECT_NAME}-env-${TS}.bak"
  [ -e "$ENV_COPY" ] || break
  sleep 1
done
OUT="$BACKUP_DIR/${COMPOSE_PROJECT_NAME}-db-${TS}${LABEL}.dump"
[ "$(svc_state postgres)" != missing ] || die "Контейнер postgres не запущен"
(
  umask 077
  trap 'rm -f -- "$OUT.tmp" "$ENV_COPY.tmp"' EXIT
  cp -- "$ENV_FILE" "$ENV_COPY.tmp"
  dc exec -T postgres pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc --exclude-table-data='zc_*' > "$OUT.tmp"
  [ -s "$OUT.tmp" ] && [ -s "$ENV_COPY.tmp" ] || die "Пустая резервная копия. Прежние копии сохранены."
  chmod 600 "$OUT.tmp" "$ENV_COPY.tmp"
  mv -- "$ENV_COPY.tmp" "$ENV_COPY"
  mv -- "$OUT.tmp" "$OUT"
)
ok "Резервная копия: $OUT ($(du -h "$OUT" | cut -f1)); копия .env рядом (содержит секреты, права 600)"
# У старых .bak сохранена дата исходного .env. Ротация по метке в имени удерживает пары вместе.
shopt -s nullglob
dumps=("$BACKUP_DIR"/"$COMPOSE_PROJECT_NAME"-db-*.dump)
if [ "$KEEP" -lt "${#dumps[@]}" ]; then
  for ((i=0; i<${#dumps[@]}-10#$KEEP; i++)); do rm -f -- "${dumps[i]}"; done
fi
for pair in "$BACKUP_DIR"/"$COMPOSE_PROJECT_NAME"-env-*.bak; do
  ts="${pair##*-env-}"; ts="${ts%.bak}"
  matching=("$BACKUP_DIR"/"$COMPOSE_PROJECT_NAME-db-$ts"-*.dump)
  [ -f "$BACKUP_DIR/$COMPOSE_PROJECT_NAME-db-$ts.dump" ] || [ "${#matching[@]}" -gt 0 ] || rm -f -- "$pair"
done
backups_json 2>/dev/null || true
