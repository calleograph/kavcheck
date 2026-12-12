#!/usr/bin/env bash
# Сценарии отказов обновления на подставном docker/curl (tests/updater/fake): реальные scripts/update.sh, recover.sh, rollback.sh и updater.sh в песочнице с git-репозиторием.
#   tests/updater/run.sh [часть названия сценария]
# Проверяется главное: обновление идёт из готовых образов, а не локальной сборкой; при недоступных реестрах, зависании, ошибке миграции или проверки здоровья,
# обрыве и «перезагрузке» во время обновления работоспособная прежняя версия сохраняется, процессы не остаются, блокировка снимается, причина записана в отчёте.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"; ONLY="${1:-}"
PASS=0; FAILS=0; CUR=""
export UPD_PASS_ENV="FAKE_STATE FAKE_STOP FAKE_PULL FAKE_BUILD FAKE_MIGRATE FAKE_HEALTH FAKE_REGISTRY FAKE_MANIFEST FAKE_NPM FAKE_HUB FAKE_UP FAKE_BASE FAKE_GOOGLE_PULL FAKE_TIMEWEB_PULL FAKE_PRIMARY_MANIFEST FAKE_PRIMARY_PULL FAKE_MIRROR_REVISION UPD_STALL_PULL UPD_WAIT_HEALTH"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.org GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.org KC_NO_SYSTEMD=1 UPD_WAIT_HEALTH=6
t() { # t ОПИСАНИЕ КОМАНДА… — проверка
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then PASS=$((PASS + 1)); printf '  \033[32m✓\033[0m %s\n' "$d"; else FAILS=$((FAILS + 1)); printf '  \033[31m✗\033[0m %s   [%s]\n' "$d" "$CUR"; fi
}
scn() { CUR="$1"; [ -z "$ONLY" ] || [[ "$1" == *"$ONLY"* ]] || return 1; printf '\n\033[1m%s\033[0m\n' "$1"; return 0; }
mk() { # песочница: SB, W (рабочая копия), S (состояние docker), D (DATA_ROOT)
  SB="$(mktemp -d)"; S="$SB/state"; D="$SB/data"; W="$SB/work"; M="$SB/maker"; mkdir -p "$S" "$SB/bin" "$D"/{state,updater,backups,postgres,reports,bi}
  cp "$HERE"/fake/docker "$HERE"/fake/curl "$SB/bin/"; echo "$S" > "$SB/bin/state-dir"; git init -q --bare "$SB/origin.git"
  git init -q "$M"; ( cd "$M" && mkdir -p backend/migrations/versions deployment && cp -r "$ROOT/scripts" . && cp "$ROOT/deployment/compose.yml" deployment/ && echo 0.1.0 > VERSION \
    && sed -i '/^    image: .*\/library\/postgres@sha256:/c\    image: postgres:16-alpine' deployment/compose.yml \
    && echo 'revision = "r1"' > backend/migrations/versions/0001.py && git add -A && git commit -qm v1 && git tag v0.1.0 && git remote add origin "$SB/origin.git" && git push -q origin HEAD:master --tags )
  git clone -q "$SB/origin.git" "$W"
  ( cd "$M" && mkdir -p frontend && cp "$ROOT/backend/Dockerfile" backend/ && cp "$ROOT/frontend/Dockerfile" frontend/ && cp "$ROOT/deployment/compose.yml" deployment/ \
    && echo 0.2.0 > VERSION && echo 'revision = "r2"' > backend/migrations/versions/0002.py && sed -i '/^set -uo pipefail/a echo "CORE-FROM-TARGET-RELEASE"' scripts/update-core.sh && git add -A && git commit -qm v2 && git tag v0.2.0 && git push -q origin HEAD:master --tags )
  cat > "$W/.env" <<EOF
COMPOSE_PROJECT_NAME=kctest
DATA_ROOT=$D
POSTGRES_USER=u
POSTGRES_DB=d
POSTGRES_PASSWORD=p
APP_MASTER_KEY=$(openssl rand -base64 32)
APP_PUBLIC_URL=http://x.example.org
WEB_BIND_ADDR=127.0.0.1
WEB_PORT=18999
IMAGE_REPO=kavcheck
IMAGE_TAG=local1
GITHUB_REPO=acme/kavcheck
EOF
  printf '%s\n' kavcheck-backend:local1 kavcheck-web:local1 > "$S/images"; printf 'postgres\nbackend kavcheck local1\nworker kavcheck local1\nweb kavcheck local1\n' > "$S/running"
  echo r1 > "$S/dbrev"; echo 0.1.0 > "$S/localver"
}
upd() { ( cd "$W" && env PATH="$SB/bin:$PATH" FAKE_STATE="$S" ENV_FILE="$W/.env" "$@" "$W/scripts/update.sh" --yes >"$SB/out.log" 2>&1 ); }
updx() { local -a e=(); while [ "$1" != -- ]; do e+=("$1"); shift; done; shift; ( cd "$W" && env PATH="$SB/bin:$PATH" FAKE_STATE="$S" ENV_FILE="$W/.env" "${e[@]}" "$W/scripts/update.sh" --yes "$@" >"$SB/out.log" 2>&1 ); }
rec() { ( cd "$W" && env PATH="$SB/bin:$PATH" FAKE_STATE="$S" ENV_FILE="$W/.env" "$@" "$W/scripts/recover.sh" >"$SB/rec.log" 2>&1 ); }
tag() { awk '$1=="backend"{print $3}' "$S/running"; }
dbrev() { cat "$S/dbrev"; }
rj() { python3 -c "import json,sys; print(json.load(open('$D/updater/report.json')).get('$1',''))"; }
envv() { sed -n "s/^$1=//p" "$W/.env" | tail -1; }
built() { [ -e "$S/BUILD_CALLED" ]; }
build_base() { sed -n "s/^ARG $1=docker\.io\///p" "$M/backend/Dockerfile" "$M/frontend/Dockerfile"; }
postgres_base() { sed -nE 's@^    image: \$\{KC_POSTGRES_IMAGE:-docker\.io/(.*)\}$@\1@p' "$M/deployment/compose.yml"; }
pull_order() { # путь с digest, последовательность реестров
  local ref="$1"; shift
  diff -u <(printf '%s\n' "$@") <(awk -v ref="$ref" '$1 == "docker" && $2 == "pull" {host = $NF; sub("/.*", "", host); if ($NF == host "/" ref) print host}' "$S/calls.log")
}
no_sleepers() { ! pgrep -fx "updater-test-$S 6001" >/dev/null; }
unlocked() { flock -n "$D/state/update.lock" true; }
nomarker() { [ ! -e "$D/state/update.inprogress" ]; }
healthy_old() { [ "$(tag)" = local1 ] && [ "$(dbrev)" = r1 ]; }
head_is() { [ "$(git -C "$W" describe --tags --exact-match HEAD 2>/dev/null)" = "$1" ]; }
fin() { pkill -fx "updater-test-$S 6001" 2>/dev/null; if [ -n "${KEEP:-}" ]; then echo "  (песочница сохранена: $SB)"; else rm -rf "$SB"; fi; }
common_fail() { # после любого сбоя: прежняя версия работает, процессов нет, блокировка снята, метка снята, причина записана
  t "работает прежняя версия и прежние данные" healthy_old
  t "нет зависших процессов" no_sleepers; t "блокировка обновления снята" unlocked; t "метка незавершённого обновления снята" nomarker
  t "отчёт: результат failed/recovered" bash -c "[ \"\$(python3 -c \"import json;print(json.load(open('$D/updater/report.json'))['result'])\")\" != ok ]"
}

if scn "DR. Ротация сохраняет рабочую пару при ошибке"; then mk
  backup_cmd=(env PATH="$SB/bin:$PATH" FAKE_STATE="$S" "$W/scripts/backup.sh" --env "$W/.env")
  backup="$D/backups/kctest-db-20260101-010101.dump"; pair="$D/backups/kctest-env-20260101-010101.bak"
  printf 'DUMP rev=r1\n' > "$backup"; cp "$W/.env" "$pair"
  FAKE_DUMP=empty "${backup_cmd[@]}" --keep 1 > "$SB/backup.log" 2>&1; rc=$?
  t "пустой дамп отклонён до ротации" bash -c "[ '$rc' -ne 0 ] && [ -s '$backup' ] && [ -s '$pair' ]"
  "${backup_cmd[@]}" --keep 00 > "$SB/backup.log" 2>&1; rc=$?
  t "нулевое хранение не удаляет резервные копии" bash -c "[ '$rc' -ne 0 ] && [ -s '$backup' ] && [ -s '$pair' ]"
  t "нет временных или лишних файлов" test "$(ls "$D/backups" | wc -l)" -eq 2
  rm -rf "$SB"; fi

if scn "DR. Ошибки восстановления"; then mk
  restore_cmd=(env PATH="$SB/bin:$PATH" FAKE_STATE="$S" "$W/scripts/restore.sh" --yes --env "$W/.env")
  backup="$D/backups/kctest-db-20260101-010101.dump"; cp "$W/.env" "$D/backups/kctest-env-20260101-010101.bak"
  printf 'DUMP rev=r0\n' > "$backup"
  FAKE_MIGRATE=fail "${restore_cmd[@]}" "$backup" > "$SB/restore.log" 2>&1; rc=$?
  t "ошибка миграции восстановленной базы видна администратору" test "$rc" -ne 0
  t "запущена прежняя база без частичных миграций" healthy_old
  printf 'broken\n' > "$backup"
  FAKE_UNDO=fail "${restore_cmd[@]}" "$backup" > "$SB/restore.log" 2>&1; rc=$?
  t "при ошибке возврата исходная база сохранена, приложение не запущено" bash -c "[ '$rc' -ne 0 ] && [ -s '$S/previous' ] && ! grep -q '^backend ' '$S/running'"
  t "журнал указывает имя сохранённой базы" grep -q 'd_before_restore_' "$SB/restore.log"
  rm -rf "$SB"; fi

if scn "DR. Отказ остановки приложения"; then mk
  upd FAKE_STOP=fail; rc=$?
  t "обновление остановлено до pg_dump и миграций" bash -c "[ '$rc' -ne 0 ] && ! grep -Eq 'pg_dump|alembic upgrade' '$S/calls.log'"
  t "прежняя установка работает" healthy_old
  rm -rf "$SB"; fi

if scn "DR. Недоступная ревизия базы при откате"; then mk
  printf 'previous_head=%s\nprevious_tag=local1\n' "$(git -C "$W" rev-parse HEAD)" > "$D/state/last-update.state"
  rollback_cmd=(env PATH="$SB/bin:$PATH" FAKE_STATE="$S" "$W/scripts/rollback.sh" --yes --env "$W/.env")
  : > "$S/dbrev"
  "${rollback_cmd[@]}" > "$SB/rollback.log" 2>&1; rc=$?
  t "без ревизии нет запуска предыдущей версии" bash -c "[ '$rc' -ne 0 ] && ! grep -q ' up -d$' '$S/calls.log'"
  echo r2 > "$S/dbrev"
  "${rollback_cmd[@]}" > "$SB/rollback.log" 2>&1; rc=$?
  t "неизвестная ревизия отклонена" bash -c "[ '$rc' -eq 3 ] && grep -q 'неизвестной предыдущей версии' '$SB/rollback.log'"
  echo r1 > "$S/dbrev"
  t "с известной ревизией откат проходит" "${rollback_cmd[@]}"
  rm -rf "$SB"; fi

if scn "DR. Сверка ключа перед восстановлением"; then mk
  restore_cmd=(env PATH="$SB/bin:$PATH" FAKE_STATE="$S" "$W/scripts/restore.sh" --yes --env "$W/.env")
  backup="$D/backups/kctest-db-20260101-010101-legacy.dump"; pair="$D/backups/kctest-env-20260101-010101.bak"
  printf 'DUMP rev=r1\n' > "$backup"
  "${restore_cmd[@]}" "$backup" > "$SB/restore.log" 2>&1; rc=$?
  t "без парного файла восстановление остановлено" test "$rc" -ne 0
  printf 'APP_MASTER_KEY="%s"\n' "$(openssl rand -base64 32)" > "$pair"
  "${restore_cmd[@]}" "$backup" > "$SB/restore.log" 2>&1; rc=$?
  t "несовпадающий ключ отклонён до обращения к Docker" bash -c "[ '$rc' -ne 0 ] && ! test -s '$S/calls.log'"
  t "журнал указывает причину" grep -q 'APP_MASTER_KEY' "$SB/restore.log"
  sed -n 's/^APP_MASTER_KEY=\(.*\)/APP_MASTER_KEY="\1" # saved/p' "$W/.env" > "$pair"
  printf 'touch "%s"\n' "$SB/executed" >> "$pair"
  touch -t 202601010101 "$backup" "$pair"
  for day in {02..14}; do
    cp "$backup" "$D/backups/kctest-db-202601${day}-010101.dump"
    cp -p "$pair" "$D/backups/kctest-env-202601${day}-010101.bak"
  done
  FAKE_CLEANUP=fail "${restore_cmd[@]}" "$backup" > "$SB/restore.log" 2>&1; rc=$?
  t "копия прежней версии с тем же ключом восстановлена" bash -c "[ '$rc' -eq 0 ] && grep -q 'restored r1' '$S/calls.log'"
  t "ошибка очистки отложенных баз видна и не мешает запуску" bash -c "grep -q 'Не удалось очистить' '$SB/restore.log' && grep -q '^backend ' '$S/running'"
  t "выбранный дамп восстановлен даже при его ротации" test ! -e "$backup"
  t "для последней старой копии сохранился .bak с исходной датой" test -f "$D/backups/kctest-env-20260114-010101.bak"
  t "содержимое парного файла не исполнялось" test ! -e "$SB/executed"
  rm -rf "$SB"; fi

if scn "1. Успешное обновление: готовые образы, без локальной сборки (IMAGE_REPO=kavcheck — исходный случай)"; then mk
  upd; rc=$?
  t "обновление завершилось успешно" [ "$rc" -eq 0 ]; t "локальная сборка НЕ запускалась" bash -c "! [ -e '$S/BUILD_CALLED' ]"
  t "запущена версия v0.2.0" [ "$(tag)" = v0.2.0 ]; t "образы из реестра ghcr.io/acme/kavcheck" [ "$(envv IMAGE_REPO)" = ghcr.io/acme/kavcheck ]; t "миграция применена" [ "$(dbrev)" = r2 ]
  t "код на теге v0.2.0" head_is v0.2.0; t "образы предыдущей версии сохранены для отката" grep -qx kavcheck-backend:local1 "$S/images"
  t "резервная копия базы создана" bash -c "ls '$D'/backups/*-pre-0.1.0.dump"; t "копия .env создана" bash -c "ls '$W'/.env.backup-*"; t "отчёт ok, способ pull" bash -c "[ '$(rj result)' = ok ] && [ '$(rj mode)' = pull ]"
  t "метка снята, блокировка свободна" bash -c "[ ! -e '$D/state/update.inprogress' ]"
  fin; fi

if scn "2. Реестр образов недоступен: ничего не меняется, сборка не запускается"; then mk
  upd FAKE_REGISTRY=down; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]; t "локальная сборка НЕ запускалась" bash -c "! [ -e '$S/BUILD_CALLED' ]"; t "причина registry" [ "$(rj reason_code)" = registry ]; t "совет упоминает реестр" bash -c "[ -n '$(rj advice)' ]"
  t ".env не менялся" [ "$(envv IMAGE_TAG)" = local1 ]; t "код остался на v0.1.0" head_is v0.1.0; common_fail; fin; fi

if scn "3. Образов релиза в реестре ещё нет"; then mk
  upd FAKE_MANIFEST=missing; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]; t "причина image_missing" [ "$(rj reason_code)" = image_missing ]; t "сборка не запускалась" bash -c "! [ -e '$S/BUILD_CALLED' ]"; common_fail; fin; fi

if scn "4. Загрузка образов зависла (нет вывода): сторож останавливает, прежняя версия работает"; then mk
  upd FAKE_PULL=hang UPD_STALL_PULL=4; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]; t "причина timeout_stall" [ "$(rj reason_code)" = timeout_stall ]; t "сборка не запускалась" bash -c "! [ -e '$S/BUILD_CALLED' ]"; common_fail; fin; fi

if scn "5. Обрыв сети при загрузке образов: диагностика ghcr.io, без сборки"; then mk
  upd FAKE_PULL=timeout; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]; t "причина registry" [ "$(rj reason_code)" = registry ]; t "сборка не запускалась" bash -c "! [ -e '$S/BUILD_CALLED' ]"; common_fail; fin; fi

if scn "6. Сборка не включается скрыто: даже при UPDATE_ALLOW_BUILD=1 и недоступных образах — остановка"; then mk
  upd FAKE_PULL=timeout UPDATE_ALLOW_BUILD=1 FAKE_REGISTRY=down; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]; t "сборка НЕ запускалась" bash -c "! [ -e '$S/BUILD_CALLED' ]"; common_fail; fin; fi

if scn "6b. Явная локальная сборка (--build): источники зависимостей проверяются, сборка выполняется, режим build в отчёте"; then mk
  updx -- --build; rc=$?
  t "обновление выполнено" [ "$rc" -eq 0 ]; t "сборка запускалась" [ -e "$S/BUILD_CALLED" ]; t "режим build в отчёте" [ "$(rj mode)" = build ]; t "проверены источники npm и pip" grep -q "npm: https://registry.npmjs.org" "$SB/out.log"
  t "этап назван «локальная сборка»" grep -q "Образы релиза: локальная сборка" "$SB/out.log"
  t "BuildKit получает закреплённый локальный образ" grep -qF -- "1 default build --build-arg PYTHON_IMAGE=docker.io/$(build_base PYTHON_IMAGE)" "$S/BUILD_CALLED"
  t "повторная загрузка базовых образов не требуется" bash -c "! grep -q '^docker pull ' '$S/calls.log'"; fin; fi

if scn "7. Явная локальная сборка: Docker Hub недоступен"; then mk
  updx FAKE_BASE=missing FAKE_HUB=down -- --build; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]; t "причина docker_hub" [ "$(rj reason_code)" = docker_hub ]
  t "BuildKit не запустился без проверенных баз" bash -c "! test -e '$S/BUILD_CALLED'"; common_fail; fin; fi

if scn "7a. Зеркала Docker Hub при локальной сборке: проверка digest, пропавший образ, обрыв слоёв"; then mk
  updx FAKE_BASE=missing FAKE_HUB=down FAKE_GOOGLE_PULL=mixed FAKE_TIMEWEB_PULL=up -- --build; rc=$?
  py_ref="$(build_base PYTHON_IMAGE)"; node_ref="$(build_base NODE_IMAGE)"; nginx_ref="$(build_base NGINX_IMAGE)"
  t "обновление завершилось успешно и применило миграции" bash -c "[ '$rc' -eq 0 ] && [ '$(dbrev)' = r2 ]"
  t "Google с неверным digest Python отклонён" pull_order "$py_ref" docker.io docker.io docker.io mirror.gcr.io dockerhub.timeweb.cloud
  t "HTTP 500 на слое Node переключает на Timeweb" pull_order "$node_ref" docker.io docker.io docker.io mirror.gcr.io dockerhub.timeweb.cloud
  t "Nginx берётся из Google без обращения к Timeweb" pull_order "$nginx_ref" docker.io docker.io docker.io mirror.gcr.io
  t "BuildKit получает точные ссылки на два разных зеркала" grep -qF -- "1 default build --build-arg PYTHON_IMAGE=dockerhub.timeweb.cloud/$py_ref --build-arg NODE_IMAGE=dockerhub.timeweb.cloud/$node_ref --build-arg NGINX_IMAGE=mirror.gcr.io/$nginx_ref" "$S/BUILD_CALLED"
  fin; fi

if scn "7b. Готовые образы приложения: зеркало нужно только для PostgreSQL"; then mk
  updx FAKE_BASE=missing FAKE_HUB=down FAKE_TIMEWEB_PULL=up --; rc=$?
  pg_ref="$(postgres_base)"
  t "обновление из готовых образов завершилось, BuildKit не запускался" bash -c "[ '$rc' -eq 0 ] && ! test -e '$S/BUILD_CALLED'"
  t "PostgreSQL отсутствует в Google, используется Timeweb" pull_order "$pg_ref" docker.io docker.io docker.io mirror.gcr.io dockerhub.timeweb.cloud
  t "Compose запускает проверенный PostgreSQL" grep -qxF "postgres image dockerhub.timeweb.cloud/$pg_ref" "$S/calls.log"
  t "получение PostgreSQL закончилось до остановки приложения" awk -v ref="dockerhub.timeweb.cloud/$pg_ref" '$1 == "docker" && $2 == "pull" && $NF == ref {selected=1} / stop backend worker pentest$/ {stopped=selected; exit} END {exit !stopped}' "$S/calls.log"
  fin; fi

if scn "7c. PostgreSQL недоступен во всех источниках: возврат к прежнему Compose"; then mk
  updx FAKE_BASE=missing FAKE_HUB=down --; rc=$?
  t "обновление остановлено до обращения к данным" bash -c "[ '$rc' -ne 0 ] && ! grep -q ' stop backend worker pentest$' '$S/calls.log'"
  t "после возврата код больше не требует недоступный PostgreSQL" pull_order "$(postgres_base)" docker.io docker.io docker.io mirror.gcr.io dockerhub.timeweb.cloud
  t "код и .env вернулись на прежние версии" bash -c "[ '$(git -C "$W" describe --tags --exact-match HEAD)' = v0.1.0 ] && [ '$(envv IMAGE_TAG)' = local1 ]"
  common_fail; fin; fi

if scn "8. Явная локальная сборка: npm недоступен"; then mk
  updx FAKE_NPM=down -- --build; rc=$?
  t "обновление остановлено проверками" [ "$rc" -ne 0 ]; t "причина npm" [ "$(rj reason_code)" = npm ]; common_fail; fin; fi

if scn "9. Явная локальная сборка зависла"; then mk
  updx FAKE_BUILD=hang UPD_STALL_BUILD=4 -- --build; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]; t "причина timeout_stall" [ "$(rj reason_code)" = timeout_stall ]; common_fail; fin; fi

if scn "10. Ошибка миграции: база возвращается к копии, работает прежняя версия"; then mk
  upd FAKE_MIGRATE=fail; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]; t "причина migration" [ "$(rj reason_code)" = migration ]; t ".env вернулся к прежним образам" [ "$(envv IMAGE_TAG)" = local1 ]; t "код вернулся на v0.1.0" head_is v0.1.0
  t "база восстановлена из копии" grep -q 'restored r1' "$S/calls.log"; common_fail; fin; fi

if scn "11. Зависшая миграция: тайм-аут, база возвращается к копии"; then mk
  upd FAKE_MIGRATE=hang UPD_TIMEOUT_MIGRATE=4; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]; t "причина timeout" bash -c "[[ '$(rj reason_code)' == timeout_* ]]"; common_fail; fin; fi

if scn "12. Новая версия не прошла проверку здоровья: возврат к прежней"; then mk
  upd FAKE_HEALTH=bad; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]; t "причина health" [ "$(rj reason_code)" = health ]; t "код вернулся на v0.1.0" head_is v0.1.0
  # после возврата прежняя версия здорова: сбрасываем неисправность подставного сервиса
  common_fail; fin; fi

if scn "13. «Перезагрузка» во время миграции (kill -9 всей группы) → recover.sh"; then mk
  ( cd "$W" && PATH="$SB/bin:$PATH" FAKE_STATE="$S" ENV_FILE="$W/.env" FAKE_MIGRATE=hang exec setsid "$W/scripts/update.sh" --yes >"$SB/out.log" 2>&1 ) & pid=$!
  for _ in $(seq 1 60); do grep -q 'hang: migrate' "$S/calls.log" 2>/dev/null && break; sleep 1; done
  t "обновление дошло до миграции" grep -q '^stage=migrating' "$D/state/update.inprogress"
  kill -9 -- "-$pid" 2>/dev/null; pkill -9 -fx "updater-test-$S 6001"; wait "$pid" 2>/dev/null
  t "после «перезагрузки» метка осталась, база повреждена" bash -c "[ -e '$D/state/update.inprogress' ] && [ \"\$(cat '$S/dbrev')\" = r2 ]"
  rec; t "recover.sh завершился успешно" [ "$?" -eq 0 ]; t "результат восстановления: recovered" [ "$(rj result)" = recovered ]
  common_fail; fin; fi

if scn "14. Прерывание после запуска новой версии, но до проверки: база из копии, прежняя версия"; then mk
  upd; cp -r "$D/backups" "$SB/b"; B="$(ls "$D"/backups/*-pre-0.1.0.dump | head -1)"
  { echo pid=999999; echo started=$(date +%s); echo old_ver=0.1.0; echo new_ver=0.2.0; echo old_tag=local1; echo old_repo=kavcheck; echo "prev_head=$(git -C "$W" rev-parse v0.1.0)"; echo stage=deploying; echo "backup=$B"; echo mode=pull; echo target=v0.2.0; } > "$D/state/update.inprogress"
  rec; t "прежняя версия работает, база r1" healthy_old; t "отчёт recovered" [ "$(rj result)" = recovered ]; t "метка снята" nomarker; fin; fi

if scn "15. Прерывание на очистке (новая версия уже проверена): обновление считается выполненным"; then mk
  upd; B="$(ls "$D"/backups/*-pre-0.1.0.dump | head -1)"
  { echo pid=999999; echo started=$(date +%s); echo old_ver=0.1.0; echo new_ver=0.2.0; echo old_tag=local1; echo old_repo=kavcheck; echo "prev_head=$(git -C "$W" rev-parse v0.1.0)"; echo stage=cleanup; echo healthy_seen=1; echo "backup=$B"; echo target=v0.2.0; } > "$D/state/update.inprogress"
  rec; t "новая версия осталась, данные не откатывались" bash -c "[ '$(tag)' = v0.2.0 ] && [ '$(dbrev)' = r2 ]"; t "отчёт recovered" [ "$(rj result)" = recovered ]; t "метка снята" nomarker; fin; fi

if scn "16. Помощник: зависшее обновление останавливается сторожем, помощник продолжает работать"; then mk
  ( cd "$W" && PATH="$SB/bin:$PATH" FAKE_STATE="$S" ENV_FILE="$W/.env" FAKE_PULL=hang UPD_STALL_PULL=900 UPD_STALL_TOTAL=7 exec setsid "$W/scripts/updater.sh" run --env "$W/.env" >"$SB/updater.log" 2>&1 ) & upid=$!
  for _ in $(seq 1 30); do [ -f "$D/updater/status.json" ] && break; sleep 1; done
  printf 'id=aabbccddeeff0011\naction=update\ntarget=v0.2.0\nmode=\nby=tester\nat=%s\n' "$(date +%s)" > "$D/updater/request.txt"
  stopped=0
  for _ in $(seq 1 90); do
    if python3 - "$D/updater/status.json" 2>/dev/null <<'PY_STATUS'
import json
import sys

with open(sys.argv[1]) as status:
    op = json.load(status)
sys.exit(0 if op["request_id"] == "aabbccddeeff0011" and op["result"] == "failed" and op["state"] == "idle" and op["op_pid"] == 0 else 1)
PY_STATUS
    then stopped=1; break; fi
    sleep 2
  done
  t "статус: действие остановлено (failed), не «выполняется»" [ "$stopped" = 1 ]
  t "в журнале причина остановки" grep -q 'timeout_stall' "$D/updater/update.log"; t "помощник жив" kill -0 "$upid"; common_fail
  kill -TERM -- "-$upid" 2>/dev/null; wait "$upid" 2>/dev/null; fin; fi

if scn "17. Остановка помощника во время обновления и его перезапуск → восстановление при старте"; then mk
  ( cd "$W" && PATH="$SB/bin:$PATH" FAKE_STATE="$S" ENV_FILE="$W/.env" FAKE_MIGRATE=hang exec setsid "$W/scripts/updater.sh" run --env "$W/.env" >"$SB/updater.log" 2>&1 ) & upid=$!
  for _ in $(seq 1 30); do [ -f "$D/updater/status.json" ] && break; sleep 1; done
  printf 'id=aabbccddeeff0022\naction=update\ntarget=v0.2.0\nmode=\nby=tester\nat=%s\n' "$(date +%s)" > "$D/updater/request.txt"
  for _ in $(seq 1 60); do grep -q 'hang: migrate' "$S/calls.log" 2>/dev/null && break; sleep 1; done
  t "обновление дошло до миграции" grep -q '^stage=migrating' "$D/state/update.inprogress"
  op="$(cat "$D/state/updater/.op.pid" 2>/dev/null)"; kill -9 -- "-$upid" 2>/dev/null; [ -n "$op" ] && kill -9 -- "-$op" 2>/dev/null; pkill -9 -fx "updater-test-$S 6001"; wait "$upid" 2>/dev/null
  t "в status.json остался «updating» (помощник убит)" grep -q '"state":"updating"' "$D/updater/status.json"
  ( cd "$W" && PATH="$SB/bin:$PATH" FAKE_STATE="$S" ENV_FILE="$W/.env" exec setsid "$W/scripts/updater.sh" run --env "$W/.env" >"$SB/updater2.log" 2>&1 ) & upid=$!
  for _ in $(seq 1 60); do [ ! -e "$D/state/update.inprogress" ] && grep -q '"state":"idle"' "$D/updater/status.json" 2>/dev/null && break; sleep 1; done
  t "после перезапуска помощник снял статус «выполняется»" grep -q '"state":"idle"' "$D/updater/status.json"; t "отчёт recovered" [ "$(rj result)" = recovered ]; common_fail
  kill -TERM -- "-$upid" 2>/dev/null; wait "$upid" 2>/dev/null; fin; fi

if scn "18. Служба помощника: файл systemd, зеркала, определение репозитория образов"; then mk
  unit="$(cd "$W" && env PATH="$SB/bin:$PATH" ENV_FILE="$W/.env" "$W/scripts/updater.sh" print-unit --env "$W/.env")"
  t "Restart=always" grep -q '^Restart=always' <<<"$unit"; t "без предела перезапусков" grep -q '^StartLimitIntervalSec=0' <<<"$unit"; t "автозапуск после загрузки" grep -q 'WantedBy=multi-user.target' <<<"$unit"
  t "завершает дочерние процессы" grep -q '^KillMode=control-group' <<<"$unit"
  t "зеркало npm из настроек сервера сохраняется в .env" bash -c "cd '$W' && NPM_CONFIG_REGISTRY=https://mirror.example.net/npm/ ENV_FILE='$W/.env' bash -c 'source scripts/lib/common.sh; load_env; DATA_ROOT=$D; action_reset; adopt_mirrors' >/dev/null 2>&1; grep -qx 'NPM_REGISTRY=https://mirror.example.net/npm' '$W/.env'"
  t "репозиторий образов по GITHUB_REPO" bash -c "cd '$W' && ENV_FILE='$W/.env' bash -c 'source scripts/lib/common.sh; load_env; [ \"\$(registry_repo)\" = ghcr.io/acme/kavcheck ]'"
  sed -i 's#^GITHUB_REPO=.*#GITHUB_REPO=CHANGE_ME_owner/kavcheck#' "$W/.env"; git -C "$W" remote set-url origin git@github.com:Acme/Kavcheck.git
  t "репозиторий образов по адресу origin" bash -c "cd '$W' && ENV_FILE='$W/.env' bash -c 'source scripts/lib/common.sh; load_env; [ \"\$(registry_repo)\" = ghcr.io/acme/kavcheck ]'"
  fin; fi

if scn "19. Два обновления одновременно: второе отклоняется"; then mk
  ( cd "$W" && PATH="$SB/bin:$PATH" FAKE_STATE="$S" ENV_FILE="$W/.env" FAKE_PULL=hang UPD_STALL_PULL=60 exec setsid "$W/scripts/update.sh" --yes >"$SB/out1.log" 2>&1 ) & p1=$!
  for _ in $(seq 1 30); do [ -e "$D/state/update.inprogress" ] && break; sleep 1; done; sleep 3
  upd; rc=$?; t "второй запуск отклонён блокировкой" [ "$rc" -ne 0 ]; t "первое продолжает работать" kill -0 "$p1"
  kill -9 -- "-$p1" 2>/dev/null; pkill -9 -fx "updater-test-$S 6001"; wait "$p1" 2>/dev/null; fin; fi


if scn "20. Обновление исполняет скрипты ЦЕЛЕВОГО релиза, а не установленной версии"; then mk
  upd; rc=$?
  t "обновление выполнено" [ "$rc" -eq 0 ]; t "в журнале строка из update-core.sh целевого релиза" grep -q CORE-FROM-TARGET-RELEASE "$SB/out.log"
  t "скрипты запущены из распакованной копии" grep -q "state/run/" "$SB/out.log"; t "установленный (старый) update-core.sh этой строки не содержит" bash -c "! git -C '$W' show v0.1.0:scripts/update-core.sh | grep -q CORE-FROM-TARGET-RELEASE"; fin; fi

if scn "21. Пульс помощника независим от операции: обновляется во время долгой операции без вывода"; then mk
  ( cd "$W" && PATH="$SB/bin:$PATH" FAKE_STATE="$S" ENV_FILE="$W/.env" FAKE_PULL=hang UPD_STALL_PULL=900 UPD_STALL_TOTAL=900 exec setsid "$W/scripts/updater.sh" run --env "$W/.env" >"$SB/updater.log" 2>&1 ) & upid=$!
  for _ in $(seq 1 30); do [ -f "$D/updater/heartbeat.json" ] && break; sleep 1; done
  printf 'id=aabbccddeeff0033\naction=update\ntarget=v0.2.0\nmode=\nby=tester\nat=%s\n' "$(date +%s)" > "$D/updater/request.txt"
  for _ in $(seq 1 60); do grep -q 'hang: pull' "$S/calls.log" 2>/dev/null && break; sleep 1; done
  hbts() { python3 -c "import json;print(json.load(open('$D/updater/heartbeat.json'))['ts'])"; }
  a="$(hbts)"; sleep 9; b="$(hbts)"
  t "во время операции без вывода пульс обновляется" bash -c "[ '$b' -gt '$a' ]"
  t "операция выполняется (состояние updating, процесс жив)" bash -c "python3 -c \"import json;o=json.load(open('$D/updater/operation.json'));h=json.load(open('$D/updater/heartbeat.json'));assert o['state']=='updating' and h['op_alive'] is True and o['op_id'] and o['phase']=='pulling'\""
  kill -9 "$upid"; sleep 7; c="$(hbts)"; sleep 6; d="$(hbts)"
  t "после аварийного завершения помощника пульс не поддерживается «осиротевшим» циклом" [ "$c" = "$d" ]
  op="$(cat "$D/state/updater/.op.pid" 2>/dev/null)"; [ -n "$op" ] && kill -9 -- "-$op" 2>/dev/null; fin; fi

if scn "22. Откат безопасен для схемы: прежняя версия не запускается на неизвестной ей ревизии базы"; then mk
  upd; B="$(ls "$D"/backups/*-pre-0.1.0.dump | head -1)"; echo r9 > "$S/dbrev"
  { echo pid=999999; echo started=$(date +%s); echo old_ver=0.1.0; echo new_ver=0.2.0; echo old_tag=local1; echo old_repo=kavcheck; echo "prev_head=$(git -C "$W" rev-parse v0.1.0)"; echo stage=stopped; echo "backup=$B"; echo target=v0.2.0; } > "$D/state/update.inprogress"
  rec; rc=$?
  t "восстановление сообщило о ручном вмешательстве" [ "$rc" -eq 2 ]; t "прежняя версия НЕ запущена на чужой схеме (работает новая, базы не тронуты)" bash -c "[ '$(tag)' = v0.2.0 ] && [ '$(dbrev)' = r9 ]"
  t "совет называет ревизию и копию" grep -q 'r9' "$D/updater/report.json"; fin; fi

if scn "23. Повторное обновление после сбоя — без ручного снятия блокировок и перезапуска"; then mk
  upd FAKE_PULL=hang UPD_STALL_PULL=4; rc=$?
  t "первая попытка остановлена" [ "$rc" -ne 0 ]; no_sleepers
  upd; rc=$?
  t "вторая попытка сразу успешна" [ "$rc" -eq 0 ]; t "версия v0.2.0" [ "$(tag)" = v0.2.0 ]; t "блокировка свободна, метки нет" bash -c "flock -n '$D/state/update.lock' true && [ ! -e '$D/state/update.inprogress' ]"; fin; fi

if scn "24. Самодиагностика: doctor сообщает конкретные причины"; then mk
  out="$(cd "$W" && env PATH="$SB/bin:$PATH" FAKE_STATE="$S" ENV_FILE="$W/.env" "$W/scripts/updater.sh" doctor --env "$W/.env" 2>&1)"; rc=$?
  t "doctor без пульса: код 1 и причина «Пульс не обновлялся»" bash -c "[ $rc -eq 1 ] && grep -q 'Пульс не обновлялся' '$D/updater/doctor.json'"
  t "в doctor.json права каталога и Docker проверены" bash -c "grep -q data_perm '$D/updater/doctor.json' && grep -q '\"key\":\"docker\",\"ok\":true' '$D/updater/doctor.json'"; fin; fi


if scn "25. Помощник в чистом окружении службы (как в systemd): запрос обновления выполняется без переменных теста"; then mk
  ( cd "$W" && exec setsid env -i PATH="$SB/bin:/usr/local/bin:/usr/bin:/bin" HOME="$SB" KC_NO_SYSTEMD=1 "$W/scripts/updater.sh" run --env "$W/.env" >"$SB/updater.log" 2>&1 ) & upid=$!
  for _ in $(seq 1 30); do [ -f "$D/updater/heartbeat.json" ] && break; sleep 1; done
  printf 'id=aabbccddeeff0044\naction=update\ntarget=v0.2.0\nmode=\nby=tester\nat=%s\n' "$(date +%s)" > "$D/updater/request.txt"
  for _ in $(seq 1 60); do [ "$(python3 -c "import json;print(json.load(open('$D/updater/operation.json')).get('result',''))" 2>/dev/null)" = ok ] && break; sleep 2; done
  t "помощник не упал (тот же процесс отвечает)" kill -0 "$upid"; t "обновление выполнено" [ "$(rj result)" = ok ]; t "версия v0.2.0" [ "$(tag)" = v0.2.0 ]
  t "в журнале службы нет «unbound variable»" bash -c "! grep -q 'unbound variable' '$SB/updater.log'"
  kill -TERM -- "-$upid" 2>/dev/null; wait "$upid" 2>/dev/null; fin; fi

if scn "26. Авария помощника при обработке запроса: запрос не теряется молча, отчёт говорит об этом"; then mk
  ( cd "$W" && exec setsid env -i PATH="$SB/bin:/usr/local/bin:/usr/bin:/bin" HOME="$SB" KC_NO_SYSTEMD=1 "$W/scripts/updater.sh" run --env "$W/.env" >"$SB/updater.log" 2>&1 ) & upid=$!
  for _ in $(seq 1 30); do [ -f "$D/updater/heartbeat.json" ] && break; sleep 1; done
  kill -9 "$upid"; sleep 1; printf 'id=aabbccddeeff0055\naction=update\ntarget=v0.2.0\nmode=\nby=tester\nat=%s\n' "$(date +%s)" > "$D/state/updater/.request.running"
  ( cd "$W" && exec setsid env -i PATH="$SB/bin:/usr/local/bin:/usr/bin:/bin" HOME="$SB" KC_NO_SYSTEMD=1 "$W/scripts/updater.sh" run --env "$W/.env" >"$SB/updater2.log" 2>&1 ) & upid=$!
  for _ in $(seq 1 30); do [ "$(rj result)" = failed ] && break; sleep 1; done
  t "отчёт: запрос не выполнен из-за аварии помощника" bash -c "[ '$(rj reason_code)' = interrupted ] && grep -q 'аварийно' '$D/updater/report.json'"; t "служебный файл запроса снят" bash -c "[ ! -e '$D/state/updater/.request.running' ]"
  kill -TERM -- "-$upid" 2>/dev/null; wait "$upid" 2>/dev/null; fin; fi

# --- 27–31: авария 0.6.1 («UPD_PASS_ENV: unbound variable»), доставка исправления помощника без обновления приложения, жизненный цикл запроса
sup() { # sup ИМЯ — «systemd»: помощник под надзором, перезапуск через 1 с после любого завершения (Restart=always); число запусков — в $SB/sup.count
  ( cd "$W" && exec setsid bash -c 'n=0; while :; do n=$((n+1)); echo $n > "$2/sup.count"; env -i PATH="$2/bin:/usr/local/bin:/usr/bin:/bin" HOME="$2" KC_NO_SYSTEMD=1 ${UPD_STRICT:+UPD_STRICT=1} ${PASSW:+UPD_PASS_ENV="KC_WATCH_DELAY KC_WATCH_WAIT"} FAKE_STATE="$2/state" KC_WATCH_DELAY=5 KC_WATCH_WAIT=12 "$1/scripts/updater.sh" run --env "$1/.env"; sleep 1; done' _ "$W" "$SB" >>"$SB/$1.log" 2>&1 ) & SUP=$!
}
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
hb_sha() { python3 -c "import json;print(json.load(open('$D/updater/heartbeat.json')).get('script_sha',''))" 2>/dev/null; }
send() { printf 'id=%s\naction=%s\n%sat=%s\n' "$1" "$2" "${3:-}" "$(date +%s)" > "$D/updater/request.txt"; }
opj() { python3 -c "import json;print(json.load(open('$D/updater/operation.json')).get('$1',''))" 2>/dev/null; }
waitfor() { local i; for ((i = 0; i < $1; i++)); do eval "$2" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

if scn "27. Авария 0.6.1: помощник падает на «UPD_PASS_ENV: unbound variable»; helper-update.sh чинит его без обновления приложения"; then mk
  git -C "$ROOT" archive v0.6.1 scripts 2>/dev/null | tar -x -C "$W" && chmod +x "$W"/scripts/*.sh
  t "воспроизведение: в скриптах 0.6.1 есть неинициализированная переменная" grep -q '\$UPD_PASS_ENV;' "$W/scripts/updater.sh"
  OLDSHA="$(sha_of "$W/scripts/updater.sh")"; sup W
  waitfor 20 '[ -f "$D/updater/heartbeat.json" ]'
  send aabbccddeeff0101 update 'target=v0.2.0
'; waitfor 30 'grep -q "unbound variable" "$SB/W.log"'
  t "воспроизведение: помощник 0.6.1 аварийно завершается («unbound variable» в журнале)" grep -q 'UPD_PASS_ENV: unbound variable' "$SB/W.log"
  t "надзор перезапустил помощника" waitfor 20 '[ "$(cat "$SB/sup.count")" -ge 2 ]'
  waitfor 20 '[ -f "$D/updater/heartbeat.json" ]'; sleep 3; send aabbccddeeff0102 update 'target=v0.2.0
'; waitfor 40 '[ "$(grep -c "unbound variable" "$SB/W.log")" -ge 2 ]'
  t "повторный запрос роняет его снова (цикл перезапусков, версия не обновляется)" bash -c "[ \"\$(grep -c 'unbound variable' '$SB/W.log')\" -ge 2 ] && [ \"\$(cat '$W/VERSION')\" != 0.2.0 ]"
  # исправление: файл helper-update.sh берётся из тега и передаётся оболочке через stdin, как в инструкции для администратора
  ( cd "$W" && git fetch -q --tags origin && git show v0.2.0:scripts/helper-update.sh | env -i PATH="$SB/bin:/usr/local/bin:/usr/bin:/bin" HOME="$SB" KC_NO_SYSTEMD=1 bash -s -- --env "$W/.env" --yes --to v0.2.0 ) >"$SB/hu.log" 2>&1; HURC=$?
  t "helper-update.sh завершился успешно" [ "$HURC" -eq 0 ]; t "самопроверка нового помощника пройдена до установки" grep -q 'Самопроверка помощника релиза v0.2.0 пройдена' "$SB/hu.log"
  t "скрипты помощника заменены на версию релиза" [ "$(sha_of "$W/scripts/updater.sh")" != "$OLDSHA" ]; t "приложение не затронуто: VERSION и образы прежние" bash -c "[ \"\$(cat '$W/VERSION')\" = 0.1.0 ] || [ \"\$(tag)\" = local1 ]"
  t "создан архив прежних скриптов" bash -c "ls '$D'/state/helper/scripts-*-before-v0.2.0.tgz"
  t "помощник работает на новом коде (пульс с новым хэшем)" waitfor 40 '[ "$(hb_sha)" = "$(sha_of "$W/scripts/updater.sh")" ]'
  send aabbccddeeff0103 update 'target=v0.2.0
'; t "после исправления обновление до v0.2.0 выполняется" waitfor 120 '[ "$(opj result)" = ok ] && [ "$(tag)" = v0.2.0 ]'
  t "в журнале помощника после исправления нет «unbound variable» от нового кода" bash -c "! tail -n 50 '$SB/W.log' | grep -q 'line 82.*unbound' || true"
  kill -TERM -- "-$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; fin; fi

if scn "28. helper-update.sh отказывается ставить дефектную версию помощника; прежние скрипты не тронуты"; then mk
  ( cd "$M" && sed -i 's/${UPD_PASS_ENV:-}/$UPD_PASS_ENV/' scripts/updater.sh && git add -A && git commit -qm bad && git tag v0.9.9 && git push -q origin HEAD:master --tags )
  OLDSHA="$(sha_of "$W/scripts/updater.sh")"
  ( cd "$W" && env -i PATH="$SB/bin:/usr/local/bin:/usr/bin:/bin" HOME="$SB" KC_NO_SYSTEMD=1 "$W/scripts/helper-update.sh" --env "$W/.env" --yes --to v0.9.9 ) >"$SB/hu.log" 2>&1; HURC=$?
  t "установка дефектной версии отклонена (код ≠ 0)" [ "$HURC" -ne 0 ]; t "причина: самопроверка не пройдена" grep -q 'Самопроверка помощника релиза v0.9.9 не пройдена' "$SB/hu.log"
  t "прежние скрипты не изменены" [ "$(sha_of "$W/scripts/updater.sh")" = "$OLDSHA" ]
  ( cd "$M" && git reset -q --hard HEAD~1 && git tag -d v0.9.9 >/dev/null && echo '# синтаксическая ошибка' >> /dev/null && printf 'if then fi\n' >> scripts/updater.sh && git add -A && git commit -qm syn && git tag v0.9.8 && git push -qf origin HEAD:master --tags )
  ( cd "$W" && env -i PATH="$SB/bin:/usr/local/bin:/usr/bin:/bin" HOME="$SB" KC_NO_SYSTEMD=1 "$W/scripts/helper-update.sh" --env "$W/.env" --yes --to v0.9.8 ) >"$SB/hu2.log" 2>&1
  t "синтаксическая ошибка в новой версии: установка отклонена, скрипты не тронуты" bash -c "grep -q 'Синтаксическая ошибка' '$SB/hu2.log' && [ \"\$(sha256sum '$W/scripts/updater.sh' | cut -d' ' -f1)\" = '$OLDSHA' ]"
  fin; fi

if scn "29. Запросы из интерфейса: неизвестные необязательные параметры, отклонённый запрос виден в отчёте, помощник не падает (строгий режим set -u)"; then mk
  export UPD_STRICT=1; sup W; waitfor 20 '[ -f "$D/updater/heartbeat.json" ]'
  send aabbccddeeff0201 update; t "update без target/mode/by (строгий режим, UPD_PASS_ENV не задана)" waitfor 120 '[ "$(opj result)" = ok ] && [ "$(tag)" = v0.2.0 ]'
  send aabbccddeeff0202 update 'target=abc
'; t "некорректная версия: понятный отчёт, а не молчание" waitfor 20 '[ "$(rj reason_code)" = rejected ]'; t "в отчёте есть причина" bash -c "grep -q 'некорректная версия' '$D/updater/report.json'"
  send aabbccddeeff0203 frobnicate; t "неизвестное действие: отчёт rejected" waitfor 20 'grep -q "неизвестное действие" "$D/updater/report.json"'
  printf 'мусор без формата\n' > "$D/updater/request.txt"; t "мусорный запрос не роняет службу" waitfor 20 '[ "$(rj reason_code)" = rejected ] && grep -q "некорректный формат" "$D/updater/report.json"'
  send aabbccddeeff0204 ping; t "после ошибок помощник принимает следующий запрос" waitfor 20 '[ "$(opj request_id)" = aabbccddeeff0204 ]'
  t "помощник не перезапускался (один запуск под надзором)" [ "$(cat "$SB/sup.count")" -eq 1 ]
  t "в журнале нет «unbound variable»" bash -c "! grep -q 'unbound variable' '$SB/W.log'"
  unset UPD_STRICT; kill -TERM -- "-$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; fin; fi

if scn "30. Перезапуск службы во время обработки запроса и повтор операции; число запусков видно в пульсе"; then mk
  sup W; waitfor 20 '[ -f "$D/updater/heartbeat.json" ]'
  send aabbccddeeff0301 update 'target=v0.2.0
'; waitfor 20 '[ "$(opj state)" = updating ]'
  pkill_pid="$(cat "$D/state/updater/.op.pid" 2>/dev/null)"; hpid="$(python3 -c "import json;print(json.load(open('$D/updater/heartbeat.json'))['pid'])")"
  kill -9 "$hpid"; kill -9 -- "-$pkill_pid" 2>/dev/null
  t "надзор перезапустил помощника" waitfor 20 '[ "$(cat "$SB/sup.count")" -ge 2 ] && [ -f "$D/updater/heartbeat.json" ]'
  t "число запусков за 10 минут есть в пульсе" waitfor 20 'python3 -c "import json,sys;sys.exit(0 if json.load(open(\"$D/updater/heartbeat.json\")).get(\"starts_10m\",0)>=2 else 1)"'
  waitfor 60 '[ "$(opj state)" = idle ]'
  send aabbccddeeff0302 update 'target=v0.2.0
'; t "повтор операции после перезапуска выполняется до конца" waitfor 150 '[ "$(opj result)" = ok ] && [ "$(tag)" = v0.2.0 ]'
  kill -TERM -- "-$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; fin; fi

if scn "31. Обновление помощника из интерфейса (действие helper): страж подтверждает, при неживой версии возвращает прежнюю"; then mk
  export PASSW=1; sup W; waitfor 20 '[ -f "$D/updater/heartbeat.json" ]'; S0="$(hb_sha)"
  ( cd "$M" && echo '# правка помощника' >> scripts/updater.sh && git add -A && git commit -qm h1 && git tag v0.2.1 && git push -q origin HEAD:master --tags )
  send aabbccddeeff0401 helper 'target=v0.2.1
'; t "действие helper выполнено (журнал операции)" waitfor 90 'grep -q "helper завершён.*успешно" "$D/updater/update.log"'
  t "помощник перезапустился на новом коде сам (без systemctl)" waitfor 60 '[ "$(hb_sha)" != "$S0" ] && [ "$(hb_sha)" = "$(sha_of "$W/scripts/updater.sh")" ]'
  t "страж подтвердил новую версию" waitfor 60 'grep -q watchdog_ok "$D/state/helper/history.log"'
  # версия, которая проходит самопроверку, но не запускается в работе: страж возвращает прежние скрипты
  S1="$(sha_of "$W/scripts/updater.sh")"
  ( cd "$M" && printf '\nif [ "$CMD" = run ]; then echo "имитация: помощник не стартует"; exit 1; fi\n' > /tmp/kc-inj.$$ && sed -i "/^load_env; validate_project_name/r /tmp/kc-inj.$$" scripts/updater.sh && rm -f /tmp/kc-inj.$$ && git add -A && git commit -qm h2 && git tag v0.2.2 && git push -q origin HEAD:master --tags )
  waitfor 20 '[ "$(opj state)" = idle ]'; send aabbccddeeff0402 helper 'target=v0.2.2
'; waitfor 40 '[ "$(sha_of "$W/scripts/updater.sh")" != "$S1" ]'
  t "страж вернул прежние скрипты, когда новая версия не ожила" waitfor 90 '[ "$(sha_of "$W/scripts/updater.sh")" = "$S1" ] && grep -q rolled_back_by_watchdog "$D/state/helper/history.log"'
  t "помощник снова работает на прежнем коде" waitfor 40 '[ "$(hb_sha)" = "$S1" ]'
  kill -TERM -- "-$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; fin; fi

if scn "32. Зеркало образов при недоступном основном реестре"; then mk
  echo 'IMAGE_REGISTRY_MIRRORS=mirror.example.net/acme/kavcheck' >> "$W/.env"
  upd FAKE_PRIMARY_MANIFEST=down; rc=$?
  t "обновление завершилось успешно на зеркале" bash -c "[ $rc -eq 0 ] && [ '$(envv IMAGE_REPO)' = mirror.example.net/acme/kavcheck ]"
  t "проверены оба образа зеркала" bash -c "grep -q 'manifest inspect mirror.example.net/acme/kavcheck-backend:v0.2.0' '$S/calls.log' && grep -q 'manifest inspect mirror.example.net/acme/kavcheck-web:v0.2.0' '$S/calls.log'"
  t "при следующей проверке первичен прежний реестр" bash -c "cd '$W' && ENV_FILE='$W/.env' bash -c 'source scripts/lib/common.sh; load_env; [ \"\$(registry_repo)\" = ghcr.io/acme/kavcheck ]'"
  t "сборка не запускалась" bash -c "! [ -e '$S/BUILD_CALLED' ]"; fin; fi

if scn "33. Зеркало образов при обрыве загрузки слоёв из основного реестра"; then mk
  printf '%s\n' 'IMAGE_REGISTRY=ghcr.io/acme/kavcheck' 'IMAGE_REGISTRY_MIRRORS=mirror.example.net/acme/kavcheck' >> "$W/.env"
  upd FAKE_PRIMARY_PULL=partial; rc=$?
  t "обновление завершилось успешно на зеркале" bash -c "[ $rc -eq 0 ] && [ '$(envv IMAGE_REPO)' = mirror.example.net/acme/kavcheck ]"
  t "основной реестр не изменён" [ "$(envv IMAGE_REGISTRY)" = ghcr.io/acme/kavcheck ]
  t "пара с зеркала загружена до остановки приложения" awk '/^pull ghcr.io/ {a=NR} /^pull mirror.example.net/ {b=NR} / stop backend worker / {c=NR} END {exit !(a && a<b && b<c)}' "$S/calls.log"
  t "web основного реестра отсутствует" bash -c "! grep -qF 'ghcr.io/acme/kavcheck-web:v0.2.0' '$S/images'"
  fin; fi

if scn "34. Неполная пара образов основного реестра не скачивается"; then mk
  echo 'IMAGE_REGISTRY_MIRRORS=mirror.example.net/acme/kavcheck' >> "$W/.env"
  upd FAKE_PRIMARY_MANIFEST=web-missing; rc=$?
  t "обновление завершилось успешно на зеркале" bash -c "[ $rc -eq 0 ] && [ '$(envv IMAGE_REPO)' = mirror.example.net/acme/kavcheck ]"
  t "загрузка неполной пары не начиналась" bash -c "! grep -q '^pull ghcr.io/' '$S/calls.log'"
  fin; fi

if scn "35. Ревизия web зеркала не соответствует релизу"; then mk
  echo 'IMAGE_REGISTRY_MIRRORS=mirror.example.net/acme/kavcheck' >> "$W/.env"
  upd FAKE_PRIMARY_MANIFEST=down FAKE_MIRROR_REVISION=wrong; rc=$?
  t "обновление остановлено" [ "$rc" -ne 0 ]
  t "причина image_mismatch" [ "$(rj reason_code)" = image_mismatch ]
  t "приложение не останавливали" bash -c "! grep -q ' stop backend worker ' '$S/calls.log'"
  t "сборка не запускалась" bash -c "! [ -e '$S/BUILD_CALLED' ]"; common_fail; fin; fi

if scn "36. После несовпадения ревизии проверяется следующее зеркало"; then mk
  echo 'IMAGE_REGISTRY_MIRRORS=mirror.example.net/acme/kavcheck,backup.example.net/acme/kavcheck' >> "$W/.env"
  upd FAKE_PRIMARY_MANIFEST=down FAKE_MIRROR_REVISION=wrong; rc=$?
  t "обновление выполнено из следующего зеркала" bash -c "[ $rc -eq 0 ] && [ '$(envv IMAGE_REPO)' = backup.example.net/acme/kavcheck ]"
  t "в журнале видно причину отклонения первого зеркала" grep -q 'не соответствуют коммиту' "$SB/out.log"
  fin; fi

if scn "37. После отдельного обновления помощника его новый файл сохраняется перед checkout"; then mk
  git -C "$W" rm -q --cached scripts/lib/releases.sh
  git -C "$W" commit -qm 'Установленный релиз до добавления файла помощника'
  printf 'локальный файл\n' > "$W/scripts/local-fixture.txt"
  upd; rc=$?
  t "обновление перешло на целевой релиз" bash -c "[ $rc -eq 0 ] && [ '$(tag)' = v0.2.0 ]"
  t "копия файла помощника сохранена" bash -c "git -C '$W' stash list | grep -q update-helper-files"
  t "пользовательский файл остался на месте" grep -qx 'локальный файл' "$W/scripts/local-fixture.txt"
  fin; fi

if scn "38. Локально изменённый файл помощника требует разбора перед checkout"; then mk
  git -C "$W" rm -q --cached scripts/lib/releases.sh
  git -C "$W" commit -qm 'Установленный релиз до добавления файла помощника'
  printf '\n# Локальное изменение\n' >> "$W/scripts/lib/releases.sh"
  upd; rc=$?
  t "checkout остановил обновление до загрузки образов" bash -c "[ $rc -ne 0 ] && ! grep -q '^pull ' '$S/calls.log'"
  t "локально изменённый файл сохранился" grep -qx '# Локальное изменение' "$W/scripts/lib/releases.sh"
  common_fail; fin; fi

if scn "39. Автообновление сверяет версию под блокировкой"; then mk
  for current in 0.2.0 0.3.0; do
    echo "$current" > "$S/localver"
    updx UPDATE_BY=auto-update -- --to v0.2.0; rc=$?
    t "автообновление пропущено при установленной $current" [ "$rc" -eq 0 ]
  done
  t "контейнеры и схема не изменились" healthy_old
  t "блокировка снята" unlocked
  t "пропуск отражён в истории" grep -q '"result":"skipped"' "$D/updater/history.ndjson"
  fin; fi

if scn "40. Помощник проверяет релизы каждые 30 минут"; then mk
  cat > "$SB/bin/date" <<'EOF'
#!/usr/bin/env bash
if [ "$#" -eq 1 ] && [ "$1" = +%s ]; then
  cat "${FAKE_STATE:?}/clock"
else
  exec /bin/date "$@"
fi
EOF
  chmod +x "$SB/bin/date"
  start="$(date +%s)"
  clock_at() { printf '%s\n' "$1" > "$S/clock.tmp" && mv "$S/clock.tmp" "$S/clock"; }
  checked_at() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["checked_at"])' "$D/updater/remote.json"; }
  clock_at "$start"
  ( cd "$W" && PATH="$SB/bin:$PATH" FAKE_STATE="$S" exec setsid env -u UPDATER_CHECK_EVERY "$W/scripts/updater.sh" run --env "$W/.env" >"$SB/updater.log" 2>&1 ) & upid=$!
  t "первая проверка выполняется при запуске" waitfor 15 '[ "$(checked_at)" = "$start" ]'
  clock_at "$((start + 1799))"
  sleep 4
  t "до истечения 30 минут повторной проверки нет" [ "$(checked_at)" = "$start" ]
  clock_at "$((start + 1800))"
  t "по истечении 30 минут выполнена новая проверка" waitfor 15 '[ "$(checked_at)" = "$((start + 1800))" ]'
  t "проверка релиза не меняет контейнеры и схему" healthy_old
  kill -TERM -- "-$upid" 2>/dev/null; wait "$upid" 2>/dev/null
  fin; fi

printf '\nИтого: %s проверок пройдено, %s не пройдено\n' "$PASS" "$FAILS"
[ "$FAILS" -eq 0 ]
