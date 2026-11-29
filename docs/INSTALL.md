# Установка

## Требования

- Linux-сервер (Ubuntu 22.04/24.04, Debian 12 или другой с systemd), Docker Engine 24+ и Docker Compose v2, git, curl, openssl. Для локальной сборки нужен BuildKit.
- 2 ГБ ОЗУ, 5 ГБ на диске для образов и данных.
- Доступ по TCP к SQL Server базы KSC (обычно порт 1433) и учётная запись **только для чтения** (роль `db_datareader` в базе KSC). Не используйте учётную запись самого Сервера администрирования. Если KSC и SQL Server на Windows-сервере — подготовьте его по [KSC_WINDOWS_SQL.md](KSC_WINDOWS_SQL.md).
- Внешний reverse proxy с TLS (nginx, Caddy, Traefik): приложение публикует порт только на loopback и не привязано к домену.

## Шаги

```bash
sudo mkdir -p /opt/kavcheck && sudo chown "$USER" /opt/kavcheck
git clone https://github.com/<владелец>/kavcheck.git /opt/kavcheck && cd /opt/kavcheck
git checkout "$(git tag --list 'v*' --sort=-v:refname | head -1)"    # последний релиз (или оставьте main для разработки)
./scripts/install.sh
```

Первый запуск создаёт `.env` с случайными секретами (`POSTGRES_PASSWORD`, `APP_MASTER_KEY`) и останавливается. Откройте `.env` и проверьте:

| Переменная | Что указать |
|---|---|
| `APP_PUBLIC_URL` | адрес, по которому пользователи открывают приложение через ваш прокси, например `https://kavcheck.example.org` |
| `DATA_ROOT` | каталог постоянных данных вне репозитория, например `/srv/kavcheck-data` |
| `WEB_BIND_ADDR`, `WEB_PORT` | куда контейнер web слушает для прокси, по умолчанию `127.0.0.1:18080` |
| `IMAGE_REGISTRY` | репозиторий готовых образов релиза, например `ghcr.io/<владелец>/kavcheck`; пусто — определяется по `GITHUB_REPO` или адресу `origin`. `IMAGE_REPO`/`IMAGE_TAG` скрипты ведут сами (какие образы запущены) |
| `UPDATE_MODE` | `auto` (по умолчанию): обновление только из готовых образов; `build` — всегда собирать локально. Скрытого перехода на сборку при недоступном реестре нет |
| `GITHUB_REPO` | `<владелец>/kavcheck` — для проверки релизов |
| `NPM_REGISTRY`, `PIP_INDEX_URL` | зеркала для локальной сборки, если registry.npmjs.org или pypi.org недоступны; пусто — официальные реестры |
| `DOCKER_HUB_MIRRORS` | список резервных реестров для PostgreSQL и базовых образов. По умолчанию используются `mirror.gcr.io`, затем `dockerhub.timeweb.cloud` |

Затем:

```bash
sudo ./scripts/install.sh      # код должен быть на теге релиза (git checkout vX.Y.Z): образы скачиваются из реестра; --build — собрать образы локально
```

Без доступа к registry.npmjs.org (ошибка `ETIMEDOUT` при сборке интерфейса) укажите зеркало: `./scripts/install.sh --build --npm-registry https://npm-mirror.gitverse.ru` (или `NPM_REGISTRY` в `.env`); аналогично `--pip-index` для pip. Установщик проверяет доступность реестров до сборки. Контрольные суммы пакетов проверяются в любом случае.

Установщик создаёт каталоги данных, получает или собирает образы, применяет миграции внутренней базы, запускает сервисы и создаёт локального администратора `admin` — пароль печатается один раз, при первом входе его нужно сменить.

PostgreSQL скачивается по закреплённому дайджесту. Если Docker Hub не отвечает, установщик сам пробует зеркала. При установке с `--build` тот же порядок применяется для базовых образов Python, Node и Nginx. [Как работают зеркала Docker Hub](UPDATE_AND_BACKUP.md#зеркала-docker-hub)

**Помощник обновлений** (кнопки «Обновить», «Откатить», «Резервная копия» в браузере) устанавливается установщиком автоматически, если он запущен от root (`sudo ./scripts/install.sh`): служба systemd `kavcheck-updater-<проект>` включается в автозапуск и перезапускается при любых сбоях. Проверить на сервере: `sudo ./scripts/updater.sh verify`. Если установщик запускали без прав root, выполните один раз `sudo ./scripts/updater.sh install --yes`. На серверах без systemd помощника нужно запускать средствами вашей init-системы (`scripts/updater.sh run`).

## Reverse proxy

При прямом подключении аудит и сессии используют адрес TCP-клиента контейнера web. За внешним прокси укажите в `.env` его IP, видимый контейнером web, например `TRUSTED_PROXY_CIDRS=192.0.2.10`. Прокси на хосте Docker может быть виден по адресу шлюза сети Compose. Пустой список за таким прокси объединит клиентов под его адресом. Эта настройка требуется и при обновлении ранее установленной версии. Примените изменения через `./scripts/ctl.sh up`.

Для нескольких прокси укажите их IP или выделенные CIDR через запятую и число прокси в `TRUSTED_PROXY_HOPS` (по умолчанию 1). Проверка идёт от web по цепочке до первого недоверенного адреса. Порт backend предназначен для внутренней сети приложения.

Пример для nginx (TLS завершается на прокси, приложение получает `X-Forwarded-Proto`):

```nginx
server {
    listen 443 ssl;
    server_name kavcheck.example.org;
    # ssl_certificate …; ssl_certificate_key …;
    client_max_body_size 8m;
    location / {
        proxy_pass http://127.0.0.1:18080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
    }
    # загрузки файлов (BI до 500 МБ, архив БДУ 400 МБ, журналы 4723/4724 200 МБ, иерархия, импорт и вложения инвентаризации): пределы проверяет приложение
    location ~ ^/api/v1/(inv/files|inv/import/(preview|run)|inv/infra/sources/[0-9]+/upload|vdb/sources/bdu/upload|bi/sources/[^/]+/(preview|upload)|adaudit/events/import|hier/admin/upload)$ {
        client_max_body_size 512m;
        proxy_request_buffering off;
        proxy_pass http://127.0.0.1:18080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
    }
}
```

`APP_PUBLIC_URL` должен совпадать с адресом в браузере: по нему проверяется Origin для защиты от CSRF. Несколько адресов — через `ALLOWED_ORIGINS`.

### HTTP и HTTPS

Приложение работает за прокси и по HTTP (например, на время ввода в эксплуатацию), и по HTTPS. При `COOKIE_SECURE=auto` (по умолчанию) cookie сессии получает флаг Secure, если `APP_PUBLIC_URL` начинается с `https://` или прокси передаёт `X-Forwarded-Proto: https`. При переходе с HTTP на HTTPS достаточно поменять `APP_PUBLIC_URL` и пересоздать контейнеры с новыми настройками (`./scripts/ctl.sh up`). Пока приложение открывается по HTTP, «Техническое состояние» показывает предупреждение. `true` или `false` задают флаг принудительно.

## Проверка

- `./scripts/ctl.sh status` — состояние контейнеров.
- `curl -s http://127.0.0.1:18080/api/v1/health/ready` — готовность backend и внутренней базы.
- В браузере: Администрирование → Техническое состояние.

## Полезные команды

```bash
./scripts/ctl.sh logs backend        # журналы
./scripts/ctl.sh admin               # создать ещё одного локального администратора
./scripts/ctl.sh reset-password admin
./scripts/backup.sh                  # резервная копия внутренней базы и .env
./scripts/update.sh                  # обновление до последнего релиза
./scripts/rollback.sh                # откат на предыдущую версию
```

## Переменные .env

Полный список с пояснениями — в [.env.example](../.env.example). Секреты (`POSTGRES_PASSWORD`, `APP_MASTER_KEY`) никогда не попадают в git. Потеря `APP_MASTER_KEY` означает потерю сохранённых паролей источников и LDAP и настроек второго фактора пользователей: храните копию `.env` в защищённом месте.
