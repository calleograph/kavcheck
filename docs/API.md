# Публичный API

Внешняя система читает данные KAV Checker и формирует отчёты по адресу `https://<адрес KAV Checker>/api/public/v1`.

## Токен

Администрирование → «API и интеграции» → «Выдать токен». Секрет (`kav_…`) показывается один раз, в базе хранится только его sha256.

- **Роль** — «Просмотр», «Аналитик» (ещё формирует отчёты), «Специалист по ИБ» (видит и разделы ИБ). Прав администратора у токена не бывает.
- **Источники** — все или выбранные. **Срок** и **разрешённые адреса** — по желанию.
- Отзыв действует сразу. Действия токена записываются в журнал под именем «API: <название>».

```bash
export KAV=https://kavchecker.example.local/api/public/v1
export TOKEN=kav_...
curl -H "Authorization: Bearer $TOKEN" $KAV/sources
curl -H "Authorization: Bearer $TOKEN" -H "X-Source-Id: all" "$KAV/devices?limit=100"
curl -H "Authorization: Bearer $TOKEN" $KAV/openapi.json
```

## Что доступно

Те же запросы, что делают страницы программы, с теми же фильтрами, постраничной выдачей и правами. Полный перечень с параметрами — `GET /openapi.json`.

| Раздел | Начало пути |
|---|---|
| Источники KSC | `/sources` |
| Компьютеры и карточка | `/hosts` |
| Программы, каталог, ОС | `/software`, `/catalog` |
| Уязвимости KSC и внешних баз | `/vulnerabilities`, `/vdb` |
| Защита, события, обнаружения | `/protection`, `/events` |
| Обзор, показатели, лицензии | `/overview`, `/dashboard`, `/licenses` |
| EOL, устройства и пользователи, BI | `/eol`, `/devices`, `/bi`, `/employee-protection` |
| Зоны, решения по уязвимостям | `/zones`, `/triage` |
| Инвентаризация | `/inv` |
| Pentest и CVE Hunt (результаты) | `/pentest`, `/hunt` |
| Иерархия, Active Directory, аудит домена | `/hier`, `/ad`, `/adaudit` |
| Отчёты | `/reports` |

Источник KSC выбирается заголовком `X-Source-Id: <id из /sources>`; `all` — все доступные (там, где раздел это умеет). Без заголовка — первый доступный.

## Отчёты

```bash
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"kind":"hosts","params":{}}' $KAV/reports
curl -H "Authorization: Bearer $TOKEN" $KAV/reports/<id>            # ждать status = done
curl -H "Authorization: Bearer $TOKEN" -o report.xlsx $KAV/reports/<id>/download/xlsx
```

## Ограничения

- Только чтение и отчёты: настройки, пользователи, ключи лицензий, запуск сканирований и изменение карточек по токену недоступны.
- 600 запросов в минуту на токен (`429` с `Retry-After`).
- Ошибки: `401` — токен неверен, отозван или истёк; `403` — не хватает роли, источника или адрес не разрешён; `404` — такого запроса в публичном API нет.
- Версия — `v1` в адресе. Поля ответов повторяют интерфейс и могут дополняться с новыми версиями; внешней системе следует пропускать незнакомые.
