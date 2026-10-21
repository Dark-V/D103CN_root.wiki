# Оригинальный BIN: откуда взять и какие cookies нужны

> Commands on this page use the archived research tools, not the slim `payload` branch. Copy the four complete listings from [OTA tool sources](https://github.com/Dark-V/D103CN_root/wiki/OTA-tool-sources) into a separate directory under `tools/` using their original filenames, then run the commands from its parent directory. Do not rely on pre-cleanup commit URLs; the full tool sources are preserved on this Wiki. No firmware or credentials are included.

[English](https://github.com/Dark-V/D103CN_root/wiki/Firmware) | Русский

## Известный исходный файл

| Поле | Значение |
| --- | --- |
| Модель | xiaomi.vacuum.d103cn |
| Версия | 4.5.6_1409 |
| Файл | d103cn_4.5.6_1409_original.bin |
| Размер | 46012176 байт |
| MD5 | f9b53e46142ad4075c4734b65228ea09 |
| SHA-256 | a47e9020afcfac8b38586f2d8230a36825c1f660231edd94967e6c783f0bd8f4 |
| Metadata | `POST https://api.mijia.tech/app/home/latest_version` |
| Тело до шифрования | `{"model":"xiaomi.vacuum.d103cn"}` |
| Хост загрузки | `https://iot-ota-cdn.io.mi.com` |
| Имя объекта | `f9b53e46142ad4075c4734b65228ea09_upd_xiaomi.vacuum.d103cn.bin` |

Полной постоянно действующей ссылки здесь нет. В успешном ответе Xiaomi был подписанный CDN URL; склеивание хоста и имени файла не восстанавливает его путь и подпись. Скрипт получает ссылку заново и не печатает её. Вендор может изменить API, отозвать доступ или отдавать уже другую последнюю версию. Endpoint `latest_version` не является обещанием архива версии 1409.

## Можно ли без cookies?

Да, **скачать файл по уже имеющемуся действующему подписанному CDN URL** можно без cookies. Такой URL сам содержит временное разрешение на загрузку; хранить его как секрет. Вставьте собственную полную ссылку одной строкой в файл за пределами репозитория:

```powershell
py -3 tools/ota_download.py --download --url-file ../D103CN-private/ota-url.txt --out ../D103CN-private/d103cn_4.5.6_1409_original.bin
```

Эта команда не обращается к API аккаунта и не спрашивает cookies. Downloader допускает только HTTPS `iot-ota-cdn.io.mi.com`, точное имя известного D103CN-объекта, затем сверяет размер/MD5/SHA-256. Постоянная публичная ссылка без авторизации нами не подтверждена; подобрать/вычислить подпись URL по имени файла нельзя.

## Если ссылки нет: конкретные поля авторизации, без HAR

**HAR не требуется.** Значения вводятся вручную в скрытых локальных prompts. Нужна собственная действующая сессия сервиса Xiaomi Home (`api.mijia.tech`), а не случайные cookies страницы входа `account.xiaomi.com`.

| Значение | Где находится / зачем |
| --- | --- |
| `serviceToken` | Cookie запроса; авторизация сессии. Обязателен этому клиенту |
| `cUserId` | Cookie запроса; идентификатор аккаунта. Обязателен этому клиенту |
| `ssecurity` | Секрет авторизованной API-сессии/POST-поле; нужен для подписи/RC4. **Не cookie**, одних cookies без него недостаточно |
| `yetAnotherServiceToken` | Дополнительный cookie: присутствовал в ранее успешном полном header; можно ввести опцией `--with-another-token` |
| `_nonce`, `signature`, `rc4_hash__`, `data` | Генерируются/шифруются кодом; копировать вручную не нужно |

Все значения должны принадлежать **одной** сессии. `PassportDeviceId`, `countryCode`, `locale`, `timezone`, `channel`, `timezone_id`, `is_daylight`, `dst_offset` встречались в исходном полном cookie header, но как обязательные auth-поля не установлены и в минимальный клиент не включены. `userId`, DID, локальный miio token и SSH-ключи этому запросу не передаются.

Честное ограничение: ранее сработал запрос с полным header клиента. **Достаточность только пары `serviceToken/cUserId` отдельно на сервере ещё не проверялась**, поэтому минимальный пример не объявляется новым подтверждённым login-flow. При отказе проверить срок/принадлежность сессии и дополнительный `yetAnotherServiceToken`; не выдавать любое 403 за доказательство обязательности очередного cookie. Автоматический логин и универсальное извлечение ssecurity из браузерной страницы не реализованы.

Не вставлять значения в исходники, GitHub Issues, онлайн-декодеры или скриншоты. Секреты не передаются третьим сервисам. При утечке завершить/обновить соответствующие сессии Xiaomi.

## Команды

Ниже рабочий каталог — корень репозитория, а личные файлы лежат рядом, **не внутри него**.

```powershell
# Показать режим утилиты, без сети и без auth.
py -3 tools/ota_download.py

# Один запрос метаданных, без установки и без загрузки файла.
py -3 tools/ota_download.py --query

# Получить файл только если сервер вернул ТОЧНО известную версию/MD5.
py -3 tools/ota_download.py --download --out ../D103CN-private/d103cn_4.5.6_1409_original.bin

# При необходимости дополнительно спросить yetAnotherServiceToken.
py -3 tools/ota_download.py --query --with-another-token

# Независимая офлайн-проверка уже имеющегося BIN.
py -3 tools/verify_ota.py ../D103CN-private/d103cn_4.5.6_1409_original.bin
```

Встроенных cookies нет, HAR не читается. Cookies посылаются только на точный HTTPS host `api.mijia.tech`; CDN получает отдельный запрос **без cookies Xiaomi**. Redirect запрещён. Ошибки не печатают подписанный URL. Существующий BIN не перезаписывается. Короткий Python Hello World помещён непосредственно в [README](https://github.com/Dark-V/D103CN_root/wiki/Project-overview-ru).

401/403 → проверить собственную сессию/доступ; это не повод подбирать чужие cookies. Новая latest-version → скрипт откажется называть её 1409. Ошибка хеша → не использовать полученный файл.

## Что это за BIN и поможет ли он восстановить кирпич

Это внешний зашифрованный **ZIP OTA**, внутри `update.img_enc` и `random_signed`. Сохранить BIN достаточно для архивной копии, но это **не raw NAND**, не готовый PhoenixSuit/LiveSuit burn image и не команда восстановления через FEL.

7-Zip видит внешний ZIP; внутренний `update.img_enc` имеет дополнительный слой шифрования. Публикуемый downloader ничего не расшифровывает и ничего не шьёт. Файлы заводской прошивки, сервисные подписи и ключи производителя не включены в репозиторий. Для исследования сохраняйте исходный BIN неизменным, а распаковку делайте в отдельную папку.

Первичный источник семантики metadata API: [Xiaomi MIOT SDK, getLatestVersion(model)](https://miecosystem.github.io/miot-plugin-sdk/module-miot_service_smarthome.html). Конкретные размер/хеши выше — результат локальной загрузки 18.10.2026; доступность той же версии на сервере позднее не гарантируется.
