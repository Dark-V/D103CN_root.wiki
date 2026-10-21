# Xiaomi Mijia M30S / D103CN: FEL research and stock-OS root

[English](https://github.com/Dark-V/D103CN_root/wiki/Project-overview) | Русский

Экспериментальная публикация результатов для **xiaomi.vacuum.d103cn**, а не универсальный установщик для Dreame/Xiaomi.

На одном M30S с прошивкой **4.5.6_1409**, платой **R2405 v4**, FEL SoC **1755** получены UART root и вход по SSH-ключу в **штатную Athena Linux r2405_release**. Подписанные boot/rootfs не заменялись. SSH после следующей обычной перезагрузки пока отдельно не подтверждён.

## С чего начать

1. [Совместимость и подтверждённые результаты](https://github.com/Dark-V/D103CN_root/wiki/Compatibility-ru).
2. [Как скачать оригинальный OTA BIN, какие cookies нужны](https://github.com/Dark-V/D103CN_root/wiki/Firmware-ru).
3. [Что делает FEL и как был получен root](https://github.com/Dark-V/D103CN_root/wiki/FEL-method-ru).
4. [Физический backup и пределы восстановления](https://github.com/Dark-V/D103CN_root/wiki/Backup-and-recovery-ru).
5. Если UART root **уже есть**: [установка SSH и подключение Wi-Fi](https://github.com/Dark-V/D103CN_root/wiki/SSH-ru).
6. Перед публикацией: [чек-лист GitHub](https://github.com/Dark-V/D103CN_root/wiki/Publishing-ru), [лицензии](https://github.com/Dark-V/D103CN_root/blob/payload/THIRD_PARTY.md).

## Что можно запустить из этого репозитория

| Часть | Состояние |
| --- | --- |
| Получение OTA без HAR | Готовый подписанный CDN URL — без cookies; получение URL через API — ручной ввод своих auth-полей |
| Проверка известного BIN по SHA-256/размеру | Работает офлайн |
| Чтение физической NAND через SRAM/FEL | Включён ранее проверенный reader; переносимая PC-обёртка новая, на втором устройстве не проверена |
| Исходники native NAND/NFTL writer | Включены для исследования; привязаны к точному заводскому U-Boot и конкретному файловому layout |
| Автоматический root из FEL на другом пылесосе | **Не готов. Персональные страницы и план записи намеренно не включены** |
| SSH-пакет для уже полученного root | Каждый владелец подставляет свой публичный ключ; готовый ARM-бинарник проверен на первом устройстве |
| Полное восстановление кирпича из BIN/raw | **Не реализовано и не проверено** |

Не запускайте чужой writer по совпадению названия модели. Даже у двух одинаковых пылесосов логические файлы могут находиться в разных физических страницах NAND. В этом репозитории нет кнопки «root за один клик» и нет скрытого автоматического PROGRAM/ERASE.

## OTA Hello World: Python, без HAR

Для **загрузки по уже полученному подписанному CDN URL** cookies не нужны. Для запроса ссылки у Xiaomi этот клиент использует конкретные cookies **`serviceToken` + `cUserId`** и **`ssecurity`**, который является POST-секретом сессии, а не cookie. Эти значения должны принадлежать одной вашей сессии. Гостевой способ получить ссылку этим проектом не подтверждён. Минимальный Cookie header отдельно на сервере ещё не проверен; ранее успешный запрос использовал полный header клиента, включая `yetAnotherServiceToken`. Подробности и fallback — [FIRMWARE.md](https://github.com/Dark-V/D103CN_root/wiki/Firmware-ru).

Запустить из корня репозитория; ввод скрыт, значения не сохраняются в коде:

```python
from getpass import getpass
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, "tools")
from ota_download import request_latest

reply = request_latest(
    service_token=getpass("serviceToken cookie: "),
    c_user_id=getpass("cUserId cookie: "),
    ssecurity=getpass("ssecurity (не cookie): "),
)
result = reply.get("result", {})
print("API code:", reply.get("code"))
print("Версия:", result.get("version"))
print("MD5:", result.get("md5"))
# Не печатайте reply целиком: внутри может быть приватный подписанный URL.
```

Это один read-only запрос `POST https://api.mijia.tech/app/home/latest_version` для модели `xiaomi.vacuum.d103cn`, не команда обновления пылесоса. [Код запроса/шифрования](https://github.com/Dark-V/D103CN_root/wiki/OTA-tool-sources) открыт; готовая команда скачивания и проверка хеша описаны отдельно.

## Быстрая локальная проверка публикации

Python 3.10+; из корня этой папки:

```powershell
py -3 tools/validate_release.py
py -3 tools/backup_nand.py
```

Обе команды без дополнительных флагов работают **без USB, сети, эмуляции и запуска ARM-кода**. Первая проверяет публичный комплект, вторая показывает план backup. По возможности дополнительно проверьте shell-файлы командой `bash -n`.

Все HAR, firmware, дампы, созданные SSH-ключи и персональные установочные архивы должны храниться **за пределами репозитория**. Готовый персональный SSH-архив тоже нельзя публиковать: он содержит разрешённый ключ конкретного владельца.

Неофициальный проект, не аффилирован с Xiaomi, Dreame, Dustbuilder или Valetudo. Root сам по себе не означает поддержку D103CN в Valetudo.
