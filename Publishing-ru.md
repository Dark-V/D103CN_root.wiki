# Что выкладывать на GitHub

[English](https://github.com/Dark-V/D103CN_root/wiki/Publishing) | Русский

Публикуйте **только содержимое этой папки**, не родительскую рабочую папку исследования. Приватные установочные архивы и backup утилиты создают за пределами репозитория специально, чтобы их не захватил Upload files.

```powershell
py -3 tools/validate_release.py
```

Должно быть `PASS`. Проверяются публичный allowlist, хеши, синтаксис Python, локальные Markdown-ссылки, ARM ELF и признаки личных данных. Это помощь с гигиеной публикации, а не гарантия отсутствия всех возможных секретов и не аппаратный тест.

Если нужна одна ZIP-копия публичного комплекта (путь вне репозитория):

```powershell
py -3 tools/make_public_zip.py --out ../D103CN-public.zip
```

Умышленно изменили исходники/документы: сначала просмотреть diff и снова выполнить проверки, затем обновить manifest через `py -3 tools/validate_release.py --write-manifest`. Несовпадение бинарного pin этим флагом не обходится. Manifest — контроль целостности, не подпись доверенного издателя.

Не добавлять: HAR/cookies, `.ssh`, client private/public authorization key, сгенерированный host key, Wi-Fi config, serial/DID/miio token, дампы NAND/карты, factory OTA/rootfs/U-Boot, личные before/candidate/receipts. В оригинальном upstream Dropbear source archive могут быть публичные тестовые ключи/векторы; их нельзя использовать как реальные секреты. Архив включён с точным хешем upstream, не из рабочей папки устройства.

Если создаёте репозиторий вручную, загрузите документы, `tools`, `fel`, `research`, `ssh`, `licenses`, `third_party`, `release.json`, manifest и dotfiles. Не добавляйте сверху сгенерированный персональный SSH-архив. Лицензии third-party сохранить.

С Git из корня этой папки (выполняет издатель самостоятельно):

```powershell
git init -b main
git add .
git diff --cached --stat
git status --short
# Просмотреть staged-файлы перед commit. Затем:
git commit -m "Publish experimental D103CN FEL research and SSH addon"
# Создать СВОЙ пустой GitHub repository, подставить его URL:
git remote add origin https://github.com/YOUR_ACCOUNT/YOUR_REPOSITORY.git
git push -u origin main
```

Не выдавать текущий комплект за проверенный массовый one-click root или полное восстановление из кирпича. Перед таким объявлением нужны переносимый первый FEL-этап и приёмка на втором устройстве. На странице релиза честно оставить ограничения: одна проверенная плата/прошивка, первый вход SSH доказан, reboot-проверка отдельно ожидается.

Обезличенный отчёт о совместимости: модель, ревизия, версия, FEL SoC, NAND ID, результат `id`, способ подключения и результат обычного reboot. Без MAC, serial, DID, IP из личной сети, токенов и dump-файлов.
