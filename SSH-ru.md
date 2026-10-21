# SSH в штатной системе

[English](https://github.com/Dark-V/D103CN_root/wiki/SSH) | Русский

## Условия

Это **второй этап**: root через UART уже должен работать в оригинальной ОС. Один этот пакет не рутирует закрытый пылесос через USB. Не открывайте порт 22 в WAN и не используйте чужие factory host keys.

Готовый бинарник поддерживает только клиентов `192.168.5.100/32` (PC на AP пылесоса) и `192.168.88.0/24` (домашняя LAN). Supervisor слушает только wlan0: `192.168.5.1` либо адрес `192.168.88.x`. Проверка источника встроена в Dropbear до SSH-handshake; iptables не требуется. Для другой подсети нужна адаптация **обоих** фильтров и новая проверка бинарника, а не только замена IP в SSH-команде.

## 1. Свой ключ и персональный архив

Распакуйте [необязательный SSH-пакет](https://raw.githubusercontent.com/wiki/Dark-V/D103CN_root/attachments/ssh-support.zip) вне папки root-runtime. SHA256: `f1533fbf5ebf684224abeefa841482bee59e597bfab498ef9b8ff4842a236d99`. Перед командами ниже перейдите в его каталог `SSH-support`. В архиве бинарник, исходники сборки/runtime и лицензии; authorized_keys и приватных ключей нет. В локальном экспорте Wiki используйте `attachments/ssh-support.zip`.

На Windows в **PowerShell**, не в UART:

```powershell
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\d103cn_ed25519" -C D103CN-owner
py -3 tools/prepare_ssh.py --public-key "$env:USERPROFILE\.ssh\d103cn_ed25519.pub" --out ../D103CN-private/ssh-01
```

Если такой ключ уже существует, не перезаписывайте его: используйте существующий `.pub` или новое имя. Приватный ключ остаётся на PC; в пакет попадает только ваш public key. Но **готовый персональный архив публиковать нельзя**, иначе другие установят разрешение на вход для вас. Публичный комплект поставляется без `authorized_keys`.

## 2. Передача через локальный AP, без Internet

Подключите PC к существующему AP пылесоса. В проверенном сценарии пылесос был `192.168.5.1`, PC — `192.168.5.100/24`. Не назначайте занятый IP и не меняйте default gateway домашней сети без необходимости. Штатный AP может отключиться по таймеру примерно через 30 минут; тогда связь пропадёт независимо от SSH.

На PC запустите сервер **только в каталоге персонального архива**, не в домашнем каталоге/репозитории с ключами:

```powershell
py -3 -m http.server 8765 --bind 192.168.5.100 --directory ../D103CN-private/ssh-01
```

В UART, одна команда за раз, без строк-приглашений `~ #`:

```sh
cd /tmp
curl -f http://192.168.5.100:8765/d103-ssh-personal.tar.gz -o d103-ssh-personal.tar.gz
```

Сравните с SHA-256 от `prepare_ssh.py`, подставив его вместо `YOUR_SHA256`:

```sh
echo 'YOUR_SHA256  /tmp/d103-ssh-personal.tar.gz' | sha256sum -c -
```

Только после `OK`:

```sh
tar -xzf /tmp/d103-ssh-personal.tar.gz -C /tmp
sh /tmp/d103-ssh-package/install.sh
```

HTTP идёт по локальному AP к PC, не в Internet. Хеш защищает от случайной/обнаружимой подмены, если вы сравнили его по доверенному каналу; это не цифровая подпись автора. После передачи остановите HTTP-сервер Ctrl+C. Не отдавайте из этой папки HAR или приватные ключи.

Installer проверяет модель, ожидаемый UART singleton, пакет, права, свободный порт и запуск бинарника. Он создаёт `/data/d103-ssh`, **индивидуальный Ed25519 host key на роботе**, backup device.conf, затем добавляет отдельную фоновую строку запуска. Он не меняет пароль root, boot/rootfs или термозащиту. Существующую установку не перезаписывает. Не нужны systemd, `pkg` или `apt`.

## 3. Wi-Fi домашнего роутера (необязательно)

Сначала на роутере запретите устройству выход в WAN, если хотите локальный режим. При этом разрешите LAN/DHCP; один лишь LAN-фильтр SSH **не блокирует облако и DNS**. Учитывайте IPv6 и порядок firewall; не копируйте универсальное правило без понимания своего bridge/routing.

В UART:

```sh
sh /data/d103-ssh/wifi-connect.sh
# Или явно показывать пароль на экране:
sh /data/d103-ssh/wifi-connect.sh --show-password
```

SSID спрашивается локально; helper поддерживает обычный ASCII SSID (буквы/цифры/пробел/точка/дефис/подчёркивание), WPA2 passphrase 8–63 байта. Более сложные SSID/WPA3-only этим helper не обещаны. SSID/пароль не вставлять в GitHub. `#pwd_b64` — **обратимое кодирование, не шифрование**.

`WRONG_KEY`, `4WAY_HANDSHAKE` → перепроверить пароль/ввод и WPA2 2.4 GHz. Не выводить весь wifi.conf. IP взять из `WIFI_OK`, UART `ifconfig wlan0` или DHCP leases роутера. DHCP reservation привязывать к **вашему** MAC.

## 4. Вход и приёмка

С PC в домашней сети, заменив `ROBOT_IP` на фактический адрес `192.168.88.x`:

PowerShell:

```powershell
ssh -o ConnectTimeout=5 -o IdentitiesOnly=yes -i "$env:USERPROFILE\.ssh\d103cn_ed25519" root@ROBOT_IP
```

Windows CMD, другое раскрытие переменной:

```cmd
ssh -o ConnectTimeout=5 -o IdentitiesOnly=yes -i "%USERPROFILE%\.ssh\d103cn_ed25519" root@ROBOT_IP
```

При первом подключении сравнить host fingerprint с напечатанным installer / `/data/d103-ssh/host-key-public.txt` через доверенный UART. Не отключать проверку host key вслепую.

```sh
id
hostname
```

Ожидается `uid=0(root)` в `r2405_release`. Затем выполнить **обычную перезагрузку** и снова проверить вход тем же ключом. До этого не заявлять доказанную устойчивую SSH-персистентность. OTA/сброс могут изменить hook. На первом устройстве вход подтверждён; этот последний reboot-тест ещё не записан в статусе публикации.

Не работает: проверить питание/сеть, `netstat -lnt` и `/tmp/d103-ssh.log` через UART. Неподдерживаемая подсеть не обойдётся исправлением пароля. `Connection refused` — listener отсутствует/другой адрес; `timeout` может означать AP/маршрут/firewall, а не поломанный ключ.

SFTP и туннели отключены. Современный `scp` по умолчанию использует SFTP и здесь не обещан. Отключение addon: `sh /data/d103-ssh/uninstall.sh`; подробности — [backup/recovery](https://github.com/Dark-V/D103CN_root/wiki/Backup-and-recovery-ru).
