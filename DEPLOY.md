# Развёртывание и эксплуатационная проверка ПО МЭ на кластере (Debian 12 x86_64)

Настоящее руководство описывает **боевую выкладку** прозрачного L2-межсетевого экрана (ПО МЭ) в инфраструктуре университетского кластера на базе Debian 12 x86_64 со всеми **6 подсистемами по ТЗ** (управление через **SSH CLI** и **Web-интерфейс PHP + HTTPS `nginx` на порту 8443**) с изоляцией по системным учётным записям ОС и формированием доверенного установочного архива по **FR-50**.

---

## 1. Сетевая топология кластера и сохранность SSH

ПО МЭ работает как прозрачный канальный (L2) мост между двумя или более фильтрующими портами и принципиально не затрагивает интерфейс управления:

```text
  [Администратор / Клиент SSH]
         │  (ssh root@... или ssh fw-cli@...)
         ▼
    ┌─────────┐   ens3 (is_mgmt: true, IP-адрес управления, НЕ захватывается AF_PACKET)
    │         │
    │  ВМ-МЭ  │   ens4 (is_mgmt: false, без IP, L2 promisc, ethtool offload off) ◄── [Узел А]
    │ Debian12│
    │         │   ens5 (is_mgmt: false, без IP, L2 promisc, ethtool offload off) ◄── [Узел Б]
    └─────────┘
```

### Требования к гипервизору / коммутатору кластера

1. **Управляющий порт (`ens3`, `is_mgmt: true`):**
   - Имеет обычный IP-адрес менеджмент-сети кластера и маршрут по умолчанию;
   - ПО МЭ не открывает `AF_PACKET` на `is_mgmt: true` (см. `filter/src/io.c`) и скрипт `fw-ifprep` его пропускает — административный `ssh` по `ens3` **не рвётся** при запуске/перезапуске фильтра.
2. **Фильтрующие порты (`ens4`, `ens5`, `is_mgmt: false`):**
   - Должны быть подключены к изолированным сегментам (разным VLAN/vSwitch или разным виртуальным мостам) с **разрешённым Promiscuous Mode** и **отключённым Port Security / MAC-spoofing filter** в гипервизоре (KVM/QEMU, Open vSwitch, Proxmox), чтобы кадры с чужими source/dest MAC свободно проходили сквозь ВМ-МЭ;
   - **Без IP-адресов** на самой ВМ-МЭ (`addr: ""`), **без** Linux `bridge`/`brctl` поверх них (мост реализует `fw-filter`);
   - В ВМ отключается IP-форвардинг ядра (`net.ipv4.ip_forward = 0` в `/etc/sysctl.d/99-fw-l2.conf`), а `fw-ifprep` (вызывается как `ExecStartPre=+` в `fw-filter.service`) отключает аппаратную разгрузку `gro/lro/gso/tso/rxvlan/txvlan`, поднимает интерфейсы и включает `promisc`.

> **Перед началом:** уточните имена интерфейсов на ВМ командой `ip -br link`, чтобы правильно передать `--mgmt` и `--ifaces` при сборке архива (ниже для примера используются `ens3` и `ens4,ens5`).

---

## 2. Шаг 1. Сборка установочного архива в доверенной среде (FR-50)

Эталоны SHA-256, ключ HMAC-SHA-256 и эталонные учётные записи должны формироваться **в доверенной среде сборки** на Debian 12 x86_64 (или на целевой чистой ВМ до подключения к боевым сегментам) с помощью `scripts/build_bundle.sh`.

На машине сборки (корень репозитория на Debian 12):

```bash
# 0. Проверьте проект и PHP-модули перед упаковкой архива
make test
php -l web/public/index.php web/src/*.php
php web/tests/test_protocol.php && php web/tests/test_inbox.php
python3 tests/stand/test_web.py

# 1. Задайте начальный пароль администратора CLI (не короче 8 символов)
cat <<'EOF' > /tmp/admin_pass.txt
StrongPass#2026!
EOF
chmod 0600 /tmp/admin_pass.txt

# 2. Соберите установочный архив (укажите реальные имена NIC ВМ-МЭ)
./scripts/build_bundle.sh \
    --mgmt ens3 \
    --ifaces ens4,ens5 \
    --admin-pass-file /tmp/admin_pass.txt \
    --output dist/fw-bundle.tar.gz

shred -u /tmp/admin_pass.txt 2>/dev/null || rm -f /tmp/admin_pass.txt
```

Что делает `scripts/build_bundle.sh`:
1. Компилирует `filter/fw-filter` (C11, без исходников на целевой ВМ);
2. Формирует дерево `rootfs/` согласно таблице размещения ПО МЭ (`/usr/lib/fw/{bin,common,logd,cli,authd,integrityd}`, `/usr/share/fw/web/{public,src}`, `/etc/fw/{default,config.json,policy.json}`, `/etc/systemd/system/fw-*.service`, `/etc/nginx/sites-available/fw-web.conf`, `/etc/sudoers.d/fw`, `/etc/ssh/sshd_config.d/fw-cli.conf`);
3. Генерирует `/etc/fw/accounts.json` для пользователя `admin` (`role: rw`) через `python3 -m fw_authd.mkaccounts`;
4. Формирует `/etc/fw/config.json` (управляющий порт `is_mgmt: true`, фильтрующие `is_mgmt: false`, `arp_forwarding: true`, список контролируемых файлов до 64 шт.) и рассчитывает `/etc/fw/hmac.key`, `/var/lib/fw/baseline.json` и резервные копии `/var/lib/fw/backup/` через `python3 -m fw_integrityd.mkbaseline --root`;
5. Упаковывает `rootfs/` и `install.sh` в `dist/fw-bundle.tar.gz`.

---

## 3. Шаг 2. Перенос и установка на ВМ-МЭ кластера

Перенесите `dist/fw-bundle.tar.gz` по управляющему интерфейсу на ВМ-МЭ:

```bash
scp dist/fw-bundle.tar.gz user@<IP_УПРАВЛЕНИЯ_VM>:/tmp/fw-bundle.tar.gz
```

На самой **ВМ-МЭ** (под обычной учётной записью с `sudo` или `root`):

```bash
mkdir -p /tmp/fw-install
tar -xzf /tmp/fw-bundle.tar.gz -C /tmp/fw-install
cd /tmp/fw-install

# Вариант А (с доступом к apt-репозиторию Debian):
sudo ./install.sh

# Вариант Б (закрытый контур кластера без интернета — нужные пакеты ОС и nginx/php-fpm уже стоят):
sudo ./install.sh --no-apt

# По желанию сразу задать отдельный публичный SSH-ключ для fw-cli:
# sudo ./install.sh --ssh-pubkey /path/to/admin_id_ed25519.pub
```

Что выполняет `install.sh`:
1. Создаёт группу `fw-mgmt` и 6 непривилегированных пользователей ОС: `fw-filter`, `fw-logd`, `fw-authd`, `fw-integrityd`, `fw-web` (`/usr/sbin/nologin`) и `fw-cli` (`/var/lib/fw-cli`);
2. Раскладывает файлы из `rootfs/` с правами доступа из спецификации (`0660`/`0640`/`0600`/`0400`, `0440` + `visudo -c` для `/etc/sudoers.d/fw`), выдаёт `CAP_NET_RAW` на `/usr/lib/fw/bin/fw-filter`, настраивает `setfacl` на `/var/lib/fw`, `/etc/fw/policy.json` (`fw-web:rw`, `fw-integrityd:r`) и все контролируемые файлы;
3. Генерирует самоподписанный TLS-сертификат `/etc/fw/ssl/web.{crt,key}` (FR-03), настраивает пул `php-fpm` от `fw-web` (`fw-mgmt`) и сайт `nginx` по HTTPS на порту `8443`;
4. Настраивает `/var/lib/fw-cli/.ssh/authorized_keys` (копирует ключи вызывающего `SUDO_USER`, если не указан `--ssh-pubkey`), перечитывает `sshd` с `/etc/ssh/sshd_config.d/fw-cli.conf`;
5. Применяет `/etc/sysctl.d/99-fw-l2.conf` (`net.ipv4.ip_forward = 0`), подготавливает фильтрующие NIC через `/usr/lib/fw/bin/fw-ifprep /etc/fw/config.json`;
6. Включает и запускает все службы: `fw-logd` -> `fw-authd`, `fw-web-listener` -> `fw-integrityd` -> `fw-filter`, а также `php-fpm` и `nginx`.

После установки удалите временный архив и проверьте состояние системы:

```bash
rm -rf /tmp/fw-install /tmp/fw-bundle.tar.gz
sudo systemctl status fw-logd fw-authd fw-web-listener fw-integrityd fw-filter nginx --no-pager
ls -la /run/fw/
```

Ожидаемый результат:
- Все службы `active (running)`;
- В `/run/fw/` присутствуют сокеты с группой `fw-mgmt` и правами `srw-rw----` (`0660`): `filter.sock`, `logd.sock`, `logd-packets.sock`, `authd.sock`, `integrityd.sock`, `web.sock`;
- На управляющем `ens3` сохранён IP, SSH и HTTPS `8443`, на `ens4`/`ens5` — статус `UP` + `PROMISC` без IPv4/IPv6-адресов.

---

## 4. Шаг 3. Подключение администратора (SSH CLI и Web HTTPS)

### Вариант А: CLI через SSH

В `/etc/ssh/sshd_config.d/fw-cli.conf` настроена директива:

```text
Match User fw-cli
    ForceCommand /usr/lib/fw/bin/fw-cli
    AllowTcpForwarding no
    X11Forwarding no
    PermitTunnel no
```

- **Рабочая консоль управления МЭ:**
  ```bash
  ssh fw-cli@<IP_УПРАВЛЕНИЯ_VM>
  ```
  Сразу после входа по SSH откроется приглашение аутентификации ПС-5 (`Логин: admin`, пароль из `admin_pass.txt`). Обычный системный SSH-вход (`ssh user@<IP_УПРАВЛЕНИЯ_VM>`) остаётся отдельным и не затрагивается `Match User fw-cli`.
- **Если вход по SSH-ключу для `fw-cli` ещё не настроен:** задайте пароль `sudo passwd fw-cli` или добавьте ключ в `/var/lib/fw-cli/.ssh/authorized_keys` (`fw-cli:fw-cli`, `0600`).

### Вариант Б: Web-интерфейс (ПС-4 PHP + HTTPS 8443)

- Откройте в браузере (или через SSH-туннель `ssh -N -L 8443:127.0.0.1:8443 user@<IP_УПРАВЛЕНИЯ_VM>` -> `https://127.0.0.1:8443/`):
  ```text
  https://<IP_УПРАВЛЕНИЯ_VM>:8443/
  ```
- Примите самоподписанный сертификат и войдите под `admin`. В интерфейсе доступны все 8 разделов ТЗ: **Состояние**, **Политика доступа**, **Контроль состояний**, **Журналы**, **Конфигурация**, **Администраторы**, **Сеть**, **Система**.

---

## 5. Шаг 4. Протокол приёмо-сдаточной проверки на кластере

Выполните шаги последовательно; между **Узлом А** (за `ens4`) и **Узлом Б** (за `ens5`) проверяется реальный транзитный трафик.

### 5.1. Исходное состояние: Default Drop (E10 / M06)

1. Подключитесь по SSH в CLI: `ssh fw-cli@<IP_УПРАВЛЕНИЯ_VM>`, войдите под `admin`.
2. Выполните:
   ```text
   fw> sys info
   fw> subsystem list
   fw> if list
   fw> integrity status
   fw> rule list
   ```
   Убедитесь: `integrity status` показывает штатный режим (нарушений нет), `rule list` пуст, `arp_forwarding` включён в `state status`.
3. С **Узла А** выполните `ping -c 3 <IP_УЗЛА_Б>`. Пакеты должны **блокироваться** политикой по умолчанию (`Drop`), так как нет разрешающих правил.
4. В CLI проверьте, что попытка добавления правила с управляющим интерфейсом отвергается (`M06`):
   ```text
   fw> rule add 1 in=ens3 out=ens4 action=accept
   ```
   Ожидаемо: отказ с кодом `M06` (управляющий интерфейс недопустим в правилах фильтрации).

### 5.2. Разрешение транзитного трафика (ICMP + TCP 80), запрет Telnet (TCP 23) и conntrack

В консоли `fw-cli` под `admin` добавьте правила (номера подставятся в указанном порядке):

```text
fw> rule add 1 in=ens4 out=ens5 proto=icmp action=accept state=on log=yes comment="allow_icmp_ab"
fw> rule add 2 in=ens5 out=ens4 proto=icmp action=accept state=on log=yes comment="allow_icmp_ba"
fw> rule add 3 in=ens4 out=ens5 proto=tcp dport=80 action=accept state=on log=yes comment="allow_http"
fw> rule add 4 in=ens4 out=ens5 proto=tcp dport=23 action=drop log=yes comment="drop_telnet"
fw> rule list
```

> Примечание: при `arp_forwarding: true` (включено в `config.json` при сборке архива) ARP-кадры пересылаются автоматически; при необходимости можно дополнительно завести явное правило с `eth-proto=arp action=accept out=ens5`.

Проверьте прохождение трафика между узлами кластера:
- `ping -c 4 <IP_УЗЛА_Б>` с **Узла А** — **успешно** (`0% packet loss`), в `fw> state table` появляется активная запись `ICMP`, в `fw> rule list` растут счётчики правил;
- Откройте на **Узле Б** слушатель TCP/80 (`nc -l -p 80` или `python3 -m http.server 80`) и подключитесь с **Узла А** (`curl -I http://<IP_УЗЛА_Б>/` или `nc -zv <IP_УЗЛА_Б> 80`) — **соединение устанавливается**, ответ возвращается по `conntrack` (`state=on`), `fw> state table` показывает `TCP ESTABLISHED`;
- Попробуйте подключиться с **Узла А** на запрещённый порт TCP/23 **Узла Б** (`nc -zv -w 2 <IP_УЗЛА_Б> 23`) — **блокируется** правилом 4 (`Drop`, таймаут);
- Отправьте с **Узла А** одиночный неконтекстный TCP ACK без SYN (например, через `hping3 -A -p 80 -c 1 <IP_УЗЛА_Б>` или `scapy`) — блокируется `conntrack` и при `log=yes` на правиле 3 фиксируется в журнале пакетов с действием `drop` (**FR-22**).

### 5.3. Проверка журналов событий и пакетов (FR-35..FR-39)

В `fw-cli`:
```text
fw> log events show page=1
fw> log packets show page=1
fw> log packets show action=drop page=1
```
Убедитесь, что отображаются события входа (`E01`), добавления правил (`E20`) и пакетные записи `pass`/`drop` с корректными адресами, портами и номерами правил (запись идёт в `/var/lib/fw/events.db` и `/var/lib/fw/packets.bin` от пользователя `fw-logd`).

### 5.4. Проверка RBAC (rw / ro), блокировки M04 и принудительного сброса (FR-35)

1. Создайте пользователя с правами только чтения:
   ```text
   fw> user add auditor role=ro
   fw> config save
   ```
   (`user add` обновит `/etc/fw/accounts.json` от `fw-authd` с сохранением ACL для `fw-integrityd` и инициирует `integrity.update_baseline`, а `config save` сохранит `config.json` и `policy.json`).
2. Во втором SSH-окне подключитесь `ssh fw-cli@<IP_УПРАВЛЕНИЯ_VM>` под `auditor`:
   - `rule list`, `state table`, `log events show` работают;
   - `rule add 5 in=ens4 out=ens5 proto=icmp action=accept` отклоняется с кодом **`M03`** (недостаточно прав), а в журнале событий фиксируется **`E50`**.
3. Пока первый `rw`-сеанс `admin` активен, попробуйте в третьем окне войти под `admin` — вход понижается до `ro` с предупреждением **`M04`** (`E04`). Выполните из первого `rw`-сеанса `session list` и сбросьте сеанс `auditor` командой `session kill <ID>` — `fw-authd` отправит `session.terminate`, а у клиента выведется **`M15`** (`E05`).

### 5.5. Проверка горячего изменения параметров (FR-41a) и Web-интерфейса (ПС-4)

1. Проверьте изменение параметров в памяти и согласованное сохранение:
   ```text
   fw> config set tcp_syn_timeout_sec=12 integrity_period_sec=120
   fw> config show current
   fw> config show saved
   fw> config apply saved
   ```
   Убедитесь: `config set` немедленно меняет параметры в `config show current`, но не затрагивает `config show saved`, а `config apply saved` возвращает прежние сохранённые значения; `config save` записывает текущие и обновляет эталон ПС-6.
2. Откройте Web-интерфейс (`https://<IP_УПРАВЛЕНИЯ_VM>:8443/`), войдите под `auditor` (`ro`) — проверьте отсутствие кнопок изменения; затем войдите под `admin`, проверьте вкладки **Политика доступа**, **Журналы -> Пакеты**, **Конфигурация**, **Администраторы**, **Система** (и появление красного баннера **M08** при срабатывании `break_integrity.sh`).

### 5.6. Проверка контроля целостности и аварийного режима (FR-45..FR-49)

Проверка выполняется в отдельном терминале администратора ОС (`ssh user@<IP_УПРАВЛЕНИЯ_VM>`):

1. Внесите несанкционированное изменение в контролируемый файл на установленной ВМ (например, в `/etc/fw/default/policy.json`):
   ```bash
   echo '{}' | sudo tee /etc/fw/default/policy.json
   ```
   После этого выполните `fw> integrity check` в CLI (либо дождитесь срабатывания таймера `check_period_sec: 60`; если запуск идёт с исходниками репозитория на стенде — можно также вызвать `sudo ./tests/stand/break_integrity.sh --config /etc/fw/config.json --file /etc/fw/default/policy.json`).
2. Убедитесь:
   - В `fw> integrity status` отображается **режим аварийной поддержки** и нарушенный файл `/etc/fw/default/policy.json (mismatch)`;
   - В `fw> log events show` фиксируется **`E40`**;
   - Изменяющая команда в `fw-cli` (например, `rule add ...`) отклоняется с **`M10`** (в аварийном режиме доступны только `integrity check`, `integrity restore` и команды чтения);
   - Трафик данных через `fw-filter` при этом полностью заблокирован (**M08**), а в Web-интерфейсе появляется красный баннер аварийного режима.
3. Восстановите файл из доверенной резервной копии прямо из консоли `fw-cli` (или на странице **Система** в Web):
   ```text
   fw> integrity restore /etc/fw/default/policy.json
   fw> integrity check
   fw> integrity status
   ```
   Под капотом `fw-integrityd` вызывает `sudo -n /usr/lib/fw/bin/fw-restore /etc/fw/default/policy.json`, атомарно возвращает эталонный файл с исходным владельцем, правами и ACL, фиксирует событие **`E41`** и возвращает МЭ в штатный режим (`fw> subsystem list`).

---

## 6. Диагностика и обслуживание

- **Логи служб systemd, php-fpm и nginx:**
  ```bash
  sudo journalctl -u fw-logd -u fw-authd -u fw-web-listener -u fw-integrityd -u fw-filter -u 'php*-fpm' -u nginx -n 100 --no-pager
  ```
- **Проверка прав и ACL после ручного обслуживания:**
  ```bash
  ls -ld /run/fw /var/lib/fw /etc/fw /etc/fw/ssl
  ls -la /run/fw /etc/fw
  getfacl /var/lib/fw /etc/fw/accounts.json /etc/fw/policy.json
  getcap /usr/lib/fw/bin/fw-filter
  ```
- **Обновление эталона после штатной правки политики и конфигурации:**
  После фиксации правил командой `config save` (в CLI или Web) автоматически вызывается `integrity.update_baseline` (пересчёт эталонов в `baseline.json` и обновление резервных копий `/var/lib/fw/backup` для `config.json` / `policy.json`). В сборке архива контролируются 62 из 64 допустимых файлов (`MAX_CONTROLLED_FILES=64`). Если менялись бинарники, PHP-файлы или юниты — пересоберите архив в доверенной среде через `scripts/build_bundle.sh`.
