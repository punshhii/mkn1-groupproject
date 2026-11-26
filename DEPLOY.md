# Развёртывание и проверка ПО МЭ на стенде (Debian 13 x86_64, 2 ВМ OpenStack)

Настоящее руководство описывает чистую выкладку и проверку ПО межсетевого экрана (ПО МЭ) на стенде из **двух виртуальных машин на Debian 13 x86_64** в OpenStack (совместимо и с Debian 12 x86_64).

Чтобы не путаться, перед каждым шагом указано, **на какой именно машине** его выполнять:
- **`[Ваш ПК]`** — ваш локальный компьютер (SSH, браузер, туннель).
- **`[Межсетевой экран]`** — ВМ №1 (например, `seccourse1-1`: `ssh -i ~/.ssh/<key> debian@<IP_МЭ>`), на которую ставится ПО МЭ.
- **`[Нагрузочный компьютер]`** — ВМ №2 (например, `seccourse1-2`: `ssh -i ~/.ssh/<key> debian@<IP_НАГРУЗКИ>`), с которой подаётся и принимается трафик.
- **`[Консоль fw-cli]`** — консоль администратора МЭ (`fw> ...`), открывается с **`[Вашего ПК]`** командой `ssh -i ~/.ssh/<key> fw-cli@<IP_МЭ>`.

---

## 0. Откат предыдущих действий (если нужно начать с нуля)

Выполняйте эти команды только если ранее уже запускали шаги из старой инструкции или предыдущую установку. **Управляющий порт `ens3` и SSH при откате не затрагиваются.**

### 0.1. Откат на `[Нагрузочном компьютере]` (`seccourse1-2`)
**Где выполнять: `[Нагрузочный компьютер]`** (удалит созданные `ns1`–`ns5` и вернёт порты в исходное состояние через Netplan):

```bash
# На [Нагрузочном компьютере]:
for i in 1 2 3 4 5; do
  sudo ip netns del "ns$i" 2>/dev/null || true
done
sudo netplan apply
ip -br addr
```

### 0.2. Полный откат на `[Межсетевом экране]` (`seccourse1-1`)
**Где выполнять: `[Межсетевой экран]`** (остановит и удалит службы, конфиги, пользователей ПО МЭ, каталог репозитория и вернёт штатный Netplan):

```bash
# На [Межсетевом экране]:
# 1. Остановить и отключить службы ПО МЭ
sudo systemctl stop fw-filter fw-integrityd fw-web-listener fw-authd fw-logd 2>/dev/null || true
sudo systemctl disable fw-filter fw-integrityd fw-web-listener fw-authd fw-logd 2>/dev/null || true

# 2. Удалить конфиги nginx, php-fpm-пул, sudoers, sshd, sysctl, tmpfiles и systemd-юниты ПО МЭ
sudo rm -f /etc/systemd/system/fw-*.service /etc/tmpfiles.d/fw.conf
sudo systemctl daemon-reload
sudo rm -f /etc/nginx/sites-enabled/fw-web.conf /etc/nginx/sites-available/fw-web.conf
sudo systemctl reload nginx 2>/dev/null || true
sudo rm -f /etc/php/*/fpm/pool.d/fw-web.conf
sudo systemctl restart 'php*-fpm' 2>/dev/null || true
sudo rm -f /etc/sudoers.d/fw
sudo rm -f /etc/ssh/sshd_config.d/fw-cli.conf
sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd 2>/dev/null || true
sudo rm -f /etc/sysctl.d/99-fw-l2.conf
sudo sysctl --system >/dev/null

# 3. Удалить установленные файлы и данные ПО МЭ
sudo rm -rf /usr/lib/fw /usr/share/fw /etc/fw /var/lib/fw /var/lib/fw-cli /run/fw

# 4. Удалить системных пользователей и группу ПО МЭ
for u in fw-filter fw-logd fw-authd fw-integrityd fw-web fw-cli; do
  sudo userdel "$u" 2>/dev/null || true
done
sudo groupdel fw-mgmt 2>/dev/null || true

# 5. Вернуть исходный Netplan на ens4..ens8 и удалить временные/сборочные файлы
sudo rm -f /etc/netplan/60-fw-l2.yaml
for ifc in ens4 ens5 ens6 ens7 ens8; do
  sudo ip link set dev "$ifc" promisc off 2>/dev/null || true
done
sudo netplan apply
rm -rf ~/mkn1-groupproject /tmp/fw-install /tmp/admin_pass.txt
ip -br addr
```

---

## 1. Сетевая схема стенда

Обе ВМ подключены по `ens3` к сети управления (SSH) и соединены между собой пятью L2-портами `ens4`–`ens8`:

```text
  [Ваш ПК]
     │
     ├──► [Межсетевой экран]  ens3 (управление: SSH, Web HTTPS :8443, НЕ фильтруется)
     │       │  ens4 ◄──────────────────────────────────────► ens4 (ns1: 10.10.0.1/24)
     │       │  ens5 ◄──────────────────────────────────────► ens5 (ns2: 10.10.0.2/24)
     │       │  ens6 ◄────[L2-мост fw-filter, без IP]───────► ens6 (ns3: 10.10.0.3/24)
     │       │  ens7 ◄──────────────────────────────────────► ens7 (ns4: 10.10.0.4/24)
     │       │  ens8 ◄──────────────────────────────────────► ens8 (ns5: 10.10.0.5/24)
     │       └──────────────────────────────────────────────────── [Нагрузочный компьютер]
     │
     └──► [Нагрузочный компьютер] ens3 (управление: SSH)
```

> В ПО МЭ лимит интерфейсов `MAX_INTERFACES = 6` (`common/types.h`) — это 1 управляющий (`ens3`) и 5 фильтрующих (`ens4`–`ens8`) интерфейсов.

### 1.1. Как работают порты на `[Межсетевом экране]` и требования к OpenStack / гипервизору

1. **Управляющий порт (`ens3`, `is_mgmt: true`):**
   - Имеет IP-адрес для SSH и Web (`:8443`), управляется `/etc/netplan/50-cloud-init.yaml`.
   - ПО МЭ не захватывает `ens3` через `AF_PACKET` (`filter/src/io.c`), а `fw-ifprep` его не трогает — ваш SSH-сеанс не оборвётся.
2. **Фильтрующие порты (`ens4`–`ens8`, `is_mgmt: false`):**
   - По умолчанию `cloud-init` / `systemd-networkd` на ВМ раздаёт им адреса по DHCP, поэтому на этапе подготовки на `[Межсетевом экране]` мы отключаем DHCP для `ens4`–`ens8` через `/etc/netplan/60-fw-l2.yaml` (не затрагивая `ens3`).
   - В OpenStack / гипервизоре на портах `ens4`–`ens8` должен быть отключён `Port Security` / разрешён `Promiscuous Mode`, чтобы кадры с чужими MAC/IP проходили через `[Межсетевой экран]`.
   - Установщик отключает маршрутизацию ядра (`net.ipv4.ip_forward = 0`), а `fw-ifprep` при старте `fw-filter` отключает offload и включает `UP + PROMISC`.

---

## 2. Необходимые пакеты ОС

### Шаг 2.1. Установка пакетов для сборки и тестов на `[Межсетевом экране]`
**Где выполнять: `[Межсетевой экран]`** (подключиться с `[Вашего ПК]`: `ssh -i ~/.ssh/<key> debian@<IP_МЭ>`)

```bash
# На [Межсетевом экране]:
sudo apt-get update && sudo apt-get install -y git build-essential make gcc python3 php-cli
```
*(Если на момент сборки `php-cli` не ставить, тесты Python/C пройдут, а PHP-тесты нужно запускать после `install.sh` — сам `install.sh` поставит PHP автоматически.)*

### Пакеты, нужные для работы ПО МЭ на `[Межсетевом экране]`
При обычной установке `sudo ./install.sh` ставятся **автоматически**. В закрытом контуре (`sudo ./install.sh --no-apt`) должны стоять заранее:
- `python3`, `sqlite3`, `acl`, `ethtool`, `iproute2`, `sudo`, `libcap2-bin`, `openssh-server`, `nginx`, `php-fpm`, `php-cli`, `openssl`.

### Шаг 2.2. Установка пакетов для тестирования на `[Нагрузочном компьютере]`
**Где выполнять: `[Нагрузочный компьютер]`** (подключиться с `[Вашего ПК]`: `ssh -i ~/.ssh/<key> debian@<IP_НАГРУЗКИ>`)

```bash
# На [Нагрузочном компьютере]:
sudo apt-get update && sudo apt-get install -y iproute2 curl netcat-openbsd hping3 tcpdump iperf3 python3
```

---

## 3. Подготовка сети на обеих ВМ

### Шаг 3.1. Отключить DHCP на `ens4`–`ens8` на `[Межсетевом экране]`
**Где выполнять: `[Межсетевой экран]`** (под `debian` с `sudo`).

Создаём дополнительный файл `/etc/netplan/60-fw-l2.yaml` поверх `/etc/netplan/50-cloud-init.yaml`. Он отключает DHCP/IPv6/link-local только на `ens4`–`ens8` и **не трогает управляющий `ens3`**:

```bash
# На [Межсетевом экране]:
sudo tee /etc/netplan/60-fw-l2.yaml >/dev/null <<'EOF'
network:
  version: 2
  ethernets:
    ens4:
      dhcp4: false
      dhcp6: false
      accept-ra: false
      link-local: []
    ens5:
      dhcp4: false
      dhcp6: false
      accept-ra: false
      link-local: []
    ens6:
      dhcp4: false
      dhcp6: false
      accept-ra: false
      link-local: []
    ens7:
      dhcp4: false
      dhcp6: false
      accept-ra: false
      link-local: []
    ens8:
      dhcp4: false
      dhcp6: false
      accept-ra: false
      link-local: []
EOF
sudo chmod 0600 /etc/netplan/60-fw-l2.yaml
sudo netplan generate && sudo netplan apply
ip -br addr
```
**Ожидаемо:** `ens3` сохранил свой IP (SSH работает), на `ens4`–`ens8` IP-адресов нет.

### Шаг 3.2. Перенести `ens4`–`ens8` в `ns1`–`ns5` на `[Нагрузочном компьютере]`
**Где выполнять: `[Нагрузочный компьютер]`** (под `debian` с `sudo`).

Так как порты `ens4`–`ens8` на `[Нагрузочном компьютере]` находятся в одной ОС, без изоляции ядро Linux замкнёт трафик между ними локально через `lo`, минуя `[Межсетевой экран]`. Переносим их в отдельные пространства имён `ns1`–`ns5`, сбрасывая старые DHCP-адреса (управляющий `ens3` не трогаем):

```bash
# На [Нагрузочном компьютере]:
n=1
for ifc in ens4 ens5 ens6 ens7 ens8; do
  sudo ip netns add "ns$n"
  sudo ip addr flush dev "$ifc"
  sudo ip link set "$ifc" netns "ns$n"
  sudo ip -n "ns$n" link set lo up
  sudo ip -n "ns$n" link set "$ifc" up
  sudo ip -n "ns$n" addr add "10.10.0.$n/24" dev "$ifc"
  n=$((n + 1))
done

# Проверка на [Нагрузочном компьютере]:
sudo ip netns list
sudo ip -n ns1 -br addr
sudo ip -n ns2 -br addr
```

---

## 4. Сборка и установка ПО МЭ на `[Межсетевом экране]`

### Шаг 4.1. Сборка установочного архива (FR-50)
**Где выполнять: `[Межсетевой экран]`** (под `debian`).

```bash
# На [Межсетевом экране]:
# 0. Проверьте имена интерфейсов (ожидаются ens3 и ens4..ens8)
ip -br link

# 1. Склонируйте актуальный репозиторий (ветка main) и прогоните тесты
cd ~
git clone https://github.com/punshhii/mkn1-groupproject.git
cd mkn1-groupproject
make test

# Если установлен php-cli — проверьте PHP-слой (ПС-4 WEB):
for f in web/public/index.php web/src/*.php web/tests/*.php; do php -l "$f" || exit 1; done
php web/tests/test_protocol.php && php web/tests/test_inbox.php
PYTHONPATH=common python3 tests/stand/test_php_client.py
PYTHONPATH=common python3 tests/stand/test_php_listener.py
PYTHONPATH=common python3 tests/stand/test_web.py

# 2. Задайте начальный пароль администратора ПО МЭ (не короче 8 символов)
cat <<'EOF' > /tmp/admin_pass.txt
StrongPass#2026!
EOF
chmod 0600 /tmp/admin_pass.txt

# 3. Соберите установочный архив (ens3 = управление, ens4..ens8 = фильтрация)
./scripts/build_bundle.sh \
    --mgmt ens3 \
    --ifaces ens4,ens5,ens6,ens7,ens8 \
    --admin-pass-file /tmp/admin_pass.txt \
    --output dist/fw-bundle.tar.gz

shred -u /tmp/admin_pass.txt 2>/dev/null || rm -f /tmp/admin_pass.txt
```

`scripts/build_bundle.sh` скомпилирует Linux-бинарник `filter/fw-filter`, сформирует `accounts.json` для `admin` (`rw`) через `authd/fw_authd/mkaccounts.py`, создаст `config.json` (63 контролируемых файла при лимите 64), рассчитает ключ HMAC и эталоны целостности (`baseline.json` + `/var/lib/fw/backup/`) через `integrityd/fw_integrityd/mkbaseline.py`, и упакует `dist/fw-bundle.tar.gz` (включая `scripts/install_bundle.sh` под именем `install.sh`):

- `filter/fw-filter` → `/usr/lib/fw/bin/fw-filter` (`CAP_NET_RAW`)
- `integrityd/bin/fw-restore`, `scripts/fw-cli`, `scripts/fw-ifprep` → `/usr/lib/fw/bin/`
- `common/fwcommon/*.py`, `common/{events,messages,validation}.json` → `/usr/lib/fw/common/`
- `logd/fw_logd/*.py`, `cli/fw_cli/*.py`, `authd/fw_authd/*.py`, `integrityd/fw_integrityd/*.py` → `/usr/lib/fw/{logd,cli,authd,integrityd}/`
- `web/public/index.php`, `web/src/*.php` → `/usr/share/fw/web/{public,src}/`
- `etc/default/{config,policy}.json` → `/etc/fw/default/` (плюс рабочие `/etc/fw/config.json`, `/etc/fw/policy.json`)
- `etc/systemd/fw-{logd,authd,web-listener,integrityd,filter}.service` → `/etc/systemd/system/` *(файлы `etc/systemd/fw-cli.service` и `etc/systemd/fw-web.service` в репозитории не используются — вместо них работают `fw-cli.conf` по SSH и пул `php*-fpm`)*
- `etc/tmpfiles.d/fw.conf` → `/etc/tmpfiles.d/fw.conf` (создаёт `/run/fw` `2770 root:fw-mgmt`)
- `etc/nginx/fw-web.conf` → `/etc/nginx/sites-available/fw-web.conf` (и симлинк в `/etc/nginx/sites-enabled/`)
- `etc/ssh/fw-cli.conf` → `/etc/ssh/sshd_config.d/fw-cli.conf`
- `etc/sudoers.d/fw` → `/etc/sudoers.d/fw`

### Шаг 4.2. Установка и запуск служб
**Где выполнять: `[Межсетевой экран]`** (из каталога `~/mkn1-groupproject`, под `debian` с `sudo`).

```bash
# На [Межсетевом экране]:
mkdir -p /tmp/fw-install
tar -xzf dist/fw-bundle.tar.gz -C /tmp/fw-install
cd /tmp/fw-install

# Обычная установка (внутри архива это scripts/install_bundle.sh):
sudo ./install.sh

# Если на машине нет интернета, а пакеты из п. 2 уже поставлены:
# sudo ./install.sh --no-apt
```

Удалите временный каталог и проверьте состояние систем на **`[Межсетевом экране]`**:

```bash
# На [Межсетевом экране]:
cd ~ && rm -rf /tmp/fw-install
sudo systemctl status fw-logd fw-authd fw-web-listener fw-integrityd fw-filter 'php*-fpm' nginx --no-pager
ls -la /run/fw/
ip -br addr
```

Ожидаемый результат:
- Все 5 служб `fw-*`, `php*-fpm` и `nginx` в статусе `active (running)`;
- В `/run/fw/` лежат 6 сокетов с группой `fw-mgmt` и правами `srw-rw----` (`0660`): `filter.sock`, `logd.sock`, `logd-packets.sock`, `authd.sock`, `integrityd.sock`, `web.sock`;
- На `ens3` сохранён IP управления; `ens4`–`ens8` в статусе `UP` и `PROMISC` без IP-адресов.

> Примечание: в `/etc/ssh/sshd_config.d/fw-cli.conf` прописано `ForceCommand /usr/lib/fw/bin/fw-cli`, `PermitTTY yes`, `AllowTcpForwarding no`, `X11Forwarding no`. Если на облачном образе в `/etc/ssh/sshd_config` задан список `AllowUsers ...`, добавьте туда `fw-cli` и выполните `sudo systemctl reload ssh`.

---

## 5. Подключение администратора к управлению МЭ

### Вариант А: Консоль CLI (SSH)
**Где выполнять: `[Ваш ПК]`** (открывает **`[Консоль fw-cli]`**).

```bash
# На [Вашем ПК] (используется тот же ключ, что и для debian):
ssh -i ~/.ssh/<key> fw-cli@<IP_МЭ>
```
Откроется приглашение ПО МЭ: `Логин: admin`, пароль из шага 4.1 (`StrongPass#2026!`). Обычный системный вход `ssh -i ~/.ssh/<key> debian@<IP_МЭ>` остаётся отдельным.

### Вариант Б: Web-интерфейс (PHP + HTTPS :8443)
**Где выполнять: `[Ваш ПК]`** (браузер).

- Либо откройте напрямую: `https://<IP_МЭ>:8443/`
- Либо (если облачный файрвол пропускает к `[Межсетевому экране]` только порт 22 SSH) поднимите SSH-туннель на **`[Вашем ПК]`**:
  ```bash
  # На [Вашем ПК]:
  ssh -i ~/.ssh/<key> -N -L 8443:127.0.0.1:8443 debian@<IP_МЭ>
  ```
  и откройте в браузере на `[Вашем ПК]`: `https://127.0.0.1:8443/`.
- Примите самоподписанный сертификат и войдите под `admin` (доступны все 8 разделов ТЗ: **Состояние**, **Политика доступа**, **Контроль состояний**, **Журналы**, **Конфигурация**, **Администраторы**, **Сеть**, **Система**).

---

## 6. Приёмо-сдаточная проверка на стенде

Рекомендуется держать открытыми 3 окна на `[Вашем ПК]`:
1. **`[Консоль fw-cli]`** (`ssh -i ~/.ssh/<key> fw-cli@<IP_МЭ>`) — ввод правил и просмотр журналов.
2. **`[Нагрузочный компьютер]`** (`ssh -i ~/.ssh/<key> debian@<IP_НАГРУЗКИ>`) — генерация трафика из `ns1` в `ns2`.
3. **`[Межсетевой экран]`** (`ssh -i ~/.ssh/<key> debian@<IP_МЭ>`) — диагностика и тест целостности.

### 6.1. Исходное состояние: Default Drop (E10 / M06)

1. **Где выполнять: `[Консоль fw-cli]`** (под `admin`) — проверьте базовое состояние:
   ```text
   fw> sys info
   fw> subsystem list
   fw> if list
   fw> integrity status
   fw> rule list
   ```
   Ожидаемо: режим штатный, `rule list` пуст, `arp_forwarding` включён.
2. **Где выполнять: `[Нагрузочный компьютер]`** — отправьте `ping` из `ns1` (`ens4`) на `ns2` (`ens5`):
   ```bash
   sudo ip netns exec ns1 ping -c 3 10.10.0.2
   ```
   Ожидаемо: `100% packet loss` (блокировка политикой по умолчанию `Drop`).
3. **Где выполнять: `[Консоль fw-cli]`** — проверьте запрет на добавление правила с управляющим `ens3`:
   ```text
   fw> rule add 1 in=ens3 out=ens4 action=accept
   ```
   Ожидаемо: отказ с кодом **`M06`**.

### 6.2. Разрешение транзитного трафика (ICMP + HTTP), запрет Telnet (23) и conntrack

1. **Где выполнять: `[Консоль fw-cli]`** (под `admin`) — добавьте правила между `ens4` (`ns1`) и `ens5` (`ns2`):
   ```text
   fw> rule add 1 in=ens4 out=ens5 proto=icmp action=accept state=on log=yes comment="allow_icmp_4_5"
   fw> rule add 2 in=ens5 out=ens4 proto=icmp action=accept state=on log=yes comment="allow_icmp_5_4"
   fw> rule add 3 in=ens4 out=ens5 proto=tcp dport=80 action=accept state=on log=yes comment="allow_http"
   fw> rule add 4 in=ens4 out=ens5 proto=tcp dport=23 action=drop log=yes comment="drop_telnet"
   fw> rule list
   ```
   *(При `arp_forwarding: true` ARP проходит автоматически; при необходимости можно добавить `eth-proto=arp action=accept`.)*

2. **Где выполнять: `[Нагрузочный компьютер]`** — проверьте прохождение трафика:
   - **ICMP:**
     ```bash
     sudo ip netns exec ns1 ping -c 4 10.10.0.2
     ```
     Ожидаемо: `0% packet loss`. В `[Консоли fw-cli]` по `state table` видна запись `ICMP`, по `rule list` растут счётчики.
   - **HTTP (TCP 80) с возвратом по conntrack (`state=on`):**
     Откройте дополнительную SSH-сессию на `[Нагрузочный компьютер]` для сервера в `ns2`:
     ```bash
     # В 1-м терминале на [Нагрузочном компьютере] (сервер в ns2):
     sudo ip netns exec ns2 python3 -m http.server 80

     # Во 2-м терминале на [Нагрузочном компьютере] (клиент в ns1):
     sudo ip netns exec ns1 curl -I http://10.10.0.2/
     ```
     Ожидаемо: ответ HTTP `200 OK`, в `[Консоли fw-cli]` по `state table` видно `TCP ESTABLISHED`.
   - **Запрет TCP 23 (Telnet):**
     ```bash
     # На [Нагрузочном компьютере]:
     sudo ip netns exec ns1 nc -zv -w 2 10.10.0.2 23
     ```
     Ожидаемо: таймаут / блокировка правилом 4 (`Drop`).
   - **Неконтекстный TCP ACK без SYN (FR-22):**
     ```bash
     # На [Нагрузочном компьютере]:
     sudo ip netns exec ns1 hping3 -A -p 80 -c 1 10.10.0.2
     ```
     Ожидаемо: блокировка `conntrack` и запись `drop` в журнале пакетов.

   > Если разрешённый `ping` не доходит: на **`[Межсетевом экране]`** запустите `sudo tcpdump -eni ens4` и `sudo tcpdump -eni ens5` во время пинга. Если кадры входят в `ens4` и уходят с `ens5` на `[Межсетевом экране]`, но не появляются в `ns2` на `[Нагрузочном компьютере]`, значит в OpenStack на портах `ens4`–`ens8` включён `port_security` — его нужно отключить в настройках портов OpenStack.

### 6.3. Журналы событий и пакетов (FR-35..FR-39)

**Где выполнять: `[Консоль fw-cli]`** (или на вкладке **Журналы** в Web на `[Вашем ПК]`):
```text
fw> log events show page=1
fw> log packets show page=1
fw> log packets show action=drop page=1
```
Ожидаемо: видны события (`E01`, `E20`, ...) и пакеты `pass`/`drop` с адресами `10.10.0.1` / `10.10.0.2`, интерфейсами `ens4`/`ens5` и номерами правил.

### 6.4. Ролевой доступ (rw / ro), понижение M04 и сброс сеанса (M15)

1. **Где выполнять: `[Консоль fw-cli]`** (первый `rw`-сеанс `admin`):
   ```text
   fw> user add auditor role=ro
   fw> config save
   ```
2. **Где выполнять: `[Ваш ПК]`** (новое окно терминала → вторая **`[Консоль fw-cli]`** под `auditor`):
   - `ssh -i ~/.ssh/<key> fw-cli@<IP_МЭ>`, вход под `auditor`.
   - `rule list`, `state table`, `log events show` — работают.
   - `rule add 5 in=ens4 out=ens5 proto=icmp action=accept` — отказ **`M03`**, в журнале событий пишется **`E50`**.
3. **Где выполнять: `[Ваш ПК]`** (ещё одно окно → вход под `admin`):
   - Второй сеанс `admin` понижается до `ro` с предупреждением **`M04`** (**`E04`**).
4. **Где выполнять: `[Консоль fw-cli]`** (первый активный `rw`-сеанс `admin`):
   - Выполните `session list` и `session kill <ID_сеанса_auditor>` — у `auditor` выведется **`M15`** (**`E05`**).

### 6.5. Горячее изменение настроек (FR-41a) и Web-интерфейс

1. **Где выполнять: `[Консоль fw-cli]`** (под `admin`):
   ```text
   fw> config set tcp_syn_timeout_sec=12 integrity_period_sec=120
   fw> config show current
   fw> config show saved
   fw> config apply saved
   ```
   Ожидаемо: `config set` меняет `current`, не меняя `saved`, а `config apply saved` возвращает значения из `saved`.
2. **Где выполнять: `[Ваш ПК]`** (браузер):
   - Зайдите в Web под `auditor` (нет кнопок изменения), затем под `admin` и проверьте все 8 разделов.

### 6.6. Контроль целостности и аварийный режим (FR-45..FR-49)

1. **Где выполнять: `[Межсетевой экран]`** (терминал `debian@<IP_МЭ>`):
   ```bash
   # На [Межсетевом экране]: имитируем несанкционированное изменение контролируемого файла
   echo '{}' | sudo tee /etc/fw/default/policy.json
   ```
2. **Где выполнять: `[Консоль fw-cli]`**:
   ```text
   fw> integrity check
   fw> integrity status
   ```
   Ожидаемо: режим **аварийной поддержки**, `/etc/fw/default/policy.json (mismatch)`, в `log events show` появилось **`E40`**, изменяющие команды отклоняются с **`M10`**, в Web появляется красный баннер (**M08**).
3. **Где выполнять: `[Нагрузочный компьютер]`** — проверьте, что при аварии транзитный трафик полностью заблокирован (**M08**):
   ```bash
   # На [Нагрузочном компьютере]:
   sudo ip netns exec ns1 ping -c 2 10.10.0.2
   ```
   Ожидаемо: `100% packet loss` (даже при наличии разрешающих правил).
4. **Где выполнять: `[Консоль fw-cli]`** (либо кнопка **Восстановить** на вкладке **Система** в Web на `[Вашем ПК]`):
   ```text
   fw> integrity restore /etc/fw/default/policy.json
   fw> integrity check
   fw> integrity status
   ```
   Ожидаемо: файл восстановлен через `fw-restore`, в журнале **`E41`**, система вернулась в **штатный** режим, `ping` из `ns1` в `ns2` снова проходит.

---

## 7. Диагностика и обслуживание

- **Логи служб (выполнять на `[Межсетевом экране]`):**
  ```bash
  sudo journalctl -u fw-logd -u fw-authd -u fw-web-listener -u fw-integrityd -u fw-filter -u 'php*-fpm' -u nginx -n 100 --no-pager
  ```
- **Диагностика прохождения L2-кадров (выполнять на `[Межсетевом экране]`):**
  ```bash
  sudo tcpdump -eni ens4
  sudo tcpdump -eni ens5
  ```
- **Проверка прав и ACL (выполнять на `[Межсетевом экране]`):**
  ```bash
  ls -ld /run/fw /var/lib/fw /etc/fw /etc/fw/ssl
  ls -la /run/fw /etc/fw
  getfacl /var/lib/fw /etc/fw/accounts.json /etc/fw/policy.json
  getcap /usr/lib/fw/bin/fw-filter
  ```
- **Обновление эталона после правки конфигурации/правил:** выполняется автоматически при `config save` (в CLI или Web). При правке кода/юнитов пересоберите архив на `[Межсетевом экране]` через `scripts/build_bundle.sh`.
