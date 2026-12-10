# Развёртывание и проверка ПО МЭ на стенде (Debian 13 x86_64, 2 ВМ OpenStack + VXLAN)

Настоящее руководство описывает чистую выкладку и проверку ПО межсетевого экрана (ПО МЭ) на стенде из **двух виртуальных машин на Debian 13 x86_64** в OpenStack (совместимо и с Debian 12 x86_64) с использованием L2-туннелей **VXLAN** поверх штатных интерфейсов `ens4`–`ens8` (для прозрачного обхода облачного `Port Security`).

Перед каждым шагом указано, **на какой именно машине** его выполнять:
- **`[Ваш ПК]`** — ваш локальный компьютер (SSH, браузер, SSH-туннель).
- **`[Межсетевой экран]`** — ВМ №1 (`seccourse1-1`: `ssh -i ~/.ssh/<key> debian@<IP_МЭ>`), на которой работает ПО МЭ.
- **`[Нагрузочный компьютер]`** — ВМ №2 (`seccourse1-2`: `ssh -i ~/.ssh/<key> debian@<IP_НАГРУЗКИ>`), с которой подаётся и принимается трафик.
- **`[Консоль fw-cli]`** — оболочка управления МЭ (`fw> ...`), открывается с **`[Вашего ПК]`** командой `ssh -i ~/.ssh/<key> fw-cli@<IP_МЭ>`.

---

## 0. Откат предыдущих действий (если нужно начать с нуля)

Выполняйте эти команды, только если на стенде осталась старая установка или прежние сетевые настройки. **Управляющий порт `ens3` и SSH при откате не затрагиваются.**

### 0.1. Откат на `[Нагрузочном компьютере]` (`seccourse1-2`)
**Где выполнять: `[Нагрузочный компьютер]`** (удалит `ns1`–`ns5`, `vx4`–`vx8` и восстановит исходные IP на `ens4`–`ens8` через Netplan):

```bash
# На [Нагрузочном компьютере]:
for i in 1 2 3 4 5; do
  sudo ip netns del "ns$i" 2>/dev/null || true
done
for vx in vx4 vx5 vx6 vx7 vx8; do
  sudo ip link del "$vx" 2>/dev/null || true
done
sudo netplan apply
sleep 2
ip -br addr
```

### 0.2. Полный откат на `[Межсетевом экране]` (`seccourse1-1`)
**Где выполнять: `[Межсетевом экране]`** (остановит и удалит службы, конфиги, пользователей ПО МЭ, `vx4`–`vx8` и вернёт исходный Netplan с родными IP на `ens4`–`ens8`):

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

# 5. Удалить VXLAN-интерфейсы, убрать старый override Netplan (если был) и вернуть родные IP
for vx in vx4 vx5 vx6 vx7 vx8; do
  sudo ip link del "$vx" 2>/dev/null || true
done
sudo rm -f /etc/netplan/60-fw-l2.yaml
for ifc in ens4 ens5 ens6 ens7 ens8; do
  sudo ip link set dev "$ifc" promisc off 2>/dev/null || true
done
sudo netplan apply
sleep 2
rm -rf ~/mkn1-groupproject /tmp/fw-install /tmp/admin_pass.txt
ip -br addr
```

---

## 1. Сетевая схема стенда (OpenStack + VXLAN)

Обе ВМ подключены к сети управления по `ens3` и имеют 5 изолированных L2-портов OpenStack `ens4`–`ens8`:

```text
  [Ваш ПК]
     │
     ├──► [Межсетевой экран] ens3 (управление: SSH, Web HTTPS :8443, НЕ фильтруется)
     │       │
     │       │  ens4..ens8 (родные IP 192.168.{4,6,7,5,8}.x — транспорт UDP/4789 для VXLAN)
     │       │
     │       ├── vx4 (VNI 4, без IP) ◄════[VXLAN/ens4]════► vx4 (ns1: 10.10.0.1/24)
     │       ├── vx5 (VNI 5, без IP) ◄════[VXLAN/ens5]════► vx5 (ns2: 10.10.0.2/24)
     │       ├── vx6 (VNI 6, без IP) ◄════[VXLAN/ens6]════► vx6 (ns3: 10.10.0.3/24)
     │       ├── vx7 (VNI 7, без IP) ◄════[VXLAN/ens7]════► vx7 (ns4: 10.10.0.4/24)
     │       ├── vx8 (VNI 8, без IP) ◄════[VXLAN/ens8]════► vx8 (ns5: 10.10.0.5/24)
     │       └────[L2-мост fw-filter поверх vx4..vx8]────────────── [Нагрузочный компьютер]
     │
     └──► [Нагрузочный компьютер] ens3 (управление: SSH)
```

> **Зачем нужен VXLAN:** в OpenStack на `ens4`–`ens8` включён `Port Security`, который сбрасывает кадры с чужими MAC/IP при прямой L2-пересылке через мост. С VXLAN наружу по `ens4`–`ens8` ходят только штатные UDP-пакеты (порт `4789`) между родными адресами портов, а внутри `vx4`–`vx8` работает прозрачный L2-мост `fw-filter` без правок кода ПО МЭ. Лимит интерфейсов `MAX_INTERFACES = 6` (`common/types.h`) как раз вмещает `ens3` + `vx4`–`vx8`.

### Адреса портов стенда (из `ip -br addr` на `seccourse1-1` / `seccourse1-2`)
*(Если ВМ будут пересозданы, проверьте реальные адреса на `ens4`–`ens8` командой `ip -br addr` и подставьте их в команды шага 3.)*

| Интерфейс | VNI | Туннель | IP на `[Межсетевом экране]` (`seccourse1-1`) | IP на `[Нагрузочном компьютере]` (`seccourse1-2`) | Адрес внутри `ns` |
|---|---|---|---|---|---|
| `ens4` | `4` | `vx4` | `192.168.4.199` | `192.168.4.90` | `ns1`: `10.10.0.1/24` |
| `ens5` | `5` | `vx5` | `192.168.6.80` | `192.168.6.22` | `ns2`: `10.10.0.2/24` |
| `ens6` | `6` | `vx6` | `192.168.7.33` | `192.168.7.17` | `ns3`: `10.10.0.3/24` |
| `ens7` | `7` | `vx7` | `192.168.5.193` | `192.168.5.141` | `ns4`: `10.10.0.4/24` |
| `ens8` | `8` | `vx8` | `192.168.8.48` | `192.168.8.27` | `ns5`: `10.10.0.5/24` |

---

## 2. Необходимые пакеты ОС

### Шаг 2.1. Установка пакетов для сборки и тестов на `[Межсетевом экране]`
**Где выполнять: `[Межсетевой экран]`** (подключиться с `[Вашего ПК]`: `ssh -i ~/.ssh/<key> debian@<IP_МЭ>`)

```bash
# На [Межсетевом экране]:
sudo apt-get update && sudo apt-get install -y git build-essential make gcc python3 php-cli
```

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

## 3. Настройка VXLAN-каналов (`vx4`–`vx8`) и `ns1`–`ns5`

> На **обеих** ВМ физические порты `ens4`–`ens8` должны оставаться в корневом пространстве имён со своими **родными OpenStack-адресами** (файл `/etc/netplan/60-fw-l2.yaml` создавать не нужно). Внутрь `ns1`–`ns5` и в конфигурацию МЭ передаются именно интерфейсы `vx4`–`vx8`.

### Шаг 3.1. Настройка `vx4`–`vx8` в `ns1`–`ns5` на `[Нагрузочном компьютере]`
**Где выполнять: `[Нагрузочный компьютер]`** (`seccourse1-2`, под `debian` с `sudo`).

```bash
# На [Нагрузочном компьютере]: сначала убедитесь, что у ens4..ens8 есть родные IP 192.168.x.x
ip -br addr

setup_vx_load() {
  local ns="$1" vx="$2" vni="$3" dev="$4" lip="$5" rip="$6" ip="$7"
  sudo ip netns del "$ns" 2>/dev/null || true
  sudo ip link del "$vx" 2>/dev/null || true
  sudo ip link add "$vx" type vxlan id "$vni" dev "$dev" \
    local "$lip" remote "$rip" dstport 4789
  sudo ip link set "$vx" mtu 1390
  sudo ip netns add "$ns"
  sudo ip link set "$vx" netns "$ns"
  sudo ip -n "$ns" link set lo up
  sudo ip -n "$ns" link set "$vx" up
  sudo ip -n "$ns" addr add "$ip" dev "$vx"
}

setup_vx_load ns1 vx4 4 ens4 192.168.4.90  192.168.4.199 10.10.0.1/24
setup_vx_load ns2 vx5 5 ens5 192.168.6.22  192.168.6.80  10.10.0.2/24
setup_vx_load ns3 vx6 6 ens6 192.168.7.17  192.168.7.33  10.10.0.3/24
setup_vx_load ns4 vx7 7 ens7 192.168.5.141 192.168.5.193 10.10.0.4/24
setup_vx_load ns5 vx8 8 ens8 192.168.8.27  192.168.8.48  10.10.0.5/24

# Проверка на [Нагрузочном компьютере]:
sudo ip netns list
sudo ip -n ns1 -br addr
sudo ip -n ns2 -br addr
```

### Шаг 3.2. Поднятие `vx4`–`vx8` (без IP!) на `[Межсетевом экране]`
**Где выполнять: `[Межсетевой экран]`** (`seccourse1-1`, под `debian` с `sudo`).

```bash
# На [Межсетевом экране]: убедитесь, что у ens4..ens8 есть родные IP 192.168.x.x
ip -br addr

setup_vx_fw() {
  local vx="$1" vni="$2" dev="$3" lip="$4" rip="$5"
  sudo ip link del "$vx" 2>/dev/null || true
  sudo ip link add "$vx" type vxlan id "$vni" dev "$dev" \
    local "$lip" remote "$rip" dstport 4789
  sudo ip link set "$vx" mtu 1390 up promisc on
}

setup_vx_fw vx4 4 ens4 192.168.4.199 192.168.4.90
setup_vx_fw vx5 5 ens5 192.168.6.80  192.168.6.22
setup_vx_fw vx6 6 ens6 192.168.7.33  192.168.7.17
setup_vx_fw vx7 7 ens7 192.168.5.193 192.168.5.141
setup_vx_fw vx8 8 ens8 192.168.8.48  192.168.8.27

# Проверка на [Межсетевом экране]: vx4..vx8 в статусе UP/PROMISC без IP
ip -br addr
```

*(Важно: интерфейсы `vx4`–`vx8` и `ns1`–`ns5`, созданные через `ip link` / `ip netns`, живут до перезагрузки ВМ. После перезагрузки ВМ перед `systemctl restart fw-filter` повторите шаги 3.1 и 3.2.)*

---

## 4. Сборка и установка ПО МЭ на `[Межсетевом экране]`

### Шаг 4.1. Сборка установочного архива (FR-50)
**Где выполнять: `[Межсетевой экран]`** (под `debian`, после шага 3.2).

```bash
# На [Межсетевом экране]:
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

# 3. Соберите установочный архив (ens3 = управление, vx4..vx8 = фильтрация)
./scripts/build_bundle.sh \
    --mgmt ens3 \
    --ifaces vx4,vx5,vx6,vx7,vx8 \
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
- `etc/systemd/fw-{logd,authd,web-listener,integrityd,filter}.service` → `/etc/systemd/system/` *(файлы `etc/systemd/fw-cli.service` и `etc/systemd/fw-web.service` не используются — вместо них работают `fw-cli.conf` по SSH и пул `php*-fpm`)*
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
sudo ls -la /run/fw/
ip -br addr
```

Ожидаемый результат:
- Все 5 служб `fw-*`, `php*-fpm` и `nginx` в статусе `active (running)`;
- В `/run/fw/` лежат 6 сокетов (`0660`, группа `fw-mgmt`) со своими владельцами, а `web.state.json` / `web.state.lock` принадлежат **`fw-web:fw-mgmt`**;
- На `ens3` и `ens4`–`ens8` сохранены IP управления и транспорта VXLAN; `vx4`–`vx8` в статусе `UP` и `PROMISC` без IP-адресов.

> Примечание: если на облачном образе в `/etc/ssh/sshd_config` задан `AllowUsers ...`, добавьте туда `fw-cli` и выполните `sudo systemctl reload ssh`.

---

## 5. Подключение администратора к управлению МЭ

### Вариант А: Консоль CLI (SSH)
**Где выполнять: `[Ваш ПК]`** (открывает **`[Консоль fw-cli]`**).

```bash
# На [Вашем ПК] (тот же ключ, что и для debian):
ssh -i ~/.ssh/<key> fw-cli@<IP_МЭ>
```
Откроется приглашение ПО МЭ: `Логин: admin`, пароль из шага 4.1 (`StrongPass#2026!`).

### Вариант Б: Web-интерфейс (PHP + HTTPS :8443)
**Где выполнять: `[Ваш ПК]`** (туннель + браузер).

- Если порт `8443` открыт снаружи — `https://<IP_МЭ>:8443/`.
- Через SSH-туннель (если открыт только порт 22):
  ```bash
  # На [Вашем ПК] (оставьте окно открытым — это штатное поведение флага -N):
  ssh -i ~/.ssh/<key> -N -L 8443:127.0.0.1:8443 debian@<IP_МЭ>
  ```
  и пока окно открыто, зайдите в браузере на `[Вашем ПК]` по адресу **`https://127.0.0.1:8443/`**.
- Примите самоподписанный сертификат и войдите под `admin` (доступны все 8 разделов ТЗ: **Состояние**, **Политика доступа**, **Контроль состояний**, **Журналы**, **Конфигурация**, **Администраторы**, **Сеть**, **Система**).

---

## 6. Приёмо-сдаточная проверка на стенде

Удобно держать открытыми 3 окна на `[Вашем ПК]`:
1. **`[Консоль fw-cli]`** (`ssh -i ~/.ssh/<key> fw-cli@<IP_МЭ>`) — правила и журналы.
2. **`[Нагрузочный компьютер]`** (`ssh -i ~/.ssh/<key> debian@<IP_НАГРУЗКИ>`) — трафик из `ns1` (`vx4`) в `ns2` (`vx5`).
3. **`[Межсетевой экран]`** (`ssh -i ~/.ssh/<key> debian@<IP_МЭ>`) — диагностика и тест целостности.

### 6.1. Исходное состояние: Default Drop (E10 / M06)

1. **Где выполнять: `[Консоль fw-cli]`** (под `admin`):
   ```text
   fw> sys info
   fw> subsystem list
   fw> if list
   fw> integrity status
   fw> rule list
   ```
   Ожидаемо: режим **штатный**, `rule list` пуст, `arp_forwarding` включён, в `if list` видны `ens3` и `vx4`–`vx8`.
2. **Где выполнять: `[Нагрузочный компьютер]`** — проверьте блокировку по умолчанию:
   ```bash
   sudo ip netns exec ns1 ping -c 3 10.10.0.2
   ```
   Ожидаемо: `100% packet loss` (политика по умолчанию `Drop`).
3. **Где выполнять: `[Консоль fw-cli]`** — проверьте запрет на управляющий `ens3`:
   ```text
   fw> rule add 1 in=ens3 out=vx4 action=accept
   ```
   Ожидаемо: отказ **`M06`**.

### 6.2. Разрешение транзитного трафика (ICMP + HTTP), запрет Telnet (23) и conntrack

1. **Где выполнять: `[Консоль fw-cli]`** (под `admin`) — добавьте правила между `vx4` (`ns1`) и `vx5` (`ns2`):
   ```text
   fw> rule add 1 in=vx4 out=vx5 proto=icmp action=accept state=on log=yes comment="allow_icmp_4_5"
   fw> rule add 2 in=vx5 out=vx4 proto=icmp action=accept state=on log=yes comment="allow_icmp_5_4"
   fw> rule add 3 in=vx4 out=vx5 proto=tcp dport=80 action=accept state=on log=yes comment="allow_http"
   fw> rule add 4 in=vx4 proto=tcp dport=23 action=drop log=yes comment="drop_telnet"
   fw> rule list
   ```
   *(Обратите внимание: при `action=drop` поле `out=` указывать **нельзя**, а `Состояние` (`state`) в Web-форме должно быть **`off`**, потому что `out` и `state=on` допустимы только при `action=accept`. При `arp_forwarding: true` ARP проходит автоматически.)*

2. **Где выполнять: `[Нагрузочный компьютер]`** — проверьте трафик:
   - **ICMP:**
     ```bash
     sudo ip netns exec ns1 ping -c 4 10.10.0.2
     ```
     Ожидаемо: `0% packet loss`. В `[Консоли fw-cli]` по `state table` видна запись `ICMP`, по `rule list` растут счётчики правил `1` и `2`.
   - **HTTP (TCP 80) с возвратом по conntrack (`state=on`):**
     ```bash
     # В 1-м терминале на [Нагрузочном компьютере] (сервер в ns2):
     sudo ip netns exec ns2 python3 -m http.server 80

     # Во 2-м терминале на [Нагрузочном компьютере] (клиент в ns1):
     sudo ip netns exec ns1 curl -I http://10.10.0.2/
     ```
     Ожидаемо: `HTTP/1.0 200 OK`, в `state table` видно `TCP ESTABLISHED`.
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

### 6.3. Журналы событий и пакетов (FR-35..FR-39)

**Где выполнять: `[Консоль fw-cli]`** (или на вкладке **Журналы** в Web на `[Вашем ПК]`):
```text
fw> log events show page=1
fw> log packets show page=1
fw> log packets show action=drop page=1
```
Ожидаемо: видны события (`E01`, `E20`, ...) и пакеты `pass`/`drop` с адресами `10.10.0.1` / `10.10.0.2`, интерфейсами `vx4`/`vx5` и номерами правил.

### 6.4. Ролевой доступ (rw / ro), понижение M04 и сброс сеанса (M15)

1. **Где выполнять: `[Консоль fw-cli]`** (первый `rw`-сеанс `admin`):
   ```text
   fw> user add auditor role=ro
   fw> config save
   ```
2. **Где выполнять: `[Ваш ПК]`** (новое окно терминала → вторая **`[Консоль fw-cli]`** под `auditor`):
   - `ssh -i ~/.ssh/<key> fw-cli@<IP_МЭ>`, вход под `auditor`.
   - `rule list`, `state table`, `log events show` — работают.
   - `rule add 5 in=vx4 out=vx5 proto=icmp action=accept` — отказ **`M03`**, в журнале событий пишется **`E50`**.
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

### 6.7. Встроенные автотесты добавления и сопоставления правил (`sys selftest`)

В состав `fw-filter`, CLI и Web встроены 6 автоматических тестов (`T1`–`T6`), проверяющих добавление/валидацию правил и сопоставление пакетов:
- **`T1`** — добавление правила `accept` (`rule.replace` / `rule.get`) и совпадение по `in_iface`/IP/порту (с инкрементом `hits`);
- **`T2`** — несоответствие правилу и политика по умолчанию `Default Drop` (`rule=0`);
- **`T3`** — порядок приоритета `first-match` и действие `drop`;
- **`T4`** — переход по правилу `action=goto` с пропуском промежуточного правила;
- **`T5`** — пропуск отключённого правила (`active=false`), фильтрация по MAC, CIDR и диапазону портов;
- **`T6`** — отклонение некорректных правил (`accept` без `out`, дубль ID, неверный `goto`, управляющий интерфейс — `M06`/`M07`).

На время прогона `fw-filter` сохраняет снимок активных правил и затем восстанавливает его — рабочая политика и активные соединения `conntrack` не затрагиваются.

1. **Запуск из `[Консоли fw-cli]`** (под `admin`, роль `rw`):
   ```text
   fw> sys selftest
   fw> log events show page=1
   fw> log packets show page=1
   ```
   Ожидаемо: таблица с `T1`–`T6` в статусе **`PASS`**, таблица 8 проверенных пакетов (`pass`/`drop`, интерфейсы, правило, протокол, адреса), итог `Автотесты: 6/6 пройдено (порты: vx4, vx5)`, в журнале событий — запись **`E42`**, а в журнале пакетов (`log packets show`) — 8 записей проверенных пакетов. Под `auditor` (`ro`) команда отклоняется с **`M03`**, в аварийном режиме — с **`M10`**.
2. **Запуск из Web на `[Вашем ПК]`**:
   - Откройте раздел **Система** → блок **Автотесты правил фильтрации** → нажмите **«Запустить автотесты»**.
   - Ожидаемо: сообщение `Автотесты: 6/6 пройдено (порты: vx4, vx5)`, таблица результатов `T1`–`T6` (`PASS`) и таблица 8 проверенных пакетов прямо на странице (а также в разделе **Журналы → Пакеты**).
3. **Проверка в логах службы на `[Межсетевом экране]`**:
   ```bash
   sudo journalctl -u fw-filter -n 20 --no-pager
   ```
   Ожидаемо: строка `fw-filter: selftest 6/6 passed (vx4 -> vx5)`.

---

## 7. Диагностика и обслуживание

- **Логи служб (выполнять на `[Межсетевом экране]`):**
  ```bash
  sudo journalctl -u fw-logd -u fw-authd -u fw-web-listener -u fw-integrityd -u fw-filter -u 'php*-fpm' -u nginx -n 100 --no-pager
  ```
- **Диагностика L2-кадров и VXLAN (выполнять на `[Межсетевом экране]`):**
  ```bash
  sudo tcpdump -eni vx4
  sudo tcpdump -eni vx5
  sudo tcpdump -eni ens4 udp port 4789
  ```
- **Проверка прав и ACL (выполнять на `[Межсетевом экране]`):**
  ```bash
  sudo ls -ld /run/fw /var/lib/fw /etc/fw /etc/fw/ssl
  sudo ls -la /run/fw /etc/fw
  sudo getfacl /etc/sudoers.d /var/lib/fw /etc/fw/accounts.json /etc/fw/policy.json
  getcap /usr/lib/fw/bin/fw-filter
  ```
- **Обновление эталона после правки конфигурации/правил:** выполняется автоматически при `config save` (в CLI или Web). При правке кода/юнитов пересоберите архив на `[Межсетевом экране]` через `scripts/build_bundle.sh`.
