# tests/traffic — генератор трафика для проверки фильтрации

Scapy-генератор для проверки ПС-1 на физическом стенде. Отправляет кадр с маркером в один порт МЭ и смотрит, из каких портов он вышел. Так проверяются политика по умолчанию, правила, контроль состояний и аварийный режим — в том числе пакетами, которые обычными утилитами не собрать: TCP ACK без SYN, Echo Reply без запроса, подменённые MAC и IP.

Перенесено из ветки `filtration` (коммит `c4a41ff`) и переделано под физический стенд:
- выход пакета ловится на картах тестового компьютера, а не на интерфейсах МЭ;
- случайный идентификатор ICMP — иначе FR-18 проверялся бы ложно;
- новый поэтапный сценарий вместо демо от 12.11;
- режим двух тестовых компьютеров (`send` + `listen`).

## Схема

```
  Тестовый компьютер (Linux, root)            МЭ ССПТ-4А1 (fnp4)
  ┌───────────────────────────────┐          ┌──────────────────────────┐
  │ карта A (без IP) ─────────────┼──────────┼─ ETH0 (enp3s0)  порт 1   │
  │ карта B (без IP) ─────────────┼──────────┼─ ETH1 (enp4s0)  порт 2   │
  │ карта C (без IP, по желанию) ─┼──────────┼─ ETH2 (enp5s0)  порт 3   │
  └───────────────────────────────┘          │  ...  ETH3, ETH4         │
                                             │ ETHC (enp2s0) ── сеть    │
                                             │   лаборатории (CLI, web) │
                                             └──────────────────────────┘
```

Генератор работает **на тестовом компьютере, а не на МЭ**: ПС-1 не обрабатывает кадры, отправленные с самого МЭ (`PACKET_IGNORE_OUTGOING` в `filter/src/io.c`).

Для проверок нужны минимум **две карты на портах 1 и 2**. С картой на порту 3 сценарий дополнительно проверяет, что разрешённый кадр не уходит на лишние порты. Подойдут и USB-Ethernet адаптеры.

### Зачем здесь не нужны FIB и netns

Scapy собирает и отправляет кадры уровня L2 сам, минуя таблицу маршрутизации, поэтому все карты могут оставаться в одном пространстве имён без IP-адресов. FIB во FreeBSD (`ifconfig … fib 1`, `setfib 1 ping …`) и network namespaces в Linux нужны для **обычных** утилит — `ping`, `curl`, `nc` — когда у одного компьютера несколько карт. Иначе ОС доставит пакет сама себе, и он не пройдёт через МЭ. Пример с netns — в `DEPLOY.md`, раздел 3.

## Подготовка тестового компьютера

```bash
sudo apt install python3-scapy ethtool
# каждую карту, подключённую к МЭ: поднять и убрать адреса
sudo nmcli dev set enx001122334455 managed no      # если есть NetworkManager
sudo ip addr flush dev enx001122334455
sudo ip link set enx001122334455 up
sudo sysctl -w net.ipv6.conf.enx001122334455.disable_ipv6=1   # меньше лишнего трафика
```

Адреса снимаются, чтобы ядро тестового компьютера не отвечало на пробные пакеты своими RST и ICMP. Проверке это не мешает, но засоряет журнал МЭ.

## Настройка topology.json

Порты 1–5 уже описаны: `panel` — надпись на корпусе, `fw_iface` — интерфейс МЭ. IP и MAC условные — это адреса «узлов», от имени которых генератор шлёт кадры. Заполнить нужно только `iface` — имя карты тестового компьютера, подключённой к гнезду:

```bash
sudo python3 tests/traffic/traffic.py ports
```
```
Порт  Гнездо МЭ         Карта ПК       IP           MAC                Состояние
1     ETH0   enp3s0     -              10.10.0.1    02:00:00:00:00:01  не задана
2     ETH1   enp4s0     -              10.10.0.2    02:00:00:00:00:02  не задана
...
Сетевые карты этого компьютера: enp1s0, enx001122334455, enx66778899aabb, lo
```

Какая карта в какое гнездо воткнута, видно по `ip -br link`: при подключении кабеля появляется `LOWER_UP`. Затем впишите её в `"iface"` нужного порта:
```json
"1": {"panel": "ETH0", "fw_iface": "enp3s0", "iface": "enx001122334455", ...}
```

Можно положить свою копию топологии и указать её параметром `--topology путь`.

## Команды

Все команды запускаются от root.

| Команда | Что делает |
|---|---|
| `traffic.py ports` | порты топологии и карты этого компьютера |
| `traffic.py check --src-port 1 --dst-port 2 [параметры кадра] [--expect PASS\|DROP]` | отправить меченый кадр и проверить, на каких портах он вышел |
| `traffic.py send --src-port 1 --dst-port 2 [--count N] [--mark M]` | только отправить |
| `traffic.py listen --port 2 [--timeout 30] [--mark M]` | слушать порт и печатать меченые кадры |
| `traffic.py run scenarios/stand_scenario.py [аргументы]` | запустить сценарий |

Параметры кадра: `--proto icmp|tcp|udp|arp`, `--sport`, `--dport`, `--tcp-flags S|A|SA|F|R…`, `--icmp-type` (8 — запрос, 0 — ответ), `--icmp-code`, `--bad-csum`, подмена адресов `--smac --dmac --sip --dip`.

Результат `check`:
- `PASS` — кадр вышел на порту назначения;
- `DROP` — не вышел нигде;
- `MISROUTED` — вышел, но не там.

`received_on` — список всех портов, где кадр появился. Если там больше одного порта, МЭ размножил кадр на лишние порты.

Примеры:
```bash
cd tests/traffic
sudo python3 traffic.py check --src-port 1 --dst-port 2 --proto icmp --expect DROP           # FR-08
sudo python3 traffic.py check --src-port 1 --dst-port 2 --proto tcp --dport 80 --tcp-flags A # FR-16, FR-22
sudo python3 traffic.py check --src-port 2 --dst-port 1 --proto icmp --icmp-type 0           # FR-18
sudo python3 traffic.py check --src-port 1 --dst-port 2 --smac 02:aa:bb:cc:dd:ee             # правила smac
```

## Сценарий stand_scenario.py

Перед каждым этапом сценарий печатает, что сделать на МЭ (команды CLI с интерфейсами из топологии), ждёт Enter и выполняет проверки.

| Этап | Что сделать на МЭ | Проверки (ожидаемый результат) |
|---|---|---|
| **A** | правил нет, контроль состояний включён | ICMP, TCP :80, UDP :53 → DROP (FR-08) |
| **B** | `rule add 1 in=enp3s0 out=enp4s0 proto=icmp action=accept state=on log=yes`<br>`rule add 2 in=enp3s0 out=enp4s0 proto=tcp dport=80 action=accept state=on log=yes`<br>`rule add 3 in=enp3s0 proto=tcp dport=23 action=drop log=yes` | ICMP 1→2 PASS и только на порт 2; ICMP 2→1 DROP; TCP SYN :80 PASS; TCP SYN :23 DROP; TCP ACK без SYN DROP (FR-16, FR-22); Echo Reply без запроса DROP (FR-18); UDP :53 DROP |
| **C** | нарушить целостность: `printf ' ' >> /etc/fw/default/policy.json` на МЭ, затем `integrity check` в CLI | ICMP 1→2 DROP, хотя правило 1 есть (FR-48) |
| **D** | `integrity restore /etc/fw/default/policy.json` | ICMP 1→2 снова PASS |

```bash
sudo python3 tests/traffic/scenarios/stand_scenario.py                       # все этапы с паузами
sudo python3 tests/traffic/scenarios/stand_scenario.py --phase B             # один этап
sudo python3 tests/traffic/scenarios/stand_scenario.py --phase A --phase B --yes
```

Строка результата — `[OK ] B5 TCP ACK :80 без SYN (вне соединения) (FR-16, FR-22): ожидалось DROP, получено DROP; вышел: нигде`. Код возврата 0 означает, что пройдены все проверки. После этапа B проверьте в CLI `log packets show` (accept по правилам 1 и 2, drop по правилу 3) и счётчики в `rule list`.

## Режим двух тестовых компьютеров

Если к портам подключены разные компьютеры, `check` не сработает: он отправляет и слушает на одной машине. Тогда на каждом компьютере в своей копии `topology.json` заполняется `iface` только своего порта, и:

```bash
# компьютер в ETH1 (порт 2) — слушает всё время проверки
sudo python3 traffic.py listen --port 2 --timeout 600
# компьютер в ETH0 (порт 1) — отправляет, метка = номер проверки
sudo python3 traffic.py send --src-port 1 --dst-port 2 --proto tcp --dport 80 --tcp-flags A --mark B5
```
У каждого кадра своя метка (`--mark B5` превращается в `FW_MARK_B5`). На приёмнике видно, какие проверки дошли:
```
15:06:19  Ether / IP / TCP 10.10.0.1:41234 > 10.10.0.2:http S / Raw  10.10.0.1 -> 10.10.0.2  FW_MARK_B3
```
Кадры с ожидаемым результатом PASS должны появиться на приёмнике, с DROP — нет. Проверки в обратную сторону (B2, B6) делаются так же, но компьютеры меняются ролями.

### Windows

Scapy на Windows работает только через драйвер [Npcap](https://npcap.com): без него Windows не даёт отправить TCP-пакет «вручную» или подменить адрес отправителя. На каждый тестовый компьютер нужно поставить Python 3, Scapy (`pip install scapy`) и Npcap. За МЭ интернета нет, поэтому установщики переносятся на флешке. Команды запускаются в PowerShell от администратора, без `sudo`:
```powershell
python traffic.py ports          # имена карт, например «Ethernet 2», — вписать в iface
python traffic.py listen --port 2 --timeout 600
```
Код генератора переносимый, но на Windows он ещё не запускался.

## Проверено

На макете в WSL: настоящий `fw-filter` из репозитория и пары veth вместо портов. Состояния МЭ переключались командами протокола, как это делают CLI (`rule.replace`) и ПС-6 (`traffic.block`, `traffic.unblock`). Все этапы A–D и режим `send` + `listen` дали ожидаемые результаты. На физическом стенде ССПТ-4А1 генератор ещё не запускался: для этого нужен Linux-компьютер с картами в портах МЭ.
