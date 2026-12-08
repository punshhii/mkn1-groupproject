#!/usr/bin/env python3
"""
Система:     ПО межсетевого экрана (ПО МЭ)
Подсистема:  тестовый стенд (tests/traffic)
Модуль:      traffic
Назначение:  генератор и анализатор трафика на базе Scapy для проверки прозрачного
             МЭ (L2) на физическом стенде. Запускается на ТЕСТОВОМ компьютере (не на
             МЭ: ПС-1 игнорирует собственные исходящие кадры), сетевые карты которого
             подключены к фильтрующим портам МЭ. Кадр с маркером отправляется в порт N,
             затем проверяется, из каких портов МЭ он вышел. Карты тестового
             компьютера — без IP-адресов: Scapy работает на уровне L2 и не зависит от
             маршрутизации, поэтому FIB / netns для него не нужны.
Методы:
  - TopologyError — ошибка файла топологии
  - SetupError — тестовый компьютер не готов (слушающая карта не в promisc)
  - not_promisc — карты Linux без режима promisc (без него проверки ложно дают DROP)
  - load_topology — прочитать topology.json (порт -> карта тестового ПК, интерфейс МЭ, MAC, IP)
  - port_label — подпись порта для вывода («порт 1 (ETH0 / enp3s0)»)
  - require_iface — карта тестового ПК, подключённая к порту (ошибка, если не задана)
  - listen_ports — порты, на которых слушать выход пакета (все с заданной картой, кроме источника)
  - new_marker — маркер полезной нагрузки (случайный или со своей меткой, например FW_MARK_B5)
  - marker_in — извлечь маркер из полезной нагрузки принятого кадра
  - craft_packet — собрать кадр Ethernet/IPv4/(ICMP|TCP|UDP) или ARP с маркером
  - send_packet — отправить кадр с порта N
  - check_packet — отправить меченый кадр и определить, на каких портах он вышел
  - listen — слушать порт и печатать меченые кадры (режим двух тестовых ПК)
  - show_ports — таблица портов и наличие карт на этом компьютере
  - main — командная строка: ports | send | check | listen | run

Использование (от root на тестовом компьютере):
  python3 tests/traffic/traffic.py ports
  python3 tests/traffic/traffic.py check --src-port 1 --dst-port 2 --proto icmp --expect DROP
  python3 tests/traffic/traffic.py check --src-port 1 --dst-port 2 --proto tcp --dport 80 --tcp-flags A
  python3 tests/traffic/traffic.py run tests/traffic/scenarios/stand_scenario.py
"""

import argparse
import json
import os
import random
import subprocess
import sys
import time

try:
    from scapy.all import (  # noqa: F401
        AsyncSniffer, Ether, IP, TCP, UDP, ICMP, ARP, Raw, sendp, conf,
    )
    conf.verb = 0
    HAVE_SCAPY = True
except ImportError:
    HAVE_SCAPY = False

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TOPOLOGY_FILE = os.path.join(SCRIPT_DIR, "topology.json")
TOPOLOGY_ENV = "FW_TRAFFIC_TOPOLOGY"   # путь к топологии для сценариев (run)
MARK_PREFIX = "FW_MARK_"
SNIFF_START_SEC = 0.4                  # время на запуск снифферов до отправки

NO_SCAPY = "Для работы генератора нужна библиотека Scapy: apt install python3-scapy"


class TopologyError(Exception):
    """Ошибка файла топологии: нет файла, порта или карты тестового компьютера."""


class SetupError(Exception):
    """Тестовый компьютер не готов: например, слушающая карта не в режиме promisc."""


IFF_PROMISC = 0x100


def _iface_flags(name):
    """Флаги интерфейса Linux из /sys/class/net/<имя>/flags; None — не Linux или карты нет."""
    try:
        with open("/sys/class/net/%s/flags" % name) as f:
            return int(f.read().strip(), 16)
    except (OSError, ValueError):
        return None


def not_promisc(ifaces):
    """Карты (Linux), которые не в режиме promisc. Пробные кадры адресованы условным MAC,
    и без promisc карта их отбрасывает. Scapy включает promisc только на время перехвата,
    а через USB-адаптеры и usbipd это происходит с задержкой: первый кадр теряется, и
    проверка ложно показывает DROP. Поэтому promisc должен быть включён заранее."""
    out = []
    for name in ifaces:
        flags = _iface_flags(name)
        if flags is not None and not flags & IFF_PROMISC:
            out.append(name)
    return out


def load_topology(path=None):
    """Прочитать топологию. Ключи, начинающиеся с «_», — комментарии.

    Возвращает {"1": {...}, "2": {...}}: panel (надпись на корпусе), fw_iface
    (интерфейс МЭ), iface (карта тестового ПК), ip, mac.
    """
    top_path = path or os.environ.get(TOPOLOGY_ENV) or TOPOLOGY_FILE
    if not os.path.exists(top_path):
        raise TopologyError("файл топологии не найден: %s" % top_path)
    with open(top_path, encoding="utf-8") as f:
        data = json.load(f)
    ports = {k: v for k, v in data.items() if not k.startswith("_")}
    if not ports:
        raise TopologyError("в %s не описано ни одного порта" % top_path)
    seen = {}
    for p, info in ports.items():
        if not p.isdigit() or not isinstance(info, dict):
            raise TopologyError("порт «%s»: ожидается номер порта и объект с полями" % p)
        for field in ("ip", "mac"):
            if not info.get(field):
                raise TopologyError("порт %s: не задано поле «%s»" % (p, field))
        iface = info.get("iface")
        if iface:
            if iface in seen:
                raise TopologyError("карта «%s» указана для портов %s и %s: у каждого порта своя карта"
                                    % (iface, seen[iface], p))
            seen[iface] = p
    return ports


def port_label(topology, port):
    info = topology.get(str(port), {})
    parts = [x for x in (info.get("panel"), info.get("fw_iface")) if x]
    return "порт %s (%s)" % (port, " / ".join(parts)) if parts else "порт %s" % port


def require_iface(topology, port):
    """Карта тестового компьютера, подключённая к порту; TopologyError, если не задана."""
    info = topology.get(str(port))
    if info is None:
        raise TopologyError("порт %s не описан в топологии" % port)
    iface = info.get("iface")
    if not iface:
        raise TopologyError(
            "%s: не задано поле «iface» — имя сетевой карты тестового компьютера, "
            "подключённой к этому гнезду МЭ (см. «traffic.py ports» и README)" % port_label(topology, port))
    return iface


def listen_ports(topology, src_port):
    """Порты, на которых слушать выход пакета: все с заданной картой, кроме источника."""
    return sorted(int(p) for p, info in topology.items()
                  if int(p) != int(src_port) and info.get("iface"))


def new_marker(label=None):
    """Маркер полезной нагрузки: FW_MARK_<метка> или FW_MARK_<случайное число>."""
    if label:
        return label if label.startswith(MARK_PREFIX) else MARK_PREFIX + label
    return "%s%06d" % (MARK_PREFIX, random.randint(0, 999999))


def marker_in(load):
    """Маркер из полезной нагрузки (до первого непечатного символа, не длиннее 64)."""
    i = load.find(MARK_PREFIX.encode())
    if i < 0:
        return None
    tail = load[i:i + 64]
    end = next((k for k, b in enumerate(tail) if b < 0x21 or b > 0x7e), len(tail))
    return tail[:end].decode("ascii")


def craft_packet(src_info, dst_info, proto="icmp", sport=None, dport=None, tcp_flags="S",
                 icmp_type=8, icmp_code=0, bad_csum=False, payload=b"", ip_id=None,
                 smac=None, dmac=None, sip=None, dip=None):
    """Собрать кадр. MAC и IP берутся из топологии, их можно подменить (smac/dmac/sip/dip).

    Идентификатор ICMP случайный: иначе все Echo попадали бы в одну запись таблицы
    состояний и «ответ без запроса» (FR-18) ложно считался бы ответом на прошлый запрос.
    """
    if not HAVE_SCAPY:
        raise RuntimeError(NO_SCAPY)
    smac = smac or src_info["mac"]
    dmac = dmac or dst_info["mac"]
    sip = sip or src_info["ip"]
    dip = dip or dst_info["ip"]
    eth = Ether(src=smac, dst=dmac)
    proto = proto.lower()
    if proto == "arp":
        return eth / ARP(op=1, hwsrc=smac, psrc=sip, hwdst="00:00:00:00:00:00", pdst=dip)

    ip_layer = IP(src=sip, dst=dip, id=ip_id if ip_id is not None else random.randint(1, 65535))
    if bad_csum:
        ip_layer.chksum = 0xBADC
    if proto == "icmp":
        l4 = ICMP(type=icmp_type, code=icmp_code, id=random.randint(1, 65535), seq=1)
    elif proto == "tcp":
        l4 = TCP(sport=sport or random.randint(20000, 60000), dport=dport or 80,
                 flags=tcp_flags, seq=random.randint(1, 2 ** 31))
    elif proto == "udp":
        l4 = UDP(sport=sport or random.randint(20000, 60000), dport=dport or 53)
    else:
        raise ValueError("неизвестный протокол: %s" % proto)
    pkt = eth / ip_layer / l4
    return pkt / Raw(load=payload) if payload else pkt


def _is_probe(pkt, marker, arp_key=None):
    """Наш ли это кадр: по маркеру в нагрузке, для ARP — по адресам."""
    if arp_key is not None:
        return ARP in pkt and (pkt[ARP].psrc, pkt[ARP].pdst, pkt[ARP].hwsrc.lower()) == arp_key
    return Raw in pkt and marker.encode() in bytes(pkt[Raw].load)


def send_packet(src_port, dst_port, proto="icmp", count=1, marker=None, topology=None, **kw):
    """Отправить кадр с порта src_port в адрес узла порта dst_port; вернуть маркер."""
    topology = topology or load_topology()
    iface = require_iface(topology, src_port)
    marker = new_marker(marker)
    pkt = craft_packet(topology[str(src_port)], topology[str(dst_port)], proto=proto,
                       payload=b"" if proto == "arp" else marker.encode(), **kw)
    for _ in range(count):
        sendp(pkt, iface=iface, verbose=False)
    return {"status": "SENT", "src_port": int(src_port), "dst_port": int(dst_port),
            "proto": proto, "count": count, "marker": marker, "iface": iface}


def check_packet(src_port, dst_port, proto="icmp", timeout=1.0, topology=None, **kw):
    """Отправить меченый кадр с порта src_port и слушать остальные порты.

    status: PASS — кадр вышел на порту назначения; DROP — не вышел нигде;
    MISROUTED — вышел, но не на порту назначения. received_on — все порты выхода
    (больше одного — кадр размножен на лишние порты).
    """
    if not HAVE_SCAPY:
        raise RuntimeError(NO_SCAPY)
    topology = topology or load_topology()
    src_iface = require_iface(topology, src_port)
    require_iface(topology, dst_port)
    ports = listen_ports(topology, src_port)
    iface_to_port = {topology[str(p)]["iface"]: p for p in ports}
    bad = not_promisc(iface_to_port)
    if bad:
        raise SetupError("карты %s не в режиме promisc: кадр может потеряться, и проверка ложно "
                         "покажет DROP. Включите: %s" % (", ".join(bad), "; ".join(
                             "ip link set %s promisc on" % b for b in bad)))

    marker = new_marker()
    pkt = craft_packet(topology[str(src_port)], topology[str(dst_port)], proto=proto,
                       payload=b"" if proto == "arp" else marker.encode(), **kw)
    arp_key = (pkt[ARP].psrc, pkt[ARP].pdst, pkt[ARP].hwsrc.lower()) if proto == "arp" else None
    captured = set()

    def on_packet(p):
        port = iface_to_port.get(getattr(p, "sniffed_on", None))
        if port is not None:
            captured.add(port)

    sniffer = AsyncSniffer(iface=list(iface_to_port), prn=on_packet, store=False,
                           lfilter=lambda p: _is_probe(p, marker, arp_key))
    sniffer.start()
    time.sleep(SNIFF_START_SEC)
    try:
        sendp(pkt, iface=src_iface, verbose=False)
        time.sleep(timeout)
    finally:
        sniffer.stop()

    received = sorted(captured)
    if int(dst_port) in received:
        status = "PASS"
    elif received:
        status = "MISROUTED"
    else:
        status = "DROP"
    return {"status": status, "received_on": received, "src_port": int(src_port),
            "dst_port": int(dst_port), "proto": proto, "marker": marker}


def listen(port, timeout=10.0, marker=None, topology=None):
    """Слушать порт и печатать меченые кадры (режим двух тестовых ПК: send на одном,
    listen на другом). Возвращает список принятых маркеров."""
    if not HAVE_SCAPY:
        raise RuntimeError(NO_SCAPY)
    topology = topology or load_topology()
    iface = require_iface(topology, port)
    want = (new_marker(marker) if marker else MARK_PREFIX).encode()
    got = []

    def on_packet(p):
        m = marker_in(bytes(p[Raw].load))
        got.append(m)
        l3 = "%s -> %s" % (p[IP].src, p[IP].dst) if IP in p else "-"
        print("%s  %s  %s  %s" % (time.strftime("%H:%M:%S"), p.summary(), l3, m), flush=True)

    print("Слушаю %s, карта %s, %s с ..." % (port_label(topology, port), iface, timeout), flush=True)
    sniffer = AsyncSniffer(iface=iface, prn=on_packet, store=False,
                           lfilter=lambda p: Raw in p and want in bytes(p[Raw].load))
    sniffer.start()
    try:
        time.sleep(timeout)
    finally:
        sniffer.stop()
    return got


def _local_ifaces():
    """Имена карт этого компьютера, как их ждёт Scapy в iface. В Linux — из /sys/class/net,
    в Windows (Npcap) — понятные имена вида «Ethernet 2» из conf.ifaces."""
    if os.path.isdir("/sys/class/net"):
        return {n: "" for n in os.listdir("/sys/class/net")}
    if not HAVE_SCAPY:
        return {}
    return {i.name: "%s, MAC %s" % (i.description, i.mac) for i in conf.ifaces.values() if i.name}


def show_ports(topology):
    """Таблица портов топологии и наличие карт на этом компьютере."""
    local = _local_ifaces()
    print("%-5s %-6s %-10s %-14s %-12s %-18s %s" % ("Порт", "Гнездо", "МЭ", "Карта ПК", "IP", "MAC", "Состояние"))
    for p in sorted(topology, key=int):
        i = topology[p]
        iface = i.get("iface") or "-"
        if iface == "-":
            state = "не задана"
        elif iface not in local:
            state = "НЕТ на этом компьютере"
        elif not_promisc([iface]):
            state = "есть, НЕ promisc (ip link set %s promisc on)" % iface
        else:
            state = "есть"
        print("%-5s %-6s %-10s %-14s %-12s %-18s %s" % (p, i.get("panel", "-"), i.get("fw_iface", "-"),
                                                       iface, i["ip"], i["mac"], state))
    print("\nСетевые карты этого компьютера (имя для поля iface):")
    if not local:
        print("  не удалось получить (в Windows нужны Scapy и Npcap)")
    for name in sorted(local):
        print("  %s%s" % (name, "  — " + local[name] if local[name] else ""))


def _need_root():
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit("Нужны права root: отправка и перехват кадров L2 (sudo python3 %s ...)" % sys.argv[0])


def main(argv=None):
    ap = argparse.ArgumentParser(description="Генератор трафика Scapy для проверки ПО МЭ на стенде")
    ap.add_argument("--topology", help="файл топологии (по умолчанию tests/traffic/topology.json)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ports", help="показать порты топологии и карты этого компьютера")

    def packet_args(p):
        p.add_argument("--src-port", type=int, default=1, help="порт-источник (номер из топологии)")
        p.add_argument("--dst-port", type=int, default=2, help="порт узла назначения")
        p.add_argument("--proto", choices=["icmp", "tcp", "udp", "arp"], default="icmp")
        p.add_argument("--sport", type=int)
        p.add_argument("--dport", type=int)
        p.add_argument("--tcp-flags", default="S", help="флаги TCP: S, A, SA, F, R, ...")
        p.add_argument("--icmp-type", type=int, default=8, help="8 — Echo Request, 0 — Echo Reply")
        p.add_argument("--icmp-code", type=int, default=0)
        p.add_argument("--bad-csum", action="store_true", help="испорченная контрольная сумма IP")
        for f in ("smac", "dmac", "sip", "dip"):
            p.add_argument("--" + f, help="подменить %s из топологии" % f)

    p_send = sub.add_parser("send", help="отправить кадр")
    packet_args(p_send)
    p_send.add_argument("--count", type=int, default=1)
    p_send.add_argument("--mark", help="свой маркер (по умолчанию случайный FW_MARK_nnnnnn)")

    p_check = sub.add_parser("check", help="отправить меченый кадр и проверить, где он вышел")
    packet_args(p_check)
    p_check.add_argument("--timeout", type=float, default=1.0)
    p_check.add_argument("--expect", choices=["PASS", "DROP"], help="код возврата 1, если результат другой")

    p_listen = sub.add_parser("listen", help="слушать порт и печатать меченые кадры")
    p_listen.add_argument("--port", type=int, required=True)
    p_listen.add_argument("--timeout", type=float, default=30.0)
    p_listen.add_argument("--mark", help="ждать только этот маркер")

    p_run = sub.add_parser("run", help="запустить сценарий")
    p_run.add_argument("scenario")
    p_run.add_argument("args", nargs=argparse.REMAINDER, help="аргументы сценария")

    a = ap.parse_args(argv)
    if a.topology:
        os.environ[TOPOLOGY_ENV] = os.path.abspath(a.topology)

    try:
        if a.cmd == "ports":
            show_ports(load_topology())
            return 0
        if a.cmd == "run":
            return subprocess.run([sys.executable, a.scenario] + a.args).returncode
        if not HAVE_SCAPY:
            sys.exit(NO_SCAPY)
        _need_root()
        if a.cmd == "listen":
            got = listen(a.port, a.timeout, a.mark)
            print("Принято меченых кадров: %d" % len(got))
            return 0 if got else 1
        kw = dict(sport=a.sport, dport=a.dport, tcp_flags=a.tcp_flags, icmp_type=a.icmp_type,
                  icmp_code=a.icmp_code, bad_csum=a.bad_csum, smac=a.smac, dmac=a.dmac,
                  sip=a.sip, dip=a.dip)
        if a.cmd == "send":
            res = send_packet(a.src_port, a.dst_port, proto=a.proto, count=a.count, marker=a.mark, **kw)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        res = check_packet(a.src_port, a.dst_port, proto=a.proto, timeout=a.timeout, **kw)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        if a.expect:
            return 0 if res["status"] == a.expect else 1
        return 0 if res["status"] == "PASS" else 1
    except TopologyError as e:
        sys.exit("Ошибка топологии: %s" % e)
    except SetupError as e:
        sys.exit("Тестовый компьютер не готов: %s" % e)


if __name__ == "__main__":
    sys.exit(main())
