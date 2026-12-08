#!/usr/bin/env python3
"""
Система:     ПО межсетевого экрана (ПО МЭ)
Подсистема:  тестовый стенд (tests/traffic/scenarios)
Модуль:      stand_scenario
Назначение:  полуавтоматическая проверка фильтрации на физическом стенде. Этапы:
               A — политика по умолчанию: весь IPv4 удаляется (FR-08);
               B — правила и контроль состояний (FR-05..FR-07, FR-16, FR-18, FR-22);
               C — аварийный режим: трафик блокируется при нарушении целостности (FR-48);
               D — после восстановления целостности трафик снова проходит.
             Перед этапом выводятся действия администратора на МЭ (команды CLI с
             именами интерфейсов из топологии), сценарий ждёт Enter и проверяет
             результат генератором traffic.py. Нужны карты тестового компьютера на
             портах 1 и 2 топологии; если задан порт 3, дополнительно проверяется,
             что разрешённый кадр не уходит на лишние порты.
Методы:
  - Check — одна проверка: кадр, ожидаемый результат, требование ТЗ
  - phases — этапы сценария для топологии
  - preflight — контроль канала: ARP в обе стороны (иначе результатам DROP верить нельзя)
  - run_check — выполнить проверку и вывести строку результата
  - main — разбор аргументов, этапы, итог (код возврата 0 — все проверки пройдены)

Запуск (root, на тестовом компьютере):
  python3 tests/traffic/scenarios/stand_scenario.py              # все этапы, с паузами
  python3 tests/traffic/scenarios/stand_scenario.py --phase B    # один этап
  python3 tests/traffic/scenarios/stand_scenario.py --phase A --phase B --yes   # без пауз
"""

import argparse
import os
import sys
from dataclasses import dataclass, field

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import traffic  # noqa: E402

SRC, DST, OTHER = 1, 2, 3   # порты топологии: источник, назначение, «лишний» порт


@dataclass
class Check:
    code: str                 # A1, B3, ...
    title: str
    fr: str                   # требования ТЗ
    expect: str               # PASS | DROP
    src: int
    dst: int
    proto: str = "icmp"
    kw: dict = field(default_factory=dict)
    exact: bool = False       # PASS только на порту назначения, без лишних портов


def phases(top):
    """Этапы: (буква, заголовок, действия на МЭ, проверки)."""
    s, d = top[str(SRC)].get("fw_iface", "<порт1>"), top[str(DST)].get("fw_iface", "<порт2>")
    sl, dl = traffic.port_label(top, SRC), traffic.port_label(top, DST)
    has_other = bool(top.get(str(OTHER), {}).get("iface"))
    return [
        ("A", "Политика по умолчанию (FR-08)",
         ["В CLI: rule list — правил нет (при необходимости удалите их: rule del N).",
          "В CLI: state status — «Контроль состояний: yes», «Аварийный режим: no»."],
         [Check("A1", "ICMP Echo %s -> %s без правил" % (sl, dl), "FR-08", "DROP", SRC, DST, "icmp"),
          Check("A2", "TCP SYN :80 без правил", "FR-08", "DROP", SRC, DST, "tcp", {"dport": 80}),
          Check("A3", "UDP :53 без правил", "FR-08", "DROP", SRC, DST, "udp", {"dport": 53})]),
        ("B", "Правила и контроль состояний",
         ["В CLI добавьте правила:",
          "  rule add 1 in=%s out=%s proto=icmp action=accept state=on log=yes" % (s, d),
          "  rule add 2 in=%s out=%s proto=tcp dport=80 action=accept state=on log=yes" % (s, d),
          "  rule add 3 in=%s proto=tcp dport=23 action=drop log=yes" % s],
         [Check("B1", "ICMP Echo %s -> %s по правилу 1%s" % (sl, dl, ", без выхода на другие порты" if has_other else ""),
                "FR-05, FR-06, FR-07", "PASS", SRC, DST, "icmp", exact=True),
          Check("B2", "ICMP Echo в обратную сторону (%s -> %s): правила нет" % (dl, sl),
                "FR-05, FR-08", "DROP", DST, SRC, "icmp"),
          Check("B3", "TCP SYN :80 по правилу 2", "FR-05, FR-14", "PASS", SRC, DST, "tcp", {"dport": 80}),
          Check("B4", "TCP SYN :23 — запрет правилом 3", "FR-05, FR-07", "DROP", SRC, DST, "tcp", {"dport": 23}),
          Check("B5", "TCP ACK :80 без SYN (вне соединения)", "FR-16, FR-22", "DROP", SRC, DST, "tcp",
                {"dport": 80, "tcp_flags": "A"}),
          Check("B6", "ICMP Echo Reply без запроса (%s -> %s)" % (dl, sl), "FR-18", "DROP", DST, SRC, "icmp",
                {"icmp_type": 0}),
          Check("B7", "UDP :53 — правила нет", "FR-08", "DROP", SRC, DST, "udp", {"dport": 53})]),
        ("C", "Аварийный режим (FR-48)",
         ["Правила этапа B оставьте. Нарушьте целостность контролируемого файла:",
          "  на МЭ под root:  printf ' ' >> /etc/fw/default/policy.json",
          "  в CLI:           integrity check   -> режим аварийной поддержки, M08"],
         [Check("C1", "ICMP Echo %s -> %s при аварийном режиме (правило 1 есть)" % (sl, dl),
                "FR-48", "DROP", SRC, DST, "icmp")]),
        ("D", "Восстановление целостности",
         ["В CLI: integrity restore /etc/fw/default/policy.json  -> штатный режим"],
         [Check("D1", "ICMP Echo %s -> %s после восстановления" % (sl, dl), "FR-48, FR-49", "PASS",
                SRC, DST, "icmp")]),
    ]


def preflight(top):
    """Контроль канала: ARP в обе стороны должен пройти через МЭ (пересылка ARP по
    умолчанию). Если не прошёл, кадры теряются по пути к тестовому компьютеру, и
    результатам DROP верить нельзя. Возвращает True, если канал исправен."""
    print("\n=== Контроль канала: ARP %s <-> %s ===" % (SRC, DST))
    ok = True
    for s, d in ((SRC, DST), (DST, SRC)):
        res = traffic.check_packet(s, d, proto="arp", topology=top, timeout=1.5)
        good = res["status"] == "PASS"
        ok &= good
        print("  [%s] ARP %s -> %s: %s" % ("OK " if good else "ОШИБКА", traffic.port_label(top, s),
                                           traffic.port_label(top, d), res["status"]))
    if not ok:
        print("  ARP не проходит: проверьте кабели, режим promisc на картах и пересылку ARP на МЭ\n"
              "  (state status: «Пересылка ARP: yes» или правило eth-proto=arp action=accept).\n"
              "  Пока канал не исправен, проверка «DROP» ничего не доказывает. Запуск без\n"
              "  контроля: --no-preflight.")
    return ok


def run_check(c, top):
    res = traffic.check_packet(c.src, c.dst, proto=c.proto, topology=top, **c.kw)
    got = res["status"]
    ok = got == c.expect
    if ok and c.exact and res["received_on"] != [c.dst]:
        ok = False
        got = "PASS, но также на портах %s" % [p for p in res["received_on"] if p != c.dst]
    ports = ", ".join(map(str, res["received_on"])) or "нигде"
    print("  [%s] %s %s (%s): ожидалось %s, получено %s; вышел: %s"
          % ("OK " if ok else "ОШИБКА", c.code, c.title, c.fr, c.expect, got, ports), flush=True)
    return ok


def main(argv=None):
    ap = argparse.ArgumentParser(description="Проверка фильтрации ПО МЭ на стенде")
    ap.add_argument("--phase", action="append", choices=list("ABCD"),
                    help="выполнить только этот этап (можно несколько раз)")
    ap.add_argument("--yes", action="store_true", help="не ждать Enter перед этапами")
    ap.add_argument("--topology", help="файл топологии")
    ap.add_argument("--no-preflight", action="store_true",
                    help="не проверять канал ARP перед этапами (если пересылка ARP на МЭ выключена)")
    a = ap.parse_args(argv)

    if not traffic.HAVE_SCAPY:
        sys.exit(traffic.NO_SCAPY)
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit("Нужны права root: sudo python3 %s" % sys.argv[0])
    try:
        top = traffic.load_topology(a.topology)
        traffic.require_iface(top, SRC)
        traffic.require_iface(top, DST)
    except traffic.TopologyError as e:
        sys.exit("Ошибка топологии: %s" % e)
    try:
        return _run(a, top)
    except traffic.SetupError as e:
        sys.exit("Тестовый компьютер не готов: %s" % e)


def _run(a, top):
    if not a.no_preflight and not preflight(top):
        return 3
    selected = a.phase or list("ABCD")
    results = []
    for letter, title, actions, checks in phases(top):
        if letter not in selected:
            continue
        print("\n=== Этап %s. %s ===" % (letter, title))
        for line in actions:
            print("  " + line)
        if not a.yes:
            try:
                input("  Выполните действия и нажмите Enter (Ctrl+C — выход) ")
            except (KeyboardInterrupt, EOFError):
                print("\nПрервано.")
                return 2
        for c in checks:
            results.append((c, run_check(c, top)))

    passed = sum(ok for _, ok in results)
    print("\nИтог: пройдено %d из %d проверок" % (passed, len(results)))
    if "B" in selected:
        print("В CLI проверьте журнал пакетов (log packets show): accept по правилам 1 и 2, "
              "drop по правилу 3; счётчики правил (rule list) выросли.")
    for c, ok in results:
        if not ok:
            print("  не пройдена: %s %s (%s)" % (c.code, c.title, c.fr))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
