"""
Система:     ПО межсетевого экрана (ПО МЭ)
Подсистема:  тестовый стенд (tests/traffic)
Модуль:      test_traffic
Назначение:  unit-тесты генератора трафика: топология, выбор портов прослушивания,
             сборка кадров (при наличии Scapy) и команды CLI в сценарии стенда.
Методы:
  - TopologyTest — чтение и проверка topology.json
  - StandTopologyTest — топология стенда ССПТ-4А1 в репозитории
  - CraftTest — сборка кадров (пропускается без Scapy)
  - ScenarioTest — этапы сценария строятся по интерфейсам из топологии
"""
import json
import os
import sys
import tempfile
import unittest

TRAFFIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "traffic")
sys.path.insert(0, os.path.abspath(TRAFFIC_DIR))
sys.path.insert(0, os.path.abspath(os.path.join(TRAFFIC_DIR, "scenarios")))

import traffic  # noqa: E402
import stand_scenario  # noqa: E402


def _port(n, iface=None):
    return {"panel": "ETH%d" % (n - 1), "fw_iface": "enp%ds0" % (n + 2), "iface": iface,
            "ip": "10.10.0.%d" % n, "mac": "02:00:00:00:00:%02d" % n}


class _TopoFile:
    def __init__(self, data):
        fd, self.path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)

    def __enter__(self):
        return self.path

    def __exit__(self, *exc):
        os.unlink(self.path)


class TopologyTest(unittest.TestCase):
    def test_comments_ignored(self):
        with _TopoFile({"_comment": "x", "1": _port(1, "eth1"), "2": _port(2)}) as p:
            self.assertEqual(sorted(traffic.load_topology(p)), ["1", "2"])

    def test_missing_file(self):
        with self.assertRaises(traffic.TopologyError):
            traffic.load_topology(os.path.join(tempfile.gettempdir(), "нет-такого-файла.json"))

    def test_same_iface_on_two_ports_rejected(self):
        with _TopoFile({"1": _port(1, "eth1"), "2": _port(2, "eth1")}) as p:
            with self.assertRaises(traffic.TopologyError):
                traffic.load_topology(p)

    def test_missing_ip_rejected(self):
        bad = _port(1)
        del bad["ip"]
        with _TopoFile({"1": bad}) as p:
            with self.assertRaises(traffic.TopologyError):
                traffic.load_topology(p)

    def test_require_iface(self):
        top = {"1": _port(1, "eth1"), "2": _port(2)}
        self.assertEqual(traffic.require_iface(top, 1), "eth1")
        with self.assertRaises(traffic.TopologyError) as cm:
            traffic.require_iface(top, 2)
        self.assertIn("iface", str(cm.exception))
        self.assertIn("ETH1", str(cm.exception))   # подсказка: какое гнездо на корпусе

    def test_listen_ports_skip_source_and_unset(self):
        top = {"1": _port(1, "a"), "2": _port(2, "b"), "3": _port(3), "4": _port(4, "d")}
        self.assertEqual(traffic.listen_ports(top, 1), [2, 4])
        self.assertEqual(traffic.listen_ports(top, 2), [1, 4])

    def test_port_label(self):
        self.assertEqual(traffic.port_label({"1": _port(1)}, 1), "порт 1 (ETH0 / enp3s0)")


class MarkerTest(unittest.TestCase):
    def test_new_marker(self):
        self.assertTrue(traffic.new_marker().startswith("FW_MARK_"))
        self.assertEqual(traffic.new_marker("B5"), "FW_MARK_B5")
        self.assertEqual(traffic.new_marker("FW_MARK_B5"), "FW_MARK_B5")

    def test_marker_in(self):
        self.assertEqual(traffic.marker_in(b"\x00\x01FW_MARK_B5_ack\x00tail"), "FW_MARK_B5_ack")
        self.assertEqual(traffic.marker_in(b"FW_MARK_424242"), "FW_MARK_424242")
        self.assertIsNone(traffic.marker_in(b"no marker here"))


class PromiscTest(unittest.TestCase):
    """Без promisc на слушающих картах check должен отказаться работать, а не дать ложный DROP."""

    def setUp(self):
        self.orig = traffic._iface_flags

    def tearDown(self):
        traffic._iface_flags = self.orig

    def test_not_promisc(self):
        flags = {"a": 0x1103, "b": 0x1003, "c": None}   # a — promisc, b — нет, c — неизвестно
        traffic._iface_flags = flags.get
        self.assertEqual(traffic.not_promisc(["a", "b", "c"]), ["b"])

    @unittest.skipUnless(traffic.HAVE_SCAPY, "нет Scapy")
    def test_check_refuses_without_promisc(self):
        traffic._iface_flags = lambda name: 0x1003
        top = {"1": _port(1, "a"), "2": _port(2, "b")}
        with self.assertRaises(traffic.SetupError) as cm:
            traffic.check_packet(1, 2, topology=top)
        self.assertIn("ip link set b promisc on", str(cm.exception))


class StandTopologyTest(unittest.TestCase):
    """topology.json в репозитории описывает ETH0..ETH4 = enp3s0..enp7s0 стенда."""

    def setUp(self):
        self.top = traffic.load_topology(os.path.join(TRAFFIC_DIR, "topology.json"))

    def test_ports(self):
        self.assertEqual([self.top[p]["panel"] for p in "12345"], ["ETH0", "ETH1", "ETH2", "ETH3", "ETH4"])
        self.assertEqual([self.top[p]["fw_iface"] for p in "12345"],
                         ["enp3s0", "enp4s0", "enp5s0", "enp6s0", "enp7s0"])

    def test_management_port_not_in_topology(self):
        self.assertNotIn("enp2s0", [v["fw_iface"] for v in self.top.values()])

    def test_unique_addresses(self):
        for field in ("ip", "mac"):
            values = [v[field] for v in self.top.values()]
            self.assertEqual(len(values), len(set(values)), field)


@unittest.skipUnless(traffic.HAVE_SCAPY, "нет Scapy")
class CraftTest(unittest.TestCase):
    def setUp(self):
        self.a, self.b = _port(1), _port(2)

    def test_icmp_id_random(self):
        ids = {traffic.craft_packet(self.a, self.b)[traffic.ICMP].id for _ in range(20)}
        self.assertGreater(len(ids), 1)   # иначе «ответ без запроса» совпал бы с прошлой записью

    def test_marker_and_addresses(self):
        pkt = traffic.craft_packet(self.a, self.b, proto="tcp", dport=23, tcp_flags="A", payload=b"FW_MARK_1")
        self.assertEqual((pkt[traffic.IP].src, pkt[traffic.IP].dst), ("10.10.0.1", "10.10.0.2"))
        self.assertEqual(pkt[traffic.TCP].dport, 23)
        self.assertEqual(str(pkt[traffic.TCP].flags), "A")
        self.assertIn(b"FW_MARK_1", bytes(pkt[traffic.Raw].load))

    def test_overrides(self):
        pkt = traffic.craft_packet(self.a, self.b, smac="02:aa:aa:aa:aa:aa", dip="10.99.0.1")
        self.assertEqual(pkt[traffic.Ether].src, "02:aa:aa:aa:aa:aa")
        self.assertEqual(pkt[traffic.IP].dst, "10.99.0.1")

    def test_echo_reply(self):
        self.assertEqual(traffic.craft_packet(self.a, self.b, icmp_type=0)[traffic.ICMP].type, 0)


class ScenarioTest(unittest.TestCase):
    def test_rules_use_topology_ifaces(self):
        top = {"1": _port(1, "a"), "2": _port(2, "b")}
        phase_b = [p for p in stand_scenario.phases(top) if p[0] == "B"][0]
        text = "\n".join(phase_b[2])
        self.assertIn("rule add 1 in=enp3s0 out=enp4s0 proto=icmp action=accept", text)
        self.assertIn("rule add 3 in=enp3s0 proto=tcp dport=23 action=drop", text)

    def test_all_phases_present(self):
        top = {"1": _port(1, "a"), "2": _port(2, "b")}
        self.assertEqual([p[0] for p in stand_scenario.phases(top)], list("ABCD"))


if __name__ == "__main__":
    unittest.main()
