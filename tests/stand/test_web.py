"""
Система:     ПО межсетевого экрана (ПО МЭ)
Подсистема:  тестовый стенд (tests/stand)
Модуль:      test_web
Назначение:  web ПС-4 через php -S поверх заглушек mock_core: вход через ПС-5 с
             IP из REMOTE_ADDR, auth.check на каждую страницу и действие (M03 от
             ПС-5, M16 — ПС-5 не отвечает), разделы «Администраторы» (сеансы с
             IP), «Контроль состояний» («Клиент» и «Сервер»), «Сеть» (IP только у
             управляющего интерфейса), integrity.status на каждом запросе
             (баннер M08, M10 на действия), session.terminate (M15), CSRF.
             Интерпретатор — переменная PHP или php в PATH; нет — тест пропускается.
Запуск:      python3 tests/stand/test_web.py
"""
import http.cookiejar
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "..", "common"))
sys.path.insert(0, _HERE)

import mock_core  # noqa: E402

PHP = os.environ.get("PHP") or shutil.which("php")
WEB = os.path.join(_HERE, "..", "..", "web")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait(pred, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.02)
    return False


class Browser:
    def __init__(self, base):
        self.base = base
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.page = ""

    def get(self, query=""):
        with self.opener.open(self.base + query, timeout=30) as r:
            self.page = r.read().decode("utf-8")
        return self.page

    def csrf(self):
        return re.search(r'name="csrf" value="([0-9a-f]+)"', self.page).group(1)

    def post(self, query, **fields):
        fields.setdefault("csrf", self.csrf())
        data = urllib.parse.urlencode(fields, doseq=True).encode()  # списки — повтор поля (out[])
        with self.opener.open(self.base + query, data=data, timeout=30) as r:
            self.page = r.read().decode("utf-8")
        return self.page

    def login(self, uid="admin", pwd="admin123"):
        self.get()
        return self.post("?page=login", id=uid, password=pwd)


@unittest.skipUnless(PHP, "нет интерпретатора PHP (переменная PHP или php в PATH)")
class WebTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = cls._tmp.name
        with open(os.path.join(cls.dir, "config.json"), "w", encoding="utf-8") as f:
            json.dump({"ifaces": [{"name": "eth0", "is_mgmt": True}, {"name": "eth1"},
                                  {"name": "eth2"}]}, f)
        def_dir = os.path.join(cls.dir, "default")
        os.makedirs(def_dir, exist_ok=True)
        with open(os.path.join(def_dir, "config.json"), "w", encoding="utf-8") as f:
            json.dump({"ifaces": [{"name": "eth0", "is_mgmt": True}, {"name": "eth1"}, {"name": "eth2"}],
                       "conntrack": {"tcp_syn_timeout_sec": 7, "tcp_est_timeout_sec": 3600,
                                     "tcp_fin_timeout_sec": 30, "udp_timeout_no_reply": 15,
                                     "udp_timeout_reply": 60, "icmp_timeout_sec": 5,
                                     "state_table_size": 65536, "conntrack_enabled": True,
                                     "arp_forwarding": False}}, f)
        with open(os.path.join(def_dir, "policy.json"), "w", encoding="utf-8") as f:
            json.dump({"version": 1, "rules": [
                {"id": 100, "active": True, "action": "drop", "log": False, "conntrack": False}
            ]}, f)
        cls.servers = mock_core.start(cls.dir)
        env = dict(os.environ, FW_RUN_DIR=cls.dir, FW_NET="stand", FW_DEFAULT_DIR=def_dir)
        cls.listener = subprocess.Popen([PHP, os.path.join(WEB, "src", "listener.php"), cls.dir],
                                        stderr=subprocess.DEVNULL)
        port = _free_port()
        cls.web = subprocess.Popen([PHP, "-S", "127.0.0.1:%d" % port, "-t", os.path.join(WEB, "public")],
                                   env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.base = "http://127.0.0.1:%d/" % port
        def up():
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                return True
            except OSError:
                return False
        assert _wait(lambda: os.path.exists(os.path.join(cls.dir, "web.sock")))
        assert _wait(up, 10), "php -S не запустился"

    @classmethod
    def tearDownClass(cls):
        for p in (cls.web, cls.listener):
            p.terminate()
            p.wait(timeout=5)
        for srv in cls.servers.values():
            srv.shutdown()
            srv.server_close()
        cls._tmp.cleanup()

    def setUp(self):
        mock_core.reset_state()
        state = os.path.join(self.dir, "web.state.json")
        if os.path.exists(state):
            os.unlink(state)
        self.b = Browser(self.base)

    def sessions(self, uid):
        return [sid for sid, v in mock_core._state["sessions"].items() if v["username"] == uid]

    def test_login_page_and_wrong_password(self):
        self.assertIn("Идентификатор", self.b.get())
        self.assertIn("неверный идентификатор или пароль", self.b.login(pwd="wrong-pass"))

    def test_login_through_authd_with_ip(self):
        page = self.b.login()
        self.assertIn("Штатный", page)                      # раздел «Состояние» после входа
        self.assertIn("IP: 127.0.0.1", page)
        s = mock_core._state["sessions"][self.sessions("admin")[0]]
        self.assertEqual((s["source"], s["ip"]), ("web", "127.0.0.1"))  # IP из REMOTE_ADDR

    def test_admins_sessions_with_ip(self):
        self.b.login()
        page = self.b.get("?page=admins")
        self.assertIn("<th>IP-адрес</th>", page)
        self.assertIn("<td>127.0.0.1</td>", page)
        self.assertIn("viewer", page)                       # учётные записи

    def test_conntrack_client_server(self):
        self.b.login()
        page = self.b.get("?page=conntrack")
        self.assertIn("Клиент (IP:порт)", page)
        self.assertIn("Сервер (IP:порт)", page)
        self.assertIn("192.168.1.10:40000", page)
        page = self.b.post("?page=conntrack", action="state_delete", conn_id="1")
        self.assertIn("Операция выполнена", page)
        self.assertNotIn("192.168.1.10:40000", page)
        self.assertTrue(_wait(lambda: [e for e in mock_core.events("E35") if e.get("source") == "web"]))

    def test_conntrack_icmp_without_ports(self):
        """У ICMP в таблице состояний только адреса: в полях портов — идентификатор Echo и 0."""
        icmp = {"conn_id": 77, "proto": "icmp", "src_ip": "192.168.0.93", "dst_ip": "192.168.0.92",
                "sport": 1, "dport": 0, "state": "CONNECTED", "in_iface": 1,
                "out_ifaces": [2], "rule_id": 1, "expires_in_sec": 4}
        tcp = dict(icmp, conn_id=78, proto="tcp", sport=41000, dport=8080, state="ESTABLISHED")
        mock_core._state["ct_entries"].extend([icmp, tcp])
        try:
            self.b.login()
            page = self.b.get("?page=conntrack")
            row = re.search(r"<tr><td>77</td>.*?</tr>", page).group(0)
            self.assertIn("<td>192.168.0.93</td>", row)
            self.assertIn("<td>192.168.0.92</td>", row)
            self.assertNotIn("192.168.0.93:1", row)
            self.assertNotIn("192.168.0.92:0", row)
            row = re.search(r"<tr><td>78</td>.*?</tr>", page).group(0)
            self.assertIn("<td>192.168.0.93:41000</td>", row)  # у TCP порты по-прежнему показаны
            self.assertIn("<td>192.168.0.92:8080</td>", row)
        finally:
            for e in (icmp, tcp):
                if e in mock_core._state["ct_entries"]:
                    mock_core._state["ct_entries"].remove(e)

    def test_network_ip_only_management(self):
        self.b.login()
        page = self.b.get("?page=network")
        row = lambda name: re.search(r"<tr><td>%s</td>.*?</tr>" % name, self.b.page).group(0)  # noqa: E731
        self.assertIn("управляющий", row("eth0"))
        self.assertIn("192.168.1.1/24", row("eth0"))
        self.assertIn("фильтрующий", row("eth1"))
        self.assertNotIn("Задать IP", row("eth1"))
        page = self.b.post("?page=network", action="if_ip", name="eth1", addr="10.0.0.1/24")
        self.assertIn("только управляющий интерфейс: eth0", page)
        self.assertIsNone(mock_core._state["net"]["links"]["eth1"]["addr"])
        page = self.b.post("?page=network", action="if_ip", name="eth0", addr="192.168.1.7/24")
        self.assertIn("Операция выполнена", page)
        self.assertEqual(mock_core._state["net"]["links"]["eth0"]["addr"], "192.168.1.7/24")
        page = self.b.post("?page=network", action="route_add", net="10.20.0.0/16", gw="10.10.0.1")
        self.assertIn("адрес в сети управляющего интерфейса", page)

    def test_auth_check_ro_m03(self):
        self.b.login("viewer", "viewer123")
        page = self.b.get("?page=conntrack")
        self.assertNotIn("Удалить", page)                   # кнопок изменения для ro нет
        page = self.b.post("?page=conntrack", action="state_delete", conn_id="1")  # запрос напрямую
        self.assertIn("недостаточно прав", page)            # M03 от ПС-5
        self.assertEqual(len(mock_core._state["ct_entries"]), 2)
        e50 = mock_core.events("E50")[-1]
        self.assertEqual((e50["src"], e50["cmd"]), ("authd", "state delete"))

    def test_auth_check_extends_and_every_page(self):
        self.b.login()
        sid = self.sessions("admin")[0]
        mock_core.advance_clock(600)
        self.b.get("?page=network")                         # auth.check продлевает сеанс
        self.assertLess(mock_core._now() - mock_core._state["sessions"][sid]["last"], 5)
        mock_core.advance_clock(901)
        self.assertIn("Сеанс завершён", self.b.get("?page=admins"))   # M15 -> вход
        self.assertIn("Войти", self.b.page)

    def test_emergency_banner_and_m10(self):
        self.b.login()
        mock_core.set_broken("/etc/fw/config.json")
        page = self.b.get("?page=status")
        self.assertIn("Аварийная поддержка", page)
        self.assertIn("нарушена целостность файлов", page)  # баннер M08
        page = self.b.get("?page=network")
        self.assertIn("недопустимая операция в режиме аварийной поддержки", page)  # M10
        page = self.b.post("?page=conntrack", action="state_delete_all")
        self.assertIn("недопустимая операция", page)
        self.assertEqual(len(mock_core._state["ct_entries"]), 2)
        mock_core.restore_all()
        self.assertTrue(_wait(lambda: "Штатный" in self.b.get("?page=status")))

    def test_session_terminate_m15_resets_php_session(self):
        self.b.login("viewer", "viewer123")
        sid = self.sessions("viewer")[0]
        admin = Browser(self.base)
        admin.login()
        admin.get("?page=admins")
        self.assertIn("Операция выполнена", admin.post("?page=admins", action="session_kill", target=sid))
        st = os.path.join(self.dir, "web.state.json")

        def terminated():
            with open(st, encoding="utf-8") as f:
                return sid in f.read()
        self.assertTrue(_wait(terminated))
        page = self.b.get("?page=status")
        self.assertIn("Сеанс завершён: «сеанс сброшен администратором admin»", page)
        self.assertIn("Войти", self.b.get("?page=status"))  # PHP-сессия сброшена

    def test_csrf_required(self):
        self.b.login()
        self.b.get("?page=conntrack")
        page = self.b.post("?page=conntrack", action="state_delete", conn_id="1", csrf="0" * 32)
        self.assertIn("форма устарела", page)
        self.assertEqual(len(mock_core._state["ct_entries"]), 2)

    def test_authd_down_m16(self):
        self.b.login()
        srv = self.servers.pop("authd")
        srv.shutdown()
        srv.server_close()
        os.unlink(os.path.join(self.dir, "authd.sock"))
        try:
            page = self.b.get("?page=admins")
            self.assertIn("подсистема «authd» не отвечает", page)
            self.assertNotIn("<h2>Активные сеансы</h2>", page)
        finally:
            self.servers.update(mock_core.start(self.dir, ("authd",)))

    def test_policy_crud_and_validation(self):
        self.b.login()
        page = self.b.get("?page=policy")
        self.assertIn("accept", page)
        self.assertIn("<td>80</td>", page)
        # ошибка M06: accept без out
        page = self.b.post("?page=policy", action="rule_add", id="10", **{"in": "eth0"},
                           rule_action="accept", proto="tcp", dport="443")
        self.assertIn("обязателен при action=accept", page)
        # дубликат номера M07
        page = self.b.post("?page=policy", action="rule_add", id="1", **{"in": "eth0"},
                           rule_action="accept", out="eth1", proto="tcp", dport="443")
        self.assertIn("уже существует", page)
        # добавляем правило 20 (accept) и правило 10 (goto 20)
        page = self.b.post("?page=policy", action="rule_add", id="20", **{"in": "eth0"},
                           src="192.168.1.0/24", proto="tcp", dport="443", rule_action="accept",
                           out="eth1", state="on", log="yes", comment="https-ok")
        self.assertIn("Операция выполнена", page)
        self.assertIn("https-ok", page)
        page = self.b.post("?page=policy", action="rule_add", id="10", **{"in": "eth0"},
                           rule_action="goto", to="20")
        self.assertIn("Операция выполнена", page)
        # выкл/вкл и редактирование правила 20
        page = self.b.post("?page=policy", action="rule_disable", id="20")
        self.assertIn("Операция выполнена", page)
        page = self.b.post("?page=policy", action="rule_enable", id="20")
        self.assertIn("Операция выполнена", page)
        page = self.b.post("?page=policy", action="rule_edit", id="20", dport="8443", comment="tls-alt")
        self.assertIn("Операция выполнена", page)
        self.assertIn("8443", page)
        self.assertIn("tls-alt", page)
        # удаление 20, на которое ссылается goto 10 -> M11
        page = self.b.post("?page=policy", action="rule_del", id="20")
        self.assertIn("ссылается правило", page)
        self.assertIn("Операция выполнена", self.b.post("?page=policy", action="rule_del", id="10"))
        self.assertIn("Операция выполнена", self.b.post("?page=policy", action="rule_del", id="20"))
        self.assertNotIn("tls-alt", self.b.page)

    def test_policy_rule_form(self):
        """Форма правила: поля по действию и протоколу, выходы галочками без управляющего
        порта, ошибка у поля с сохранением ввода, «Изменить» с текущими значениями,
        номер меньше существующих (таблица уходит в ПС-1 по возрастанию номеров)."""
        self.b.login()
        page = self.b.get("?page=policy")
        self.assertIn('id="rf"', page)
        self.assertIn('data-act="accept"', page)
        self.assertIn('data-proto="tcp udp"', page)
        self.assertIn('name="out[]" value="eth1"', page)
        self.assertNotIn('name="out[]" value="eth0"', page)  # управляющий порт не предлагается
        form = dict(action="rule_add", form_full="1", rule_action="accept", active="yes")
        # ошибка проверки: сообщение рядом с полем, введённое сохраняется
        page = self.b.post("?page=policy", **form, id="30", proto="tcp", dport="99999",
                           comment="keep-me", **{"in": "eth1", "out[]": ["eth2"]})
        self.assertIn('class="ferr"', page)
        self.assertIn('name="dport" value="99999" class="bad"', page)
        self.assertIn('value="keep-me"', page)
        # accept без отмеченных выходов — явная ошибка
        page = self.b.post("?page=policy", **form, id="30", proto="icmp", **{"in": "eth1"})
        self.assertIn("отметьте хотя бы один выходной интерфейс", page)
        # выходы галочками; затем правило с номером меньше существующих
        page = self.b.post("?page=policy", **form, id="30", proto="icmp", state="on",
                           comment="icmp-30", **{"in": "eth1", "out[]": ["eth2"]})
        self.assertIn("Операция выполнена", page)
        page = self.b.post("?page=policy", action="rule_add", form_full="1", rule_action="drop",
                           id="25", proto="tcp", dport="23", log="yes", comment="no-telnet",
                           **{"in": "eth1"})
        self.assertIn("Операция выполнена", page)
        ids = [r["id"] for r in mock_core._state["rules"]]
        self.assertEqual(ids, sorted(ids))  # ПС-1 получил таблицу по возрастанию номеров
        # «Изменить»: режим изменения с текущими значениями
        page = self.b.get("?page=policy&edit=30")
        self.assertIn("Изменение правила 30", page)
        self.assertIn('name="out[]" value="eth2" checked', page)
        self.assertIn('value="icmp-30"', page)
        # снятый флажок журнала при изменении выключает его (пара hidden + checkbox)
        page = self.b.post("?page=policy", action="rule_edit", form_full="1", rule_action="accept",
                           id="30", proto="icmp", state="on", log="no", comment="icmp-30b",
                           **{"in": "eth1", "out[]": ["eth2"]})
        self.assertIn("Операция выполнена", page)
        rule30 = next(r for r in mock_core._state["rules"] if r["id"] == 30)
        self.assertFalse(rule30.get("log"))
        for n in ("25", "30"):
            self.assertIn("Операция выполнена", self.b.post("?page=policy", action="rule_del", id=n))

    def test_logs_events_packets_and_clear(self):
        self.b.login()
        page = self.b.get("?page=logs&tab=events")
        self.assertIn("E01", page)
        page = self.b.get("?page=logs&tab=events&code=E20")
        self.assertIn("E20", page)
        self.assertNotIn("E03", page)
        page = self.b.get("?page=logs&tab=packets")
        self.assertIn("192.168.1.10:40000", page)
        self.assertIn("Ethernet/IPv4/ICMP", page)
        page = self.b.get("?page=logs&tab=packets&action=drop")
        self.assertIn("Ethernet/IPv4/ICMP", page)
        self.assertNotIn("192.168.1.10:40000", page)
        page = self.b.post("?page=logs&tab=packets", action="packets_clear")
        self.assertIn("Операция выполнена", page)
        self.assertEqual(len(mock_core._state["packets"]), 0)

    def test_config_tabs_set_save_and_apply(self):
        cfg_path = os.path.join(self.dir, "config.json")
        pol_path = os.path.join(self.dir, "policy.json")
        with open(cfg_path, encoding="utf-8") as f:
            orig_cfg = f.read()
        try:
            self.b.login()
            page = self.b.get("?page=config&tab=current")
            self.assertIn("tcp_syn_timeout_sec", page)
            # FR-41a: config_set меняет в памяти, saved на диске ещё 5
            page = self.b.post("?page=config&tab=current", action="config_set",
                               tcp_syn_timeout_sec="12", integrity_period_sec="120",
                               packets_log_max_mb="200", ssh_port="2222")
            self.assertIn("Операция выполнена", page)
            self.assertEqual(mock_core._state["filter_cfg"]["tcp_syn_timeout_sec"], 12)
            self.assertEqual(mock_core._state["integrity_period_sec"], 120)
            self.assertEqual(mock_core._state["logd_cfg"]["packets_log_max_mb"], 200)
            saved_page = self.b.get("?page=config&tab=saved")
            self.assertIn("<td>5</td>", saved_page)
            # сохранение на диск
            self.b.get("?page=config&tab=current")
            page = self.b.post("?page=config&tab=current", action="config_save")
            self.assertIn("Операция выполнена", page)
            saved_page = self.b.get("?page=config&tab=saved")
            self.assertIn("<td>12</td>", saved_page)
            self.assertIn("<td>2222</td>", saved_page)
            # применение конфигурации по умолчанию (из FW_DEFAULT_DIR -> syn=7, правило 100)
            self.b.get("?page=config&tab=current")
            page = self.b.post("?page=config&tab=current", action="config_apply_default")
            self.assertIn("Операция выполнена", page)
            self.assertEqual(mock_core._state["filter_cfg"]["tcp_syn_timeout_sec"], 7)
            self.assertEqual([r["id"] for r in mock_core._state["rules"]], [100])
            # применение сохранённой конфигурации (-> syn=12, правила 1, 2)
            page = self.b.post("?page=config&tab=current", action="config_apply_saved")
            self.assertIn("Операция выполнена", page)
            self.assertEqual(mock_core._state["filter_cfg"]["tcp_syn_timeout_sec"], 12)
            self.assertEqual([r["id"] for r in mock_core._state["rules"]], [1, 2])
        finally:
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write(orig_cfg)
            if os.path.exists(pol_path):
                os.unlink(pol_path)

    def test_admins_user_crud_and_protected_admin(self):
        self.b.login()
        self.b.get("?page=admins")
        page = self.b.post("?page=admins", action="user_add", id="op1", role="ro",
                           password="password123", password2="password123")
        self.assertIn("Операция выполнена", page)
        self.assertIn("op1", page)
        page = self.b.post("?page=admins", action="user_edit", id="op1", role="rw")
        self.assertIn("Операция выполнена", page)
        self.assertEqual(mock_core._state["users"]["op1"]["role"], "rw")
        # защита встроенной учётной записи admin (M05)
        page = self.b.post("?page=admins", action="user_del", id="admin")
        self.assertIn("предустановленного администратора", page)
        page = self.b.post("?page=admins", action="user_del", id="op1")
        self.assertIn("Операция выполнена", page)
        self.assertNotIn("op1", mock_core._state["users"])

    def test_network_if_up_down(self):
        self.b.login()
        self.b.get("?page=network")
        page = self.b.post("?page=network", action="if_down", name="eth1")
        self.assertIn("Операция выполнена", page)
        self.assertEqual(mock_core._state["net"]["links"]["eth1"]["state"], "down")
        page = self.b.post("?page=network", action="if_up", name="eth1")
        self.assertIn("Операция выполнена", page)
        self.assertEqual(mock_core._state["net"]["links"]["eth1"]["state"], "up")

    def test_system_metrics_time_restart_and_emergency_integrity(self):
        self.b.login()
        page = self.b.get("?page=system")
        self.assertIn("fw-stand", page)
        self.assertIn("256 / 2048 МБ", page)
        page = self.b.post("?page=system", action="time_set", datetime="2026-11-25 12:34:56")
        self.assertIn("Операция выполнена", page)
        self.assertEqual(mock_core._state["custom_time"], "2026-11-25 12:34:56")
        page = self.b.post("?page=system", action="subsystem_restart", name="filter")
        self.assertIn("Операция выполнена", page)
        self.assertIn("filter", mock_core._state["restarted"])
        # в аварийном режиме: time_set и subsystem_restart -> M10, integrity_check/restore -> работают
        mock_core.set_broken("/etc/fw/config.json")
        self.assertTrue(_wait(lambda: "Аварийная поддержка" in self.b.get("?page=system")))
        self.assertIn("недопустимая операция", self.b.post("?page=system", action="time_set", datetime="2026-11-25 12:00:00"))
        self.assertIn("недопустимая операция", self.b.post("?page=system", action="subsystem_restart", name="filter"))
        self.assertIn("Операция выполнена", self.b.post("?page=system", action="integrity_check"))
        self.assertIn("Операция выполнена", self.b.post("?page=system", action="integrity_restore", file="all"))
        self.assertTrue(_wait(lambda: "Штатный" in self.b.get("?page=system")))

    def test_system_selftest_button(self):
        self.b.login()
        page = self.b.get("?page=system")
        self.assertIn("Запустить автотесты", page)
        page = self.b.post("?page=system", action="sys_selftest")
        self.assertIn("Автотесты: 6/6 пройдено", page)
        for tid in ("T1", "T2", "T3", "T4", "T5", "T6"):
            self.assertIn(tid, page)
        self.assertIn("PASS", page)
        self.assertIn("Проверенные пакеты", page)
        self.assertIn("10.10.0.1:41000", page)
        self.assertIn("10.10.0.2:80", page)
        self.assertIn("Eth/IPv4/TCP", page)
        self.assertIn("02:00:00:00:00:99", page)
        logs_page = self.b.get("?page=logs&tab=packets")
        self.assertIn("10.10.0.1:41000", logs_page)
        self.assertTrue(_wait(lambda: [e for e in mock_core.events("E42") if e.get("source") == "web"]))


if __name__ == "__main__":
    unittest.main()
