"""
Система:     ПО межсетевого экрана (ПО МЭ)
Подсистема:  ПС-3 CLI
Модуль:      test_core
Назначение:  тесты ядра управления, сеанса и цикла CLI против заглушек
             подсистем tests/stand/mock_core.py (через сокеты и кодек):
             вход и роли (FR-30, FR-32, FR-34), события E20–E22, E35, E43, E50,
             правила через rule.replace по пути (FR-10, FR-13), учётные записи,
             сеансы, журнал событий, таблица состояний (FR-44), аварийный
             режим (M10), таймаут сеанса (M15), недоступная ПС-2 (очередь)
"""
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "stand"))

import mock_core  # noqa: E402
from fw_cli import core, parser, repl, session  # noqa: E402

IFACES = ["eth0", "eth1", "eth2"]


def _wait(pred, timeout=2.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.01)
    return False


class _Stand(unittest.TestCase):
    names = mock_core.SUBSYSTEMS

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = cls._tmp.name
        cls.servers = mock_core.start(cls.dir, cls.names)

    @classmethod
    def tearDownClass(cls):
        for srv in cls.servers.values():
            srv.shutdown()
            srv.server_close()
        cls._tmp.cleanup()

    def setUp(self):
        mock_core.reset_state()
        self.core = core.Core(run_dir=self.dir, ifaces=IFACES, event_retry=False)

    def login(self, uid="admin", pwd="admin123"):
        return self.core.login(uid, pwd, ip="10.0.0.5")

    def run_cmd(self, line, sess, confirm=True, passwords=()):
        pw = list(passwords)
        return self.core.execute(parser.parse(line), sess, confirm=lambda: confirm,
                                 ask_password=lambda _p: pw.pop(0))

    def cli_events(self, code, n=1):
        """События, присланные ядром (поле source ставит CLI; в исходном журнале заглушки его нет)."""
        mine = lambda: [e for e in mock_core.events(code)  # noqa: E731
                        if e.get("src") == "cli" and e.get("source") == "cli"]
        _wait(lambda: len(mine()) >= n, 2.0)
        return mine()


class SessionTest(_Stand):
    def test_login_check_logout(self):
        s = self.login()
        self.assertEqual((s.username, s.role, s.ip), ("admin", "rw", "10.0.0.5"))
        self.assertEqual(mock_core._state["sessions"][s.session_id]["ip"], "10.0.0.5")
        session.check(self.core.path("authd"), s, "rule add")
        session.logout(self.core.path("authd"), s)
        with self.assertRaises(core.protocol.ProtocolError) as cm:
            session.check(self.core.path("authd"), s, "rule list")
        self.assertEqual(cm.exception.code, "M15")

    def test_login_errors_and_downgrade(self):
        with self.assertRaises(core.protocol.ProtocolError) as cm:
            self.login(pwd="wrong-password")
        self.assertEqual(cm.exception.code, "M02")
        self.login()
        second = self.login()
        self.assertEqual((second.role, second.warning), ("ro", "M04"))

    def test_check_extends_session(self):
        s = self.login()
        mock_core.advance_clock(600)
        self.assertFalse(self.run_cmd("rule list", s).error)  # auth.check продлил сеанс
        mock_core.advance_clock(600)
        self.assertFalse(self.run_cmd("whoami", s).error)     # 20 мин с входа, 10 без действий


class AccessTest(_Stand):
    def test_ro_denied_by_authd_m03(self):
        s = self.login("viewer", "viewer123")
        r = self.run_cmd("rule add 10 action=drop", s)
        self.assertEqual((r.code, r.error), ("M03", True))
        e50 = mock_core.events("E50")[-1]                     # E50 регистрирует ПС-5
        self.assertEqual((e50["src"], e50["cmd"], e50["ip"]), ("authd", "rule add", "10.0.0.5"))
        self.assertEqual(self.cli_events("E50", n=0), [])     # CLI E50 больше не пишет
        self.assertEqual(len(mock_core._state["rules"]), 2)
        self.assertFalse(self.run_cmd("rule list", s).error)  # просмотр разрешён

    def test_role_decided_by_authd_not_locally(self):
        s = self.login("viewer", "viewer123")
        s.role = "rw"  # подмена локальной роли ничего не даёт
        self.assertEqual(self.run_cmd("rule add 10 action=drop", s).code, "M03")
        mock_core._state["sessions"][s.session_id]["role"] = "rw"
        s.role = "ro"  # роль в ПС-5 — rw: команда разрешена
        self.assertFalse(self.run_cmd("rule add 10 in=eth0 action=drop", s).error)

    def test_emergency_m10(self):
        s = self.login()
        mock_core.set_broken("/etc/fw/policy.json")
        self.assertEqual(self.run_cmd("rule add 10 action=drop", s).code, "M10")
        self.assertFalse(self.run_cmd("rule list", s).error)
        self.assertTrue(self.core.emergency())

    def test_session_timeout_m15_ends_session(self):
        s = self.login()
        mock_core.advance_clock(901)
        r = self.run_cmd("rule list", s)
        self.assertEqual(r.code, "M15")
        self.assertTrue(r.end_session)

    def test_auth_check_before_each_command_no_ping(self):
        from unittest import mock
        s = self.login()
        real, sent = core.protocol.request, []

        def spy(path, src, dst, cmd, payload=None, *a, **kw):
            sent.append((cmd, (payload or {}).get("cmd")))
            return real(path, src, dst, cmd, payload, *a, **kw)
        with mock.patch.object(core.protocol, "request", spy):  # тот же модуль и в session
            for line in ("rule list", "whoami", "state table"):
                self.run_cmd(line, s)
        checks = [c for name, c in sent if name == "auth.check"]
        self.assertEqual(checks, ["rule list", "whoami", "state table"])
        self.assertNotIn("auth.ping", [name for name, _ in sent])

    def test_unknown_handler_fallback(self):
        s = self.login()
        self.core._handlers.pop("time show")
        r = self.run_cmd("time show", s)
        self.assertTrue(r.error)
        self.assertIn("time show", r.text)


class NoAuthdTest(_Stand):
    names = ("logd", "integrityd", "filter")  # ПС-5 не запущена

    def test_command_rejected_m16(self):
        s = session.Session(session_id="x" * 32, username="admin", role="rw", ip="10.0.0.5")
        for line in ("rule list", "whoami", "rule add 10 in=eth0 action=drop"):
            r = self.run_cmd(line, s)
            self.assertEqual(r.code, "M16", line)
        self.assertEqual(len(mock_core._state["rules"]), 2)


class RuleTest(_Stand):
    def test_list_and_show(self):
        s = self.login()
        out = self.run_cmd("rule list", s).render()
        self.assertIn("accept", out)
        self.assertIn("eth1", out)
        show = self.run_cmd("rule show 1", s).render()
        self.assertIn("hits", show)
        r = self.run_cmd("rule show 9", s)
        self.assertEqual(r.code, "M07")

    def test_add_writes_policy_by_path(self):
        s = self.login()
        r = self.run_cmd("rule add 10 in=eth0 proto=icmp icmp-type=8 action=accept out=eth2 "
                         "comment=\"пинг\"", s)
        self.assertEqual(r.code, "M09", r.text)
        rules = mock_core._state["rules"]
        self.assertEqual([x["id"] for x in rules], [1, 2, 10])
        self.assertEqual(rules[0]["hits"], 7)        # счётчики неизменённых правил сохранены
        self.assertEqual(rules[2]["out_ifaces"], [2])
        path = mock_core._state["last_policy_path"]
        self.assertTrue(os.path.isabs(path))
        self.assertFalse(os.path.exists(path))       # временный файл удалён
        self.assertEqual(self.cli_events("E20")[-1]["rule"], 10)

    def test_add_existing_m07_e43(self):
        s = self.login()
        r = self.run_cmd("rule add 1 action=drop", s)
        self.assertEqual(r.code, "M07")
        self.assertTrue(self.cli_events("E43"))

    def test_add_invalid_m06_e43(self):
        s = self.login()
        r = self.run_cmd("rule add 10 action=accept out=eth9", s)
        self.assertEqual(r.code, "M06")
        self.assertTrue(self.cli_events("E43"))

    def test_goto_and_delete_referenced_m11(self):
        s = self.login()
        self.assertEqual(self.run_cmd("rule add 30 action=drop", s).code, "M09")
        self.assertEqual(self.run_cmd("rule add 10 action=goto to=30", s).code, "M09")
        r = self.run_cmd("rule del 30", s)
        self.assertEqual(r.code, "M11")
        self.assertIn("10", r.text)
        self.assertEqual(self.run_cmd("rule del 10", s).code, "M09")
        self.assertEqual(self.run_cmd("rule del 30", s).code, "M09")
        self.assertTrue(self.cli_events("E22"))

    def test_edit_and_disable(self):
        s = self.login()
        self.assertEqual(self.run_cmd("rule edit 2 dport=5353", s).code, "M09")
        self.assertEqual(mock_core._state["rules"][1]["dport"], 5353)
        self.assertEqual([c["rule_id"] for c in mock_core._state["ct_entries"]], [1])  # FR-23
        self.assertEqual(self.run_cmd("rule disable 1", s).code, "M09")
        self.assertFalse(mock_core._state["rules"][0]["active"])
        self.assertEqual(self.run_cmd("rule enable 1", s).code, "M09")
        self.assertTrue(mock_core._state["rules"][0]["active"])
        self.assertEqual(self.run_cmd("rule edit 99 action=drop", s).code, "M07")
        self.assertEqual(len(self.cli_events("E21", 3)), 3)


class UserSessionTest(_Stand):
    def test_user_add_list_del(self):
        s = self.login()
        r = self.run_cmd("user add oper_1 role=ro", s, passwords=["password1", "password1"])
        self.assertEqual(r.code, "M09", r.text)
        self.assertIn("oper_1", self.run_cmd("user list", s).render())
        r = self.run_cmd("user add oper_2 role=ro", s, passwords=["password1", "password2"])
        self.assertEqual(r.code, "M06")
        r = self.run_cmd("user add oper_3 role=ro", s, passwords=["short"])
        self.assertEqual(r.code, "M06")
        self.assertEqual(self.run_cmd("user del oper_1", s, confirm=False).text,
                         "Операция отменена")
        self.assertIn("oper_1", mock_core._state["users"])
        self.assertEqual(self.run_cmd("user del oper_1", s).code, "M09")
        self.assertNotIn("oper_1", mock_core._state["users"])

    def test_user_edit_and_builtin_admin_m05(self):
        s = self.login()
        self.assertEqual(self.run_cmd("user edit viewer role=rw", s).code, "M09")
        self.assertEqual(self.run_cmd("user edit admin role=ro", s).code, "M05")
        r = self.run_cmd("user edit admin password", s, passwords=["newpass99", "newpass99"])
        self.assertEqual(r.code, "M09")
        self.assertEqual(mock_core._state["users"]["admin"]["password"], "newpass99")
        self.assertNotIn("newpass99", self.run_cmd("user list", s).render())  # FR-37

    def test_session_list_kill(self):
        s = self.login()
        v = self.login("viewer", "viewer123")
        out = self.run_cmd("session list", s).render()
        self.assertIn("viewer", out)
        self.assertIn("IP-адрес", out)
        self.assertIn("10.0.0.5", out)  # IP, с которого пришёл администратор
        self.assertEqual(self.run_cmd("session kill %s" % v.session_id, s).code, "M09")
        with self.assertRaises(core.protocol.ProtocolError):
            session.check(self.core.path("authd"), v, "whoami")

    def test_whoami_help_logout(self):
        s = self.login()
        out = self.run_cmd("whoami", s).render()
        self.assertIn("admin", out)
        self.assertIn("10.0.0.5", out)
        self.assertIn("Правила фильтрации", self.run_cmd("help", s).render())
        self.assertIn("rule add", self.run_cmd("help rule", s).render())
        self.assertEqual(self.run_cmd("help nope", s).code, "M06")
        r = self.run_cmd("logout", s)
        self.assertTrue(r.end_session)
        self.assertEqual(mock_core._state["sessions"], {})


class LogStateTest(_Stand):
    def test_log_events(self):
        s = self.login()
        r = self.run_cmd("log events show code=E01", s)
        self.assertGreaterEqual(len(r.rows), 1)
        self.assertEqual(r.rows[0]["text"], "Вход администратора")
        self.assertIn("Страница 1 из", r.render())
        self.assertEqual(self.run_cmd("log events show code=E37", s).render(), "Записи не найдены")
        self.assertEqual(self.run_cmd('log events show from="2026-10-21 00:00:00" '
                                      'to="2026-10-20 00:00:00"', s).code, "M06")

    def test_state(self):
        s = self.login()
        out = self.run_cmd("state table", s).render()
        self.assertIn("192.168.1.10:40000", out)
        self.assertIn("Клиент (IP:порт)", out)
        self.assertIn("Сервер (IP:порт)", out)
        self.assertIn("ESTABLISHED", out)
        self.assertIn("Контроль состояний", self.run_cmd("state status", s).render())
        self.assertEqual(self.run_cmd("state delete 1", s).code, "M09")
        self.assertEqual(self.run_cmd("state delete 1", s).code, "M13")
        self.assertEqual(self.run_cmd("state delete all", s, confirm=False).text,
                         "Операция отменена")
        self.assertEqual(len(mock_core._state["ct_entries"]), 1)
        self.assertEqual(self.run_cmd("state delete all", s).code, "M09")
        self.assertEqual(self.run_cmd("state table", s).render(), "Записи не найдены")
        self.assertEqual(len(self.cli_events("E35", 2)), 2)
        self.assertEqual(self.run_cmd("state disable", s).code, "M09")
        self.assertTrue(mock_core.events("E15"))


class NoIntegrityNoLogdTest(_Stand):
    names = ("authd", "filter")

    def test_fail_closed_and_event_queue(self):
        s = self.login()
        self.assertTrue(self.core.emergency())                      # ПС-6 не отвечает
        self.assertEqual(self.run_cmd("rule add 10 action=drop", s).code, "M10")
        self.run_cmd("rule list", s)
        self.core.events.send({"code": "E43"})
        self.assertGreater(len(self.core.events), 0)                 # ПС-2 нет — в очереди


class ReplTest(_Stand):
    def test_session_script(self):
        lines = iter(["admin", "admin", "rule list", "", "rule drop 1", "state delete all", "n",
                      "whoami", "exit"])
        secrets = iter(["wrong-password", "admin123"])
        prompts, out = [], []

        def read(p):
            prompts.append(p)
            return next(lines)

        def read_secret(p):
            prompts.append(p)
            return next(secrets)

        rc = repl.run(self.core, read=read, read_secret=read_secret, write=out.append)
        self.assertEqual(rc, 0)
        self.assertEqual(prompts[:2], ["Введите идентификатор: ", "Введите пароль: "])
        self.assertIn("admin@fw[rw]> ", prompts)
        self.assertIn(repl.CONFIRM_PROMPT, prompts)
        text = "\n".join(out)
        self.assertIn("неверный идентификатор или пароль", text)   # M02
        self.assertIn("неизвестная команда", text)                 # M14
        self.assertIn("Операция отменена", text)
        self.assertNotIn("admin123", text)                          # пароль не выводится
        self.assertEqual(len(mock_core._state["ct_entries"]), 2)    # n — без изменений

    def test_eof_logs_out(self):
        def read(p):
            if p.startswith("Введите"):
                return "admin"
            raise EOFError
        rc = repl.run(self.core, read=read, read_secret=lambda p: "admin123", write=lambda s: None)
        self.assertEqual(rc, 0)
        self.assertEqual(mock_core._state["sessions"], {})

    def test_login_unexpected_error_does_not_crash(self):
        def boom(*a, **kw):
            raise AttributeError("module 'socket' has no attribute 'AF_UNIX'")
        self.core.login = boom
        lines = iter(["admin"])
        out = []

        def read(p):
            return next(lines)  # второй запрос идентификатора -> StopIteration -> конец
        with self.assertRaises(StopIteration):
            repl.run(self.core, read=read, read_secret=lambda p: "admin123", write=out.append)
        self.assertIn("внутренняя ошибка CLI (AttributeError)", out[0])

    def test_main_without_unix_sockets(self):
        from unittest import mock
        from fw_cli import __main__ as cli_main
        with mock.patch.object(cli_main, "unix_sockets_available", return_value=False), \
                mock.patch("sys.stderr") as err:
            self.assertEqual(cli_main.main(["--run-dir", self.dir]), 1)
        self.assertIn("Linux", "".join(str(c.args[0]) for c in err.write.call_args_list))

    def test_emergency_prompt(self):
        mock_core.set_broken("/etc/fw/config.json")
        lines = iter(["admin", "exit"])
        prompts = []

        def read(p):
            prompts.append(p)
            return next(lines)
        repl.run(self.core, read=read, read_secret=lambda p: "admin123", write=lambda s: None)
        self.assertIn("admin@fw[EMERGENCY]> ", prompts)


class ExtendedCommandsTest(_Stand):
    """Тесты доработанных команд: log packets, integrity, config (FR-41a), sys/time/subsystem."""

    def setUp(self):
        super().setUp()
        import json as _json
        self._cfg_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._cfg_dir.cleanup)
        d = self._cfg_dir.name
        self.cfg_path = os.path.join(d, "config.json")
        self.pol_path = os.path.join(d, "policy.json")
        self.def_cfg = os.path.join(d, "default_config.json")
        self.def_pol = os.path.join(d, "default_policy.json")
        with open(self.def_cfg, "w", encoding="utf-8") as fh:
            _json.dump({
                "conntrack": {"tcp_syn_timeout_sec": 5, "arp_forwarding": False, "conntrack_enabled": True},
                "logd": {"events_max_bytes": 52428800, "packets_max_bytes": 104857600},
                "integrityd": {"check_period_sec": 60},
                "mgmt": {"ssh_port": 22, "https_port": 8443},
            }, fh)
        with open(self.def_pol, "w", encoding="utf-8") as fh:
            _json.dump({"version": 1, "rules": []}, fh)
        from fw_cli import net as cli_net
        self.core = core.Core(
            run_dir=self.dir, ifaces=IFACES, mgmt=["eth0"], event_retry=False,
            os_net=cli_net.SocketNet(os.path.join(self.dir, "os.sock")),
            config_path=self.cfg_path, policy_path=self.pol_path,
            default_config_path=self.def_cfg, default_policy_path=self.def_pol,
        )

    def test_log_packets_show_and_clear(self):
        s = self.login()
        out = self.run_cmd("log packets show", s).render()
        self.assertIn("192.168.1.10:40000", out)
        self.assertIn("Ethernet/IPv4/ICMP", out)
        out_drop = self.run_cmd("log packets show action=drop", s).render()
        self.assertNotIn("192.168.1.10:40000", out_drop)
        self.assertEqual(self.run_cmd("log packets clear", s, confirm=False).text, "Операция отменена")
        self.assertEqual(self.run_cmd("log packets clear", s, confirm=True).code, "M09")
        self.assertEqual(self.run_cmd("log packets show", s).render(), "Записи не найдены")

    def test_integrity_status_check_restore(self):
        s = self.login()
        self.assertIn("штатный", self.run_cmd("integrity status", s).render())
        self.assertIn("Последняя проверка", self.run_cmd("integrity check", s).render())
        self.assertGreaterEqual(len(mock_core.events("E42")), 1)
        mock_core.set_broken("/etc/fw/policy.json")
        self.assertIn("аварийной поддержки", self.run_cmd("integrity status", s).render())
        self.assertEqual(self.run_cmd("config set tcp_syn_timeout_sec=10", s).code, "M10")
        r = self.run_cmd("integrity restore /etc/fw/policy.json", s)
        self.assertEqual(r.code, "M09")
        self.assertIn("штатный", r.render())

    def test_config_set_show_save_and_apply(self):
        import json as _json
        s = self.login()
        self.assertEqual(self.run_cmd("config show saved", s).code, "M13")
        r = self.run_cmd("config set tcp_syn_timeout_sec=12 arp_forwarding=on integrity_period_sec=120 ssh_port=2222", s)
        self.assertEqual(r.code, "M09")
        self.assertFalse(os.path.exists(self.cfg_path))
        self.assertGreaterEqual(len(self.cli_events("E30")), 1)
        cur = self.run_cmd("config show current", s).render()
        self.assertIn("12", cur)
        self.assertIn("2222", cur)
        self.assertEqual(self.run_cmd("config save", s).code, "M09")
        self.assertTrue(os.path.exists(self.cfg_path))
        self.assertTrue(os.path.exists(self.pol_path))
        with open(self.cfg_path, encoding="utf-8") as fh:
            saved_cfg = _json.load(fh)
        self.assertEqual(saved_cfg["conntrack"]["tcp_syn_timeout_sec"], 12)
        self.assertEqual(saved_cfg["mgmt"]["ssh_port"], 2222)
        self.assertIn("12", self.run_cmd("config show saved", s).render())
        self.assertEqual(self.run_cmd("config apply default", s, confirm=True).code, "M09")
        self.assertEqual(mock_core._state["filter_cfg"]["tcp_syn_timeout_sec"], 5)
        self.assertEqual(mock_core._state["rules"], [])
        self.assertEqual(self.run_cmd("config apply saved", s, confirm=True).code, "M09")
        self.assertEqual(mock_core._state["filter_cfg"]["tcp_syn_timeout_sec"], 12)

    def test_sys_time_subsystem_commands(self):
        s = self.login()
        self.assertIn("fw-stand", self.run_cmd("sys info", s).render())
        subs = self.run_cmd("subsystem list", s).render()
        self.assertIn("filter", subs)
        self.assertIn("работает", subs)
        self.assertEqual(self.run_cmd("time set \"2026-11-25 14:30:00\"", s).code, "M09")
        self.assertIn("2026-11-25 14:30:00", self.run_cmd("time show", s).render())
        self.assertEqual(self.run_cmd("subsystem restart filter", s, confirm=True).code, "M09")
        self.assertEqual(mock_core._state["restarted"], ["filter"])
        self.assertGreaterEqual(len(self.cli_events("E13")), 1)
        self.assertGreaterEqual(len(self.cli_events("E12")), 1)
        r_shut = self.run_cmd("sys shutdown", s, confirm=True)
        self.assertTrue(r_shut.end_session)
        self.assertEqual(mock_core._state["last_power_cmd"], "sys.shutdown")

    def test_sys_selftest_permissions_and_output(self):
        rw = self.login()
        before_pkts = list(mock_core._state["packets"])
        r = self.run_cmd("sys selftest", rw)
        self.assertFalse(r.error)
        out = r.render()
        for tid in ("T1", "T2", "T3", "T4", "T5", "T6"):
            self.assertIn(tid, out)
        self.assertIn("PASS", out)
        self.assertIn("6/6", out)
        self.assertIn("Проверенные пакеты", out)
        self.assertIn("10.10.0.1:41000", out)
        self.assertIn("10.10.0.2:80", out)
        self.assertIn("Eth/IPv4/TCP", out)
        self.assertEqual(mock_core._state["packets"], before_pkts)  # в журнал пакетов не пишутся
        self.assertGreaterEqual(len(self.cli_events("E42")), 1)

        ro = self.login("viewer", "viewer123")
        self.assertEqual(self.run_cmd("sys selftest", ro).code, "M03")

        mock_core.set_broken("/etc/fw/policy.json")
        self.assertEqual(self.run_cmd("sys selftest", rw).code, "M10")


if __name__ == "__main__":
    unittest.main()
