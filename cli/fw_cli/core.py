"""
Система:     ПО межсетевого экрана (ПО МЭ)
Подсистема:  ПС-3 CLI
Модуль:      core
Назначение:  ядро управления, общее для CLI и web: право на каждую команду
             проверяет ПС-5 (auth.check, E50 регистрирует ПС-5), режим — ПС-6
             (M10 по таблице команд); проверка ввода, подтверждение, выполнение
             команд через ПС-1, ПС-2, ПС-5, ПС-6, регистрация E43 и событий
             команд. Политика доступа: рабочая таблица ПС-1 (rule.get);
             rule add/edit/enable/disable/del строят новую таблицу, пишут её во
             временный policy.json и отправляют rule.replace с путём к нему.
             Включены группы rule, user, session, log events/packets, state,
             config, integrity, sys/time/subsystem, if, route, а также whoami,
             help, logout/exit. if ip и route — только для управляющего
             интерфейса (is_mgmt в config.json).
Методы:
  - access_error — код отказа по режиму: None или M10
  - Result — результат команды: код сообщения и/или данные для вывода
  - CommandError — отказ ядра с кодом сообщения (M07, M11, M13, ...)
  - EventQueue — отправка событий в ПС-2 с очередью до 1000 и повтором раз в 5 с
  - load_ifaces — имена интерфейсов из config.json
  - load_mgmt — управляющие интерфейсы из config.json (is_mgmt)
  - Core — ядро: login, logout, emergency, startup_notice, execute
"""
import collections
import json
import os
import threading
from dataclasses import dataclass, field

from fwcommon import codes, protocol

from . import commands, formatter, listener, net, session, validation

EVENT_QUEUE_MAX = 1000     # PROTOCOL.md: очередь событий при недоступной ПС-2
EVENT_RETRY_SEC = 5        # PROTOCOL.md: повтор отправки каждые 5 с
CONFIG_PATHS = ("/etc/fw/config.json",)


def access_error(spec, emergency):
    """Отказ по таблице 7: M10 — команда недоступна в аварийном режиме (FR-49).

    Право роли на команду здесь не проверяется: его решает ПС-5 (auth.check).
    """
    if emergency and not spec.emergency:
        return "M10"
    return None


@dataclass
class Result:
    code: str = None                          # M09, M13, ... или None
    columns: list = field(default_factory=list)
    rows: list = field(default_factory=list)
    text: str = None
    footer: str = None
    error: bool = False
    end_session: bool = False                 # logout / exit / M15

    def render(self):
        """Текст для вывода администратору."""
        if self.columns:
            out = formatter.table(self.columns, self.rows)
            return out + ("\n" + self.footer if self.footer and self.rows else "")
        if self.text is not None:
            return self.text
        return formatter.message(self.code) if self.code else ""


class CommandError(Exception):
    """Отказ ядра управления с кодом сообщения из common/messages.json."""

    def __init__(self, code, **kw):
        self.code = code
        self.message = codes.message_text(code, **kw) if kw else codes.message_text(code)
        super().__init__(self.message)


def _error(code, message, end=False):
    return Result(code=code, text=message, error=True, end_session=end)


class EventQueue:
    """События в ПС-2 (log.write.event). При недоступной ПС-2 — очередь до 1000
    событий (самые старые вытесняются) и повтор отправки каждые 5 с."""

    def __init__(self, path, src, retry=True):
        self.path, self.src = path, src
        self._q = collections.deque(maxlen=EVENT_QUEUE_MAX)
        self._lock = threading.Lock()
        self._timer = None
        self._retry = retry

    def __len__(self):
        return len(self._q)

    def send(self, payload):
        with self._lock:
            self._q.append(payload)
        self.flush()

    def flush(self):
        """Отправить накопленные события по порядку; при ошибке — повтор позже."""
        with self._lock:
            while self._q:
                try:
                    protocol.send_event(self.path, self.src, "logd", "log.write.event", self._q[0])
                except (OSError, ValueError):
                    self._schedule()
                    return
                self._q.popleft()

    def _schedule(self):
        if self._retry and (self._timer is None or not self._timer.is_alive()):
            self._timer = threading.Timer(EVENT_RETRY_SEC, self.flush)
            self._timer.daemon = True
            self._timer.start()


def _config_ifaces(config_path=None):
    for path in ([config_path] if config_path else CONFIG_PATHS):
        try:
            with open(path, encoding="utf-8") as fh:
                return [i for i in json.load(fh).get("ifaces", [])
                        if isinstance(i, dict) and i.get("name")]
        except (OSError, ValueError, AttributeError, TypeError):
            continue
    return []


def load_ifaces(config_path=None):
    """Имена интерфейсов из config.json (порядок задаёт индексы для ПС-1)."""
    return [i["name"] for i in _config_ifaces(config_path)]


def load_mgmt(config_path=None):
    """Управляющие интерфейсы из config.json: is_mgmt (iface_config_t, ТЗ)."""
    return [i["name"] for i in _config_ifaces(config_path) if i.get("is_mgmt")]


_RULE_COLUMNS = [("id", "N"), ("active", "Акт."), ("in", "Вход"), ("src", "Источник"),
                 ("dst", "Получатель"), ("proto", "Протокол"), ("sport", "Порт ист."),
                 ("dport", "Порт пол."), ("action", "Действие"), ("target", "Куда"),
                 ("state", "Сост."), ("log", "Журнал"), ("hits", "Сраб.")]

_STATE_LABELS = [("enabled", "Контроль состояний"), ("active_sessions", "Записей в таблице"),
                 ("max_sessions", "Размер таблицы"), ("arp_forwarding", "Пересылка ARP"),
                 ("emergency_mode", "Аварийный режим"),
                 ("tcp_syn_timeout_sec", "Таймаут TCP SYN, с"),
                 ("tcp_est_timeout_sec", "Таймаут TCP ESTABLISHED, с"),
                 ("tcp_fin_timeout_sec", "Таймаут TCP FIN, с"),
                 ("udp_timeout_no_reply", "Таймаут UDP без ответа, с"),
                 ("udp_timeout_reply", "Таймаут UDP с ответом, с"),
                 ("icmp_timeout_sec", "Таймаут ICMP, с")]


class Core:
    """Ядро управления от имени интерфейса src (cli | web)."""

    def __init__(self, run_dir="/run/fw", ifaces=None, config_path=None, src="cli",
                 page_size=20, policy_dir=None, event_retry=True, inbox=None,
                 mgmt=None, os_net=None, policy_path=None,
                 default_config_path=None, default_policy_path=None):
        self.run_dir = run_dir
        self.config_path = config_path or CONFIG_PATHS[0]
        self.policy_path = policy_path or os.path.join(os.path.dirname(self.config_path), "policy.json")
        self.default_config_path = default_config_path or "/etc/fw/default/config.json"
        self.default_policy_path = default_policy_path or "/etc/fw/default/policy.json"
        # управляющие интерфейсы (if ip и route — только для них) и доступ к сети ОС
        self.mgmt = list(mgmt) if mgmt is not None else load_mgmt(config_path)
        self.net = os_net or net.SystemNet()
        self.inbox = inbox or listener.Inbox()  # входящие emergency.* / session.terminate
        self.src = src
        self.ifaces = list(ifaces) if ifaces is not None else load_ifaces(config_path)
        self.page_size = page_size
        self.policy_dir = policy_dir or run_dir
        self._mgmt_runtime = {}
        self.events = EventQueue(self.path("logd"), src, retry=event_retry)
        self._handlers = {
            "rule list": self._rule_list, "rule show": self._rule_show,
            "rule add": self._rule_add, "rule edit": self._rule_edit,
            "rule enable": self._rule_active, "rule disable": self._rule_active,
            "rule del": self._rule_del,
            "user list": self._user_list, "user add": self._user_add,
            "user edit": self._user_edit, "user del": self._user_del,
            "session list": self._session_list, "session kill": self._session_kill,
            "log events show": self._log_events,
            "log packets show": self._log_packets,
            "log packets clear": self._log_packets_clear,
            "state status": self._state_status, "state table": self._state_table,
            "state enable": self._state_switch, "state disable": self._state_switch,
            "state delete": self._state_delete, "state delete all": self._state_delete_all,
            "config show current": self._config_show_current,
            "config show saved": self._config_show_saved,
            "config save": self._config_save,
            "config apply saved": self._config_apply,
            "config apply default": self._config_apply,
            "config set": self._config_set,
            "if list": self._if_list, "if show": self._if_show,
            "if up": self._if_link, "if down": self._if_link, "if ip": self._if_ip,
            "route list": self._route_list, "route add": self._route_add,
            "route del": self._route_del,
            "sys info": self._sys_info, "sys selftest": self._sys_selftest,
            "time show": self._time_show, "time set": self._time_set,
            "subsystem list": self._subsystem_list, "subsystem restart": self._subsystem_restart,
            "sys reboot": self._sys_power, "sys shutdown": self._sys_power,
            "integrity status": self._integrity_status,
            "integrity check": self._integrity_check,
            "integrity restore": self._integrity_restore,
            "whoami": self._whoami, "help": self._help,
            "logout": self._logout, "exit": self._logout,
        }

    # -- связь с подсистемами ------------------------------------------------

    def path(self, name):
        return os.path.join(self.run_dir, name + ".sock")

    def call(self, dst, cmd, payload=None):
        """Запрос подсистеме; ProtocolError при ошибке или отсутствии ответа (M16)."""
        return protocol.request(self.path(dst), self.src, dst, cmd, payload)["payload"]

    def event(self, code, sess, cmd_name, result="ok", **details):
        """Событие FR-25: код, администратор, IP, результат, имя команды."""
        rec = {"code": code, "actor": sess.username, "source": self.src, "ip": sess.ip,
               "result": result, "cmd": cmd_name}
        rec.update(details)
        self.events.send(rec)

    def login(self, user_id, password, ip=None):
        return session.login(self.path("authd"), user_id, password, self.src, ip)

    def emergency(self):
        """Режим аварийной поддержки по ПС-6. Нет ответа ПС-6 — считается аварийным:
        доступны только просмотр и восстановление, изменения отклоняются (M10).
        Принятое emergency.enter действует сразу, до ответа integrity.status."""
        if self.inbox.emergency:
            return True
        try:
            return self.call("integrityd", "integrity.status").get("mode") != "normal"
        except protocol.ProtocolError:
            return True

    def startup_notice(self):
        """Режим при старте CLI (до входа): текст для администратора или None.

        M08 — ПС-6 сообщила аварийный режим; текст M16 — ПС-6 не отвечает,
        режим считается аварийным; штатный режим — None.
        """
        if self.inbox.emergency:
            return self.inbox.take_notice() or codes.message_text("M08")
        try:
            mode = self.call("integrityd", "integrity.status").get("mode")
        except protocol.ProtocolError as e:
            return e.message
        return None if mode == "normal" else codes.message_text("M08")

    # -- выполнение ----------------------------------------------------------

    def execute(self, cmd, sess, confirm=None, ask_password=None):
        """Выполнить разобранную команду (parser.Command) от имени сеанса sess.

        confirm() -> bool — ответ на «Подтвердите (y/n):»; ask_password(prompt)
        -> str — скрытый ввод пароля. Перед каждой командой — auth.check в ПС-5:
        M03 (E50 регистрирует ПС-5), M15 — сеанс завершён, M16 — ПС-5 не
        отвечает, команда отклоняется. Затем режим ПС-6 (M10). Изменяющая
        команда, завершённая неуспешно по иной причине, — E43 (FR-32).
        """
        spec = cmd.spec
        reason = self.inbox.terminated_reason(sess.session_id)
        if reason is not None:  # session.terminate от ПС-5: сеанс уже завершён
            return _error("M15", codes.message_text("M15", reason=reason), end=True)
        if spec.name not in ("logout", "exit"):  # выход сам обращается к ПС-5
            try:
                session.check(self.path("authd"), sess, spec.name)
            except protocol.ProtocolError as e:
                return _error(e.code, e.message, end=(e.code == "M15"))

        denied = access_error(spec, (not spec.emergency) and self.emergency())
        if denied:
            return _error(denied, codes.message_text(denied))

        handler = self._handlers.get(spec.name)
        if handler is None:
            return _error("M14", "Ошибка: команда «%s» пока не реализована" % spec.name)
        try:
            rules = self._load_rules() if spec.group == "rule" else None
            ids = {r["id"] for r in rules} if rules is not None else ()
            ifaces = self.ifaces + [m for m in self.mgmt if m not in self.ifaces] \
                if spec.group == "if" else self.ifaces
            values = validation.check_command(cmd, ifaces, ids)
            if spec.confirm and not (confirm and confirm()):
                return Result(text="Операция отменена")
            return handler(cmd, sess, values, rules, ask_password)
        except (validation.ValidationError, CommandError, protocol.ProtocolError) as e:
            if spec.rw:
                self.event("E43", sess, spec.name, "fail", reason="%s: %s" % (e.code, e.message))
            return _error(e.code, e.message, end=(e.code == "M15"))

    # -- правила (ПС-1) --------------------------------------------------------

    def _load_rules(self):
        recs = self.call("filter", "rule.get").get("rules", [])
        return sorted((validation.rule_from_filter(r, self.ifaces) for r in recs),
                      key=lambda r: r["id"])

    def _replace(self, rules):
        """Новая таблица -> временный policy.json -> rule.replace с путём к нему."""
        data = {"rules": [validation.rule_to_filter(r, self.ifaces) for r in rules]}
        path = os.path.join(self.policy_dir, "policy.%s.%d.json" % (self.src, os.getpid()))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
            return self.call("filter", "rule.replace", {"path": os.path.abspath(path)})
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    @staticmethod
    def _find(rules, rid):
        for r in rules:
            if r["id"] == rid:
                return r
        raise CommandError("M07", n=rid)

    @staticmethod
    def _without_hits(r):
        return {k: v for k, v in r.items() if k != "hits"}

    def _rule_list(self, cmd, sess, values, rules, ask):
        rows = []
        for r in rules:
            row = dict(r)
            row["target"] = r.get("out") or ("правило %s" % r["to"] if r.get("to") else None)
            rows.append(row)
        return Result(columns=_RULE_COLUMNS, rows=rows)

    def _rule_show(self, cmd, sess, values, rules, ask):
        r = self._find(rules, values["id"])
        keys = ("id",) + commands.RULE_FIELDS + ("hits",)
        return Result(columns=[("field", "Поле"), ("value", "Значение")],
                      rows=[{"field": k, "value": r.get(k)} for k in keys if k in r])

    def _rule_add(self, cmd, sess, values, rules, ask):
        if any(r["id"] == values["id"] for r in rules):
            raise CommandError("M07", n=values["id"])
        self._replace([self._without_hits(r) for r in rules] + [values])
        self.event("E20", sess, cmd.name, rule=values["id"])
        return Result(code="M09")

    def _rule_edit(self, cmd, sess, values, rules, ask):
        rid = int(cmd.args["N"])
        base = self._without_hits(self._find(rules, rid))
        new = validation.validate_rule(rid, cmd.named, self.ifaces,
                                       {r["id"] for r in rules}, base=base)
        self._replace([new if r["id"] == rid else self._without_hits(r) for r in rules])
        self.event("E21", sess, cmd.name, rule=rid)
        return Result(code="M09")

    def _rule_active(self, cmd, sess, values, rules, ask):
        rid = values["id"]
        self._find(rules, rid)
        flag = "yes" if cmd.name == "rule enable" else "no"
        self._replace([dict(self._without_hits(r), active=flag) if r["id"] == rid
                       else self._without_hits(r) for r in rules])
        self.event("E21", sess, cmd.name, rule=rid)
        return Result(code="M09")

    def _rule_del(self, cmd, sess, values, rules, ask):
        rid = values["id"]
        self._find(rules, rid)
        refs = [r["id"] for r in rules if r.get("to") == rid]
        if refs:
            raise CommandError("M11", n=refs[0])  # FR-13: на правило есть переход
        self._replace([self._without_hits(r) for r in rules if r["id"] != rid])
        self.event("E22", sess, cmd.name, rule=rid)
        return Result(code="M09")

    # -- учётные записи и сеансы (ПС-5) --------------------------------------

    def _auth(self, sess, cmd, **payload):
        return self.call("authd", cmd, dict(payload, session_id=sess.session_id))

    def _new_password(self, ask):
        """Пароль скрытым вводом дважды; проверка FR-36. Пароль нигде не выводится."""
        if ask is None:
            raise validation.ValidationError("password", "ввод пароля недоступен")
        pwd = ask("Новый пароль: ")
        validation.validate_account(password=pwd)
        if ask("Повторите пароль: ") != pwd:
            raise validation.ValidationError("password", "одинаковый пароль при повторном вводе")
        return pwd

    def _user_list(self, cmd, sess, values, rules, ask):
        users = self._auth(sess, "user.list").get("users", [])
        return Result(columns=[("id", "Идентификатор"), ("role", "Роль")], rows=users)

    def _user_add(self, cmd, sess, values, rules, ask):
        pwd = self._new_password(ask)
        self._auth(sess, "user.add", id=values["id"], password=pwd, role=values["role"])
        return Result(code="M09")  # E32 регистрирует ПС-5

    def _user_edit(self, cmd, sess, values, rules, ask):
        payload = {"id": values["id"]}
        if values.get("role"):
            payload["role"] = values["role"]
        if values.get("password"):
            payload["password"] = self._new_password(ask)
        self._auth(sess, "user.edit", **payload)
        return Result(code="M09")

    def _user_del(self, cmd, sess, values, rules, ask):
        self._auth(sess, "user.delete", id=values["id"])
        return Result(code="M09")  # E32, E07 регистрирует ПС-5

    def _session_list(self, cmd, sess, values, rules, ask):
        # ip = null у локальной консоли
        items = [dict(it, ip=it.get("ip") or "-")
                 for it in self._auth(sess, "session.list").get("sessions", [])]
        return Result(columns=[("session_id", "ID сеанса"), ("username", "Администратор"),
                               ("role", "Роль"), ("source", "Интерфейс"), ("ip", "IP-адрес"),
                               ("idle_sec", "Бездействие, с"), ("downgraded", "Понижен")],
                      rows=items)

    def _session_kill(self, cmd, sess, values, rules, ask):
        self._auth(sess, "session.kill", target_session_id=values["ID"])
        return Result(code="M09")  # E05 регистрирует ПС-5

    # -- журнал событий (ПС-2) -------------------------------------------------

    def _log_events(self, cmd, sess, values, rules, ask):
        values["page_size"] = self.page_size
        p = self.call("logd", "log.query.events", values)
        rows = []
        for it in p.get("items", []):
            code = it.get("code")
            rows.append(dict(it, text=codes.EVENTS.get(code, "")))
        return Result(columns=[("ts", "Время"), ("code", "Код"), ("text", "Событие"),
                               ("actor", "Инициатор"), ("ip", "IP-адрес"),
                               ("result", "Результат"), ("cmd", "Команда")],
                      rows=rows, footer=formatter.page_footer(values["page"], self.page_size,
                                                               p.get("total", len(rows))))

    @staticmethod
    def _pkt_endpoint(ip, port, mac):
        if ip and str(ip) != "0.0.0.0":
            return "%s:%s" % (ip, port) if port else str(ip)
        return mac or "-"

    def _log_packets(self, cmd, sess, values, rules, ask):
        values["page_size"] = self.page_size
        p = self.call("logd", "log.query.packets", values)
        rows = []
        for it in p.get("items", []):
            outs = [self._iface(o) for o in (it.get("out_ifaces") or []) if o != 255]
            rows.append({
                "ts": it.get("ts"),
                "action": "pass" if it.get("action") in ("accept", 0) else "drop",
                "in_iface": self._iface(it.get("in_iface")),
                "out": outs or "-",
                "rule": it.get("rule_id") or "-",
                "protos": it.get("protos") or "-",
                "src": self._pkt_endpoint(it.get("src_ip"), it.get("sport"), it.get("smac")),
                "dst": self._pkt_endpoint(it.get("dst_ip"), it.get("dport"), it.get("dmac")),
            })
        return Result(columns=[("ts", "Время"), ("action", "Действие"), ("in_iface", "Вход"),
                               ("out", "Выход"), ("rule", "Правило"), ("protos", "Протокол"),
                               ("src", "Источник"), ("dst", "Назначение")],
                      rows=rows, footer=formatter.page_footer(values["page"], self.page_size,
                                                               p.get("total", len(rows))))

    def _log_packets_clear(self, cmd, sess, values, rules, ask):
        self.call("logd", "log.packets.clear", {"actor": {"username": sess.username, "ip": sess.ip}})
        return Result(code="M09")  # E34 регистрирует ПС-2

    # -- конфигурации (ПС-1, ПС-2, ПС-6, файлы /etc/fw/*.json) ---------------

    _FILTER_CFG_KEYS = (
        "tcp_syn_timeout_sec", "tcp_est_timeout_sec", "tcp_fin_timeout_sec",
        "udp_timeout_no_reply", "udp_timeout_reply", "icmp_timeout_sec",
        "state_table_size", "conntrack_enabled", "arp_forwarding",
    )
    _LOGD_CFG_KEYS = ("packets_log_max_mb", "events_log_max_mb")
    _MGMT_CFG_KEYS = ("ssh_port", "https_port")
    _CONFIG_LABELS = (
        ("tcp_syn_timeout_sec", "Таймаут TCP SYN, с"),
        ("tcp_est_timeout_sec", "Таймаут TCP ESTABLISHED, с"),
        ("tcp_fin_timeout_sec", "Таймаут TCP FIN, с"),
        ("udp_timeout_no_reply", "Таймаут UDP без ответа, с"),
        ("udp_timeout_reply", "Таймаут UDP с ответом, с"),
        ("icmp_timeout_sec", "Таймаут ICMP, с"),
        ("state_table_size", "Размер таблицы состояний"),
        ("conntrack_enabled", "Контроль состояний"),
        ("arp_forwarding", "Пересылка ARP"),
        ("ssh_port", "Порт SSH"),
        ("https_port", "Порт HTTPS"),
        ("integrity_period_sec", "Период контроля целостности, с"),
        ("packets_log_max_mb", "Лимит журнала пакетов, МБ"),
        ("events_log_max_mb", "Лимит журнала событий, МБ"),
        ("rules_count", "Количество правил"),
    )

    @staticmethod
    def _read_json_opt(path):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except OSError:
            return None
        except ValueError as e:
            raise CommandError("M16", name=path)

    def _base_config_dict(self):
        data = self._read_json_opt(self.config_path) or self._read_json_opt(self.default_config_path)
        return dict(data) if isinstance(data, dict) else {}

    def _extract_params(self, cfg_dict, rules_count=None):
        ct = cfg_dict.get("conntrack", {})
        lg = cfg_dict.get("logd", {})
        ig = cfg_dict.get("integrityd", {})
        mg = cfg_dict.get("mgmt", {})
        out = {
            "tcp_syn_timeout_sec": ct.get("tcp_syn_timeout_sec", 5),
            "tcp_est_timeout_sec": ct.get("tcp_est_timeout_sec", 3600),
            "tcp_fin_timeout_sec": ct.get("tcp_fin_timeout_sec", 30),
            "udp_timeout_no_reply": ct.get("udp_timeout_no_reply", 15),
            "udp_timeout_reply": ct.get("udp_timeout_reply", 60),
            "icmp_timeout_sec": ct.get("icmp_timeout_sec", 5),
            "state_table_size": ct.get("state_table_size", 65536),
            "conntrack_enabled": ct.get("conntrack_enabled", True),
            "arp_forwarding": ct.get("arp_forwarding", False),
            "ssh_port": mg.get("ssh_port", 22),
            "https_port": mg.get("https_port", cfg_dict.get("web", {}).get("https_port", 8443)),
            "integrity_period_sec": ig.get("check_period_sec", 60),
            "packets_log_max_mb": max(1, int(lg.get("packets_max_bytes", 104857600)) // (1024 * 1024)),
            "events_log_max_mb": max(1, int(lg.get("events_max_bytes", 52428800)) // (1024 * 1024)),
        }
        if rules_count is not None:
            out["rules_count"] = rules_count
        return out

    def _current_params(self):
        params = self._extract_params(self._base_config_dict())
        try:
            fcfg = self.call("filter", "config.get")
        except protocol.ProtocolError:
            st = self.call("filter", "state.status")
            fcfg = {k: st[k] for k in self._FILTER_CFG_KEYS if k in st}
            if "enabled" in st:
                fcfg["conntrack_enabled"] = st["enabled"]
            if "max_sessions" in st:
                fcfg["state_table_size"] = st["max_sessions"]
        for k in self._FILTER_CFG_KEYS:
            if k in fcfg:
                params[k] = fcfg[k]
        for dst, keys in (("logd", self._LOGD_CFG_KEYS), ("integrityd", ("integrity_period_sec",))):
            try:
                res = self.call(dst, "config.get")
                for k in keys:
                    if k in res:
                        params[k] = res[k]
            except protocol.ProtocolError:
                pass
        params.update(self._mgmt_runtime)
        params["rules_count"] = len(self.call("filter", "rule.get").get("rules", []))
        return params

    def _apply_params_to_subsystems(self, params):
        f_pl = {k: params[k] for k in self._FILTER_CFG_KEYS if k in params}
        if f_pl:
            self.call("filter", "config.set", f_pl)
        l_pl = {k: params[k] for k in self._LOGD_CFG_KEYS if k in params}
        if l_pl:
            try:
                self.call("logd", "config.set", l_pl)
            except protocol.ProtocolError:
                pass
        if "integrity_period_sec" in params:
            try:
                self.call("integrityd", "config.set", {"integrity_period_sec": params["integrity_period_sec"]})
            except protocol.ProtocolError:
                pass
        for k in self._MGMT_CFG_KEYS:
            if k in params:
                self._mgmt_runtime[k] = params[k]

    def _config_rows(self, params):
        return Result(columns=[("name", "Параметр"), ("value", "Значение")],
                      rows=[{"name": label, "value": params.get(k)} for k, label in self._CONFIG_LABELS])

    def _config_show_current(self, cmd, sess, values, rules, ask):
        return self._config_rows(self._current_params())

    def _config_show_saved(self, cmd, sess, values, rules, ask):
        cfg = self._read_json_opt(self.config_path)
        pol = self._read_json_opt(self.policy_path)
        if cfg is None and pol is None:
            raise CommandError("M13")
        rcnt = len((pol or {}).get("rules", []))
        return self._config_rows(self._extract_params(cfg or self._base_config_dict(), rules_count=rcnt))

    def _config_set(self, cmd, sess, values, rules, ask):
        f_pl = {k: v for k, v in values.items() if k in self._FILTER_CFG_KEYS}
        l_pl = {k: v for k, v in values.items() if k in self._LOGD_CFG_KEYS}
        if f_pl:
            self.call("filter", "config.set", f_pl)
        if l_pl:
            self.call("logd", "config.set", l_pl)
        if "integrity_period_sec" in values:
            self.call("integrityd", "config.set", {"integrity_period_sec": values["integrity_period_sec"]})
        for k in self._MGMT_CFG_KEYS:
            if k in values:
                self._mgmt_runtime[k] = values[k]
        self.event("E30", sess, cmd.name, **values)
        return Result(code="M09")

    @staticmethod
    def _write_file_safe(path, raw_bytes, default_mode):
        parent = os.path.dirname(os.path.abspath(path))
        if os.access(parent, os.W_OK):
            mode = (os.stat(path).st_mode & 0o777) if os.path.exists(path) else default_mode
            tmp = "%s.tmp.%d" % (path, os.getpid())
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(raw_bytes)
                os.chmod(tmp, mode)
                os.replace(tmp, path)
            except Exception:
                if os.path.exists(tmp):
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                raise
        else:
            # В рабочей системе каталог /etc/fw принадлежит root:fw-mgmt (0750), а файл — fw-cli
            fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw_bytes)

    def _config_save(self, cmd, sess, values, rules, ask):
        params = self._current_params()
        cfg = self._base_config_dict()
        cfg.setdefault("conntrack", {})
        for k in self._FILTER_CFG_KEYS:
            cfg["conntrack"][k] = params[k]
        cfg.setdefault("mgmt", {})
        cfg["mgmt"]["ssh_port"] = params["ssh_port"]
        cfg["mgmt"]["https_port"] = params["https_port"]
        if isinstance(cfg.get("web"), dict):
            cfg["web"]["https_port"] = params["https_port"]
        cfg.setdefault("logd", {})
        cfg["logd"]["packets_max_bytes"] = int(params["packets_log_max_mb"]) * 1024 * 1024
        cfg["logd"]["events_max_bytes"] = int(params["events_log_max_mb"]) * 1024 * 1024
        cfg.setdefault("integrityd", {})
        cfg["integrityd"]["check_period_sec"] = params["integrity_period_sec"]

        recs = self.call("filter", "rule.get").get("rules", [])
        pol_rules = [validation.rule_to_filter(validation.rule_from_filter(r, self.ifaces), self.ifaces)
                     for r in sorted(recs, key=lambda x: x["id"])]
        pol = {"version": 1, "rules": pol_rules}

        cfg_bytes = (json.dumps(cfg, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        pol_bytes = (json.dumps(pol, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

        orig_cfg = None
        if os.path.exists(self.config_path):
            with open(self.config_path, "rb") as fh:
                orig_cfg = fh.read()
        try:
            self._write_file_safe(self.config_path, cfg_bytes, 0o660)
            try:
                self._write_file_safe(self.policy_path, pol_bytes, 0o640)
            except OSError:
                if orig_cfg is not None:
                    self._write_file_safe(self.config_path, orig_cfg, 0o660)
                raise
        except OSError as e:
            err = CommandError("M16", name="ФС")
            err.message = "%s (%s)" % (err.message, e)
            raise err

        self.call("integrityd", "integrity.update_baseline", {})
        self._mgmt_runtime.clear()
        self.event("E31", sess, cmd.name)
        return Result(code="M09")

    def _config_apply(self, cmd, sess, values, rules, ask):
        use_default = cmd.name == "config apply default"
        cfg_src = self.default_config_path if use_default else self.config_path
        pol_src = self.default_policy_path if use_default else self.policy_path
        cfg_dict = self._read_json_opt(cfg_src)
        pol_dict = self._read_json_opt(pol_src)
        if not use_default and cfg_dict is None and pol_dict is None:
            cfg_dict = self._read_json_opt(self.default_config_path)
            pol_dict = self._read_json_opt(self.default_policy_path)
        if cfg_dict is None and pol_dict is None:
            raise CommandError("M13")

        params = self._extract_params(cfg_dict or {})
        self._apply_params_to_subsystems(params)
        raw_rules = (pol_dict or {}).get("rules", [])
        cli_rules = [self._without_hits(validation.rule_from_filter(r, self.ifaces))
                     for r in sorted(raw_rules, key=lambda x: x["id"])]
        self._replace(cli_rules)
        self.event("E31", sess, cmd.name)
        return Result(code="M09")

    # -- контроль состояний (ПС-1) ---------------------------------------------

    def _iface(self, i):
        return self.ifaces[i] if isinstance(i, int) and 0 <= i < len(self.ifaces) else i

    def _state_status(self, cmd, sess, values, rules, ask):
        p = self.call("filter", "state.status")
        return Result(columns=[("name", "Параметр"), ("value", "Значение")],
                      rows=[{"name": label, "value": p.get(k)} for k, label in _STATE_LABELS
                            if k in p])

    def _state_table(self, cmd, sess, values, rules, ask):
        rows = []
        for e in self.call("filter", "state.list").get("entries", []):
            rows.append({"conn_id": e.get("conn_id"), "proto": e.get("proto"),
                         "client": "%s:%s" % (e.get("src_ip"), e.get("sport")),
                         "server": "%s:%s" % (e.get("dst_ip"), e.get("dport")),
                         "state": e.get("state"), "ttl": e.get("expires_in_sec"),
                         "in": self._iface(e.get("in_iface")),
                         "out": [self._iface(i) for i in e.get("out_ifaces", [])],
                         "rule": e.get("rule_id")})
        # FR-44: поля вывода таблицы состояний. Соединение двунаправленное, поэтому
        # стороны — клиент (инициатор, src записи) и сервер (dst), а не отправитель/получатель
        return Result(columns=[("conn_id", "ID"), ("proto", "Протокол"), ("client", "Клиент (IP:порт)"),
                               ("server", "Сервер (IP:порт)"), ("state", "Состояние"),
                               ("ttl", "Осталось, с"), ("in", "Вход"), ("out", "Выход"),
                               ("rule", "Правило")], rows=rows)

    def _state_switch(self, cmd, sess, values, rules, ask):
        self.call("filter", cmd.name.replace(" ", "."))
        return Result(code="M09")  # E14 / E15 регистрирует ПС-1

    def _state_delete(self, cmd, sess, values, rules, ask):
        self.call("filter", "state.delete", {"conn_id": values["conn_id"]})
        self.event("E35", sess, cmd.name, conn_id=values["conn_id"])
        return Result(code="M09")

    def _state_delete_all(self, cmd, sess, values, rules, ask):
        p = self.call("filter", "state.delete_all")
        self.event("E35", sess, cmd.name, deleted=p.get("deleted"))
        return Result(code="M09")

    # -- служебные -------------------------------------------------------------

    # -- интерфейсы и маршруты (ОС) ---------------------------------------------

    _IF_FIELDS = [("name", "Интерфейс"), ("kind", "Управляющий / фильтрующий"),
                  ("state", "Состояние"), ("addr", "IP-адрес"), ("mac", "MAC"),
                  ("rx_bytes", "Принято, байт"), ("tx_bytes", "Передано, байт")]

    def _os(self, fn, *args):
        try:
            return fn(*args)
        except net.NetError as e:
            err = CommandError("M16", name="ОС")
            err.message = "%s (%s)" % (err.message, e)
            raise err

    def _kind(self, name):
        return "управляющий" if name in self.mgmt else "фильтрующий"

    def _mgmt_only(self, field):
        """Отказ M06: операция разрешена только для управляющего интерфейса."""
        return validation.ValidationError(
            field, "только управляющий интерфейс: %s" % (", ".join(self.mgmt) or "не задан"))

    def _links(self):
        known = set(self.ifaces) | set(self.mgmt)
        return [dict(i, kind=self._kind(i["name"])) for i in self._os(self.net.links)
                if i.get("name") in known]

    def _if_list(self, cmd, sess, values, rules, ask):
        rows = [dict(i, addr=i.get("addr") or "-") for i in self._links()]
        if not rows:
            raise CommandError("M13")
        return Result(columns=self._IF_FIELDS, rows=rows)

    def _if_show(self, cmd, sess, values, rules, ask):
        for i in self._links():
            if i["name"] == values["NAME"]:
                return Result(columns=[("field", "Поле"), ("value", "Значение")],
                              rows=[{"field": t, "value": "-" if i.get(k) is None else i[k]}
                                    for k, t in self._IF_FIELDS])
        raise CommandError("M13")

    def _if_link(self, cmd, sess, values, rules, ask):
        self._os(self.net.set_link, values["NAME"], cmd.name == "if up")
        self.event("E33", sess, cmd.name, iface=values["NAME"])
        return Result(code="M09")

    def _if_ip(self, cmd, sess, values, rules, ask):
        if values["NAME"] not in self.mgmt:
            raise self._mgmt_only("ИМЯ")  # IP-адрес задаётся только управляющему интерфейсу
        self._os(self.net.set_addr, values["NAME"], values["ADDR"])
        self.event("E33", sess, cmd.name, iface=values["NAME"], addr=values["ADDR"])
        return Result(code="M09")

    def _route_list(self, cmd, sess, values, rules, ask):
        rows = [dict(r, gw=r.get("gw") or "-", kind=self._kind(r.get("dev")))
                for r in self._os(self.net.routes)]
        if not rows:
            raise CommandError("M13")
        return Result(columns=[("dst", "Сеть"), ("gw", "Шлюз"), ("dev", "Интерфейс"),
                               ("kind", "Управляющий / фильтрующий")], rows=rows)

    def _route_add(self, cmd, sess, values, rules, ask):
        gw = values["GW"]
        mgmt = [i for i in self._links() if i["name"] in self.mgmt and i.get("addr")]
        dev = next((i["name"] for i in mgmt if net.in_subnet(gw, i["addr"])), None)
        if dev is None:  # маршрут возможен только через управляющий интерфейс
            nets = ", ".join("%s (%s)" % (i["name"], i["addr"]) for i in mgmt) or "не задан"
            raise validation.ValidationError("шлюз", "адрес в сети управляющего интерфейса: " + nets)
        self._os(self.net.add_route, values["NET"], gw, dev)
        self.event("E33", sess, cmd.name, dst=values["NET"], gw=gw, dev=dev)
        return Result(code="M09")

    def _route_del(self, cmd, sess, values, rules, ask):
        found = [r for r in self._os(self.net.routes) if r.get("dst") == values["NET"]]
        if not found:
            raise CommandError("M13")
        if any(r.get("dev") not in self.mgmt for r in found):
            raise self._mgmt_only("сеть/маска")
        self._os(self.net.del_route, values["NET"])
        self.event("E33", sess, cmd.name, dst=values["NET"])
        return Result(code="M09")

    # -- система, время, подсистемы, целостность (ТЗ 5.11, 6) ----------------

    def _probe_subsystems(self, sess=None):
        rows = []
        auth_pl = {"session_id": sess.session_id} if sess else {}
        for name, probe in (
            ("filter", lambda: self.call("filter", "stats.get")),
            ("logd", lambda: self.call("logd", "log.query.events", {"page": 1, "page_size": 1})),
            ("authd", lambda: self.call("authd", "session.list", auth_pl)),
            ("integrityd", lambda: self.call("integrityd", "integrity.status")),
        ):
            try:
                res = probe()
                detail = "-"
                if name == "filter":
                    detail = "правил: %s, сеансов: %s" % (res.get("active_rules", 0), res.get("active_sessions", 0))
                elif name == "integrityd":
                    detail = "режим: %s" % ("аварийный" if res.get("mode") != "normal" else "штатный")
                rows.append({"name": name, "status": "работает", "detail": detail})
            except protocol.ProtocolError as e:
                rows.append({"name": name, "status": "недоступна", "detail": e.message})
        rows.append({"name": "cli", "status": "работает", "detail": "текущий сеанс"})
        return rows

    def _subsystem_list(self, cmd, sess, values, rules, ask):
        return Result(columns=[("name", "Подсистема"), ("status", "Состояние"), ("detail", "Сведения")],
                      rows=self._probe_subsystems(sess))

    def _subsystem_restart(self, cmd, sess, values, rules, ask):
        name = values["NAME"]
        self.event("E13", sess, cmd.name, subsystem=name)
        self._os(self.net.restart_subsystem, name)
        self.event("E12", sess, cmd.name, subsystem=name)
        return Result(code="M09")

    def _time_show(self, cmd, sess, values, rules, ask):
        return Result(text="Системное время: %s" % self._os(self.net.get_time))

    def _time_set(self, cmd, sess, values, rules, ask):
        self._os(self.net.set_time, values["datetime"])
        self.event("E33", sess, cmd.name, datetime=values["datetime"])
        return Result(code="M09")

    def _sys_info(self, cmd, sess, values, rules, ask):
        m = self._os(self.net.sys_metrics)
        mode_str = "аварийной поддержки" if self.emergency() else "штатный"
        mem_str = "%s / %s МБ" % (m.get("memory_used_mb"), m.get("memory_mb")) if m.get("memory_mb") else "-"
        up_str = "%s с" % m["uptime_sec"] if m.get("uptime_sec") is not None else "-"
        subs = self._probe_subsystems(sess)
        subs_str = ", ".join("%s:%s" % (s["name"], s["status"]) for s in subs)
        try:
            links_str = ", ".join("%s(%s/%s)" % (i["name"], i.get("state"), i.get("kind"))
                                  for i in self._links()) or "-"
        except CommandError:
            links_str = "-"
        lines = [
            "Узел: %s | CPU: %s | Память: %s | Аптайм: %s" % (
                m.get("hostname", "fw"), m.get("cpu", "-"), mem_str, up_str),
            "Режим работы: %s" % mode_str,
            "Интерфейсы: %s" % links_str,
            "Подсистемы: %s" % subs_str,
        ]
        return Result(text="\n".join(lines))

    def _sys_power(self, cmd, sess, values, rules, ask):
        try:
            self.call("logd", "log.flush", {})
        except protocol.ProtocolError:
            pass
        code = "E11" if cmd.name == "sys reboot" else "E10"
        self.event(code, sess, cmd.name)
        self._os(self.net.reboot if cmd.name == "sys reboot" else self.net.shutdown)
        return Result(code="M09", end_session=True)

    def _sys_selftest(self, cmd, sess, values, rules, ask):
        res = self.call("filter", "selftest.run")
        ok = bool(res.get("ok"))
        passed = res.get("passed", 0)
        total = res.get("total", 0)
        ifaces = ", ".join(res.get("ifaces") or []) or "-"
        rows = []
        for t in res.get("tests") or []:
            rows.append({
                "id": t.get("id", "?"),
                "name": t.get("name", ""),
                "status": "PASS" if t.get("ok") else "FAIL",
                "detail": t.get("detail", ""),
            })
        summary = "Автотесты: %s/%s пройдено (порты: %s)" % (passed, total, ifaces)
        self.event("E42", sess, cmd.name, "ok" if ok else "fail",
                   passed=passed, total=total, details=summary)

        parts = [
            formatter.table(
                [("id", "Тест"), ("name", "Проверка"), ("status", "Результат"), ("detail", "Подробности")],
                rows,
            ),
            summary,
        ]
        packets = res.get("packets") or []
        if packets:
            pkt_rows = [{
                "test": p.get("test", "?"),
                "action": p.get("action", "-"),
                "in_iface": p.get("in_iface", "-"),
                "out": p.get("out", "-"),
                "rule": p.get("rule_id") or "-",
                "protos": p.get("protos", "-"),
                "src": p.get("src", "-"),
                "dst": p.get("dst", "-"),
                "smac": p.get("smac", "-"),
                "note": p.get("note", ""),
            } for p in packets]
            parts.append("")
            parts.append("Проверенные пакеты (записаны в журнал пакетов):")
            parts.append(formatter.table(
                [("test", "Тест"), ("action", "Действие"), ("in_iface", "Вход"),
                 ("out", "Выход"), ("rule", "Правило"), ("protos", "Протокол"),
                 ("src", "Источник"), ("dst", "Назначение"), ("smac", "MAC ист."),
                 ("note", "Примечание")],
                pkt_rows,
            ))
        return Result(text="\n".join(parts), error=not ok)

    @staticmethod
    def _format_integrity(res):
        mode = "штатный" if res.get("mode") == "normal" else "аварийной поддержки"
        lines = ["Режим: %s" % mode]
        if res.get("last_check_ts"):
            lines.append("Последняя проверка: %s" % res["last_check_ts"])
        if res.get("baseline_error"):
            lines.append("Ошибка эталонов: %s" % res["baseline_error"])
        files = res.get("files") or []
        if files:
            lines.append(formatter.table([("path", "Файл"), ("status", "Статус")], files))
        errs = res.get("errors") or []
        if errs:
            lines.append(formatter.table([("path", "Файл"), ("reason", "Причина")], errs))
        return Result(text="\n".join(lines))

    def _integrity_status(self, cmd, sess, values, rules, ask):
        return self._format_integrity(self.call("integrityd", "integrity.status"))

    def _integrity_check(self, cmd, sess, values, rules, ask):
        return self._format_integrity(self.call("integrityd", "integrity.check"))

    def _integrity_restore(self, cmd, sess, values, rules, ask):
        res = self.call("integrityd", "integrity.restore", {"file": values["file"]})
        if res.get("mode") == "normal" and self.inbox.emergency:
            self.inbox.emergency = False
            self.inbox.notice = None
        out = self._format_integrity(res)
        return Result(code="M09", text="%s\n%s" % (formatter.message("M09"), out.text))

    def _whoami(self, cmd, sess, values, rules, ask):
        return Result(text="Идентификатор: %s\nРоль: %s\nИнтерфейс: %s\nIP-адрес: %s" % (
            sess.username, sess.role, sess.source, sess.ip or "локальная консоль"))

    def _help(self, cmd, sess, values, rules, ask):
        group = cmd.args.get("GROUP")
        text = commands.help_text(group)
        if text is None:
            raise validation.ValidationError("группа", ", ".join(commands.groups()))
        return Result(text=text)

    def _logout(self, cmd, sess, values, rules, ask):
        try:
            session.logout(self.path("authd"), sess)
        except protocol.ProtocolError:
            pass  # сеанс уже завершён или ПС-5 не отвечает — локально всё равно выходим
        return Result(code="M09", end_session=True)  # M15 — только для принудительного завершения
