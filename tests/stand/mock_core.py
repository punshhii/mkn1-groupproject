"""
Система:     ПО межсетевого экрана (ПО МЭ)
Подсистема:  тестовый стенд (tests/stand)
Модуль:      mock_core
Назначение:  заглушки подсистем, к которым обращаются ПС-3 CLI и ПС-4 web:
             ПС-5 authd, ПС-2 logd, ПС-6 integrityd, ПС-1 filter, а также «os»
             (интерфейсы и маршруты ОС для групп if и route). Работают на
             том же кодеке (fwcommon.protocol.serve), что и боевые подсистемы.
             Контракты: authd — authd/README.md (ветка authd/stubs); filter —
             filter/src/control.c (ветка filtration), rule.replace — по ТЗ
             (путь к подготовленному policy.json); logd — logd/fw_logd/query.py;
             integrityd — integrityd/README.md. События, которые порождают
             заглушки и которые присылают клиенты (log.write.event), попадают
             в общий журнал заглушки и доступны через log.query.events.
             ПС-6 рассылает emergency.enter / emergency.exit, ПС-5 —
             session.terminate на сокеты клиентов cli.sock / web.sock.
             Заглушка для стенда: не для продуктивной эксплуатации.
Методы:
- reset_state — исходное состояние всех заглушек (для тестов)
- advance_clock — сдвинуть часы заглушки (проверка таймаутов и блокировок)
- set_broken — пометить контролируемый файл повреждённым (аварийный режим, emergency.enter)
- restore_all — восстановить все файлы (штатный режим, emergency.exit)
- events — события, накопленные заглушкой
- notified — уведомления, отправленные ПС-3 / ПС-4
- build_handlers — таблица обработчиков подсистемы: cmd -> handler
- with_delay — обработчик подсистемы с искусственной задержкой ответа
- start — поднять серверы подсистем в каталоге сокетов
- main — разбор аргументов командной строки
Запуск:  python3 tests/stand/mock_core.py /tmp/fw [--only authd,logd] [--delay СЕК]
         (сокеты /tmp/fw/authd.sock, logd.sock, integrityd.sock, filter.sock)
"""
import argparse
import copy
import json
import os
import re
import secrets
import signal
import sys
import threading
import time

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "common"))

from fwcommon import codes, protocol  # noqa: E402

SUBSYSTEMS = ("authd", "logd", "integrityd", "filter", "os")
CLIENTS = ("cli", "web")    # получатели emergency.* и session.terminate

SESSION_TIMEOUT_SEC = 900   # FR-35: 15 минут бездействия
LOGIN_MAX_ATTEMPTS = 5      # FR-31
LOGIN_BLOCK_SEC = 60        # FR-31
BUILTIN_ADMIN = "admin"     # FR-33

# Пароли заглушки удовлетворяют FR-36 (не менее 8 символов)
_USERS = {"admin": ("admin123", "rw"), "viewer": ("viewer123", "ro")}

# Команды, не изменяющие состояние (для auth.check): имена CLI через пробел и
# протокольные через точку, как roles.READ_ONLY_COMMANDS в authd (ветка
# authd/stubs). Всё, чего нет в списке, в том числе неизвестное, требует rw.
READ_ONLY_CMDS = {
    "help", "whoami", "logout", "exit",
    "auth.login", "auth.logout", "auth.ping", "auth.check",
    "user list", "user.list", "session list", "session.list",
    "rule list", "rule show", "rule.get", "rule.list", "rule.show",
    "state status", "state table", "state.status", "state.list", "state.table", "stats.get",
    "log events show", "log packets show", "log.query.events", "log.query.packets",
    "log.events.show", "log.packets.show",
    "config show current", "config show saved", "config.show", "config.show.current",
    "config.show.saved",
    "if list", "if show", "if.list", "if.show", "route list", "route.list",
    "time show", "time.show", "sys info", "sys.info", "subsystem list", "subsystem.list",
    "integrity status", "integrity.status",
}

_ID_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

_lock = threading.RLock()
_state = {}


def _initial_state():
    return {
        "clock_offset": 0.0,
        "users": {u: {"password": p, "role": r} for u, (p, r) in _USERS.items()},
        "sessions": {},          # session_id -> {username, role, source, last, downgraded}
        "fails": {},             # id -> {"count": N, "locked_until": t}
        "notified": [],          # уведомления ПС-3 / ПС-4: emergency.*, session.terminate
        # «ОС» стенда: eth0 — управляющий (адрес и маршруты), eth1, eth2 — фильтрующие
        "net": {
            "links": {
                "eth0": {"state": "up", "addr": "192.168.1.1/24", "mac": "52:54:00:00:00:01",
                         "rx_bytes": 120400, "tx_bytes": 98300},
                "eth1": {"state": "up", "addr": None, "mac": "52:54:00:00:00:02",
                         "rx_bytes": 5400, "tx_bytes": 7100},
                "eth2": {"state": "down", "addr": None, "mac": "52:54:00:00:00:03",
                         "rx_bytes": 0, "tx_bytes": 0},
            },
            "routes": [
                {"dst": "default", "gw": "192.168.1.254", "dev": "eth0"},
                {"dst": "192.168.1.0/24", "gw": None, "dev": "eth0"},
                {"dst": "10.10.0.0/16", "gw": None, "dev": "eth1"},
            ],
        },
        "events": [
            {"ts": "2026-10-20 09:00:00", "code": "E01", "actor": "admin", "src": "authd"},
            {"ts": "2026-10-20 09:05:12", "code": "E20", "actor": "admin", "src": "cli"},
            {"ts": "2026-10-20 09:07:40", "code": "E03", "actor": "viewer", "src": "authd"},
        ],
        "packets": [
            {"ts": "2026-10-20 10:00:00", "action": "accept", "in_iface": "eth0",
             "out_ifaces": ["eth1"], "rule_id": 1, "conn_id": 1, "protos": "Ethernet/IPv4/TCP",
             "smac": "AA:BB:CC:DD:EE:01", "dmac": "AA:BB:CC:DD:EE:02",
             "src_ip": "192.168.1.10", "dst_ip": "192.168.2.10", "sport": 40000, "dport": 80},
            {"ts": "2026-10-20 10:00:05", "action": "drop", "in_iface": "eth1",
             "out_ifaces": [], "rule_id": 0, "conn_id": 0, "protos": "Ethernet/IPv4/ICMP",
             "smac": "AA:BB:CC:DD:EE:02", "dmac": "AA:BB:CC:DD:EE:01",
             "src_ip": "192.168.2.10", "dst_ip": "192.168.1.10", "icmp_type": 8, "icmp_code": 0},
        ],
        "rules": [               # как rule.get ПС-1, с полем hits
            {"id": 1, "active": True, "action": "accept", "in_iface": 0, "out_ifaces": [1],
             "proto": "tcp", "dport": 80, "conntrack": True, "log": True, "hits": 7},
            {"id": 2, "active": True, "action": "accept", "in_iface": 0, "out_ifaces": [1],
             "proto": "udp", "dport": 53, "conntrack": True, "log": False, "hits": 3},
        ],
        "last_policy_path": None,
        "ct_enabled": True,
        "ct_entries": [
            {"conn_id": 1, "proto": "tcp", "src_ip": "192.168.1.10", "dst_ip": "192.168.2.10",
             "sport": 40000, "dport": 80, "state": "ESTABLISHED", "in_iface": 0,
             "out_ifaces": [1], "rule_id": 1, "expires_in_sec": 3540},
            {"conn_id": 2, "proto": "udp", "src_ip": "192.168.1.11", "dst_ip": "8.8.8.8",
             "sport": 53000, "dport": 53, "state": "CONNECTED", "in_iface": 0,
             "out_ifaces": [1], "rule_id": 2, "expires_in_sec": 42},
        ],
        "integrity": {
            "mode": "normal",
            "last_check_ts": "2026-10-20 09:00:00",
            "files": {"/etc/fw/config.json": "ok", "/etc/fw/policy.json": "ok",
                      "/etc/fw/accounts.json": "ok", "/usr/lib/fw/bin/fw-filter": "ok"},
        },
    }


def reset_state():
    """Исходное состояние всех заглушек."""
    with _lock:
        _state.clear()
        _state.update(_initial_state())


def advance_clock(sec):
    """Сдвинуть часы заглушки вперёд на sec секунд."""
    with _lock:
        _state["clock_offset"] += sec


def set_broken(path):
    """Пометить контролируемый файл повреждённым: ПС-6 переходит в аварийный режим (E40)."""
    with _lock:
        _state["integrity"]["files"][path] = "mismatch"
        if _state["integrity"]["mode"] != "emergency":
            _state["integrity"]["mode"] = "emergency"
            for dst in CLIENTS:  # обеим подсистемам всегда (integrityd/README.md)
                _notify(dst, "emergency.enter",
                        {"error_code": "M08", "error_message": _m("M08")})
        _emit("integrityd", "E40", file=path)


def restore_all():
    """Восстановить все контролируемые файлы (как integrity.restore all)."""
    return _h_integrity_restore({"payload": {"file": "all"}})


def events(code=None):
    """События, накопленные заглушкой (по желанию — только с кодом code)."""
    with _lock:
        return [e for e in _state["events"] if code is None or e["code"] == code]


def notified(cmd=None):
    """Уведомления, отправленные ПС-3 / ПС-4 (по желанию — только команда cmd)."""
    with _lock:
        return [n for n in _state["notified"] if cmd is None or n["cmd"] == cmd]


def _now():
    return time.monotonic() + _state["clock_offset"]


def _wall():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _emit(src, code, **details):
    """Записать событие в журнал заглушки (как log.write.event в ПС-2)."""
    rec = {"ts": _wall(), "code": code, "src": src}
    rec.update(details)
    _state["events"].append(rec)


_run_dir = [None]  # каталог сокетов из start: туда уходят уведомления клиентам


def _notify(dst, cmd, payload=None):
    """Уведомить ПС-3 / ПС-4 (dst = cli | web) запросом с ответом, в фоне.

    Отправитель — ПС-6 для emergency.*, ПС-5 для session.terminate. Нет
    получателя (CLI не запущен) — уведомление теряется: клиент узнает режим
    через integrity.status, а завершение сеанса — по M15.
    """
    if dst not in CLIENTS:
        return
    src = "integrityd" if cmd.startswith("emergency.") else "authd"
    _state["notified"].append({"src": src, "dst": dst, "cmd": cmd, "payload": payload or {}})
    if _run_dir[0] is None:
        return
    path = os.path.join(_run_dir[0], dst + ".sock")

    def send():
        try:
            protocol.request(path, src, dst, cmd, payload or {})
        except Exception:
            pass
    threading.Thread(target=send, daemon=True).start()


def _terminate(sid, s, reason):
    """ПС-5: сеанс завершён (сброс, удаление учётной записи, бездействие) — session.terminate клиенту."""
    _notify(s.get("source"), "session.terminate", {"session_id": sid, "reason": reason})


def _m(code, **kw):
    return codes.message_text(code, **kw) if kw else codes.message_text(code)


def _err(code, payload=None, **kw):
    return ("error", payload or {}, code, _m(code, **kw))


def _ok(payload=None):
    return ("ok", payload or {}, None, None)


def _bad(field, allowed):
    return _err("M06", field=field, allowed=allowed)


# --------------------------------------------------------------------------
# ПС-5 authd
# --------------------------------------------------------------------------

def _session(p):
    """Сеанс по session_id; (session, None) или (None, ответ M15)."""
    sid = p.get("session_id")
    s = _state["sessions"].get(sid) if isinstance(sid, str) else None
    if s is None:
        return None, _err("M15", reason="сеанс не найден")
    if _now() - s["last"] > SESSION_TIMEOUT_SEC:
        del _state["sessions"][sid]
        _emit("authd", "E07", actor=s["username"], reason="бездействие")
        _terminate(sid, s, "бездействие более 15 минут")
        return None, _err("M15", reason="бездействие более 15 минут")
    return s, None


def _expire_sessions():
    """Удалить сеансы, бездействующие дольше 15 минут (FR-35), с событием E07."""
    now = _now()
    for sid, s in list(_state["sessions"].items()):
        if now - s["last"] > SESSION_TIMEOUT_SEC:
            del _state["sessions"][sid]
            _emit("authd", "E07", actor=s["username"], reason="бездействие")
            _terminate(sid, s, "бездействие более 15 минут")


def _need(msg, rw):
    """Проверить сеанс и, если rw, роль «чтение/запись»; иначе M15 / M03 (E50)."""
    s, e = _session(msg["payload"])
    if e:
        return None, e
    if rw and s["role"] != "rw":
        _emit("authd", "E50", actor=s["username"], cmd=msg["cmd"])
        return None, _err("M03")
    return s, None


def _h_auth_login(msg):
    p = msg["payload"]
    uid, pwd = p.get("id"), p.get("password")
    if not isinstance(uid, str) or not isinstance(pwd, str):
        return _err("M02")
    with _lock:
        f = _state["fails"].setdefault(uid, {"count": 0, "locked_until": 0.0})
        if f["locked_until"] > _now():
            return _err("M12")
        user = _state["users"].get(uid)
        if user is None or user["password"] != pwd:
            f["count"] += 1
            _emit("authd", "E03", actor=uid)
            if f["count"] >= LOGIN_MAX_ATTEMPTS:
                f["count"] = 0
                f["locked_until"] = _now() + LOGIN_BLOCK_SEC
                _emit("authd", "E06", actor=uid)
                return _err("M12")
            return _err("M02")
        f["count"] = 0
        role, downgraded = user["role"], False
        _expire_sessions()  # истёкший rw-сеанс не мешает новому входу
        if role == "rw" and any(s["role"] == "rw" for s in _state["sessions"].values()):
            role, downgraded = "ro", True  # FR-34
            _emit("authd", "E04", actor=uid)
        sid = secrets.token_hex(16)
        _state["sessions"][sid] = {"username": uid, "role": role, "last": _now(),
                                   "source": p.get("source", msg["src"]),
                                   "ip": p.get("ip"), "downgraded": downgraded}
        _emit("authd", "E01", actor=uid, source=p.get("source", msg["src"]))
    out = {"session_id": sid, "username": uid, "role": role, "downgraded": downgraded}
    if downgraded:
        out.update(warning="M04", warning_message=_m("M04"))
    return _ok(out)


def _h_auth_logout(msg):
    with _lock:
        s, e = _session(msg["payload"])
        if e:
            return e
        del _state["sessions"][msg["payload"]["session_id"]]
        _emit("authd", "E02", actor=s["username"])
    return _ok({"status": "logged_out"})


def _h_auth_ping(msg):
    with _lock:
        s, e = _session(msg["payload"])
        if e:
            return e
        s["last"] = _now()
    return _ok({"status": "pong"})


def _h_auth_check(msg):
    with _lock:
        s, e = _session(msg["payload"])
        if e:
            return e
        cmd = msg["payload"].get("cmd")
        if not isinstance(cmd, str) or not cmd:
            return _bad("cmd", "имя команды")
        s["last"] = _now()  # auth.check продлевает сеанс (FR-37a)
        if s["role"] != "rw" and cmd.strip() not in READ_ONLY_CMDS:
            _emit("authd", "E50", actor=s["username"], cmd=cmd, ip=s.get("ip"))
            return _err("M03", {"allowed": False})
    return _ok({"allowed": True})


def _h_user_list(msg):
    with _lock:
        _, e = _need(msg, rw=False)
        if e:
            return e
        users = [{"id": u, "role": v["role"]} for u, v in sorted(_state["users"].items())]
    return _ok({"users": users})


def _check_password(pwd):
    if not isinstance(pwd, str) or not 8 <= len(pwd) <= 128:
        return _bad("password", "не менее 8 символов")
    return None


def _h_user_add(msg):
    p = msg["payload"]
    with _lock:
        s, e = _need(msg, rw=True)
        if e:
            return e
        uid = p.get("id")
        if not isinstance(uid, str) or not _ID_RE.match(uid):
            return _bad("id", "от 3 до 32 символов: латиница, цифры, «_»")
        if uid in _state["users"]:
            return _bad("id", "уникальный идентификатор")
        e = _check_password(p.get("password"))
        if e:
            return e
        if p.get("role") not in ("rw", "ro"):
            return _bad("role", "rw, ro")
        _state["users"][uid] = {"password": p["password"], "role": p["role"]}
        _emit("authd", "E32", actor=s["username"], target=uid, op="add")
    return _ok()


def _h_user_edit(msg):
    p = msg["payload"]
    with _lock:
        s, e = _need(msg, rw=True)
        if e:
            return e
        uid = p.get("id")
        user = _state["users"].get(uid)
        if user is None:
            return _bad("id", "существующий идентификатор")
        role, pwd = p.get("role"), p.get("password")
        if role is not None:
            if role not in ("rw", "ro"):
                return _bad("role", "rw, ro")
            if uid == BUILTIN_ADMIN and role != "rw":
                return _err("M05")
        if pwd is not None:
            e = _check_password(pwd)
            if e:
                return e
        if role is not None:
            user["role"] = role
        if pwd is not None:
            user["password"] = pwd
        _emit("authd", "E32", actor=s["username"], target=uid, op="edit")
    return _ok()


def _h_user_delete(msg):
    with _lock:
        s, e = _need(msg, rw=True)
        if e:
            return e
        uid = msg["payload"].get("id")
        if uid == BUILTIN_ADMIN:
            return _err("M05")
        if uid not in _state["users"]:
            return _bad("id", "существующий идентификатор")
        del _state["users"][uid]
        for sid in [k for k, v in _state["sessions"].items() if v["username"] == uid]:
            _terminate(sid, _state["sessions"].pop(sid), "учётная запись удалена")
            _emit("authd", "E07", actor=uid, reason="учётная запись удалена")
        _emit("authd", "E32", actor=s["username"], target=uid, op="delete")
    return _ok()


def _h_session_list(msg):
    with _lock:
        s, e = _need(msg, rw=False)
        if e:
            return e
        _expire_sessions()
        now = _now()
        # Полный session_id видит только rw (нужен для session.kill); для ro он
        # маскируется, иначе ro мог бы подставить чужой rw-сеанс (как в authd)
        show = (lambda sid: sid) if s["role"] == "rw" else (lambda sid: sid[:8] + "…")
        items = [{"session_id": show(sid), "username": v["username"], "role": v["role"],
                  "source": v["source"], "ip": v.get("ip"),
                  "idle_sec": int(now - v["last"]),
                  "downgraded": v["downgraded"]}
                 for sid, v in _state["sessions"].items()]
    return _ok({"sessions": items})


def _h_session_kill(msg):
    with _lock:
        s, e = _need(msg, rw=True)
        if e:
            return e
        target = msg["payload"].get("target_session_id")
        victim = _state["sessions"].pop(target, None) if isinstance(target, str) else None
        if victim is None:
            return _err("M13")
        _emit("authd", "E05", actor=s["username"], target=victim["username"])
        _terminate(target, victim, "сеанс сброшен администратором %s" % s["username"])
    return _ok({"killed": target})


# --------------------------------------------------------------------------
# ПС-2 logd
# --------------------------------------------------------------------------

def _h_log_write_event(msg):
    p = msg["payload"]
    with _lock:
        rec = {"ts": _wall(), "src": msg["src"]}
        rec.update({k: v for k, v in p.items() if k != "ts"})
        rec.setdefault("code", None)
        _state["events"].append(rec)
    return _ok()


def _page(p):
    page, size = p.get("page", 1), p.get("page_size", 20)
    if not isinstance(page, int) or isinstance(page, bool) or page < 1:
        return None, _bad("page", "целое число не меньше 1")
    if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= 1000:
        return None, _bad("page_size", "от 1 до 1000")
    return (page, size), None


def _interval(p):
    """Проверка from_ts / to_ts в формате «ГГГГ-ММ-ДД чч:мм:сс»; начало не позже конца."""
    for k in ("from_ts", "to_ts"):
        v = p.get(k)
        if v is not None and (not isinstance(v, str) or not _TS_RE.match(v)):
            return _bad(k, "ГГГГ-ММ-ДД чч:мм:сс")
    if p.get("from_ts") and p.get("to_ts") and p["from_ts"] > p["to_ts"]:
        return _bad("from_ts", "начало интервала не позже конца")
    return None


def _in_interval(ts, p):
    return (not p.get("from_ts") or ts >= p["from_ts"]) and (not p.get("to_ts") or ts <= p["to_ts"])


def _paged(items, page, size):
    """От новых к старым; пустая выборка — items=[] (клиент выводит M13)."""
    # при равном времени более позднее по порядку записи — новее
    items = [r for _, r in sorted(enumerate(items), key=lambda x: (x[1]["ts"], x[0]),
                                  reverse=True)]
    return _ok({"items": items[(page - 1) * size: page * size], "total": len(items)})


def _h_log_query_events(msg):
    p = msg["payload"]
    pg, e = _page(p)
    if e:
        return e
    e = _interval(p)
    if e:
        return e
    with _lock:
        items = [dict(r) for r in _state["events"]
                 if (not p.get("event_code") or r.get("code") == p["event_code"])
                 and _in_interval(r["ts"], p)]
    return _paged(items, *pg)


_PACKET_KEYS = ("action", "in_iface", "rule_id", "smac", "dmac",
                "src_ip", "dst_ip", "sport", "dport")


def _h_log_query_packets(msg):
    p = msg["payload"]
    pg, e = _page(p)
    if e:
        return e
    e = _interval(p)
    if e:
        return e
    if p.get("action") not in (None, "accept", "drop"):
        return _bad("action", "accept, drop")
    with _lock:
        items = [dict(r) for r in _state["packets"]
                 if all(p.get(k) is None or r.get(k) == p[k] for k in _PACKET_KEYS)
                 and (p.get("out_iface") is None or p["out_iface"] in r["out_ifaces"])
                 and _in_interval(r["ts"], p)]
    return _paged(items, *pg)


def _h_log_packets_clear(msg):
    with _lock:
        n = len(_state["packets"])
        _state["packets"].clear()
    return _ok({"deleted": n})


def _h_log_flush(msg):
    return _ok({"flushed": True})


def _h_log_config_get(msg):
    with _lock:
        c = _state.setdefault("logd_cfg", {"events_log_max_mb": 50, "packets_log_max_mb": 100})
        return _ok({"events_log_max_mb": c["events_log_max_mb"],
                    "packets_log_max_mb": c["packets_log_max_mb"],
                    "events_max_bytes": c["events_log_max_mb"] * 1024 * 1024,
                    "packets_max_bytes": c["packets_log_max_mb"] * 1024 * 1024})


def _h_log_config_set(msg):
    p = msg["payload"]
    with _lock:
        c = _state.setdefault("logd_cfg", {"events_log_max_mb": 50, "packets_log_max_mb": 100})
        for k, hi in (("events_log_max_mb", 1024), ("packets_log_max_mb", 2048)):
            if k in p:
                v = p[k]
                if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= hi:
                    return _bad(k, "1–%d" % hi)
                c[k] = v
        return _h_log_config_get(msg)


# --------------------------------------------------------------------------
# ПС-6 integrityd
# --------------------------------------------------------------------------

def _integrity_view():
    st = _state["integrity"]
    return {"mode": st["mode"], "last_check_ts": st["last_check_ts"],
            "files": [{"path": k, "status": v} for k, v in sorted(st["files"].items())]}


def _h_integrity_status(msg):
    with _lock:
        return _ok(_integrity_view())


def _h_integrity_check(msg):
    with _lock:
        st = _state["integrity"]
        st["last_check_ts"] = _wall()
        broken = [k for k, v in st["files"].items() if v != "ok"]
        _emit("integrityd", "E42", result="нарушена" if broken else "успешно")
        return _ok(_integrity_view())


def _h_integrity_restore(msg):
    f = msg["payload"].get("file")
    with _lock:
        files = _state["integrity"]["files"]
        if f != "all" and f not in files:
            return _bad("file", "контролируемый файл или all")
        for k in (files if f == "all" else [f]):
            files[k] = "ok"
        if all(v == "ok" for v in files.values()) and _state["integrity"]["mode"] != "normal":
            _state["integrity"]["mode"] = "normal"
            for dst in CLIENTS:
                _notify(dst, "emergency.exit")
            _emit("integrityd", "E41")
        return _ok(_integrity_view())


def _h_integrity_update_baseline(msg):
    return _ok({"updated": True})


def _h_integrity_config_get(msg):
    with _lock:
        return _ok({"integrity_period_sec": _state.setdefault("integrity_period_sec", 60)})


def _h_integrity_config_set(msg):
    p = msg["payload"]
    v = p.get("integrity_period_sec")
    if not isinstance(v, int) or isinstance(v, bool) or not 10 <= v <= 3600:
        return _bad("integrity_period_sec", "10–3600")
    with _lock:
        _state["integrity_period_sec"] = v
    return _ok({"integrity_period_sec": v})


# --------------------------------------------------------------------------
# ПС-1 filter
# --------------------------------------------------------------------------

def _h_if_list(msg):
    with _lock:
        return _ok({"ifaces": [dict(v, name=k) for k, v in _state["net"]["links"].items()]})


def _link(msg):
    name = msg["payload"].get("name")
    return name, _state["net"]["links"].get(name)


def _h_if_updown(msg):
    with _lock:
        name, link = _link(msg)
        if link is None:
            return _bad("name", ", ".join(_state["net"]["links"]))
        link["state"] = "up" if msg["cmd"] == "if.up" else "down"
    return _ok()


def _h_if_ip(msg):
    with _lock:
        name, link = _link(msg)
        addr = msg["payload"].get("addr")
        if link is None:
            return _bad("name", ", ".join(_state["net"]["links"]))
        if not isinstance(addr, str) or "/" not in addr:
            return _bad("addr", "адрес/маска")
        link["addr"] = addr
    return _ok()


def _h_route_list(msg):
    with _lock:
        return _ok({"routes": copy.deepcopy(_state["net"]["routes"])})


def _h_route_add(msg):
    p = msg["payload"]
    with _lock:
        routes = _state["net"]["routes"]
        if any(r["dst"] == p.get("dst") for r in routes):
            return _bad("dst", "сеть, которой ещё нет в таблице маршрутов")
        if p.get("dev") not in _state["net"]["links"]:
            return _bad("dev", ", ".join(_state["net"]["links"]))
        routes.append({"dst": p.get("dst"), "gw": p.get("gw"), "dev": p.get("dev")})
    return _ok()


def _h_route_del(msg):
    with _lock:
        routes = _state["net"]["routes"]
        keep = [r for r in routes if r["dst"] != msg["payload"].get("dst")]
        if len(keep) == len(routes):
            return _err("M13")
        _state["net"]["routes"] = keep
    return _ok()


def _rule_error(r, ids):
    """Проверка правила из policy.json (FR-13); None — правило корректно."""
    rid = r.get("id") if isinstance(r, dict) else None
    if not isinstance(rid, int) or isinstance(rid, bool) or not 1 <= rid <= 65535:
        return _bad("id", "целое число 1–65535")
    if r.get("action") not in ("accept", "goto", "drop"):
        return _bad("action", "accept, goto, drop")
    if r["action"] == "accept":
        out = r.get("out_ifaces")
        if not isinstance(out, list) or not out:
            return _bad("out", "список интерфейсов, обязателен при action=accept")
        if r.get("in_iface", -1) in out:
            return _bad("out", "не включает входной интерфейс")
    if r["action"] == "goto":
        to = r.get("to_rule")
        if not isinstance(to, int) or to <= rid or to not in ids:
            return _bad("to", "номер существующего правила, больший номера текущего")
    return None


def _h_rule_replace(msg):
    path = msg["payload"].get("path")
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 255:
        return _bad("path", "абсолютный путь к подготовленному policy.json")
    try:
        with open(path, encoding="utf-8") as fh:
            rules = json.load(fh)["rules"]
        if not isinstance(rules, list):
            raise ValueError("rules")
    except (OSError, ValueError, KeyError, TypeError):
        return _bad("path", "читаемый JSON-файл политики с массивом rules")
    ids = [r.get("id") for r in rules if isinstance(r, dict)]
    for r in rules:
        e = _rule_error(r, ids)
        if e:
            return e
    seen = set()
    for rid in ids:
        if rid in seen:
            return _err("M07", n=rid)
        seen.add(rid)
    with _lock:
        old = {r["id"]: r for r in _state["rules"]}
        new_rules, changed = [], set(old) - set(ids)
        for r in sorted(rules, key=lambda x: x["id"]):
            r = copy.deepcopy(r)
            r.pop("hits", None)
            prev = old.get(r["id"])
            same = prev is not None and {k: v for k, v in prev.items() if k != "hits"} == r
            if prev is not None and (not same or not r.get("active", True)):
                changed.add(r["id"])  # изменённое или отключённое правило (новые не считаются)
            r["hits"] = prev["hits"] if same else 0  # счётчики неизменённых правил сохраняются
            new_rules.append(r)
        _state["rules"] = new_rules  # атомарная подмена таблицы (FR-10)
        _state["last_policy_path"] = path
        before = len(_state["ct_entries"])
        _state["ct_entries"] = [c for c in _state["ct_entries"] if c["rule_id"] not in changed]
        purged = before - len(_state["ct_entries"])  # FR-23
    return _ok({"rule_count": len(new_rules), "purged_sessions": purged})


def _h_rule_get(msg):
    with _lock:
        return _ok({"rules": copy.deepcopy(_state["rules"])})


def _h_state_enable(msg):
    with _lock:
        _state["ct_enabled"] = True
        _emit("filter", "E14")
    return _ok({"enabled": True})


def _h_state_disable(msg):
    with _lock:
        _state["ct_enabled"] = False
        _state["ct_entries"].clear()  # FR-20
        _emit("filter", "E15")
    return _ok({"enabled": False})


def _h_state_status(msg):
    with _lock:
        return _ok({"enabled": _state["ct_enabled"], "active_sessions": len(_state["ct_entries"]),
                    "max_sessions": 65536, "arp_forwarding": False,
                    "emergency_mode": _state["integrity"]["mode"] == "emergency",
                    "tcp_syn_timeout_sec": 5, "tcp_est_timeout_sec": 3600,
                    "tcp_fin_timeout_sec": 30, "udp_timeout_no_reply": 15,
                    "udp_timeout_reply": 60, "icmp_timeout_sec": 5})


def _h_state_list(msg):
    with _lock:
        return _ok({"entries": copy.deepcopy(_state["ct_entries"])})


def _h_state_delete(msg):
    cid = msg["payload"].get("conn_id")
    with _lock:
        left = [c for c in _state["ct_entries"] if c["conn_id"] != cid]
        if len(left) == len(_state["ct_entries"]):
            return _err("M13")
        _state["ct_entries"] = left
    return _ok({"deleted": True, "conn_id": cid})


def _h_state_delete_all(msg):
    with _lock:
        n = len(_state["ct_entries"])
        _state["ct_entries"].clear()
    return _ok({"deleted": n})


def _h_stats_get(msg):
    with _lock:
        return _ok({"rx_packets": 1000, "tx_packets": 900, "drop_packets": 100,
                    "active_rules": len(_state["rules"]),
                    "active_sessions": len(_state["ct_entries"]), "pktlog_dropped": 0})


def _h_selftest_run(msg):
    tests = [
        {"id": "T1", "name": "Добавление правила accept и совпадение по in/IP/порту",
         "ok": True, "detail": "правило 10 добавлено и сработало (ACCEPT, out=2, hits=1)"},
        {"id": "T2", "name": "Несоответствие правилу и политика по умолчанию (Default Drop)",
         "ok": True, "detail": "TCP :443 не совпал с правилом 10 -> Default Drop (rule=0)"},
        {"id": "T3", "name": "Приоритет правил (first-match) и действие drop",
         "ok": True, "detail": "TCP :23 -> DROP (10), TCP :8080 -> ACCEPT (20)"},
        {"id": "T4", "name": "Переход по правилу (action=goto)",
         "ok": True, "detail": "переход 10 -> 30 выполнен (правило 20 пропущено, hits 1/0/1)"},
        {"id": "T5", "name": "Неактивное правило, MAC, CIDR и диапазон портов",
         "ok": True, "detail": "правило 5 (off) пропущено; MAC+CIDR+порт 1500 -> ACCEPT (15)"},
        {"id": "T6", "name": "Отклонение некорректных правил при добавлении (M06/M07)",
         "ok": True, "detail": "отклонены: без out (M06), дубль ID (M07), goto назад/в никуда (M06/M07)"},
    ]
    packets = [
        {"test": "T1", "action": "pass", "in_iface": "eth1", "out": "eth2", "rule_id": 10,
         "protos": "Eth/IPv4/TCP", "src": "10.10.0.1:41000", "dst": "10.10.0.2:80",
         "smac": "02:00:00:00:00:01", "note": "совпадение с правилом 10 (HTTP)"},
        {"test": "T2", "action": "drop", "in_iface": "eth1", "out": "-", "rule_id": 0,
         "protos": "Eth/IPv4/TCP", "src": "10.10.0.1:41001", "dst": "10.10.0.2:443",
         "smac": "02:00:00:00:00:01", "note": "не совпал с правилом 10 -> Default Drop"},
        {"test": "T3", "action": "drop", "in_iface": "eth1", "out": "-", "rule_id": 10,
         "protos": "Eth/IPv4/TCP", "src": "10.10.0.1:42000", "dst": "10.10.0.2:23",
         "smac": "02:00:00:00:00:01", "note": "правило 10 (drop Telnet :23)"},
        {"test": "T3", "action": "pass", "in_iface": "eth1", "out": "eth2", "rule_id": 20,
         "protos": "Eth/IPv4/TCP", "src": "10.10.0.1:42001", "dst": "10.10.0.2:8080",
         "smac": "02:00:00:00:00:01", "note": "прошло мимо 10 -> правило 20 (accept)"},
        {"test": "T4", "action": "pass", "in_iface": "eth1", "out": "eth2", "rule_id": 30,
         "protos": "Eth/IPv4/UDP", "src": "10.10.0.1:53000", "dst": "10.10.0.2:53",
         "smac": "02:00:00:00:00:01", "note": "переход goto 10 -> 30 (DNS :53)"},
        {"test": "T5", "action": "pass", "in_iface": "eth1", "out": "eth2", "rule_id": 15,
         "protos": "Eth/IPv4/UDP", "src": "10.10.0.50:5000", "dst": "10.10.0.2:1500",
         "smac": "02:00:00:00:00:01", "note": "правило 5 (off) пропущено -> 15 (MAC+CIDR+1500)"},
        {"test": "T5", "action": "drop", "in_iface": "eth1", "out": "-", "rule_id": 0,
         "protos": "Eth/IPv4/UDP", "src": "10.10.0.50:5000", "dst": "10.10.0.2:2001",
         "smac": "02:00:00:00:00:01", "note": "порт 2001 вне диапазона 1000-2000"},
        {"test": "T5", "action": "drop", "in_iface": "eth1", "out": "-", "rule_id": 0,
         "protos": "Eth/IPv4/UDP", "src": "10.10.0.50:5000", "dst": "10.10.0.2:1500",
         "smac": "02:00:00:00:00:99", "note": "чужой MAC источника (02:..:99)"},
    ]
    with _lock:
        ts = _wall()
        for p in packets:
            sip, _, sp = p["src"].partition(":")
            dip, _, dp = p["dst"].partition(":")
            _state["packets"].append({
                "ts": ts,
                "action": "accept" if p["action"] == "pass" else "drop",
                "in_iface": p["in_iface"],
                "out_ifaces": [] if p["out"] == "-" else p["out"].split(","),
                "rule_id": p["rule_id"],
                "conn_id": 0,
                "protos": "Ethernet/" + p["protos"].split("/", 1)[1],
                "smac": p["smac"],
                "dmac": "02:00:00:00:00:02",
                "src_ip": sip,
                "dst_ip": dip,
                "sport": int(sp) if sp else 0,
                "dport": int(dp) if dp else 0,
            })
    return _ok({"ok": True, "passed": len(tests), "total": len(tests),
                "ifaces": ["eth1", "eth2"], "tests": tests, "packets": packets})


_FILTER_CFG_BOUNDS = {
    "tcp_syn_timeout_sec": (1, 300), "tcp_est_timeout_sec": (60, 86400),
    "tcp_fin_timeout_sec": (5, 300), "udp_timeout_no_reply": (5, 300),
    "udp_timeout_reply": (10, 3600), "icmp_timeout_sec": (1, 300),
    "state_table_size": (1024, 1048576),
}


def _filter_cfg_state():
    return _state.setdefault("filter_cfg", {
        "tcp_syn_timeout_sec": 5, "tcp_est_timeout_sec": 3600, "tcp_fin_timeout_sec": 30,
        "udp_timeout_no_reply": 15, "udp_timeout_reply": 60, "icmp_timeout_sec": 5,
        "state_table_size": 65536, "conntrack_enabled": True, "arp_forwarding": False,
    })


def _h_filter_config_get(msg):
    with _lock:
        cfg = dict(_filter_cfg_state())
        cfg["conntrack_enabled"] = _state["ct_enabled"]
        return _ok(cfg)


def _h_filter_config_set(msg):
    p = msg["payload"]
    with _lock:
        cfg = _filter_cfg_state()
        for k, v in p.items():
            if k in _FILTER_CFG_BOUNDS:
                lo, hi = _FILTER_CFG_BOUNDS[k]
                if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                    return _bad(k, "%d–%d" % (lo, hi))
            elif k in ("conntrack_enabled", "arp_forwarding"):
                if not isinstance(v, bool):
                    return _bad(k, "true, false")
        cfg.update(p)
        if "conntrack_enabled" in p:
            _state["ct_enabled"] = p["conntrack_enabled"]
        out = dict(cfg)
        out["conntrack_enabled"] = _state["ct_enabled"]
        return _ok(out)


def _h_time_show(msg):
    with _lock:
        return _ok({"datetime": _state.get("custom_time") or _wall()})


def _h_time_set(msg):
    dt = msg["payload"].get("datetime")
    if not isinstance(dt, str) or not _TS_RE.match(dt):
        return _bad("datetime", "ГГГГ-ММ-ДД чч:мм:сс")
    with _lock:
        _state["custom_time"] = dt
    return _ok({"datetime": dt})


def _h_subsystem_restart(msg):
    name = msg["payload"].get("name")
    if name not in ("filter", "logd", "authd", "integrityd", "cli", "web"):
        return _bad("name", "filter, logd, authd, integrityd, cli, web")
    with _lock:
        _state.setdefault("restarted", []).append(name)
    return _ok({"restarted": name})


def _h_sys_info(msg):
    return _ok({"hostname": "fw-stand", "cpu": 2, "memory_mb": 2048,
                "memory_used_mb": 256, "uptime_sec": 3600})


def _h_sys_power(msg):
    with _lock:
        _state["last_power_cmd"] = msg["cmd"]
    return _ok()


_HANDLERS = {
    "authd": {
        "auth.login": _h_auth_login, "auth.logout": _h_auth_logout,
        "auth.ping": _h_auth_ping, "auth.check": _h_auth_check,
        "user.list": _h_user_list, "user.add": _h_user_add,
        "user.edit": _h_user_edit, "user.delete": _h_user_delete,
        "session.list": _h_session_list, "session.kill": _h_session_kill,
    },
    "logd": {
        "log.write.event": _h_log_write_event, "log.query.events": _h_log_query_events,
        "log.query.packets": _h_log_query_packets, "log.packets.clear": _h_log_packets_clear,
        "log.flush": _h_log_flush, "config.get": _h_log_config_get, "config.set": _h_log_config_set,
    },
    "integrityd": {
        "integrity.status": _h_integrity_status, "integrity.check": _h_integrity_check,
        "integrity.restore": _h_integrity_restore,
        "integrity.update_baseline": _h_integrity_update_baseline,
        "config.get": _h_integrity_config_get, "config.set": _h_integrity_config_set,
    },
    "filter": {
        "rule.replace": _h_rule_replace, "rule.get": _h_rule_get,
        "state.enable": _h_state_enable, "state.disable": _h_state_disable,
        "state.status": _h_state_status, "state.list": _h_state_list,
        "state.delete": _h_state_delete, "state.delete_all": _h_state_delete_all,
        "stats.get": _h_stats_get, "selftest.run": _h_selftest_run,
        "config.get": _h_filter_config_get, "config.set": _h_filter_config_set,
    },
    "os": {
        "if.list": _h_if_list, "if.up": _h_if_updown, "if.down": _h_if_updown,
        "if.ip": _h_if_ip,
        "route.list": _h_route_list, "route.add": _h_route_add, "route.del": _h_route_del,
        "time.show": _h_time_show, "time.set": _h_time_set,
        "subsystem.restart": _h_subsystem_restart, "sys.info": _h_sys_info,
        "sys.reboot": _h_sys_power, "sys.shutdown": _h_sys_power,
    },
}


def build_handlers(name):
    """Таблица обработчиков подсистемы name: cmd -> handler(msg) -> 4-кортеж."""
    return dict(_HANDLERS[name])


def with_delay(handlers, delay=0.0):
    """Один обработчик для serve(): задержка ответа (проверка M16), M14 на неизвестную команду."""
    def handler(msg):
        if delay > 0:
            time.sleep(delay)
        h = handlers.get(msg.get("cmd"))
        if h is None:
            return _err("M14")
        return h(msg)
    return handler


def start(run_dir, names=SUBSYSTEMS, delay=0.0):
    """Поднять серверы подсистем names в каталоге run_dir; вернуть {name: srv}."""
    servers = {}
    _run_dir[0] = run_dir
    for name in names:
        srv = protocol.serve(os.path.join(run_dir, name + ".sock"), name,
                             with_delay(build_handlers(name), delay))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers[name] = srv
    return servers


def main():
    ap = argparse.ArgumentParser(description="заглушки подсистем ПО МЭ для стенда ПС-3/ПС-4")
    ap.add_argument("run_dir", help="каталог сокетов, например /tmp/fw (на стенде /run/fw)")
    ap.add_argument("--only", default=",".join(SUBSYSTEMS),
                    help="подсистемы через запятую (без filter — чтобы запустить настоящий fw-filter)")
    ap.add_argument("--delay", type=float, default=0.0,
                    help="задержка ответа, секунд (проверка тайм-аута и M16)")
    args = ap.parse_args()
    names = [n for n in args.only.split(",") if n]
    unknown = set(names) - set(SUBSYSTEMS)
    if unknown:
        ap.error("неизвестные подсистемы: %s" % ", ".join(sorted(unknown)))
    reset_state()

    def _stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _stop)  # kill — тоже штатная остановка с удалением сокетов
    # Ручная проверка аварийного режима на стенде:
    # kill -USR1 <pid> — нарушить целостность (emergency.enter в ПС-3 и ПС-4),
    # kill -USR2 <pid> — восстановить все файлы (emergency.exit)
    signal.signal(signal.SIGUSR1, lambda *_: set_broken("/etc/fw/config.json"))
    signal.signal(signal.SIGUSR2, lambda *_: restore_all())
    servers = start(args.run_dir, names, args.delay)
    sys.stderr.write("mock_core: %s в %s, Ctrl+C — выход\n" % (", ".join(names), args.run_dir))
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        for name, srv in servers.items():
            srv.shutdown()
            srv.server_close()
            path = os.path.join(args.run_dir, name + ".sock")
            if os.path.exists(path):
                os.unlink(path)


reset_state()

if __name__ == "__main__":
    main()
