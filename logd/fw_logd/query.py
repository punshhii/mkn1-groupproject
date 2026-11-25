"""
Система:     ПО межсетевого экрана (ПО МЭ)
Подсистема:  ПС-2 Регистрация
Модуль:      query
Назначение:  выборки по FR-39 с постраничным выводом; проверка критериев на входе
Методы:
  - validate_event_filter — проверить критерии выборки событий (код, интервал времени)
  - validate_packet_filter — проверить критерии выборки пакетов (адреса, порты, интервал)
  - query_events — страница событий из SQLite
  - match_packet — подходит ли запись пакета под фильтр
  - query_packets — страница пакетов (линейный проход по журналу)
"""

import ipaddress
import os
import re
import json
import sqlite3
import time
from datetime import datetime, timezone
from fw_logd import event_log

def _parse_ts_to_us(val) -> int:
    """Перевести строку времени YYYY-MM-DD hh:mm:ss (или ISO) в микросекунды."""
    if isinstance(val, (int, float)):
        return int(val)
    if not isinstance(val, str):
        raise ValueError("M06")

    s = val.strip()
    try:
        # Поддержка строгого формата YYYY-MM-DD hh:mm:ss и ISO-строк
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1_000_000)
    except ValueError:
        raise ValueError("M06")

def validate_event_filter(f: dict) -> None:
    """Критерии: event_code, from_ts, to_ts. Начало интервала не позже конца; иначе ValueError (M06)."""
    if not isinstance(f, dict):
        raise ValueError("M06")
    
    from_ts = f.get("from_ts")
    to_ts = f.get("to_ts")

    start_us = _parse_ts_to_us(from_ts) if from_ts is not None and from_ts != "" else None
    end_us = _parse_ts_to_us(to_ts) if to_ts is not None and to_ts != "" else None

    if start_us is not None and end_us is not None and start_us > end_us:
        raise ValueError("M06")
    
# Вспомогательная функция для чтения паттернов из common/validation.json
def _get_validation_patterns() -> dict:
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = (
        os.path.join(here, "..", "..", "common", "validation.json"),
        "/usr/lib/fw/common/validation.json",
        "common/validation.json",
    )
    for path in candidates:
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return {
                    "ip": data.get("ip_pattern", r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"),
                    "mac": data.get("mac_pattern", r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$"),
                }
        except OSError:
            continue
    return {
        "ip": r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
        "mac": r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$",
    }

def validate_packet_filter(f: dict) -> None:
    """Критерии: action, in_iface, out_iface, rule_id, smac, dmac, src_ip, dst_ip, sport, dport,
    from_ts, to_ts; форматы по common/validation.json. ValueError (M06) при ошибке."""
    if not isinstance(f, dict):
        raise ValueError("M06")

    # Проверка временного интервала (from_ts не позже to_ts)
    from_ts = f.get("from_ts")
    to_ts = f.get("to_ts")

    start_us = _parse_ts_to_us(from_ts) if from_ts is not None and from_ts != "" else None
    end_us = _parse_ts_to_us(to_ts) if to_ts is not None and to_ts != "" else None

    if start_us is not None and end_us is not None and start_us > end_us:
        raise ValueError("M06")

    # Загружаем регулярные выражения из общего файла
    patterns = _get_validation_patterns()

    # Проверка форматов IP-адресов (точный IP, CIDR или диапазон a-b)
    for ip_field in ["src_ip", "dst_ip"]:
        ip_val = f.get(ip_field)
        if ip_val:
            ip_str = str(ip_val)
            if "/" in ip_str:
                try:
                    ipaddress.IPv4Network(ip_str, strict=False)
                except ValueError:
                    raise ValueError("M06")
            elif "-" in ip_str:
                a, _, b = ip_str.partition("-")
                try:
                    if ipaddress.IPv4Address(a) > ipaddress.IPv4Address(b):
                        raise ValueError("M06")
                except ValueError:
                    raise ValueError("M06")
            else:
                if not re.match(patterns["ip"], ip_str):
                    raise ValueError("M06")
                try:
                    parts = [int(p) for p in ip_str.split(".")]
                    if len(parts) != 4 or any(not (0 <= p <= 255) for p in parts):
                        raise ValueError("M06")
                except (ValueError, TypeError):
                    raise ValueError("M06")

    # Проверка форматов MAC-адресов
    for mac_field in ["smac", "dmac"]:
        mac_val = f.get(mac_field)
        if mac_val and not re.match(patterns["mac"], str(mac_val)):
            raise ValueError("M06")

    # Проверка числовых диапазонов портов (1..65535 или «a-b»)
    for port_field in ["sport", "dport"]:
        port_val = f.get(port_field)
        if port_val is not None:
            try:
                if isinstance(port_val, str) and "-" in port_val:
                    pa, _, pb = port_val.partition("-")
                    a_num, b_num = int(pa), int(pb)
                    if not (1 <= a_num <= b_num <= 65535):
                        raise ValueError("M06")
                else:
                    port_num = int(port_val)
                    if not (1 <= port_num <= 65535):
                        raise ValueError("M06")
            except (ValueError, TypeError):
                raise ValueError("M06")

    # Проверка rule_id (идентификатор правила должен быть положительным числом)
    rule_id = f.get("rule_id")
    if rule_id is not None:
        try:
            if int(rule_id) < 0:
                raise ValueError("M06")
        except (ValueError, TypeError):
            raise ValueError("M06")

def query_events(conn: sqlite3.Connection, f: dict, page: int, page_size: int) -> dict:
    """Вернуть {'items': [...], 'total': N}; пустая выборка — items=[] (клиент покажет M13)."""
    validate_event_filter(f)

    page = max(1, int(page))
    page_size = max(1, int(page_size))
    offset = (page - 1) * page_size

    event_code = f.get("event_code")
    raw_from = f.get("from_ts")
    raw_to = f.get("to_ts")

    from_us = _parse_ts_to_us(raw_from) if raw_from is not None and raw_from != "" else None
    to_us = _parse_ts_to_us(raw_to) if raw_to is not None and raw_to != "" else None

    # Считаем общее количество записей с теми же условиями по колонкам event_code и ts_us
    conditions = []
    params = []

    if event_code:
        conditions.append("event_code = ?")
        params.append(event_code)

    if from_us is not None:
        conditions.append("ts_us >= ?")
        params.append(from_us)

    if to_us is not None:
        conditions.append("ts_us <= ?")
        params.append(to_us)

    where_clause = " WHERE " + " AND ".join(conditions) if conditions else ""
    cursor = conn.cursor()
    cursor.execute(f"SELECT COUNT(*) FROM events{where_clause}", params)
    row = cursor.fetchone()
    total_count = row[0] if row else 0

    # Получаем страницу записей через готовую функцию event_log.select_events
    items = event_log.select_events(
        conn,
        event_code=event_code,
        from_ts=from_us,
        to_ts=to_us,
        limit=page_size,
        offset=offset
    )

    return {
        "items": items,
        "total": total_count
    }

def _fmt_mac(val):
    if isinstance(val, int):
        return ":".join(f"{(val >> (8 * i)) & 0xFF:02X}" for i in range(5, -1, -1))
    return val


def _fmt_ip(val):
    if isinstance(val, int):
        return str(ipaddress.IPv4Address(val))
    return val


def _fmt_proto(eth_proto, ip_proto):
    if eth_proto == 1:
        return "Ethernet/ARP"
    if eth_proto == 2:
        return "Ethernet/Other"
    if eth_proto == 0:
        ip_map = {1: "ICMP", 6: "TCP", 17: "UDP"}
        return f"Ethernet/IPv4/{ip_map.get(ip_proto, ip_proto)}"
    return str(eth_proto)


def _match_ip(rec_ip, f_ip) -> bool:
    ip_str = _fmt_ip(rec_ip)
    if ip_str is None:
        return False
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return str(ip_str) == str(f_ip)
    f_str = str(f_ip)
    if "/" in f_str:
        return addr in ipaddress.IPv4Network(f_str, strict=False)
    if "-" in f_str:
        a, _, b = f_str.partition("-")
        return ipaddress.IPv4Address(a) <= addr <= ipaddress.IPv4Address(b)
    return str(addr) == f_str


def _match_port(rec_port, f_port) -> bool:
    if rec_port is None:
        return False
    f_str = str(f_port)
    if "-" in f_str:
        a, _, b = f_str.partition("-")
        return int(a) <= int(rec_port) <= int(b)
    return int(rec_port) == int(f_port)


def _iface_match(rec_val, f_val, ifaces=None) -> bool:
    if rec_val is None:
        return False
    if str(rec_val) == str(f_val):
        return True
    if ifaces and isinstance(rec_val, int) and 0 <= rec_val < len(ifaces):
        return ifaces[rec_val] == str(f_val)
    return False


def match_packet(rec: dict, f: dict, ifaces=None) -> bool:
    """True, если запись удовлетворяет всем заданным критериям (критерии сочетаются по И)."""
    if not isinstance(f, dict) or not isinstance(rec, dict):
        return False

    # Проверяем временной интервал в микросекундах (ts_us)
    rec_ts_us = rec.get("ts_us")
    if rec_ts_us is None and rec.get("timestamp"):
        rec_ts_us = _parse_ts_to_us(rec["timestamp"])

    if rec_ts_us is not None:
        raw_from = f.get("from_ts")
        raw_to = f.get("to_ts")
        if raw_from is not None and raw_from != "":
            if int(rec_ts_us) < _parse_ts_to_us(raw_from):
                return False
        if raw_to is not None and raw_to != "":
            if int(rec_ts_us) > _parse_ts_to_us(raw_to):
                return False

    if f.get("action") is not None:
        rec_act = rec.get("action")
        if isinstance(rec_act, int):
            rec_act = "accept" if rec_act == 0 else "drop"
        if str(rec_act).lower() != str(f["action"]).lower():
            return False

    if f.get("in_iface") is not None and not _iface_match(rec.get("in_iface"), f["in_iface"], ifaces):
        return False

    if f.get("out_iface") is not None:
        outs = rec.get("out_ifaces")
        if isinstance(outs, (bytes, bytearray)):
            cnt = rec.get("out_count")
            outs = list(outs[:cnt]) if isinstance(cnt, int) else list(outs)
        if not isinstance(outs, list) or not any(_iface_match(x, f["out_iface"], ifaces) for x in outs):
            return False

    if f.get("rule_id") is not None and str(rec.get("rule_id")) != str(f["rule_id"]):
        return False

    for mac_f in ("smac", "dmac"):
        if f.get(mac_f) is not None:
            rec_m = _fmt_mac(rec.get(mac_f))
            if rec_m is None or str(rec_m).upper() != str(f[mac_f]).upper():
                return False

    for ip_f in ("src_ip", "dst_ip"):
        if f.get(ip_f) is not None and not _match_ip(rec.get(ip_f), f[ip_f]):
            return False

    for port_f in ("sport", "dport"):
        if f.get(port_f) is not None and not _match_port(rec.get(port_f), f[port_f]):
            return False

    return True


def query_packets(plog, f: dict, page: int, page_size: int, ifaces=None) -> dict:
    """Вернуть {'items': [...], 'total': N} по журналу пакетов (файл + буфер)."""
    validate_packet_filter(f)

    page = max(1, int(page))
    page_size = max(1, int(page_size))
    offset = (page - 1) * page_size

    try:
        all_records = plog.read_all()
    except Exception:
        all_records = []

    filtered_items = []
    for rec in all_records[::-1]:
        if match_packet(rec, f, ifaces=ifaces):
            filtered_items.append(rec)

    total_count = len(filtered_items)
    page_items = filtered_items[offset:offset + page_size]

    # Перед ответом преобразуем бинарные поля записи (packet_log) в человекочитаемый вид
    formatted_items = []
    for rec in page_items:
        item = dict(rec)
        out_raw = item.get("out_ifaces")
        if isinstance(out_raw, (bytes, bytearray)):
            out_count = item.get("out_count")
            if isinstance(out_count, int):
                item["out_ifaces"] = list(out_raw[:out_count])
            else:
                item["out_ifaces"] = list(out_raw)
        if "ts" not in item and isinstance(item.get("ts_us"), int):
            item["ts"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(item["ts_us"] / 1e6))
        if isinstance(item.get("action"), int):
            item["action"] = "accept" if item["action"] == 0 else "drop"
        if isinstance(item.get("src_ip"), int):
            item["src_ip"] = _fmt_ip(item["src_ip"])
        if isinstance(item.get("dst_ip"), int):
            item["dst_ip"] = _fmt_ip(item["dst_ip"])
        if isinstance(item.get("smac"), int):
            item["smac"] = _fmt_mac(item["smac"])
        if isinstance(item.get("dmac"), int):
            item["dmac"] = _fmt_mac(item["dmac"])
        if "protos" not in item and "eth_proto" in item:
            item["protos"] = _fmt_proto(item.get("eth_proto"), item.get("ip_proto", 0))
        formatted_items.append(item)

    return {
        "items": formatted_items,
        "total": total_count
    }
