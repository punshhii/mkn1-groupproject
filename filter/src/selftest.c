/**
 * Система:     ПО межсетевого экрана (ПО МЭ)
 * Подсистема:  ПС-1 Фильтрация
 * Модуль:      selftest
 * Назначение:  встроенные автотесты добавления/валидации правил и сопоставления
 *              пакетов (вызываются по IPC selftest.run из CLI и Web на стенде)
 * Методы:
 *   - selftest_run_all — выполнить 6 автотестов с откатом боевой таблицы правил
 */
#define _POSIX_C_SOURCE 200809L
#include "selftest.h"

#include <arpa/inet.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "io.h"
#include "net_utils.h"
#include "parser.h"
#include "pktlog_client.h"
#include "rules.h"

#define ST_MAX_PACKETS 32

typedef struct {
    const char *id;
    const char *name;
    bool        ok;
    char        detail[256];
} st_result_t;

typedef struct {
    const char *test_id;
    const char *note;
    char        action[8];
    char        in_iface[MAX_IFACE_NAME];
    char        out_ifaces[64];
    uint16_t    rule_id;
    char        protos[24];
    char        src[32];
    char        dst[32];
    char        smac[20];
} st_packet_rec_t;

typedef struct {
    st_packet_rec_t items[ST_MAX_PACKETS];
    size_t          count;
} st_packet_log_t;

typedef struct {
    int8_t in_idx;
    int8_t out_idx;
    int8_t mgmt_idx;
    bool   same_iface_mode;
} st_ifaces_t;

static void iface_name_or_fallback(int8_t idx, char *buf, size_t sz) {
    const char *name = (idx >= 0) ? io_get_iface_name(idx) : NULL;
    if (name && *name) {
        snprintf(buf, sz, "%s", name);
    } else if (idx >= 0) {
        snprintf(buf, sz, "if%d", idx);
    } else {
        snprintf(buf, sz, "-");
    }
}

static void record_test_packet(st_packet_log_t *log, const char *test_id, const char *note,
                               const parsed_packet_t *pkt, const rule_decision_t *dec) {
    if (!log || log->count >= ST_MAX_PACKETS || !pkt || !dec) return;
    st_packet_rec_t *rec = &log->items[log->count++];
    memset(rec, 0, sizeof(*rec));
    rec->test_id = test_id;
    rec->note = note ? note : "";
    snprintf(rec->action, sizeof(rec->action), "%s",
             dec->verdict == RULE_MATCH_ACCEPT ? "pass" : "drop");
    iface_name_or_fallback(pkt->in_iface, rec->in_iface, sizeof(rec->in_iface));

    if (dec->verdict == RULE_MATCH_ACCEPT && dec->out_count > 0) {
        size_t pos = 0;
        for (uint8_t i = 0; i < dec->out_count && pos + 2 < sizeof(rec->out_ifaces); ++i) {
            if (dec->out_ifaces[i] < 0) continue;
            char oname[MAX_IFACE_NAME];
            iface_name_or_fallback(dec->out_ifaces[i], oname, sizeof(oname));
            int w = snprintf(rec->out_ifaces + pos, sizeof(rec->out_ifaces) - pos,
                             "%s%s", (pos > 0) ? "," : "", oname);
            if (w > 0) pos += (size_t)w;
        }
        if (pos == 0) snprintf(rec->out_ifaces, sizeof(rec->out_ifaces), "-");
    } else {
        snprintf(rec->out_ifaces, sizeof(rec->out_ifaces), "-");
    }

    rec->rule_id = dec->rule_id;

    if (pkt->eth_proto == ETH_PROTO_ARP) {
        snprintf(rec->protos, sizeof(rec->protos), "Eth/ARP");
    } else if (pkt->ip_proto == 6) {
        snprintf(rec->protos, sizeof(rec->protos), "Eth/IPv4/TCP");
    } else if (pkt->ip_proto == 17) {
        snprintf(rec->protos, sizeof(rec->protos), "Eth/IPv4/UDP");
    } else if (pkt->ip_proto == 1) {
        snprintf(rec->protos, sizeof(rec->protos), "Eth/IPv4/ICMP");
    } else {
        snprintf(rec->protos, sizeof(rec->protos), "Eth/IPv4/ip/%u", pkt->ip_proto);
    }

    char sip[16], dip[16];
    ip_to_str(pkt->src_ip, sip, sizeof(sip));
    ip_to_str(pkt->dst_ip, dip, sizeof(dip));
    if (pkt->ip_proto == 6 || pkt->ip_proto == 17) {
        snprintf(rec->src, sizeof(rec->src), "%s:%u", sip, pkt->sport);
        snprintf(rec->dst, sizeof(rec->dst), "%s:%u", dip, pkt->dport);
    } else {
        snprintf(rec->src, sizeof(rec->src), "%s", sip);
        snprintf(rec->dst, sizeof(rec->dst), "%s", dip);
    }
    mac_to_str(pkt->smac, rec->smac, sizeof(rec->smac));

    /* Записываем проверенный пакет в журнал пакетов ПС-2 */
    pktlog_log_packet(pkt, dec, 0);
}

static void pick_test_ifaces(st_ifaces_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->in_idx = -1;
    ctx->out_idx = -1;
    ctx->mgmt_idx = -1;

    uint8_t n = io_get_iface_count();
    for (uint8_t i = 0; i < n; ++i) {
        if (io_is_mgmt_iface((int8_t)i)) {
            if (ctx->mgmt_idx < 0) ctx->mgmt_idx = (int8_t)i;
        } else {
            if (ctx->in_idx < 0) ctx->in_idx = (int8_t)i;
            else if (ctx->out_idx < 0) ctx->out_idx = (int8_t)i;
        }
    }

    if (n == 0) {
        /* Режим без инициализированного io (unit-тесты control) */
        ctx->in_idx = 0;
        ctx->out_idx = 1;
    } else if (ctx->in_idx >= 0 && ctx->out_idx < 0) {
        /* Единственный фильтрующий порт — используем индекс 1 при наличии или fallback */
        ctx->out_idx = (ctx->in_idx == 0) ? 1 : 0;
        ctx->same_iface_mode = (ctx->out_idx == ctx->mgmt_idx || (uint8_t)ctx->out_idx >= n);
    }
}

static uint16_t ip_csum16(const uint8_t *buf, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += ((uint32_t)buf[i] << 8) | buf[i + 1];
    }
    if (len & 1) {
        sum += ((uint32_t)buf[len - 1] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

static size_t build_ip_frame(uint8_t *buf, size_t buf_len,
                             const uint8_t smac[6], const uint8_t dmac[6],
                             uint8_t ip_proto,
                             uint32_t sip, uint32_t dip,
                             uint16_t sport, uint16_t dport,
                             uint8_t tcp_flags) {
    size_t l4_len = (ip_proto == 6) ? 20 : 8;
    size_t total = 14 + 20 + l4_len;
    if (buf_len < total) return 0;
    memset(buf, 0, total);

    memcpy(buf, dmac, 6);
    memcpy(buf + 6, smac, 6);
    buf[12] = 0x08;
    buf[13] = 0x00;

    uint8_t *ip = buf + 14;
    ip[0] = 0x45;
    uint16_t ip_tot = htons((uint16_t)(20 + l4_len));
    memcpy(ip + 2, &ip_tot, 2);
    ip[4] = 0;
    ip[5] = 1;
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = ip_proto;
    uint32_t sip_n = htonl(sip);
    uint32_t dip_n = htonl(dip);
    memcpy(ip + 12, &sip_n, 4);
    memcpy(ip + 16, &dip_n, 4);
    uint16_t csum_n = htons(ip_csum16(ip, 20));
    memcpy(ip + 10, &csum_n, 2);

    uint8_t *l4 = buf + 34;
    uint16_t sp_n = htons(sport);
    uint16_t dp_n = htons(dport);
    memcpy(l4, &sp_n, 2);
    memcpy(l4 + 2, &dp_n, 2);
    if (ip_proto == 6) {
        l4[12] = 0x50;
        l4[13] = tcp_flags;
        l4[14] = 0xFF;
        l4[15] = 0xFF;
    } else {
        uint16_t ulen_n = htons((uint16_t)l4_len);
        memcpy(l4 + 4, &ulen_n, 2);
    }
    return total;
}

static int parse_and_replace_json(const char *rules_json, const char **err_code) {
    if (err_code) *err_code = NULL;
    json_value_t *doc = json_parse(rules_json, NULL, 0);
    if (!doc) {
        if (err_code) *err_code = "M06";
        return -1;
    }
    const json_value_t *arr = json_obj_get(doc, "rules");
    size_t n = json_arr_len(arr);
    rule_t *tmp = n ? (rule_t *)calloc(n, sizeof(rule_t)) : NULL;
    if (n && !tmp) {
        json_free(doc);
        if (err_code) *err_code = "M06";
        return -1;
    }
    for (size_t i = 0; i < n; ++i) {
        if (json_parse_rule(json_arr_get(arr, i), &tmp[i]) != 0) {
            free(tmp);
            json_free(doc);
            if (err_code) *err_code = "M06";
            return -1;
        }
    }
    json_free(doc);

    if (rules_validate(tmp, (uint32_t)n, err_code) != 0) {
        free(tmp);
        return -1;
    }
    int rc = rules_replace(tmp, (uint32_t)n, NULL);
    free(tmp);
    return rc;
}

static int parse_test_packet(const uint8_t smac[6], const uint8_t dmac[6],
                             int8_t in_idx, uint8_t ip_proto,
                             uint32_t sip, uint32_t dip,
                             uint16_t sport, uint16_t dport,
                             uint8_t tcp_flags, parsed_packet_t *out) {
    uint8_t frame[64];
    size_t len = build_ip_frame(frame, sizeof(frame), smac, dmac,
                                ip_proto, sip, dip, sport, dport, tcp_flags);
    if (len == 0) return -1;
    return (parse_frame(frame, (unsigned)len, in_idx, out) == PARSE_OK) ? 0 : -1;
}

static void run_t1_add_and_match_accept(const st_ifaces_t *ctx, st_result_t *r, st_packet_log_t *log) {
    r->id = "T1";
    r->name = "Добавление правила accept и совпадение по in/IP/порту";

    char jbuf[1024];
    snprintf(jbuf, sizeof(jbuf),
        "{\"rules\":[{\"id\":10,\"active\":true,\"log\":true,\"in_iface\":%d,"
        "\"src\":\"10.10.0.1\",\"dst\":\"10.10.0.2\",\"proto\":\"tcp\","
        "\"dport\":80,\"action\":\"accept\",\"out_ifaces\":[%d],\"conntrack\":true,"
        "\"comment\":\"selftest_http\"}]}",
        ctx->in_idx, ctx->out_idx);

    const char *ec = NULL;
    if (parse_and_replace_json(jbuf, &ec) != 0) {
        snprintf(r->detail, sizeof(r->detail), "не удалось добавить правило 10 (%s)", ec ? ec : "err");
        r->ok = false;
        return;
    }

    rule_t active[4];
    uint32_t cnt = rules_get_active(active, 4);
    if (cnt != 1 || active[0].id != 10 || active[0].action != ACTION_ACCEPT ||
        active[0].out_ifaces[0] != ctx->out_idx) {
        snprintf(r->detail, sizeof(r->detail), "rule.get вернул неверные данные (count=%u)", cnt);
        r->ok = false;
        return;
    }

    const uint8_t smac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    const uint8_t dmac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    parsed_packet_t pkt;
    if (parse_test_packet(smac, dmac, ctx->in_idx, 6, 0x0A0A0001U, 0x0A0A0002U, 41000, 80, 0x02, &pkt) != 0) {
        snprintf(r->detail, sizeof(r->detail), "ошибка разбора тестового TCP-кадра");
        r->ok = false;
        return;
    }

    rule_decision_t dec;
    rules_match(&pkt, &dec);
    record_test_packet(log, "T1", "совпадение с правилом 10 (HTTP)", &pkt, &dec);

    cnt = rules_get_active(active, 4);
    if (dec.verdict != RULE_MATCH_ACCEPT || dec.rule_id != 10 ||
        dec.out_count != 1 || dec.out_ifaces[0] != ctx->out_idx ||
        cnt != 1 || active[0].hits != 1) {
        snprintf(r->detail, sizeof(r->detail),
                 "ожидался ACCEPT правило 10 out=%d hits=1 (получено verdict=%d id=%u hits=%llu)",
                 ctx->out_idx, (int)dec.verdict, dec.rule_id,
                 cnt ? (unsigned long long)active[0].hits : 0ULL);
        r->ok = false;
        return;
    }

    r->ok = true;
    snprintf(r->detail, sizeof(r->detail), "правило 10 добавлено и сработало (ACCEPT, out=%d, hits=1)", ctx->out_idx);
}

static void run_t2_default_drop_mismatch(const st_ifaces_t *ctx, st_result_t *r, st_packet_log_t *log) {
    r->id = "T2";
    r->name = "Несоответствие правилу и политика по умолчанию (Default Drop)";

    const uint8_t smac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    const uint8_t dmac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    parsed_packet_t pkt;
    if (parse_test_packet(smac, dmac, ctx->in_idx, 6, 0x0A0A0001U, 0x0A0A0002U, 41001, 443, 0x02, &pkt) != 0) {
        snprintf(r->detail, sizeof(r->detail), "ошибка разбора тестового TCP-кадра");
        r->ok = false;
        return;
    }

    rule_decision_t dec;
    rules_match(&pkt, &dec);
    record_test_packet(log, "T2", "не совпал с правилом 10 -> Default Drop", &pkt, &dec);

    rule_t active[4];
    uint32_t cnt = rules_get_active(active, 4);
    if (dec.verdict != RULE_MATCH_DEFAULT_DROP || dec.rule_id != 0 || cnt != 1 || active[0].hits != 1) {
        snprintf(r->detail, sizeof(r->detail),
                 "ожидался DEFAULT_DROP rule_id=0 (получено verdict=%d id=%u)",
                 (int)dec.verdict, dec.rule_id);
        r->ok = false;
        return;
    }

    r->ok = true;
    snprintf(r->detail, sizeof(r->detail), "TCP :443 не совпал с правилом 10 -> Default Drop (rule=0)");
}

static void run_t3_priority_and_drop(const st_ifaces_t *ctx, st_result_t *r, st_packet_log_t *log) {
    r->id = "T3";
    r->name = "Приоритет правил (first-match) и действие drop";

    char jbuf[1024];
    snprintf(jbuf, sizeof(jbuf),
        "{\"rules\":["
        "{\"id\":10,\"active\":true,\"in_iface\":%d,\"proto\":\"tcp\",\"dport\":23,\"action\":\"drop\"},"
        "{\"id\":20,\"active\":true,\"in_iface\":%d,\"proto\":\"tcp\",\"action\":\"accept\",\"out_ifaces\":[%d]}"
        "]}",
        ctx->in_idx, ctx->in_idx, ctx->out_idx);

    const char *ec = NULL;
    if (parse_and_replace_json(jbuf, &ec) != 0) {
        snprintf(r->detail, sizeof(r->detail), "ошибка добавления правил 10 и 20 (%s)", ec ? ec : "err");
        r->ok = false;
        return;
    }

    const uint8_t smac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    const uint8_t dmac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    parsed_packet_t p_telnet, p_http;
    parse_test_packet(smac, dmac, ctx->in_idx, 6, 0x0A0A0001U, 0x0A0A0002U, 42000, 23, 0x02, &p_telnet);
    parse_test_packet(smac, dmac, ctx->in_idx, 6, 0x0A0A0001U, 0x0A0A0002U, 42001, 8080, 0x02, &p_http);

    rule_decision_t d1, d2;
    rules_match(&p_telnet, &d1);
    rules_match(&p_http, &d2);
    record_test_packet(log, "T3", "правило 10 (drop Telnet :23)", &p_telnet, &d1);
    record_test_packet(log, "T3", "прошло мимо 10 -> правило 20 (accept)", &p_http, &d2);

    if (d1.verdict != RULE_MATCH_DROP || d1.rule_id != 10 ||
        d2.verdict != RULE_MATCH_ACCEPT || d2.rule_id != 20) {
        snprintf(r->detail, sizeof(r->detail),
                 "ожидались DROP(10) и ACCEPT(20), получено %d(%u) и %d(%u)",
                 (int)d1.verdict, d1.rule_id, (int)d2.verdict, d2.rule_id);
        r->ok = false;
        return;
    }

    r->ok = true;
    snprintf(r->detail, sizeof(r->detail), "TCP :23 -> DROP (10), TCP :8080 -> ACCEPT (20)");
}

static void run_t4_goto_chain(const st_ifaces_t *ctx, st_result_t *r, st_packet_log_t *log) {
    r->id = "T4";
    r->name = "Переход по правилу (action=goto)";

    char jbuf[1280];
    snprintf(jbuf, sizeof(jbuf),
        "{\"rules\":["
        "{\"id\":10,\"active\":true,\"in_iface\":%d,\"proto\":\"udp\",\"action\":\"goto\",\"to_rule\":30},"
        "{\"id\":20,\"active\":true,\"in_iface\":%d,\"proto\":\"udp\",\"action\":\"drop\"},"
        "{\"id\":30,\"active\":true,\"in_iface\":%d,\"proto\":\"udp\",\"dport\":53,\"action\":\"accept\",\"out_ifaces\":[%d]}"
        "]}",
        ctx->in_idx, ctx->in_idx, ctx->in_idx, ctx->out_idx);

    const char *ec = NULL;
    if (parse_and_replace_json(jbuf, &ec) != 0) {
        snprintf(r->detail, sizeof(r->detail), "ошибка добавления цепочки goto (%s)", ec ? ec : "err");
        r->ok = false;
        return;
    }

    const uint8_t smac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    const uint8_t dmac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    parsed_packet_t pkt;
    parse_test_packet(smac, dmac, ctx->in_idx, 17, 0x0A0A0001U, 0x0A0A0002U, 53000, 53, 0, &pkt);

    rule_decision_t dec;
    rules_match(&pkt, &dec);
    record_test_packet(log, "T4", "переход goto 10 -> 30 (DNS :53)", &pkt, &dec);

    rule_t active[4];
    uint32_t cnt = rules_get_active(active, 4);
    if (dec.verdict != RULE_MATCH_ACCEPT || dec.rule_id != 30 || cnt != 3 ||
        active[0].hits != 1 || active[1].hits != 0 || active[2].hits != 1) {
        snprintf(r->detail, sizeof(r->detail),
                 "ожидался переход 10->30 (ACCEPT, hits=1/0/1), получено verdict=%d id=%u",
                 (int)dec.verdict, dec.rule_id);
        r->ok = false;
        return;
    }

    r->ok = true;
    snprintf(r->detail, sizeof(r->detail), "переход 10 -> 30 выполнен (правило 20 пропущено, hits 1/0/1)");
}

static void run_t5_disabled_cidr_range_mac(const st_ifaces_t *ctx, st_result_t *r, st_packet_log_t *log) {
    r->id = "T5";
    r->name = "Неактивное правило, MAC, CIDR и диапазон портов";

    char jbuf[1280];
    snprintf(jbuf, sizeof(jbuf),
        "{\"rules\":["
        "{\"id\":5,\"active\":false,\"in_iface\":%d,\"proto\":\"udp\",\"action\":\"drop\"},"
        "{\"id\":15,\"active\":true,\"in_iface\":%d,\"smac\":\"02:00:00:00:00:01\","
        "\"src\":\"10.10.0.0/24\",\"proto\":\"udp\",\"dport\":\"1000-2000\","
        "\"action\":\"accept\",\"out_ifaces\":[%d]}"
        "]}",
        ctx->in_idx, ctx->in_idx, ctx->out_idx);

    const char *ec = NULL;
    if (parse_and_replace_json(jbuf, &ec) != 0) {
        snprintf(r->detail, sizeof(r->detail), "ошибка добавления правил 5 и 15 (%s)", ec ? ec : "err");
        r->ok = false;
        return;
    }

    const uint8_t smac_ok[6]  = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    const uint8_t smac_bad[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x99};
    const uint8_t dmac[6]     = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    parsed_packet_t p_ok, p_bad_port, p_bad_mac;
    parse_test_packet(smac_ok,  dmac, ctx->in_idx, 17, 0x0A0A0032U, 0x0A0A0002U, 5000, 1500, 0, &p_ok);
    parse_test_packet(smac_ok,  dmac, ctx->in_idx, 17, 0x0A0A0032U, 0x0A0A0002U, 5000, 2001, 0, &p_bad_port);
    parse_test_packet(smac_bad, dmac, ctx->in_idx, 17, 0x0A0A0032U, 0x0A0A0002U, 5000, 1500, 0, &p_bad_mac);

    rule_decision_t d_ok, d_port, d_mac;
    rules_match(&p_ok, &d_ok);
    rules_match(&p_bad_port, &d_port);
    rules_match(&p_bad_mac, &d_mac);
    record_test_packet(log, "T5", "правило 5 (off) пропущено -> 15 (MAC+CIDR+1500)", &p_ok, &d_ok);
    record_test_packet(log, "T5", "порт 2001 вне диапазона 1000-2000", &p_bad_port, &d_port);
    record_test_packet(log, "T5", "чужой MAC источника (02:..:99)", &p_bad_mac, &d_mac);

    if (d_ok.verdict != RULE_MATCH_ACCEPT || d_ok.rule_id != 15 ||
        d_port.verdict != RULE_MATCH_DEFAULT_DROP ||
        d_mac.verdict != RULE_MATCH_DEFAULT_DROP) {
        snprintf(r->detail, sizeof(r->detail),
                 "ожидались ACCEPT(15), DROP(порт), DROP(MAC); получено %d, %d, %d",
                 (int)d_ok.verdict, (int)d_port.verdict, (int)d_mac.verdict);
        r->ok = false;
        return;
    }

    r->ok = true;
    snprintf(r->detail, sizeof(r->detail), "правило 5 (off) пропущено; MAC+CIDR+порт 1500 -> ACCEPT (15)");
}

static void run_t6_reject_invalid_rules(const st_ifaces_t *ctx, st_result_t *r) {
    r->id = "T6";
    r->name = "Отклонение некорректных правил при добавлении (M06/M07)";

    const char *ec = NULL;
    char jbuf[512];

    /* 1. accept без выходных интерфейсов -> M06 */
    snprintf(jbuf, sizeof(jbuf),
        "{\"rules\":[{\"id\":1,\"active\":true,\"in_iface\":%d,\"action\":\"accept\",\"out_ifaces\":[]}]}",
        ctx->in_idx);
    if (parse_and_replace_json(jbuf, &ec) == 0 || !ec || strcmp(ec, "M06") != 0) {
        snprintf(r->detail, sizeof(r->detail), "accept без out не отклонён с M06 (%s)", ec ? ec : "ok");
        r->ok = false;
        return;
    }

    /* 2. Дубликат/невозрастающий номер правила -> M07 */
    snprintf(jbuf, sizeof(jbuf),
        "{\"rules\":[{\"id\":10,\"active\":true,\"action\":\"drop\"},{\"id\":10,\"active\":true,\"action\":\"drop\"}]}");
    if (parse_and_replace_json(jbuf, &ec) == 0 || !ec || strcmp(ec, "M07") != 0) {
        snprintf(r->detail, sizeof(r->detail), "дубликат ID 10 не отклонён с M07 (%s)", ec ? ec : "ok");
        r->ok = false;
        return;
    }

    /* 3. goto назад -> M06 */
    snprintf(jbuf, sizeof(jbuf),
        "{\"rules\":[{\"id\":10,\"active\":true,\"action\":\"drop\"},{\"id\":20,\"active\":true,\"action\":\"goto\",\"to_rule\":10}]}");
    if (parse_and_replace_json(jbuf, &ec) == 0 || !ec || strcmp(ec, "M06") != 0) {
        snprintf(r->detail, sizeof(r->detail), "goto назад не отклонён с M06 (%s)", ec ? ec : "ok");
        r->ok = false;
        return;
    }

    /* 4. goto на несуществующий номер -> M07 */
    snprintf(jbuf, sizeof(jbuf),
        "{\"rules\":[{\"id\":10,\"active\":true,\"action\":\"goto\",\"to_rule\":99}]}");
    if (parse_and_replace_json(jbuf, &ec) == 0 || !ec || strcmp(ec, "M07") != 0) {
        snprintf(r->detail, sizeof(r->detail), "goto на несуществующий ID не отклонён с M07 (%s)", ec ? ec : "ok");
        r->ok = false;
        return;
    }

    /* 5. Правило на управляющий интерфейс -> M06 */
    if (ctx->mgmt_idx >= 0) {
        snprintf(jbuf, sizeof(jbuf),
            "{\"rules\":[{\"id\":1,\"active\":true,\"in_iface\":%d,\"action\":\"drop\"}]}",
            ctx->mgmt_idx);
        if (parse_and_replace_json(jbuf, &ec) == 0 || !ec || strcmp(ec, "M06") != 0) {
            snprintf(r->detail, sizeof(r->detail), "управляющий интерфейс не отклонён с M06 (%s)", ec ? ec : "ok");
            r->ok = false;
            return;
        }
    }

    r->ok = true;
    snprintf(r->detail, sizeof(r->detail),
             ctx->mgmt_idx >= 0
             ? "отклонены: без out (M06), дубль ID (M07), goto назад/в никуда (M06/M07), mgmt (M06)"
             : "отклонены: без out (M06), дубль ID (M07), goto назад/в никуда (M06/M07)");
}

int selftest_run_all(json_buf_t *res_pl) {
    if (!res_pl) return -1;

    st_ifaces_t ctx;
    pick_test_ifaces(&ctx);

    if (ctx.in_idx < 0 || ctx.same_iface_mode) {
        json_buf_append(res_pl,
            "{\"ok\":false,\"passed\":0,\"total\":6,\"ifaces\":[],\"tests\":[{"
            "\"id\":\"T0\",\"name\":\"Проверка интерфейсов стенда\",\"ok\":false,"
            "\"detail\":\"Недостаточно фильтрующих интерфейсов (нужно минимум 2 не-управляющих порта)\"}],\"packets\":[]}");
        return 0;
    }

    rule_t *saved_rules = NULL;
    uint32_t saved_count = 0;
    if (rules_snapshot_save(&saved_rules, &saved_count) != 0) {
        return -1;
    }
    bool saved_arp = rules_get_arp_forwarding();

    st_result_t results[6];
    memset(results, 0, sizeof(results));
    st_packet_log_t pkt_log;
    memset(&pkt_log, 0, sizeof(pkt_log));

    run_t1_add_and_match_accept(&ctx, &results[0], &pkt_log);
    if (results[0].ok) {
        run_t2_default_drop_mismatch(&ctx, &results[1], &pkt_log);
    } else {
        results[1].id = "T2";
        results[1].name = "Несоответствие правилу и политика по умолчанию (Default Drop)";
        results[1].ok = false;
        snprintf(results[1].detail, sizeof(results[1].detail), "пропущен из-за ошибки T1");
    }
    run_t3_priority_and_drop(&ctx, &results[2], &pkt_log);
    run_t4_goto_chain(&ctx, &results[3], &pkt_log);
    run_t5_disabled_cidr_range_mac(&ctx, &results[4], &pkt_log);
    run_t6_reject_invalid_rules(&ctx, &results[5]);

    /* Гарантированный откат рабочей политики без сброса hits и conntrack */
    rules_snapshot_restore(saved_rules, saved_count);
    rules_set_arp_forwarding(saved_arp);
    free(saved_rules);
    pktlog_flush();

    int passed = 0;
    int total = 6;
    for (int i = 0; i < total; ++i) {
        if (results[i].ok) passed++;
    }
    bool all_ok = (passed == total);

    char in_name[MAX_IFACE_NAME], out_name[MAX_IFACE_NAME];
    iface_name_or_fallback(ctx.in_idx, in_name, sizeof(in_name));
    iface_name_or_fallback(ctx.out_idx, out_name, sizeof(out_name));

    fprintf(stderr, "fw-filter: selftest %d/%d passed (%s -> %s, packets=%zu)\n",
            passed, total, in_name, out_name, pkt_log.count);

    json_buf_printf(res_pl, "{\"ok\":%s,\"passed\":%d,\"total\":%d,\"ifaces\":[",
                    all_ok ? "true" : "false", passed, total);
    json_buf_append_escaped(res_pl, in_name);
    json_buf_append(res_pl, ",");
    json_buf_append_escaped(res_pl, out_name);
    json_buf_append(res_pl, "],\"tests\":[");
    for (int i = 0; i < total; ++i) {
        if (i > 0) json_buf_append(res_pl, ",");
        json_buf_append(res_pl, "{\"id\":");
        json_buf_append_escaped(res_pl, results[i].id);
        json_buf_append(res_pl, ",\"name\":");
        json_buf_append_escaped(res_pl, results[i].name);
        json_buf_printf(res_pl, ",\"ok\":%s,\"detail\":", results[i].ok ? "true" : "false");
        json_buf_append_escaped(res_pl, results[i].detail);
        json_buf_append(res_pl, "}");
    }
    json_buf_append(res_pl, "],\"packets\":[");
    for (size_t i = 0; i < pkt_log.count; ++i) {
        const st_packet_rec_t *p = &pkt_log.items[i];
        if (i > 0) json_buf_append(res_pl, ",");
        json_buf_append(res_pl, "{\"test\":");
        json_buf_append_escaped(res_pl, p->test_id);
        json_buf_append(res_pl, ",\"action\":");
        json_buf_append_escaped(res_pl, p->action);
        json_buf_append(res_pl, ",\"in_iface\":");
        json_buf_append_escaped(res_pl, p->in_iface);
        json_buf_append(res_pl, ",\"out\":");
        json_buf_append_escaped(res_pl, p->out_ifaces);
        json_buf_printf(res_pl, ",\"rule_id\":%u,\"protos\":", p->rule_id);
        json_buf_append_escaped(res_pl, p->protos);
        json_buf_append(res_pl, ",\"src\":");
        json_buf_append_escaped(res_pl, p->src);
        json_buf_append(res_pl, ",\"dst\":");
        json_buf_append_escaped(res_pl, p->dst);
        json_buf_append(res_pl, ",\"smac\":");
        json_buf_append_escaped(res_pl, p->smac);
        json_buf_append(res_pl, ",\"note\":");
        json_buf_append_escaped(res_pl, p->note);
        json_buf_append(res_pl, "}");
    }
    json_buf_append(res_pl, "]}");
    return 0;
}
