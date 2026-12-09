/**
 * Система:     ПО межсетевого экрана (ПО МЭ)
 * Подсистема:  ПС-1 Фильтрация
 * Модуль:      main
 * Назначение:  точка входа fw-filter — загрузка конфигурации, инициализация модулей,
 *              основной цикл событий poll, конвейер фильтрации пакетов,
 *              обработка сигналов SIGINT/SIGTERM
 * Методы:
 *   - main — инициализация модулей и основной цикл
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "conntrack.h"
#include "control.h"
#include "io.h"
#include "json_utils.h"
#include "net_utils.h"
#include "parser.h"
#include "pktlog_client.h"
#include "rules.h"

/* ------------------------------------------------------------- */
/* Глобальный флаг для корректной остановки                      */
/* ------------------------------------------------------------- */

static volatile sig_atomic_t g_running = 1;

static void signal_handler(int sig) {
    (void)sig;
    g_running = 0;
}

static void setup_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

/* ------------------------------------------------------------- */
/* Загрузка конфигурации и политики                              */
/* ------------------------------------------------------------- */

static int load_config(const char *config_path) {
    const char *path = config_path;
    if (!path) path = "/etc/fw/config.json";

    FILE *f = fopen(path, "r");
    if (!f) {
        /* Попробовать дефолтный конфиг из поставки */
        path = "/etc/default/config.json";
        f = fopen(path, "r");
    }
    if (!f) {
        fprintf(stderr, "fw-filter: no config found, using defaults\n");
        return 0; /* Работаем с дефолтами */
    }

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsize <= 0 || fsize > 1024 * 1024) {
        fclose(f);
        return 0;
    }

    char *json_str = (char *)malloc((size_t)fsize + 1);
    if (!json_str) { fclose(f); return -1; }

    size_t rd = fread(json_str, 1, (size_t)fsize, f);
    fclose(f);
    json_str[rd] = '\0';

    json_value_t *root = json_parse(json_str, NULL, 0);
    free(json_str);
    if (!root) return 0;

    /* Секция conntrack */
    const json_value_t *ct = json_obj_get(root, "conntrack");
    if (ct) {
        conntrack_config_t cfg;
        ct_get_config(&cfg);

        cfg.tcp_syn_timeout_sec  = (uint32_t)json_obj_get_int(ct, "tcp_syn_timeout_sec",  cfg.tcp_syn_timeout_sec);
        cfg.tcp_est_timeout_sec  = (uint32_t)json_obj_get_int(ct, "tcp_est_timeout_sec",  cfg.tcp_est_timeout_sec);
        cfg.tcp_fin_timeout_sec  = (uint32_t)json_obj_get_int(ct, "tcp_fin_timeout_sec",  cfg.tcp_fin_timeout_sec);
        cfg.udp_timeout_no_reply = (uint32_t)json_obj_get_int(ct, "udp_timeout_no_reply", cfg.udp_timeout_no_reply);
        cfg.udp_timeout_reply    = (uint32_t)json_obj_get_int(ct, "udp_timeout_reply",    cfg.udp_timeout_reply);
        cfg.icmp_timeout_sec     = (uint32_t)json_obj_get_int(ct, "icmp_timeout_sec",     cfg.icmp_timeout_sec);
        cfg.state_table_size     = (uint32_t)json_obj_get_int(ct, "state_table_size",     cfg.state_table_size);
        cfg.conntrack_enabled    = json_obj_get_bool(ct, "conntrack_enabled", cfg.conntrack_enabled);

        ct_set_config(&cfg);
        if (cfg.conntrack_enabled) ct_enable();
        else ct_disable();

        bool arp_fwd = json_obj_get_bool(ct, "arp_forwarding", false);
        rules_set_arp_forwarding(arp_fwd);
    }

    json_free(root);
    return 0;
}

static int load_policy(const char *policy_path) {
    const char *path = policy_path;
    if (!path) path = "/etc/fw/policy.json";

    FILE *f = fopen(path, "r");
    if (!f) {
        path = "/etc/default/policy.json";
        f = fopen(path, "r");
    }
    if (!f) {
        fprintf(stderr, "fw-filter: no policy found, starting with empty rules\n");
        return 0;
    }

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsize <= 0 || fsize > 16 * 1024 * 1024) {
        fclose(f);
        return 0;
    }

    char *json_str = (char *)malloc((size_t)fsize + 1);
    if (!json_str) { fclose(f); return -1; }

    size_t rd = fread(json_str, 1, (size_t)fsize, f);
    fclose(f);
    json_str[rd] = '\0';

    json_value_t *root = json_parse(json_str, NULL, 0);
    free(json_str);
    if (!root) {
        fprintf(stderr, "fw-filter: failed to parse policy %s\n", path);
        return 0;
    }

    const json_value_t *rules_arr = json_obj_get(root, "rules");
    if (!rules_arr || rules_arr->type != JSON_TYPE_ARRAY) {
        json_free(root);
        return 0;
    }

    size_t count = json_arr_len(rules_arr);
    if (count == 0) {
        json_free(root);
        return 0;
    }

    rule_t *new_rules = (rule_t *)calloc(count, sizeof(rule_t));
    if (!new_rules) {
        json_free(root);
        return -1;
    }

    size_t valid = 0;
    for (size_t i = 0; i < count; ++i) {
        const json_value_t *rv = json_arr_get(rules_arr, i);
        if (rv && json_parse_rule(rv, &new_rules[valid]) == 0) {
            valid++;
        }
    }

    if (valid > 0) {
        const char *ec = NULL;
        if (rules_validate(new_rules, (uint32_t)valid, &ec) == 0) {
            rules_replace(new_rules, (uint32_t)valid, NULL);
            fprintf(stderr, "fw-filter: loaded %zu rules from %s\n", valid, path);
        } else {
            fprintf(stderr, "fw-filter: policy validation failed: %s\n", ec ? ec : "unknown");
        }
    }

    free(new_rules);
    json_free(root);
    return 0;
}

/* ------------------------------------------------------------- */
/* Конвейер обработки одного пакета (FR-01, FR-05..FR-22)        */
/* ------------------------------------------------------------- */

static uint16_t checksum16(const uint8_t *data, size_t len, uint32_t init_sum) {
    uint32_t sum = init_sum;
    for (size_t i = 0; i + 1 < len; i += 2) {
        uint16_t w = ((uint16_t)data[i] << 8) | data[i + 1];
        sum += w;
    }
    if (len & 1) {
        sum += ((uint16_t)data[len - 1] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)sum;
}

/*
 * Вычисление/исправление контрольной суммы L4 (TCP/UDP) перед отправкой.
 * Необходимо на Linux veth, когда отправляющее ядро откладывает вычисление
 * контрольной суммы (TX checksum offloading, CHECKSUM_PARTIAL).
 */
static void fix_l4_checksum(uint8_t *frame, size_t frame_len) {
    if (!frame || frame_len < 34) return; /* 14 eth + 20 ip */

    uint16_t eth_type = ((uint16_t)frame[12] << 8) | frame[13];
    if (eth_type != 0x0800) return; /* IPv4 */

    uint8_t *ip = frame + 14;
    uint8_t ihl = (ip[0] & 0x0F) * 4;
    if (ihl < 20 || (size_t)ihl + 14 > frame_len) return;

    uint16_t tot_len = ((uint16_t)ip[2] << 8) | ip[3];
    if (tot_len < ihl || (size_t)tot_len + 14 > frame_len) return;

    uint8_t proto = ip[9];
    size_t l4_len = tot_len - ihl;
    uint8_t *l4 = ip + ihl;

    if (proto == 6) { /* TCP */
        if (l4_len < 20) return;
        l4[16] = 0;
        l4[17] = 0;

        uint32_t sum = 0;
        sum += ((uint16_t)ip[12] << 8) | ip[13];
        sum += ((uint16_t)ip[14] << 8) | ip[15];
        sum += ((uint16_t)ip[16] << 8) | ip[17];
        sum += ((uint16_t)ip[18] << 8) | ip[19];
        sum += (uint16_t)proto;
        sum += (uint16_t)l4_len;

        uint16_t csum = ~checksum16(l4, l4_len, sum);
        if (csum == 0) csum = 0xFFFF;
        l4[16] = (uint8_t)(csum >> 8);
        l4[17] = (uint8_t)(csum & 0xFF);
    } else if (proto == 17) { /* UDP */
        if (l4_len < 8) return;
        l4[6] = 0;
        l4[7] = 0;

        uint32_t sum = 0;
        sum += ((uint16_t)ip[12] << 8) | ip[13];
        sum += ((uint16_t)ip[14] << 8) | ip[15];
        sum += ((uint16_t)ip[16] << 8) | ip[17];
        sum += ((uint16_t)ip[18] << 8) | ip[19];
        sum += (uint16_t)proto;
        sum += (uint16_t)l4_len;

        uint16_t csum = ~checksum16(l4, l4_len, sum);
        if (csum == 0) csum = 0xFFFF;
        l4[6] = (uint8_t)(csum >> 8);
        l4[7] = (uint8_t)(csum & 0xFF);
    }
}

static void init_decision(rule_decision_t *dec, rule_verdict_t verdict, rule_id_t rule_id) {
    memset(dec, 0, sizeof(*dec));
    dec->verdict = verdict;
    dec->rule_id = rule_id;
    for (int k = 0; k < MAX_INTERFACES; ++k) {
        dec->out_ifaces[k] = -1;
    }
}

static void process_packet(uint8_t *frame, size_t frame_len, int8_t in_iface) {
    control_inc_stat_rx();

    /* 1. Режим аварийной блокировки (FR-48) — в журнал пакетов не пишется */
    if (control_is_emergency_blocked()) {
        control_inc_stat_drop();
        return;
    }

    /* 2. Разбор заголовков (FR-12) */
    parsed_packet_t pkt;
    parse_result_t pr = parse_frame(frame, (unsigned)frame_len, in_iface, &pkt);

    if (pr == PARSE_DROP_MALFORMED) {
        /* FR-12: повреждённый заголовок — кадр удаляется и регистрируется в журнале */
        rule_decision_t drop_dec;
        init_decision(&drop_dec, RULE_MATCH_DROP, 0);
        pktlog_log_packet(&pkt, &drop_dec, 0);
        control_inc_stat_drop();
        return;
    }

    /* 3. ARP и другие L2-протоколы (FR-11) */
    if (pr == PARSE_ARP || pr == PARSE_OTHER_ETH) {
        rule_decision_t dec;
        rules_match(&pkt, &dec);

        if (dec.verdict == RULE_MATCH_ACCEPT) {
            /* Передать на выходные интерфейсы */
            for (uint8_t o = 0; o < dec.out_count; ++o) {
                int8_t oi = dec.out_ifaces[o];
                if (oi >= 0 && oi != in_iface) {
                    io_send_frame(oi, frame, frame_len);
                }
            }
            pktlog_log_packet(&pkt, &dec, 0);
            control_inc_stat_tx();
        } else if (dec.verdict == RULE_MATCH_ARP_FORWARD) {
            /* FR-11: ARP с включённой пересылкой — отправить на все фильтрующие интерфейсы кроме входного */
            uint8_t iface_count = io_get_iface_count();
            dec.out_count = 0;
            for (int k = 0; k < MAX_INTERFACES; ++k) {
                dec.out_ifaces[k] = -1;
            }
            for (uint8_t o = 0; o < iface_count; ++o) {
                if ((int8_t)o != in_iface && !io_is_mgmt_iface((int)o)) {
                    if (io_send_frame((int)o, frame, frame_len) == 0 && dec.out_count < MAX_INTERFACES) {
                        dec.out_ifaces[dec.out_count++] = (int8_t)o;
                    }
                }
            }
            pktlog_log_packet(&pkt, &dec, 0);
            control_inc_stat_tx();
        } else {
            /* DROP / DEFAULT_DROP */
            pktlog_log_packet(&pkt, &dec, 0);
            control_inc_stat_drop();
        }
        return;
    }

    /* 4. IPv4-пакет: проверка conntrack */
    if (ct_is_enabled()) {
        ct_action_t ct_act;
        ct_result_t cr = ct_process_packet(&pkt, &ct_act);

        if (cr == CT_RES_FORWARD) {
            /* Пакет принадлежит существующему соединению — пересылка и запись в журнал */
            fix_l4_checksum(frame, frame_len);
            for (uint8_t o = 0; o < ct_act.out_count; ++o) {
                int8_t oi = ct_act.out_ifaces[o];
                if (oi >= 0) {
                    io_send_frame(oi, frame, frame_len);
                }
            }
            rule_decision_t ct_dec;
            init_decision(&ct_dec, RULE_MATCH_ACCEPT, ct_act.rule_id);
            ct_dec.out_count = ct_act.out_count;
            for (uint8_t k = 0; k < ct_act.out_count && k < MAX_INTERFACES; ++k) {
                ct_dec.out_ifaces[k] = ct_act.out_ifaces[k];
            }
            pktlog_log_packet(&pkt, &ct_dec, ct_act.conn_id);
            control_inc_stat_tx();
            return;
        }

        if (cr == CT_RES_DROP_OUT_OF_CONTEXT) {
            /* FR-15, FR-16, FR-22: пакет вне контекста — сброс и запись в журнал */
            rule_decision_t drop_dec;
            init_decision(&drop_dec, RULE_MATCH_DROP, 0);
            if (ct_act.conn_id != 0) {
                drop_dec.rule_id = ct_act.rule_id;
            } else {
                rule_decision_t mdec;
                rules_match(&pkt, &mdec);
                drop_dec.rule_id = mdec.rule_id;
            }
            pktlog_log_packet(&pkt, &drop_dec, ct_act.conn_id);
            control_inc_stat_drop();
            return;
        }

        /* CT_RES_PASS_TO_RULES: передать в модуль правил */
    }

    /* 5. Просмотр правил (FR-05..FR-09) */
    rule_decision_t dec;
    rules_match(&pkt, &dec);

    if (dec.verdict == RULE_MATCH_ACCEPT) {
        /* 5.1. Создать запись conntrack если conntrack==1 и первый пакет соединения */
        uint32_t conn_id = 0;
        if (dec.conntrack && ct_is_enabled()) {
            if (ct_create_entry(&pkt, &dec) == 0) {
                conn_id = ct_get_conn_id(&pkt);
            }
        }

        /* 5.2. Безусловная регистрация в журнале пакетов */
        pktlog_log_packet(&pkt, &dec, conn_id);

        /* 5.3. Пересылка на выходные интерфейсы */
        fix_l4_checksum(frame, frame_len);
        for (uint8_t o = 0; o < dec.out_count; ++o) {
            int8_t oi = dec.out_ifaces[o];
            if (oi >= 0) {
                io_send_frame(oi, frame, frame_len);
            }
        }
        control_inc_stat_tx();

    } else {
        /* RULE_MATCH_DROP / RULE_MATCH_DEFAULT_DROP */
        pktlog_log_packet(&pkt, &dec, 0);
        control_inc_stat_drop();
    }
}

/* ------------------------------------------------------------- */
/* Основной цикл событий                                         */
/* ------------------------------------------------------------- */

/**
 * Инициализировать клиент журнала пакетов с учётом приоритета путей:
 * 1) явный --logd-packets;
 * 2) переменная окружения FW_RUN_DIR;
 * 3) каталог сокета --logd (или --sock);
 * 4) путь по умолчанию (/run/fw/logd-packets.sock).
 */
static int init_pktlog(const char *logd_packets_path, const char *logd_path, const char *sock_path) {
    if (logd_packets_path && *logd_packets_path) {
        return pktlog_init_path(logd_packets_path);
    }

    const char *run_dir = getenv("FW_RUN_DIR");
    if (run_dir && *run_dir) {
        return pktlog_init();
    }

    const char *ref = (logd_path && *logd_path) ? logd_path : sock_path;
    if (ref) {
        const char *slash = strrchr(ref, '/');
        if (slash) {
            size_t dir_len = (size_t)(slash - ref);
            char derived[256];
            if (dir_len + sizeof("/logd-packets.sock") <= sizeof(derived)) {
                if (dir_len > 0) memcpy(derived, ref, dir_len);
                memcpy(derived + dir_len, "/logd-packets.sock", sizeof("/logd-packets.sock"));
                return pktlog_init_path(derived);
            }
        }
    }

    return pktlog_init();
}

int main(int argc, char **argv) {
    const char *config_path       = NULL;
    const char *policy_path       = NULL;
    const char *sock_path         = NULL;
    const char *logd_path         = NULL;
    const char *logd_packets_path = NULL;

    /* Простой разбор аргументов командной строки */
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc)            config_path = argv[++i];
        else if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc)       policy_path = argv[++i];
        else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc)         sock_path   = argv[++i];
        else if (strcmp(argv[i], "--logd") == 0 && i + 1 < argc)         logd_path   = argv[++i];
        else if (strcmp(argv[i], "--logd-packets") == 0 && i + 1 < argc) logd_packets_path = argv[++i];
        else if (strcmp(argv[i], "--help") == 0) {
            printf("Usage: fw-filter [--config path] [--policy path] [--sock path] [--logd path] [--logd-packets path]\n");
            return 0;
        }
    }

    setup_signals();

    /* 1. Инициализация модулей */
    if (rules_init() != 0) {
        fprintf(stderr, "fw-filter: rules_init failed\n");
        return 1;
    }
    if (ct_init() != 0) {
        fprintf(stderr, "fw-filter: ct_init failed\n");
        rules_cleanup();
        return 1;
    }
    if (init_pktlog(logd_packets_path, logd_path, sock_path) != 0) {
        fprintf(stderr, "fw-filter: pktlog_init failed\n");
        ct_cleanup();
        rules_cleanup();
        return 1;
    }
    if (io_init(config_path) != 0) {
        fprintf(stderr, "fw-filter: io_init failed\n");
        pktlog_cleanup();
        ct_cleanup();
        rules_cleanup();
        return 1;
    }

    /* 2. Загрузка конфигурации и политики */
    load_config(config_path);
    load_policy(policy_path);

    /* 3. Запуск сервера управления IPC */
    if (control_init(sock_path, logd_path) != 0) {
        fprintf(stderr, "fw-filter: control_init failed\n");
        io_cleanup();
        pktlog_cleanup();
        ct_cleanup();
        rules_cleanup();
        return 1;
    }

    fprintf(stderr, "fw-filter: started (%u interfaces, %u rules)\n",
            io_get_iface_count(), rules_get_count());

    uint8_t iface_count = io_get_iface_count();
    time_t last_tick = time(NULL);

    /* 4. Основной цикл обработки */
    while (g_running) {
        struct pollfd pfds[32];
        int nfds = 0;

        /* Опрос сетевых интерфейсов */
        int iface_map[16];
        for (int i = 0; i < (int)iface_count && nfds < 16; ++i) {
            int ifd = io_get_fd(i);
            if (ifd >= 0) {
                iface_map[nfds] = i;
                pfds[nfds].fd = ifd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        /* Опрос сокета управления и активных клиентов */
        int ctrl_fds[16];
        int nctrl = control_get_poll_fds(ctrl_fds, 16);
        int ctrl_start_idx = nfds;
        for (int i = 0; i < nctrl && nfds < 32; ++i) {
            pfds[nfds].fd = ctrl_fds[i];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        int ret = poll(pfds, (nfds_t)nfds, 100); /* 100 мс таймаут */

        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }

        /* Обработка входящих кадров на каждом интерфейсе */
        for (int i = 0; i < ctrl_start_idx; ++i) {
            if (pfds[i].revents & POLLIN) {
                int if_idx = iface_map[i];
                uint8_t frame[IO_MAX_FRAME_SIZE];
                size_t frame_len = 0;
                while (io_recv_frame(if_idx, frame, sizeof(frame), &frame_len) == 0) {
                    process_packet(frame, frame_len, (int8_t)if_idx);
                }
            }
        }

        /* Обработка IPC-команд на сокете управления и клиентах */
        bool ctrl_ready = false;
        for (int i = ctrl_start_idx; i < nfds; ++i) {
            if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                ctrl_ready = true;
                break;
            }
        }
        if (ctrl_ready) {
            control_process();
        }

        /* Периодические задачи (1 раз в секунду) */
        time_t now = time(NULL);
        if (now != last_tick) {
            last_tick = now;
            ct_expire_entries(now);
            pktlog_flush();
            control_flush_logd_events();
        }
    }

    /* 5. Корректная остановка */
    fprintf(stderr, "fw-filter: shutting down...\n");

    control_cleanup();
    pktlog_cleanup();
    ct_cleanup();
    rules_cleanup();
    io_cleanup();

    fprintf(stderr, "fw-filter: stopped\n");
    return 0;
}
