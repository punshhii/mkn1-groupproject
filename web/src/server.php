<?php
/**
 * Система:     ПО межсетевого экрана (ПО МЭ)
 * Подсистема:  ПС-4 WEB
 * Модуль:      server
 * Назначение:  обработка web-запроса (точка входа web/public/index.php; на МЭ —
 *              за nginx по HTTPS на 8443, на стенде — php -S). Порядок для каждого
 *              запроса: session.terminate от ПС-5 (M15) -> вход через ПС-5, если
 *              сеанса нет -> режим по integrity.status ПС-6 (баннер M08, M16 —
 *              аварийный) -> auth.check на страницу -> для действия: CSRF, M10 в
 *              аварийном режиме, auth.check на действие -> страница раздела.
 *              Разделы: «Состояние», «Политика доступа», «Контроль состояний»,
 *              «Журналы», «Конфигурация», «Администраторы», «Сеть», «Система».
 * Методы:
 *   - FW_PAGE_CMD — команда таблицы 7, по которой ПС-5 проверяет право на просмотр раздела
 *   - FW_ACTIONS — действия: раздел, команда для auth.check, подтверждение
 *   - fw_server_handle — обработать текущий запрос и вывести страницу
 *   - fw_do_action — выполнить действие раздела -> [вид сообщения, текст]
 *   - fw_section_body — рабочая область раздела
 */

declare(strict_types=1);

require_once __DIR__ . '/protocol.php';
require_once __DIR__ . '/inbox.php';
require_once __DIR__ . '/api.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/pages.php';

const FW_PAGE_CMD = [
    'status' => 'sys info',
    'policy' => 'rule list',
    'conntrack' => 'state table',
    'logs' => 'log events show',
    'config' => 'config show current',
    'admins' => 'session list',
    'network' => 'if list',
    'system' => 'sys info',
];

const FW_ACTIONS = [
    'rule_add' => ['policy', 'rule add', null],
    'rule_edit' => ['policy', 'rule edit', null],
    'rule_enable' => ['policy', 'rule enable', null],
    'rule_disable' => ['policy', 'rule disable', null],
    'rule_del' => ['policy', 'rule del', 'Удалить выбранное правило политики доступа?'],
    'session_kill' => ['admins', 'session kill', null],
    'user_add' => ['admins', 'user add', null],
    'user_edit' => ['admins', 'user edit', null],
    'user_del' => ['admins', 'user del', 'Удалить учётную запись администратора?'],
    'state_enable' => ['conntrack', 'state enable', null],
    'state_disable' => ['conntrack', 'state disable', null],
    'state_delete' => ['conntrack', 'state delete', null],
    'state_delete_all' => ['conntrack', 'state delete all', 'Удалить все записи таблицы состояний?'],
    'packets_clear' => ['logs', 'log packets clear', 'Очистить журнал пакетов?'],
    'config_set' => ['config', 'config set', null],
    'config_save' => ['config', 'config save', 'Сохранить текущую конфигурацию и политику доступа?'],
    'config_apply_saved' => ['config', 'config apply saved', 'Применить сохранённую конфигурацию? Несохранённые изменения будут потеряны.'],
    'config_apply_default' => ['config', 'config apply default', 'Применить конфигурацию по умолчанию? Текущая политика и настройки будут сброшены.'],
    'if_up' => ['network', 'if up', null],
    'if_down' => ['network', 'if down', null],
    'if_ip' => ['network', 'if ip', null],
    'route_add' => ['network', 'route add', null],
    'route_del' => ['network', 'route del', null],
    'integrity_check' => ['system', 'integrity check', null],
    'integrity_restore' => ['system', 'integrity restore', 'Восстановить контролируемый файл из резервной копии?'],
    'time_set' => ['system', 'time set', null],
    'sys_selftest' => ['system', 'sys selftest', null],
    'subsystem_restart' => ['system', 'subsystem restart', 'Перезагрузить выбранную подсистему?'],
    'sys_reboot' => ['system', 'sys reboot', 'Перезагрузить межсетевой экран?'],
    'sys_shutdown' => ['system', 'sys shutdown', 'Выключить межсетевой экран?'],
];

const FW_RW_ACTIONS = [
    'rule_add', 'rule_edit', 'rule_enable', 'rule_disable', 'rule_del',
    'session_kill', 'user_add', 'user_edit', 'user_del',
    'state_enable', 'state_disable', 'state_delete', 'state_delete_all',
    'packets_clear', 'config_set', 'config_save', 'config_apply_saved', 'config_apply_default',
    'if_up', 'if_down', 'if_ip', 'route_add', 'route_del',
    'integrity_check', 'integrity_restore', 'time_set', 'sys_selftest', 'subsystem_restart', 'sys_reboot', 'sys_shutdown',
];

const FW_EMERGENCY_ACTIONS = ['integrity_check', 'integrity_restore'];

function fw_server_handle(): void
{
    $api = FwApi::fromEnv();
    session_name('fwweb');
    session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict',
                               'secure' => !empty($_SERVER['HTTPS'])]);
    session_start();
    header('Content-Type: text/html; charset=utf-8');
    header('X-Frame-Options: DENY');
    $page = is_string($_GET['page'] ?? null) ? $_GET['page'] : 'status';
    $post = ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST';

    $m15 = fw_auth_enforce_terminate($api->runDir);  // session.terminate от ПС-5
    if ($m15 !== null) {
        session_start();
        echo fw_login_page($m15, fw_auth_csrf());
        return;
    }
    if ($page === 'login' && $post) {
        if (!fw_auth_csrf_ok($_POST['csrf'] ?? null)) {
            echo fw_login_page('Ошибка: форма устарела, повторите вход', fw_auth_csrf());
            return;
        }
        try {
            fw_auth_login($api, (string)($_POST['id'] ?? ''), (string)($_POST['password'] ?? ''),
                          (string)($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'));
        } catch (FwProtocolError $e) {
            echo fw_login_page($e->fwMessage, fw_auth_csrf());  // M02, M12, M16
            return;
        }
        header('Location: ?page=status', true, 303);
        return;
    }
    $s = fw_auth_session();
    if ($s === null) {
        echo fw_login_page(null, fw_auth_csrf());
        return;
    }
    if ($page === 'logout' && $post && fw_auth_csrf_ok($_POST['csrf'] ?? null)) {
        fw_auth_logout($api);
        echo fw_login_page(null, fw_auth_csrf());
        return;
    }
    if (!in_array($page, FW_READY_SECTIONS, true)) {
        $page = 'status';
    }

    $mode = FwInbox::modeInfo($api->runDir);  // integrity.status на каждом запросе
    $notice = FwInbox::takeNotice($api->runDir);
    if ($notice !== null && $mode['emergency']) {
        $mode['banner'] = $notice;
    }
    $csrf = fw_auth_csrf();
    $messages = [];
    $formState = null;  // форма правила с введёнными значениями и полем ошибки — при неудаче

    // право на просмотр раздела — ПС-5; аварийный режим — M10
    $denied = fw_page_denied($page, false, $mode['emergency']);
    if ($denied === null) {
        try {
            $api->check($s['session_id'], FW_PAGE_CMD[$page]);
        } catch (FwProtocolError $e) {
            if ($e->fwCode === 'M15') {
                fw_auth_reset();
                echo fw_login_page($e->fwMessage, fw_auth_csrf());
                return;
            }
            $denied = $e->fwCode;
            $messages[] = ['error', $e->fwMessage];  // M16 — ПС-5 не отвечает, M03
        }
    } else {
        $messages[] = ['error', FwProtocol::messageText($denied)];
    }

    if ($denied === null && $post) {
        $action = is_string($_POST['action'] ?? null) ? $_POST['action'] : '';
        if (!fw_auth_csrf_ok($_POST['csrf'] ?? null)) {
            $messages[] = ['error', 'Ошибка: форма устарела, повторите действие'];
        } elseif (!isset(FW_ACTIONS[$action]) || FW_ACTIONS[$action][0] !== $page) {
            $messages[] = ['error', FwProtocol::messageText('M14')];
        } elseif ($code = fw_page_denied($page, true, $mode['emergency'])) {
            $messages[] = ['error', FwProtocol::messageText($code)];  // M10
        } elseif ($mode['emergency'] && !in_array($action, FW_EMERGENCY_ACTIONS, true)
                  && $page === 'system') {
            $messages[] = ['error', FwProtocol::messageText('M10')];  // time/reboot/restart запрещены в аварийном режиме
        } else {
            try {
                $api->check($s['session_id'], FW_ACTIONS[$action][1]);  // M03 (E50 — ПС-5)
                $messages[] = fw_do_action($api, $s, $action, $_POST);
            } catch (FwProtocolError $e) {
                if ($e->fwCode === 'M15') {
                    fw_auth_reset();
                    echo fw_login_page($e->fwMessage, fw_auth_csrf());
                    return;
                }
                if ($e->fwCode !== 'M03' && in_array($action, FW_RW_ACTIONS, true)) {
                    $api->event('E43', $s, FW_ACTIONS[$action][1], 'fail',
                                ['reason' => $e->fwCode . ': ' . $e->fwMessage]);
                }
                $messages[] = ['error', $e->fwMessage];
                if ($action === 'rule_add' || $action === 'rule_edit') {
                    // M07 (номер занят) относится к полю номера
                    $field = $e->fwField ?? ($e->fwCode === 'M07' ? 'N' : null);
                    $formState = ['action' => $action, 'values' => $_POST,
                                  'field' => $field, 'message' => $e->fwMessage];
                }
            }
        }
    }

    $body = $denied === null ? fw_section_body($api, $page, $s, $mode, $csrf, $formState) : '';
    echo fw_layout($page, $s, $mode, $messages, $body, $csrf);
}

function fw_m06(string $field, string $allowed): FwProtocolError
{
    $e = new FwProtocolError('M06', FwProtocol::messageText('M06', ['field' => $field, 'allowed' => $allowed]));
    $e->fwField = $field;
    return $e;
}

function fw_check_cidr(string $v, string $field): string
{
    if (!preg_match('~^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$~', $v, $m)
        || ip2long($m[1]) === false || (int)$m[2] > 32) {
        throw fw_m06($field, 'адрес/маска, например 192.168.1.10/24');
    }
    return $v;
}

function fw_web_load_json(string $path): ?array
{
    $raw = @file_get_contents($path);
    if (!is_string($raw)) {
        return null;
    }
    $d = json_decode($raw, true);
    return is_array($d) ? $d : null;
}

function fw_web_replace_rules(FwApi $api, array $cliRules): void
{
    // ПС-1 принимает таблицу только по возрастанию номеров; rule add дописывает новое
    // правило в конец, и номер меньше существующих отклонялся бы с M07
    usort($cliRules, fn($a, $b) => (int)$a['id'] <=> (int)$b['id']);
    $ifaces = $api->ifaces();
    $payloadRules = array_values(array_map(fn($r) => fw_rule_to_filter($r, $ifaces), $cliRules));
    $tmp = $api->runDir . '/policy.web.' . getmypid() . '.json';
    $json = json_encode(['rules' => $payloadRules], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $old = umask(0027);
    try {
        if (@file_put_contents($tmp, $json) === false) {
            throw new FwProtocolError('M16', 'не удалось подготовить временный файл политики');
        }
        @chmod($tmp, 0640);
        $api->call('filter', 'rule.replace', ['path' => realpath($tmp) ?: $tmp]);
    } finally {
        umask($old);
        @unlink($tmp);
    }
}

function fw_web_extract_params(array $cfg, ?int $rulesCount = null): array
{
    $ct = is_array($cfg['conntrack'] ?? null) ? $cfg['conntrack'] : [];
    $lg = is_array($cfg['logd'] ?? null) ? $cfg['logd'] : [];
    $ig = is_array($cfg['integrityd'] ?? null) ? $cfg['integrityd'] : [];
    $mg = is_array($cfg['mgmt'] ?? null) ? $cfg['mgmt'] : [];
    $wb = is_array($cfg['web'] ?? null) ? $cfg['web'] : [];
    $out = [
        'tcp_syn_timeout_sec' => (int)($ct['tcp_syn_timeout_sec'] ?? 5),
        'tcp_est_timeout_sec' => (int)($ct['tcp_est_timeout_sec'] ?? 3600),
        'tcp_fin_timeout_sec' => (int)($ct['tcp_fin_timeout_sec'] ?? 30),
        'udp_timeout_no_reply' => (int)($ct['udp_timeout_no_reply'] ?? 15),
        'udp_timeout_reply' => (int)($ct['udp_timeout_reply'] ?? 60),
        'icmp_timeout_sec' => (int)($ct['icmp_timeout_sec'] ?? 5),
        'state_table_size' => (int)($ct['state_table_size'] ?? 65536),
        'conntrack_enabled' => (bool)($ct['conntrack_enabled'] ?? true),
        'arp_forwarding' => (bool)($ct['arp_forwarding'] ?? false),
        'ssh_port' => (int)($mg['ssh_port'] ?? 22),
        'https_port' => (int)($mg['https_port'] ?? ($wb['https_port'] ?? 8443)),
        'integrity_period_sec' => (int)($ig['check_period_sec'] ?? 60),
        'packets_log_max_mb' => max(1, intdiv((int)($lg['packets_max_bytes'] ?? 104857600), 1024 * 1024)),
        'events_log_max_mb' => max(1, intdiv((int)($lg['events_max_bytes'] ?? 52428800), 1024 * 1024)),
    ];
    if ($rulesCount !== null) {
        $out['rules_count'] = $rulesCount;
    }
    return $out;
}

function fw_web_current_params(FwApi $api): array
{
    $base = fw_web_load_json($api->cfgPath) ?? fw_web_load_json($api->defaultConfigPath()) ?? [];
    $p = fw_web_extract_params($base);
    try {
        $f = $api->call('filter', 'config.get');
    } catch (FwProtocolError $e) {
        $st = $api->call('filter', 'state.status');
        $f = $st;
        if (isset($st['enabled'])) {
            $f['conntrack_enabled'] = $st['enabled'];
        }
        if (isset($st['max_sessions'])) {
            $f['state_table_size'] = $st['max_sessions'];
        }
    }
    foreach (['tcp_syn_timeout_sec', 'tcp_est_timeout_sec', 'tcp_fin_timeout_sec',
              'udp_timeout_no_reply', 'udp_timeout_reply', 'icmp_timeout_sec',
              'state_table_size', 'conntrack_enabled', 'arp_forwarding'] as $k) {
        if (array_key_exists($k, $f)) {
            $p[$k] = $f[$k];
        }
    }
    try {
        $lc = $api->call('logd', 'config.get');
        foreach (['packets_log_max_mb', 'events_log_max_mb'] as $k) {
            if (isset($lc[$k])) {
                $p[$k] = (int)$lc[$k];
            }
        }
    } catch (FwProtocolError $e) {
    }
    try {
        $ic = $api->call('integrityd', 'config.get');
        if (isset($ic['integrity_period_sec'])) {
            $p['integrity_period_sec'] = (int)$ic['integrity_period_sec'];
        }
    } catch (FwProtocolError $e) {
    }
    if (is_array($_SESSION['fw_mgmt_pending'] ?? null)) {
        foreach (['ssh_port', 'https_port'] as $k) {
            if (isset($_SESSION['fw_mgmt_pending'][$k])) {
                $p[$k] = (int)$_SESSION['fw_mgmt_pending'][$k];
            }
        }
    }
    $p['rules_count'] = count($api->call('filter', 'rule.get')['rules'] ?? []);
    return $p;
}

/** Выполнить действие (право уже проверено ПС-5) -> ['ok', M09] или FwProtocolError. */
/**
 * Поля формы правила -> поля проверки. Выходные интерфейсы приходят галочками out[]
 * (или строкой «a,b» — CLI-совместимый ввод и тесты). Форма шлёт form_full=1: тогда
 * accept без единого выхода — явная ошибка, а не «оставить прежние» при изменении.
 */
function fw_rule_form_input(string $action, array $in): array
{
    if (is_array($in['out'] ?? null)) {
        $in['out'] = implode(',', array_filter(array_map('strval', $in['out']), fn($v) => $v !== ''));
    }
    if (in_array($action, ['rule_add', 'rule_edit'], true) && ($in['form_full'] ?? '') === '1'
        && ($in['rule_action'] ?? '') === 'accept' && trim((string)($in['out'] ?? '')) === '') {
        throw fw_err_m06('out', 'отметьте хотя бы один выходной интерфейс');
    }
    return $in;
}

function fw_do_action(FwApi $api, array $s, string $action, array $in): array
{
    $cmd = FW_ACTIONS[$action][1];
    switch ($action) {
        case 'rule_add':
        case 'rule_edit':
        case 'rule_enable':
        case 'rule_disable':
        case 'rule_del': {
            $in = fw_rule_form_input($action, $in);
            $ifaces = $api->ifaces();
            $recs = $api->call('filter', 'rule.get')['rules'] ?? [];
            $rules = array_map(fn($r) => fw_rule_from_filter($r, $ifaces), $recs);
            usort($rules, fn($a, $b) => $a['id'] <=> $b['id']);
            $ids = array_column($rules, 'id');
            $rid = fw_check_int($in['id'] ?? '', 'N', 1, 65535);
            if ($action === 'rule_add') {
                if (in_array($rid, $ids, true)) {
                    throw new FwProtocolError('M07', FwProtocol::messageText('M07', ['n' => $rid]));
                }
                $fields = [];
                foreach (['in', 'smac', 'dmac', 'src', 'dst', 'proto', 'eth-proto', 'sport', 'dport',
                          'icmp-type', 'icmp-code', 'action', 'out', 'to', 'state', 'active', 'log', 'comment'] as $k) {
                    $rawVal = $k === 'action'
                        ? ($in['rule_action'] ?? (($in['action'] ?? '') !== $action ? ($in['action'] ?? '') : ''))
                        : ($in[$k] ?? '');
                    $v = trim((string)$rawVal);
                    if ($v !== '') {
                        $fields[$k] = $v;
                    }
                }
                $new = fw_validate_rule($rid, $fields, $ifaces, $ids);
                $rules[] = $new;
                fw_web_replace_rules($api, $rules);
                $api->event('E20', $s, $cmd, 'ok', ['rule' => $rid]);
            } else {
                $idx = null;
                foreach ($rules as $i => $r) {
                    if ($r['id'] === $rid) {
                        $idx = $i;
                        break;
                    }
                }
                if ($idx === null) {
                    throw new FwProtocolError('M07', FwProtocol::messageText('M07', ['n' => $rid]));
                }
                if ($action === 'rule_del') {
                    foreach ($rules as $r) {
                        if (($r['to'] ?? null) === $rid) {
                            throw new FwProtocolError('M11', FwProtocol::messageText('M11', ['n' => $r['id']]));
                        }
                    }
                    array_splice($rules, $idx, 1);
                    fw_web_replace_rules($api, $rules);
                    $api->event('E22', $s, $cmd, 'ok', ['rule' => $rid]);
                } elseif ($action === 'rule_enable' || $action === 'rule_disable') {
                    $rules[$idx]['active'] = $action === 'rule_enable' ? 'yes' : 'no';
                    fw_web_replace_rules($api, $rules);
                    $api->event('E21', $s, $cmd, 'ok', ['rule' => $rid]);
                } else {
                    $fields = [];
                    foreach (['in', 'smac', 'dmac', 'src', 'dst', 'proto', 'eth-proto', 'sport', 'dport',
                              'icmp-type', 'icmp-code', 'action', 'out', 'to', 'state', 'active', 'log', 'comment'] as $k) {
                        $fk = ($k === 'action' && array_key_exists('rule_action', $in)) ? 'rule_action' : $k;
                        if (array_key_exists($fk, $in)) {
                            $v = trim((string)$in[$fk]);
                            if ($fk === 'action' && $v === $action) {
                                continue;
                            }
                            if ($v !== '') {
                                $fields[$k] = $v;
                            }
                        }
                    }
                    $base = $rules[$idx];
                    unset($base['hits']);
                    $rules[$idx] = fw_validate_rule($rid, $fields, $ifaces, $ids, $base);
                    fw_web_replace_rules($api, $rules);
                    $api->event('E21', $s, $cmd, 'ok', ['rule' => $rid]);
                }
            }
            break;
        }
        case 'user_add':
        case 'user_edit':
        case 'user_del': {
            $accSpec = FwProtocol::validationSpec()['account'] ?? [];
            $uid = trim((string)($in['id'] ?? ''));
            $pat = '/' . ($accSpec['id']['pattern'] ?? '^[A-Za-z0-9_]+$') . '/';
            if (strlen($uid) < (int)($accSpec['id']['min_len'] ?? 3)
                || strlen($uid) > (int)($accSpec['id']['max_len'] ?? 32)
                || !preg_match($pat, $uid)) {
                throw fw_err_m06('id', '3–32 символа: латиница, цифры, _');
            }
            if ($action === 'user_del') {
                $api->call('authd', 'user.delete', ['session_id' => $s['session_id'], 'id' => $uid]);
                break;
            }
            $role = trim((string)($in['role'] ?? ''));
            $pwd = (string)($in['password'] ?? '');
            $pwd2 = (string)($in['password2'] ?? '');
            $payload = ['session_id' => $s['session_id'], 'id' => $uid];
            if ($action === 'user_add' || $role !== '') {
                if (!in_array($role, ['rw', 'ro'], true)) {
                    throw fw_err_m06('role', 'rw, ro');
                }
                $payload['role'] = $role;
            }
            if ($action === 'user_add' || $pwd !== '') {
                if (strlen($pwd) < 8 || strlen($pwd) > 128) {
                    throw fw_err_m06('password', 'от 8 до 128 символов');
                }
                if ($pwd !== $pwd2) {
                    throw fw_err_m06('password', 'одинаковый пароль при повторном вводе');
                }
                $payload['password'] = $pwd;
            }
            if ($action === 'user_edit' && !isset($payload['role']) && !isset($payload['password'])) {
                throw fw_err_m06('role', 'role=rw|ro и/или пароль');
            }
            $api->call('authd', $action === 'user_add' ? 'user.add' : 'user.edit', $payload);
            break;
        }
        case 'session_kill':
            $api->call('authd', 'session.kill', ['session_id' => $s['session_id'],
                                                  'target_session_id' => (string)($in['target'] ?? '')]);
            break;  // E05 регистрирует ПС-5
        case 'state_enable':
        case 'state_disable':
            $api->call('filter', $action === 'state_enable' ? 'state.enable' : 'state.disable');
            break;  // E14 / E15 — ПС-1
        case 'state_delete':
            $id = (string)($in['conn_id'] ?? '');
            if (!ctype_digit($id)) {
                throw fw_m06('ID', 'номер записи таблицы состояний');
            }
            $api->call('filter', 'state.delete', ['conn_id' => (int)$id]);
            $api->event('E35', $s, $cmd, 'ok', ['conn_id' => (int)$id]);
            break;
        case 'state_delete_all':
            $api->call('filter', 'state.delete_all');
            $api->event('E35', $s, $cmd, 'ok', ['all' => true]);
            break;
        case 'packets_clear':
            $api->call('logd', 'log.packets.clear', ['actor' => ['username' => $s['username'], 'ip' => $s['ip']]]);
            break;  // E34 — ПС-2
        case 'config_set': {
            $cfgSpec = FwProtocol::validationSpec()['config'] ?? [];
            $fPl = [];
            $lPl = [];
            $iPl = [];
            $mPl = [];
            $fKeys = ['tcp_syn_timeout_sec', 'tcp_est_timeout_sec', 'tcp_fin_timeout_sec',
                      'udp_timeout_no_reply', 'udp_timeout_reply', 'icmp_timeout_sec',
                      'state_table_size', 'conntrack_enabled', 'arp_forwarding'];
            foreach ($cfgSpec as $k => $fs) {
                if (!array_key_exists($k, $in)) {
                    continue;
                }
                $raw = trim((string)$in[$k]);
                if ($raw === '') {
                    continue;
                }
                if ($fs['type'] === 'bool') {
                    if (!in_array($raw, ['on', 'yes', 'true', '1', 'off', 'no', 'false', '0'], true)) {
                        throw fw_err_m06($k, 'on, off');
                    }
                    $val = in_array($raw, ['on', 'yes', 'true', '1'], true);
                } else {
                    $val = fw_check_int($raw, $k, (int)$fs['min'], (int)$fs['max']);
                }
                if (in_array($k, $fKeys, true)) {
                    $fPl[$k] = $val;
                } elseif (in_array($k, ['packets_log_max_mb', 'events_log_max_mb'], true)) {
                    $lPl[$k] = $val;
                } elseif ($k === 'integrity_period_sec') {
                    $iPl[$k] = $val;
                } else {
                    $mPl[$k] = $val;
                }
            }
            if ($fPl === [] && $lPl === [] && $iPl === [] && $mPl === []) {
                throw fw_err_m06('параметр', implode(', ', array_keys($cfgSpec)));
            }
            if ($fPl !== []) {
                $api->call('filter', 'config.set', $fPl);
            }
            if ($lPl !== []) {
                $api->call('logd', 'config.set', $lPl);
            }
            if ($iPl !== []) {
                $api->call('integrityd', 'config.set', $iPl);
            }
            if ($mPl !== []) {
                $_SESSION['fw_mgmt_pending'] = array_merge($_SESSION['fw_mgmt_pending'] ?? [], $mPl);
            }
            $api->event('E30', $s, $cmd, 'ok', array_merge($fPl, $lPl, $iPl, $mPl));
            break;
        }
        case 'config_save': {
            $p = fw_web_current_params($api);
            $cfg = fw_web_load_json($api->cfgPath) ?? fw_web_load_json($api->defaultConfigPath()) ?? [];
            $cfg['conntrack'] = is_array($cfg['conntrack'] ?? null) ? $cfg['conntrack'] : [];
            foreach (['tcp_syn_timeout_sec', 'tcp_est_timeout_sec', 'tcp_fin_timeout_sec',
                      'udp_timeout_no_reply', 'udp_timeout_reply', 'icmp_timeout_sec',
                      'state_table_size', 'conntrack_enabled', 'arp_forwarding'] as $k) {
                $cfg['conntrack'][$k] = $p[$k];
            }
            $cfg['mgmt'] = is_array($cfg['mgmt'] ?? null) ? $cfg['mgmt'] : [];
            $cfg['mgmt']['ssh_port'] = $p['ssh_port'];
            $cfg['mgmt']['https_port'] = $p['https_port'];
            if (is_array($cfg['web'] ?? null)) {
                $cfg['web']['https_port'] = $p['https_port'];
            }
            $cfg['logd'] = is_array($cfg['logd'] ?? null) ? $cfg['logd'] : [];
            $cfg['logd']['packets_max_bytes'] = (int)$p['packets_log_max_mb'] * 1024 * 1024;
            $cfg['logd']['events_max_bytes'] = (int)$p['events_log_max_mb'] * 1024 * 1024;
            $cfg['integrityd'] = is_array($cfg['integrityd'] ?? null) ? $cfg['integrityd'] : [];
            $cfg['integrityd']['check_period_sec'] = (int)$p['integrity_period_sec'];

            $ifaces = $api->ifaces();
            $recs = $api->call('filter', 'rule.get')['rules'] ?? [];
            usort($recs, fn($a, $b) => $a['id'] <=> $b['id']);
            $pol = ['version' => 1, 'rules' => array_values(array_map(
                fn($r) => fw_rule_to_filter(fw_rule_from_filter($r, $ifaces), $ifaces), $recs))];

            $origCfg = @file_get_contents($api->cfgPath);
            try {
                fw_write_json_safe($api->cfgPath, $cfg, 0660);
                try {
                    fw_write_json_safe($api->policyPath(), $pol, 0640);
                } catch (Throwable $e) {
                    if (is_string($origCfg)) {
                        @file_put_contents($api->cfgPath, $origCfg);
                    }
                    throw $e;
                }
            } catch (Throwable $e) {
                throw new FwProtocolError('M16', FwProtocol::messageText('M16', ['name' => 'ФС']) . ' (' . $e->getMessage() . ')');
            }
            $api->call('integrityd', 'integrity.update_baseline', []);
            unset($_SESSION['fw_mgmt_pending']);
            $api->event('E31', $s, $cmd);
            break;
        }
        case 'config_apply_saved':
        case 'config_apply_default': {
            $def = $action === 'config_apply_default';
            $cfgData = fw_web_load_json($def ? $api->defaultConfigPath() : $api->cfgPath);
            $polData = fw_web_load_json($def ? $api->defaultPolicyPath() : $api->policyPath());
            if (!$def && $cfgData === null && $polData === null) {
                $cfgData = fw_web_load_json($api->defaultConfigPath());
                $polData = fw_web_load_json($api->defaultPolicyPath());
            }
            if ($cfgData === null && $polData === null) {
                throw new FwProtocolError('M13', FwProtocol::messageText('M13'));
            }
            $p = fw_web_extract_params($cfgData ?? []);
            $api->call('filter', 'config.set', array_intersect_key($p, array_flip([
                'tcp_syn_timeout_sec', 'tcp_est_timeout_sec', 'tcp_fin_timeout_sec',
                'udp_timeout_no_reply', 'udp_timeout_reply', 'icmp_timeout_sec',
                'state_table_size', 'conntrack_enabled', 'arp_forwarding'])));
            try {
                $api->call('logd', 'config.set', ['packets_log_max_mb' => $p['packets_log_max_mb'],
                                                  'events_log_max_mb' => $p['events_log_max_mb']]);
            } catch (FwProtocolError $e) {
            }
            try {
                $api->call('integrityd', 'config.set', ['integrity_period_sec' => $p['integrity_period_sec']]);
            } catch (FwProtocolError $e) {
            }
            $_SESSION['fw_mgmt_pending'] = ['ssh_port' => $p['ssh_port'], 'https_port' => $p['https_port']];
            $ifaces = $api->ifaces();
            $rawRules = $polData['rules'] ?? [];
            usort($rawRules, fn($a, $b) => $a['id'] <=> $b['id']);
            fw_web_replace_rules($api, array_map(fn($r) => fw_rule_from_filter($r, $ifaces), $rawRules));
            $api->event('E31', $s, $cmd);
            break;
        }
        case 'if_up':
        case 'if_down': {
            $name = (string)($in['name'] ?? '');
            $known = array_unique(array_merge($api->ifaces(), $api->mgmt()));
            if (!in_array($name, $known, true)) {
                throw fw_m06('ИМЯ', implode(', ', $known));
            }
            $api->setLink($name, $action === 'if_up');
            $api->event('E33', $s, $cmd, 'ok', ['iface' => $name]);
            break;
        }
        case 'if_ip':
            $name = (string)($in['name'] ?? '');
            if (!in_array($name, $api->mgmt(), true)) {  // IP только у управляющего интерфейса
                throw fw_m06('ИМЯ', 'только управляющий интерфейс: ' . (implode(', ', $api->mgmt()) ?: 'не задан'));
            }
            $addr = fw_check_cidr(trim((string)($in['addr'] ?? '')), 'адрес/маска');
            $api->setAddr($name, $addr);
            $api->event('E33', $s, $cmd, 'ok', ['iface' => $name, 'addr' => $addr]);
            break;
        case 'route_add':
            $net = fw_check_cidr(trim((string)($in['net'] ?? '')), 'сеть/маска');
            $gw = trim((string)($in['gw'] ?? ''));
            $dev = null;
            $nets = [];
            foreach ($api->links() as $l) {
                if (in_array($l['name'] ?? null, $api->mgmt(), true) && !empty($l['addr'])) {
                    $nets[] = $l['name'] . ' (' . $l['addr'] . ')';
                    if ($dev === null && fw_in_subnet($gw, $l['addr'])) {
                        $dev = $l['name'];
                    }
                }
            }
            if ($dev === null) {  // маршрут только через управляющий интерфейс
                throw fw_m06('шлюз', 'адрес в сети управляющего интерфейса: ' . (implode(', ', $nets) ?: 'не задан'));
            }
            $api->addRoute($net, $gw, $dev);
            $api->event('E33', $s, $cmd, 'ok', ['dst' => $net, 'gw' => $gw, 'dev' => $dev]);
            break;
        case 'route_del':
            $net = trim((string)($in['net'] ?? ''));
            $found = array_values(array_filter($api->routes(), fn($r) => ($r['dst'] ?? null) === $net));
            if ($found === []) {
                throw new FwProtocolError('M13', FwProtocol::messageText('M13'));
            }
            foreach ($found as $r) {
                if (!in_array($r['dev'] ?? null, $api->mgmt(), true)) {
                    throw fw_m06('сеть/маска', 'только управляющий интерфейс: ' . implode(', ', $api->mgmt()));
                }
            }
            $api->delRoute($net);
            $api->event('E33', $s, $cmd, 'ok', ['dst' => $net]);
            break;
        case 'integrity_check':
            $api->call('integrityd', 'integrity.check');
            break;
        case 'integrity_restore': {
            $file = trim((string)($in['file'] ?? ''));
            if ($file !== 'all' && (!str_starts_with($file, '/') || str_contains($file, '..'))) {
                throw fw_err_m06('ФАЙЛ', 'абсолютный путь или all');
            }
            $api->call('integrityd', 'integrity.restore', ['file' => $file]);
            break;
        }
        case 'time_set':
            $dt = fw_check_datetime_str(trim((string)($in['datetime'] ?? '')), 'ДАТА ВРЕМЯ');
            $api->setTime($dt);
            $api->event('E33', $s, $cmd, 'ok', ['datetime' => $dt]);
            break;
        case 'sys_selftest': {
            $res = $api->call('filter', 'selftest.run');
            $ok = !empty($res['ok']);
            $passed = (int)($res['passed'] ?? 0);
            $total = (int)($res['total'] ?? 0);
            $ifaces = implode(', ', array_map('strval', $res['ifaces'] ?? []));
            $summary = "Автотесты: $passed/$total пройдено" . ($ifaces !== '' ? " (порты: $ifaces)" : '');
            $_SESSION['fw_selftest'] = $res;
            $api->event('E42', $s, $cmd, $ok ? 'ok' : 'fail',
                        ['passed' => $passed, 'total' => $total, 'details' => $summary]);
            return [$ok ? 'ok' : 'error', $summary];
        }
        case 'subsystem_restart': {
            $name = trim((string)($in['name'] ?? ''));
            $allowed = ['filter', 'logd', 'authd', 'integrityd', 'cli', 'web'];
            if (!in_array($name, $allowed, true)) {
                throw fw_err_m06('ИМЯ', implode(', ', $allowed));
            }
            $api->event('E13', $s, $cmd, 'ok', ['subsystem' => $name]);
            $api->restartSubsystem($name);
            $api->event('E12', $s, $cmd, 'ok', ['subsystem' => $name]);
            break;
        }
        case 'sys_reboot':
        case 'sys_shutdown':
            try {
                $api->call('logd', 'log.flush');
            } catch (FwProtocolError $e) {
            }
            $api->event($action === 'sys_reboot' ? 'E11' : 'E10', $s, $cmd);
            if ($action === 'sys_reboot') {
                $api->reboot();
            } else {
                $api->shutdown();
            }
            break;
    }
    return ['ok', FwProtocol::messageText('M09')];
}

/** Данные подсистемы для раздела: ошибка показывается в рабочей области, страница не падает. */
function fw_try(callable $fn, &$err)
{
    try {
        return $fn();
    } catch (FwProtocolError $e) {
        $err[] = $e->fwMessage;
        return null;
    }
}

function fw_section_body(FwApi $api, string $page, array $s, array $mode, string $csrf,
                         ?array $formState = null): string
{
    $err = [];
    $rw = $s['role'] === 'rw';  // кнопки изменения для ro не показываются (право всё равно решает ПС-5)
    $actions = $rw && !$mode['emergency'];
    $html = '';
    $ifaceName = function ($i) use ($api) {
        $names = $api->ifaces();
        return is_int($i) && isset($names[$i]) ? $names[$i] : $i;
    };

    if ($page === 'status') {
        $integrity = fw_try(fn() => $api->call('integrityd', 'integrity.status'), $err);
        $st = fw_try(fn() => $api->call('filter', 'state.status'), $err);
        $rules = fw_try(fn() => $api->call('filter', 'rule.get'), $err);
        $links = fw_try(fn() => $api->links(), $err);
        $html .= fw_table(['k' => 'Параметр', 'v' => 'Значение'], [
            ['k' => 'Режим работы', 'v' => $mode['emergency'] ? 'Аварийная поддержка' : 'Штатный'],
            ['k' => 'Последняя проверка целостности', 'v' => $integrity['last_check_ts'] ?? null],
            ['k' => 'Контроль состояний', 'v' => $st['enabled'] ?? null],
            ['k' => 'Записей в таблице состояний', 'v' => $st['active_sessions'] ?? null],
            ['k' => 'Правил политики доступа', 'v' => isset($rules['rules']) ? count($rules['rules']) : null],
            ['k' => 'Права сеанса', 'v' => $rw ? 'чтение/запись' : 'только чтение'],
        ]);
        $html .= '<h2>Интерфейсы</h2>' . fw_table(['name' => 'Интерфейс', 'state' => 'Состояние'],
                                                   array_values(array_filter($links ?? [], fn($l) =>
                                                       in_array($l['name'] ?? null, array_merge($api->ifaces(), $api->mgmt()), true))));
        if (!empty($integrity['files'])) {
            $html .= '<h2>Контролируемые файлы</h2>'
                   . fw_table(['path' => 'Файл', 'status' => 'Статус'],
                              array_map(fn($k, $v) => is_array($v) ? $v : ['path' => $k, 'status' => $v],
                                        array_keys($integrity['files']), $integrity['files']));
        }
    } elseif ($page === 'policy') {
        $ifaces = $api->ifaces();
        $recs = fw_try(fn() => $api->call('filter', 'rule.get')['rules'] ?? [], $err) ?? [];
        $rules = array_map(fn($r) => fw_rule_from_filter($r, $ifaces), $recs);
        usort($rules, fn($a, $b) => $a['id'] <=> $b['id']);
        $rows = array_map(fn($r) => [
            'id' => $r['id'], 'active' => $r['active'], 'in' => $r['in'],
            'src' => $r['src'], 'dst' => $r['dst'], 'proto' => $r['proto'],
            'sport' => $r['sport'], 'dport' => $r['dport'], 'action' => $r['action'],
            'target' => !empty($r['out']) ? implode(',', $r['out']) : (isset($r['to']) ? 'правило ' . $r['to'] : '-'),
            'state' => $r['state'], 'log' => $r['log'], 'hits' => $r['hits'] ?? 0,
            'comment' => $r['comment'] ?? '',
        ], $rules);
        $html .= fw_table(
            ['id' => 'N', 'active' => 'Акт.', 'in' => 'Вход', 'src' => 'Ист.', 'dst' => 'Пол.',
             'proto' => 'Прот.', 'sport' => 'П. ист.', 'dport' => 'П. пол.', 'action' => 'Действие',
             'target' => 'Куда', 'state' => 'Сост.', 'log' => 'Лог', 'hits' => 'Сраб.', 'comment' => 'Комм.'],
            $rows,
            $actions ? fn($r) => '<a class="btn" href="?page=policy&amp;edit=' . (int)$r['id'] . '#rule-form">Изменить</a> '
                . ($r['active'] === 'yes'
                ? fw_form('policy', 'rule_disable', ['id' => $r['id']], 'Выкл', $csrf)
                : fw_form('policy', 'rule_enable', ['id' => $r['id']], 'Вкл', $csrf))
                . ' ' . fw_form('policy', 'rule_del', ['id' => $r['id']], 'Удалить', $csrf, '',
                                FW_ACTIONS['rule_del'][2])
                : null);
        if ($actions) {
            $edit = null;
            if ($formState === null && ctype_digit((string)($_GET['edit'] ?? ''))) {
                foreach ($rules as $r) {
                    if ($r['id'] === (int)$_GET['edit']) {
                        $edit = $r;
                        break;
                    }
                }
            }
            $filterIfaces = array_values(array_diff($ifaces, $api->mgmt()));
            $html .= fw_rule_form($csrf, $filterIfaces, $rules, $edit, $formState);
        }
    } elseif ($page === 'logs') {
        $tab = ($_GET['tab'] ?? 'events') === 'packets' ? 'packets' : 'events';
        $pg = ctype_digit((string)($_GET['p'] ?? '1')) ? max(1, (int)$_GET['p']) : 1;
        $html .= '<div class="tabs"><a href="?page=logs&amp;tab=events"'
               . ($tab === 'events' ? ' class="current"' : '') . '>События</a>'
               . '<a href="?page=logs&amp;tab=packets"'
               . ($tab === 'packets' ? ' class="current"' : '') . '>Пакеты</a></div>';
        if ($tab === 'events') {
            $pl = ['page' => $pg, 'page_size' => 20];
            $codeF = trim((string)($_GET['code'] ?? ''));
            $fromF = trim((string)($_GET['from'] ?? ''));
            $toF = trim((string)($_GET['to'] ?? ''));
            try {
                if ($codeF !== '') {
                    $pl['event_code'] = $codeF;
                }
                if ($fromF !== '') {
                    $pl['from_ts'] = fw_check_datetime_str($fromF, 'from');
                }
                if ($toF !== '') {
                    $pl['to_ts'] = fw_check_datetime_str($toF, 'to');
                }
                if (isset($pl['from_ts'], $pl['to_ts']) && $pl['from_ts'] > $pl['to_ts']) {
                    throw fw_err_m06('from', 'начало интервала не позже конца');
                }
                $res = fw_try(fn() => $api->call('logd', 'log.query.events', $pl), $err);
            } catch (FwProtocolError $e) {
                $err[] = $e->fwMessage;
                $res = null;
            }
            $html .= '<form class="box" method="get" action=""><input type="hidden" name="page" value="logs">'
                   . '<input type="hidden" name="tab" value="events">'
                   . '<label>Код <input name="code" value="' . fw_h($codeF) . '" size="6"></label>'
                   . '<label>С <input name="from" value="' . fw_h($fromF) . '" placeholder="ГГГГ-ММ-ДД чч:мм:сс" size="20"></label>'
                   . '<label>По <input name="to" value="' . fw_h($toF) . '" placeholder="ГГГГ-ММ-ДД чч:мм:сс" size="20"></label>'
                   . '<button>Найти</button></form>';
            $items = $res['items'] ?? [];
            $html .= fw_table(['ts' => 'Время', 'code' => 'Код', 'actor' => 'Инициатор',
                               'ip' => 'IP', 'result' => 'Результат', 'cmd' => 'Команда'], $items);
            if ($res !== null) {
                $total = (int)($res['total'] ?? count($items));
                $pages = max(1, (int)ceil($total / 20));
                $html .= "<p>Страница $pg из $pages, записей $total"
                       . ($pg > 1 ? ' <a href="?page=logs&amp;tab=events&amp;p=' . ($pg - 1) . '">« Назад</a>' : '')
                       . ($pg < $pages ? ' <a href="?page=logs&amp;tab=events&amp;p=' . ($pg + 1) . '">Вперёд »</a>' : '') . '</p>';
            }
        } else {
            $pl = ['page' => $pg, 'page_size' => 20];
            $fAct = trim((string)($_GET['action'] ?? ''));
            $fIn = trim((string)($_GET['in'] ?? ''));
            $fOut = trim((string)($_GET['out'] ?? ''));
            $fRule = trim((string)($_GET['rule'] ?? ''));
            $fSrc = trim((string)($_GET['src'] ?? ''));
            $fDst = trim((string)($_GET['dst'] ?? ''));
            $fDport = trim((string)($_GET['dport'] ?? ''));
            $ifaces = $api->ifaces();
            try {
                if ($fAct !== '') {
                    if (!in_array($fAct, ['pass', 'drop'], true)) {
                        throw fw_err_m06('action', 'pass, drop');
                    }
                    $pl['action'] = $fAct === 'pass' ? 'accept' : 'drop';
                }
                if ($fIn !== '') {
                    if (!in_array($fIn, $ifaces, true)) {
                        throw fw_err_m06('in', implode(', ', $ifaces));
                    }
                    $pl['in_iface'] = $fIn;
                }
                if ($fOut !== '') {
                    if (!in_array($fOut, $ifaces, true)) {
                        throw fw_err_m06('out', implode(', ', $ifaces));
                    }
                    $pl['out_iface'] = $fOut;
                }
                if ($fRule !== '') {
                    $pl['rule_id'] = fw_check_int($fRule, 'rule', 0, 65535);
                }
                if ($fSrc !== '') {
                    $pl['src_ip'] = fw_check_ipv4_expr($fSrc, 'src', false);
                }
                if ($fDst !== '') {
                    $pl['dst_ip'] = fw_check_ipv4_expr($fDst, 'dst', false);
                }
                if ($fDport !== '') {
                    $pl['dport'] = fw_check_port_expr($fDport, 'dport', 1, 65535, false);
                }
                $res = fw_try(fn() => $api->call('logd', 'log.query.packets', $pl), $err);
            } catch (FwProtocolError $e) {
                $err[] = $e->fwMessage;
                $res = null;
            }
            $html .= '<form class="box" method="get" action=""><input type="hidden" name="page" value="logs">'
                   . '<input type="hidden" name="tab" value="packets">'
                   . '<label>Действие <select name="action"><option value="">все</option><option value="pass"'
                   . ($fAct === 'pass' ? ' selected' : '') . '>pass</option><option value="drop"'
                   . ($fAct === 'drop' ? ' selected' : '') . '>drop</option></select></label>'
                   . '<label>Вход <input name="in" value="' . fw_h($fIn) . '" size="6"></label>'
                   . '<label>Правило <input name="rule" value="' . fw_h($fRule) . '" size="4"></label>'
                   . '<label>Источник <input name="src" value="' . fw_h($fSrc) . '" size="14"></label>'
                   . '<label>Назначение <input name="dst" value="' . fw_h($fDst) . '" size="14"></label>'
                   . '<label>Порт пол. <input name="dport" value="' . fw_h($fDport) . '" size="7"></label>'
                   . '<button>Найти</button></form>';
            if ($rw) {
                $html .= '<div class="box">' . fw_form('logs', 'packets_clear', [], 'Очистить журнал пакетов',
                                                        $csrf, '', FW_ACTIONS['packets_clear'][2]) . '</div>';
            }
            $rows = [];
            foreach ($res['items'] ?? [] as $it) {
                $outs = array_map($ifaceName, array_filter($it['out_ifaces'] ?? [], fn($x) => $x !== 255));
                $srcStr = !empty($it['src_ip']) && $it['src_ip'] !== '0.0.0.0'
                    ? $it['src_ip'] . (!empty($it['sport']) ? ':' . $it['sport'] : '') : ($it['smac'] ?? '-');
                $dstStr = !empty($it['dst_ip']) && $it['dst_ip'] !== '0.0.0.0'
                    ? $it['dst_ip'] . (!empty($it['dport']) ? ':' . $it['dport'] : '') : ($it['dmac'] ?? '-');
                $rows[] = [
                    'ts' => $it['ts'] ?? null,
                    'action' => in_array($it['action'] ?? '', ['accept', 0], true) ? 'pass' : 'drop',
                    'in' => $ifaceName($it['in_iface'] ?? null),
                    'out' => implode(',', $outs) ?: '-',
                    'rule' => $it['rule_id'] ?: '-',
                    'protos' => $it['protos'] ?? '-',
                    'src' => $srcStr, 'dst' => $dstStr,
                ];
            }
            $html .= fw_table(['ts' => 'Время', 'action' => 'Действие', 'in' => 'Вход', 'out' => 'Выход',
                               'rule' => 'Правило', 'protos' => 'Протокол', 'src' => 'Источник', 'dst' => 'Назначение'], $rows);
        }
    } elseif ($page === 'config') {
        $tab = ($_GET['tab'] ?? 'current') === 'saved' ? 'saved' : 'current';
        $html .= '<div class="tabs"><a href="?page=config&amp;tab=current"'
               . ($tab === 'current' ? ' class="current"' : '') . '>Текущая</a>'
               . '<a href="?page=config&amp;tab=saved"'
               . ($tab === 'saved' ? ' class="current"' : '') . '>Сохранённая</a></div>';
        $labels = [
            'tcp_syn_timeout_sec' => 'Таймаут TCP SYN, с', 'tcp_est_timeout_sec' => 'Таймаут TCP EST, с',
            'tcp_fin_timeout_sec' => 'Таймаут TCP FIN, с', 'udp_timeout_no_reply' => 'Таймаут UDP без ответа, с',
            'udp_timeout_reply' => 'Таймаут UDP с ответом, с', 'icmp_timeout_sec' => 'Таймаут ICMP, с',
            'state_table_size' => 'Размер таблицы состояний', 'conntrack_enabled' => 'Контроль состояний',
            'arp_forwarding' => 'Пересылка ARP', 'ssh_port' => 'Порт SSH', 'https_port' => 'Порт HTTPS',
            'integrity_period_sec' => 'Период контроля целостности, с',
            'packets_log_max_mb' => 'Лимит журнала пакетов, МБ', 'events_log_max_mb' => 'Лимит журнала событий, МБ',
            'rules_count' => 'Правил политики',
        ];
        if ($tab === 'current') {
            $p = fw_try(fn() => fw_web_current_params($api), $err);
        } else {
            $cfgS = fw_web_load_json($api->cfgPath);
            $polS = fw_web_load_json($api->policyPath());
            if ($cfgS === null && $polS === null) {
                $p = null;
                $err[] = FwProtocol::messageText('M13');
            } else {
                $p = fw_web_extract_params($cfgS ?? [], count($polS['rules'] ?? []));
            }
        }
        if ($p !== null) {
            $html .= fw_table(['k' => 'Параметр', 'v' => 'Значение'],
                              array_map(fn($k) => ['k' => $labels[$k], 'v' => $p[$k] ?? null], array_keys($labels)));
        }
        if ($actions && $tab === 'current' && $p !== null) {
            $fieldsHtml = '';
            foreach (['tcp_syn_timeout_sec', 'tcp_est_timeout_sec', 'tcp_fin_timeout_sec',
                      'udp_timeout_no_reply', 'udp_timeout_reply', 'icmp_timeout_sec',
                      'state_table_size', 'integrity_period_sec', 'packets_log_max_mb',
                      'events_log_max_mb', 'ssh_port', 'https_port'] as $k) {
                $fieldsHtml .= '<label>' . fw_h($k) . ' <input name="' . fw_h($k) . '" value="'
                             . fw_h($p[$k]) . '" size="7"></label>';
            }
            $fieldsHtml .= '<label>conntrack_enabled <select name="conntrack_enabled"><option value="on"'
                         . ($p['conntrack_enabled'] ? ' selected' : '') . '>on</option><option value="off"'
                         . (!$p['conntrack_enabled'] ? ' selected' : '') . '>off</option></select></label>';
            $fieldsHtml .= '<label>arp_forwarding <select name="arp_forwarding"><option value="on"'
                         . ($p['arp_forwarding'] ? ' selected' : '') . '>on</option><option value="off"'
                         . (!$p['arp_forwarding'] ? ' selected' : '') . '>off</option></select></label>';
            $html .= '<div class="box"><h2>Изменить параметры (FR-41a)</h2>'
                   . fw_form('config', 'config_set', [], 'Применить параметры (в памяти)', $csrf, $fieldsHtml)
                   . '</div><div class="box">'
                   . fw_form('config', 'config_save', [], 'Сохранить на диск (config save)', $csrf, '',
                             FW_ACTIONS['config_save'][2]) . ' '
                   . fw_form('config', 'config_apply_saved', [], 'Применить сохранённую', $csrf, '',
                             FW_ACTIONS['config_apply_saved'][2]) . ' '
                   . fw_form('config', 'config_apply_default', [], 'Применить по умолчанию', $csrf, '',
                             FW_ACTIONS['config_apply_default'][2])
                   . '</div>';
        }
    } elseif ($page === 'admins') {
        $users = fw_try(fn() => $api->call('authd', 'user.list', ['session_id' => $s['session_id']]), $err);
        $sessions = fw_try(fn() => $api->call('authd', 'session.list', ['session_id' => $s['session_id']]), $err);
        $html .= '<h2>Учётные записи</h2>' . fw_table(
            ['id' => 'Идентификатор', 'role' => 'Роль'],
            $users['users'] ?? [],
            $actions ? fn($r) => ($r['id'] ?? '') !== 'admin'
                ? fw_form('admins', 'user_del', ['id' => $r['id']], 'Удалить', $csrf, '', FW_ACTIONS['user_del'][2])
                : 'встроенная' : null);
        if ($actions) {
            $html .= '<div class="box"><h3>Добавить учётную запись</h3>'
                   . fw_form('admins', 'user_add', [], 'Создать', $csrf,
                       '<label>ID <input name="id" required size="14"></label>'
                       . '<label>Роль <select name="role"><option>ro</option><option>rw</option></select></label>'
                       . '<label>Пароль <input type="password" name="password" required size="14"></label>'
                       . '<label>Повтор <input type="password" name="password2" required size="14"></label>')
                   . '<h3>Изменить учётную запись</h3>'
                   . fw_form('admins', 'user_edit', [], 'Изменить', $csrf,
                       '<label>ID <input name="id" required size="14"></label>'
                       . '<label>Роль <select name="role"><option value="">не менять</option><option>ro</option><option>rw</option></select></label>'
                       . '<label>Новый пароль <input type="password" name="password" size="14"></label>'
                       . '<label>Повтор <input type="password" name="password2" size="14"></label>')
                   . '</div>';
        }
        $rows = array_map(fn($r) => array_merge($r, ['ip' => $r['ip'] ?? 'локальная консоль']), $sessions['sessions'] ?? []);
        $html .= '<h2>Активные сеансы</h2>' . fw_table(
            ['username' => 'Администратор', 'role' => 'Роль', 'source' => 'Интерфейс', 'ip' => 'IP-адрес',
             'idle_sec' => 'Бездействие, с', 'downgraded' => 'Понижен', 'session_id' => 'ID сеанса'],
            $rows,
            $actions ? fn($r) => ($r['session_id'] ?? '') === $s['session_id'] ? 'текущий'
                : fw_form('admins', 'session_kill', ['target' => $r['session_id'] ?? ''], 'Сбросить', $csrf)
                : null);
    } elseif ($page === 'conntrack') {
        $st = fw_try(fn() => $api->call('filter', 'state.status'), $err);
        $list = fw_try(fn() => $api->call('filter', 'state.list'), $err);
        $labels = ['enabled' => 'Контроль состояний', 'active_sessions' => 'Записей в таблице',
                   'max_sessions' => 'Размер таблицы', 'tcp_syn_timeout_sec' => 'Таймаут TCP SYN, с',
                   'tcp_est_timeout_sec' => 'Таймаут TCP ESTABLISHED, с', 'tcp_fin_timeout_sec' => 'Таймаут TCP FIN, с',
                   'udp_timeout_no_reply' => 'Таймаут UDP без ответа, с', 'udp_timeout_reply' => 'Таймаут UDP с ответом, с',
                   'icmp_timeout_sec' => 'Таймаут ICMP, с'];
        $html .= fw_table(['k' => 'Параметр', 'v' => 'Значение'],
                          array_map(fn($k) => ['k' => $labels[$k], 'v' => $st[$k] ?? null],
                                    array_keys(array_filter($labels, fn($k) => array_key_exists($k, $st ?? []), ARRAY_FILTER_USE_KEY))));
        if ($actions && $st !== null) {
            $html .= '<div class="box">' . (!empty($st['enabled'])
                ? fw_form('conntrack', 'state_disable', [], 'Отключить механизм', $csrf)
                : fw_form('conntrack', 'state_enable', [], 'Включить механизм', $csrf))
                . ' ' . fw_form('conntrack', 'state_delete_all', [], 'Удалить все записи', $csrf, '',
                                FW_ACTIONS['state_delete_all'][2]) . '</div>';
        }
        $rows = [];
        foreach ($list['entries'] ?? [] as $e) {
            // порты есть только у TCP и UDP; у ICMP в этих полях идентификатор Echo и 0
            $ports = in_array($e['proto'] ?? '', ['tcp', 'udp'], true);
            $rows[] = ['conn_id' => $e['conn_id'] ?? null, 'proto' => $e['proto'] ?? null,
                       'client' => ($e['src_ip'] ?? '?') . ($ports ? ':' . ($e['sport'] ?? '?') : ''),
                       'server' => ($e['dst_ip'] ?? '?') . ($ports ? ':' . ($e['dport'] ?? '?') : ''),
                       'state' => $e['state'] ?? null, 'ttl' => $e['expires_in_sec'] ?? null,
                       'in' => $ifaceName($e['in_iface'] ?? null),
                       'out' => implode(', ', array_map($ifaceName, $e['out_ifaces'] ?? [])),
                       'rule' => $e['rule_id'] ?? null];
        }
        // соединение двунаправленное: стороны — клиент (инициатор) и сервер
        $html .= '<h2>Таблица состояний</h2>' . fw_table(
            ['conn_id' => 'ID', 'proto' => 'Протокол', 'client' => 'Клиент (IP:порт)',
             'server' => 'Сервер (IP:порт)', 'state' => 'Состояние', 'ttl' => 'Осталось, с',
             'in' => 'Вход', 'out' => 'Выход', 'rule' => 'Правило'],
            $rows,
            $actions ? fn($r) => fw_form('conntrack', 'state_delete', ['conn_id' => $r['conn_id']], 'Удалить', $csrf) : null);
    } elseif ($page === 'network') {
        $mgmt = $api->mgmt();
        $known = array_merge($api->ifaces(), $mgmt);
        $links = array_values(array_filter(fw_try(fn() => $api->links(), $err) ?? [],
                                           fn($l) => in_array($l['name'] ?? null, $known, true)));
        $rows = array_map(fn($l) => array_merge($l, [
            'kind' => in_array($l['name'], $mgmt, true) ? 'управляющий' : 'фильтрующий',
            // IP-адрес есть только у управляющего интерфейса
            'addr' => in_array($l['name'], $mgmt, true) ? ($l['addr'] ?? '-') : '—']), $links);
        $html .= '<h2>Интерфейсы</h2>' . fw_table(
            ['name' => 'Интерфейс', 'kind' => 'Управляющий / фильтрующий', 'state' => 'Состояние',
             'addr' => 'IP-адрес', 'mac' => 'MAC', 'rx_bytes' => 'Принято, байт', 'tx_bytes' => 'Передано, байт'],
            $rows,
            $actions ? fn($r) => ($r['state'] === 'up'
                ? fw_form('network', 'if_down', ['name' => $r['name']], 'Выкл', $csrf)
                : fw_form('network', 'if_up', ['name' => $r['name']], 'Вкл', $csrf))
                . ($r['kind'] === 'управляющий'
                    ? ' ' . fw_form('network', 'if_ip', ['name' => $r['name']], 'Задать IP', $csrf,
                                    '<input name="addr" placeholder="адрес/маска" size="18" required> ')
                    : '') : null);
        $routes = fw_try(fn() => $api->routes(), $err) ?? [];
        $html .= '<h2>Маршруты</h2>' . fw_table(
            ['dst' => 'Сеть', 'gw' => 'Шлюз', 'dev' => 'Интерфейс'],
            $routes,
            $actions ? fn($r) => in_array($r['dev'] ?? null, $mgmt, true)
                ? fw_form('network', 'route_del', ['net' => $r['dst']], 'Удалить', $csrf) : '' : null);
        if ($actions) {
            $html .= '<div class="box">' . fw_form('network', 'route_add', [], 'Добавить маршрут', $csrf,
                '<input name="net" placeholder="сеть/маска" size="18" required> '
                . '<input name="gw" placeholder="шлюз в сети управляющего интерфейса" size="30" required> ') . '</div>';
        }
    } elseif ($page === 'system') {
        $sys = fw_try(fn() => $api->sysMetrics(), $err) ?? [];
        $curTime = fw_try(fn() => $api->getTime(), $err) ?? '-';
        $mem = isset($sys['memory_mb']) ? (($sys['memory_used_mb'] ?? '?') . ' / ' . $sys['memory_mb'] . ' МБ') : '-';
        $html .= fw_table(['k' => 'Параметр', 'v' => 'Значение'], [
            ['k' => 'Узел', 'v' => $sys['hostname'] ?? 'fw'],
            ['k' => 'CPU', 'v' => $sys['cpu'] ?? '-'],
            ['k' => 'Память', 'v' => $mem],
            ['k' => 'Аптайм, с', 'v' => $sys['uptime_sec'] ?? '-'],
            ['k' => 'Дата и время', 'v' => $curTime],
            ['k' => 'Режим работы', 'v' => $mode['emergency'] ? 'Аварийная поддержка' : 'Штатный'],
        ]);
        if ($actions) {
            $html .= '<div class="box">'
                   . fw_form('system', 'time_set', [], 'Установить время', $csrf,
                             '<input name="datetime" placeholder="ГГГГ-ММ-ДД чч:мм:сс" size="20" required> ')
                   . ' ' . fw_form('system', 'sys_reboot', [], 'Перезагрузить', $csrf, '', FW_ACTIONS['sys_reboot'][2])
                   . ' ' . fw_form('system', 'sys_shutdown', [], 'Выключить', $csrf, '', FW_ACTIONS['sys_shutdown'][2])
                   . '</div>';
        }
        $subRows = [];
        foreach (['filter', 'logd', 'authd', 'integrityd'] as $sub) {
            try {
                if ($sub === 'filter') {
                    $api->call('filter', 'stats.get');
                } elseif ($sub === 'logd') {
                    $api->call('logd', 'log.query.events', ['page' => 1, 'page_size' => 1]);
                } elseif ($sub === 'authd') {
                    $api->call('authd', 'session.list', ['session_id' => $s['session_id']]);
                } else {
                    $api->call('integrityd', 'integrity.status');
                }
                $subRows[] = ['name' => $sub, 'status' => 'работает'];
            } catch (FwProtocolError $e) {
                $subRows[] = ['name' => $sub, 'status' => 'ошибка: ' . $e->fwMessage];
            }
        }
        $subRows[] = ['name' => 'web', 'status' => 'работает'];
        $html .= '<h2>Подсистемы</h2>' . fw_table(
            ['name' => 'Подсистема', 'status' => 'Состояние'],
            $subRows,
            $actions ? fn($r) => $r['name'] !== 'web'
                ? fw_form('system', 'subsystem_restart', ['name' => $r['name']], 'Перезапустить', $csrf,
                          '', FW_ACTIONS['subsystem_restart'][2]) : 'текущий интерфейс' : null);

        $html .= '<h2>Автотесты правил фильтрации</h2>';
        if ($actions) {
            $html .= '<div class="box">'
                   . fw_form('system', 'sys_selftest', [], 'Запустить автотесты', $csrf)
                   . '</div>';
        }
        $stRes = $_SESSION['fw_selftest'] ?? null;
        if (is_array($stRes) && !empty($stRes['tests']) && is_array($stRes['tests'])) {
            $stRows = array_map(fn($t) => [
                'id' => $t['id'] ?? '?',
                'name' => $t['name'] ?? '',
                'status' => !empty($t['ok']) ? 'PASS' : 'FAIL',
                'detail' => $t['detail'] ?? '',
            ], $stRes['tests']);
            $html .= fw_table(['id' => 'Тест', 'name' => 'Проверка', 'status' => 'Результат', 'detail' => 'Подробности'],
                              $stRows);
            $pktList = is_array($stRes['packets'] ?? null) ? $stRes['packets'] : [];
            if ($pktList !== []) {
                $pktRows = array_map(fn($p) => [
                    'test' => $p['test'] ?? '?',
                    'action' => $p['action'] ?? '-',
                    'in' => $p['in_iface'] ?? '-',
                    'out' => $p['out'] ?? '-',
                    'rule' => !empty($p['rule_id']) ? $p['rule_id'] : '-',
                    'protos' => $p['protos'] ?? '-',
                    'src' => $p['src'] ?? '-',
                    'dst' => $p['dst'] ?? '-',
                    'smac' => $p['smac'] ?? '-',
                    'note' => $p['note'] ?? '',
                ], $pktList);
                $html .= '<h3>Проверенные пакеты (записаны в журнал пакетов)</h3>'
                       . fw_table(['test' => 'Тест', 'action' => 'Действие', 'in' => 'Вход',
                                   'out' => 'Выход', 'rule' => 'Правило', 'protos' => 'Протокол',
                                   'src' => 'Источник', 'dst' => 'Назначение', 'smac' => 'MAC ист.',
                                   'note' => 'Примечание'], $pktRows);
            }
        }

        $integrity = fw_try(fn() => $api->call('integrityd', 'integrity.status'), $err);
        $html .= '<h2>Контроль целостности (FR-46..49)</h2>';
        if ($rw) {
            $html .= '<div class="box">'
                   . fw_form('system', 'integrity_check', [], 'Проверить целостность', $csrf) . ' '
                   . fw_form('system', 'integrity_restore', ['file' => 'all'], 'Восстановить все нарушенные',
                             $csrf, '', FW_ACTIONS['integrity_restore'][2])
                   . '</div>';
        }
        if ($integrity !== null) {
            if (!empty($integrity['baseline_error'])) {
                $html .= '<div class="msg error">' . fw_h($integrity['baseline_error']) . '</div>';
            }
            $fRows = array_map(fn($k, $v) => is_array($v) ? $v : ['path' => $k, 'status' => $v],
                               array_keys($integrity['files'] ?? []), $integrity['files'] ?? []);
            $html .= fw_table(
                ['path' => 'Файл', 'status' => 'Статус'],
                $fRows,
                $rw ? fn($r) => ($r['status'] ?? 'ok') !== 'ok'
                    ? fw_form('system', 'integrity_restore', ['file' => $r['path']], 'Восстановить',
                              $csrf, '', FW_ACTIONS['integrity_restore'][2])
                    : 'ok' : null);
        }
    }
    foreach ($err as $e) {
        $html = '<div class="msg error">' . fw_h($e) . '</div>' . $html;
    }
    return $html;
}
