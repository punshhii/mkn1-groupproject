<?php
/**
 * Система:     ПО межсетевого экрана (ПО МЭ)
 * Подсистема:  ПС-4 WEB
 * Модуль:      api
 * Назначение:  вызовы подсистем от имени web (src = "web"): запросы к ПС-1, ПС-2,
 *              ПС-5, ПС-6, проверка права auth.check, события в ПС-2, интерфейсы
 *              из config.json (is_mgmt) и сеть ОС для раздела «Сеть»: на МЭ —
 *              ip -j и sudo -n с фиксированным списком команд, на стенде —
 *              заглушка «os» (FW_NET=stand), как в ПС-3.
 * Методы:
 *   - FwApi::fromEnv — каталог сокетов FW_RUN_DIR, config.json FW_CONFIG, сеть FW_NET
 *   - FwApi::call — запрос подсистеме -> payload (FwProtocolError M01..M16)
 *   - FwApi::check — auth.check: право сеанса на команду (M03, M15, M16)
 *   - FwApi::event — событие в ПС-2 (log.write.event, без ожидания ответа)
 *   - FwApi::ifaces / mgmt — интерфейсы и управляющие интерфейсы из config.json
 *   - FwApi::links / routes / setAddr / addRoute / delRoute — сеть ОС
 *   - fw_in_subnet — адрес принадлежит сети адрес/маска
 */

declare(strict_types=1);

require_once __DIR__ . '/protocol.php';

function fw_in_subnet(string $addr, string $cidr): bool
{
    [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, '32');
    $a = ip2long($addr);
    $n = ip2long($net);
    if ($a === false || $n === false || !ctype_digit($bits) || (int)$bits > 32) {
        return false;
    }
    $mask = (int)$bits === 0 ? 0 : (~0 << (32 - (int)$bits)) & 0xFFFFFFFF;
    return ($a & $mask) === ($n & $mask);
}

final class FwApi
{
    public const IP = '/usr/sbin/ip';
    public const TIMEDATECTL = '/usr/bin/timedatectl';
    public const SYSTEMCTL = '/usr/bin/systemctl';

    public string $runDir;
    public string $cfgPath;
    private array $config;
    private bool $standNet;

    public function __construct(string $runDir, ?string $configPath = null, bool $standNet = false)
    {
        $this->runDir = rtrim($runDir, '/');
        $this->cfgPath = $configPath ?? '/etc/fw/config.json';
        $raw = @file_get_contents($this->cfgPath);
        $cfg = is_string($raw) ? json_decode($raw, true) : null;
        $this->config = is_array($cfg) ? $cfg : [];
        $this->standNet = $standNet;
    }

    public function policyPath(): string
    {
        return dirname($this->cfgPath) . '/policy.json';
    }

    public function defaultConfigPath(): string
    {
        $dir = getenv('FW_DEFAULT_DIR') ?: '/etc/fw/default';
        return rtrim($dir, '/') . '/config.json';
    }

    public function defaultPolicyPath(): string
    {
        $dir = getenv('FW_DEFAULT_DIR') ?: '/etc/fw/default';
        return rtrim($dir, '/') . '/policy.json';
    }

    public static function fromEnv(): self
    {
        $run = getenv('FW_RUN_DIR') ?: '/run/fw';
        $cfg = getenv('FW_CONFIG') ?: (is_file("$run/config.json") ? "$run/config.json" : null);
        return new self($run, $cfg ?: null, getenv('FW_NET') === 'stand');
    }

    public function path(string $name): string
    {
        return "{$this->runDir}/$name.sock";
    }

    public function call(string $dst, string $cmd, array $payload = []): array
    {
        $r = FwProtocol::request($this->path($dst), 'web', $dst, $cmd, $payload);
        return is_array($r['payload'] ?? null) ? $r['payload'] : [];
    }

    /** auth.check {session_id, cmd}: ответ без allowed=true — отказ M03. */
    public function check(string $sid, string $cmdName): void
    {
        $p = $this->call('authd', 'auth.check', ['session_id' => $sid, 'cmd' => $cmdName]);
        if (($p['allowed'] ?? null) !== true) {
            throw new FwProtocolError('M03', FwProtocol::messageText('M03'));
        }
    }

    /** Событие FR-25: код, администратор, IP, результат, имя команды. */
    public function event(string $code, array $s, string $cmdName, string $result = 'ok',
                          array $details = []): void
    {
        $rec = array_merge(['code' => $code, 'actor' => $s['username'], 'source' => 'web',
                            'ip' => $s['ip'], 'result' => $result, 'cmd' => $cmdName], $details);
        try {
            FwProtocol::sendEvent($this->path('logd'), 'web', 'logd', 'log.write.event', $rec);
        } catch (Throwable $e) {
            // ПС-2 недоступна: событие теряется, действие уже выполнено
        }
    }

    /** Имена интерфейсов из config.json (порядок — индексы ПС-1). */
    public function ifaces(): array
    {
        $out = [];
        foreach ($this->config['ifaces'] ?? [] as $i) {
            if (is_array($i) && is_string($i['name'] ?? null)) {
                $out[] = $i['name'];
            }
        }
        return $out;
    }

    /** Управляющие интерфейсы: is_mgmt в config.json (iface_config_t, ТЗ). */
    public function mgmt(): array
    {
        $out = [];
        foreach ($this->config['ifaces'] ?? [] as $i) {
            if (is_array($i) && is_string($i['name'] ?? null) && !empty($i['is_mgmt'])) {
                $out[] = $i['name'];
            }
        }
        return $out;
    }

    private function ip(array $args, bool $sudo): string
    {
        $cmd = ($sudo ? 'sudo -n ' : '') . self::IP . ' ' . implode(' ', array_map('escapeshellarg', $args));
        $out = [];
        $rc = 0;
        exec($cmd . ' 2>&1', $out, $rc);
        if ($rc !== 0) {
            throw new FwProtocolError('M16', FwProtocol::messageText('M16', ['name' => 'ОС'])
                                     . ' (' . implode(' ', $out) . ')');
        }
        return implode("\n", $out);
    }

    private function os(string $cmd, array $payload = []): array
    {
        try {
            return $this->call('os', $cmd, $payload);
        } catch (FwProtocolError $e) {
            throw new FwProtocolError('M16', FwProtocol::messageText('M16', ['name' => 'ОС'])
                                     . ' (' . $e->fwMessage . ')');
        }
    }

    /** [{name, state, addr, mac, rx_bytes, tx_bytes}] — addr: a.b.c.d/nn или null. */
    public function links(): array
    {
        if ($this->standNet) {
            return $this->os('if.list')['ifaces'] ?? [];
        }
        $out = [];
        foreach (json_decode($this->ip(['-j', '-s', 'addr', 'show'], false), true) ?: [] as $i) {
            $v4 = array_values(array_filter($i['addr_info'] ?? [], fn($a) => ($a['family'] ?? '') === 'inet'));
            $st = $i['stats64'] ?? $i['stats'] ?? [];
            $out[] = ['name' => $i['ifname'] ?? null,
                      'state' => in_array('UP', $i['flags'] ?? [], true) ? 'up' : 'down',
                      'addr' => $v4 ? $v4[0]['local'] . '/' . $v4[0]['prefixlen'] : null,
                      'mac' => $i['address'] ?? null,
                      'rx_bytes' => $st['rx']['bytes'] ?? null, 'tx_bytes' => $st['tx']['bytes'] ?? null];
        }
        return $out;
    }

    /** [{dst, gw, dev}]. */
    public function routes(): array
    {
        if ($this->standNet) {
            return $this->os('route.list')['routes'] ?? [];
        }
        return array_map(fn($r) => ['dst' => $r['dst'] ?? null, 'gw' => $r['gateway'] ?? null,
                                    'dev' => $r['dev'] ?? null],
                         json_decode($this->ip(['-j', 'route', 'show'], false), true) ?: []);
    }

    public function setAddr(string $name, string $cidr): void
    {
        if ($this->standNet) {
            $this->os('if.ip', ['name' => $name, 'addr' => $cidr]);
            return;
        }
        $this->ip(['addr', 'flush', 'dev', $name], true);
        $this->ip(['addr', 'add', $cidr, 'dev', $name], true);
    }

    public function addRoute(string $net, string $gw, string $dev): void
    {
        if ($this->standNet) {
            $this->os('route.add', ['dst' => $net, 'gw' => $gw, 'dev' => $dev]);
            return;
        }
        $this->ip(['route', 'add', $net, 'via', $gw, 'dev', $dev], true);
    }

    public function delRoute(string $net): void
    {
        if ($this->standNet) {
            $this->os('route.del', ['dst' => $net]);
            return;
        }
        $this->ip(['route', 'del', $net], true);
    }

    private function sysCmd(string $exe, array $args, bool $sudo = true): string
    {
        $cmd = ($sudo ? 'sudo -n ' : '') . $exe . ' ' . implode(' ', array_map('escapeshellarg', $args));
        $out = [];
        $rc = 0;
        exec($cmd . ' 2>&1', $out, $rc);
        if ($rc !== 0) {
            throw new FwProtocolError('M16', FwProtocol::messageText('M16', ['name' => 'ОС'])
                                     . ' (' . implode(' ', $out) . ')');
        }
        return implode("\n", $out);
    }

    public function setLink(string $name, bool $up): void
    {
        if ($this->standNet) {
            $this->os($up ? 'if.up' : 'if.down', ['name' => $name]);
            return;
        }
        $this->ip(['link', 'set', 'dev', $name, $up ? 'up' : 'down'], true);
    }

    public function getTime(): string
    {
        if ($this->standNet) {
            return (string)($this->os('time.show')['datetime'] ?? date('Y-m-d H:i:s'));
        }
        return date('Y-m-d H:i:s');
    }

    public function setTime(string $dt): void
    {
        if ($this->standNet) {
            $this->os('time.set', ['datetime' => $dt]);
            return;
        }
        $this->sysCmd(self::TIMEDATECTL, ['set-time', $dt], true);
    }

    public function restartSubsystem(string $name): void
    {
        if ($this->standNet) {
            $this->os('subsystem.restart', ['name' => $name]);
            return;
        }
        $this->sysCmd(self::SYSTEMCTL, ['restart', "fw-$name.service"], true);
    }

    public function reboot(): void
    {
        if ($this->standNet) {
            $this->os('sys.reboot');
            return;
        }
        $this->sysCmd(self::SYSTEMCTL, ['reboot'], true);
    }

    public function shutdown(): void
    {
        if ($this->standNet) {
            $this->os('sys.shutdown');
            return;
        }
        $this->sysCmd(self::SYSTEMCTL, ['poweroff'], true);
    }

    public function sysMetrics(): array
    {
        if ($this->standNet) {
            return $this->os('sys.info');
        }
        $info = ['hostname' => gethostname() ?: 'fw', 'cpu' => null, 'memory_mb' => null,
                 'memory_used_mb' => null, 'uptime_sec' => null];
        $cpu = @file_get_contents('/proc/cpuinfo');
        if (is_string($cpu)) {
            $info['cpu'] = max(1, substr_count($cpu, "processor\t:"));
        }
        $up = @file_get_contents('/proc/uptime');
        if (is_string($up)) {
            $info['uptime_sec'] = (int)(float)explode(' ', trim($up))[0];
        }
        $mem = @file_get_contents('/proc/meminfo');
        if (is_string($mem)) {
            $total = preg_match('/^MemTotal:\s+(\d+)/m', $mem, $m1) ? (int)$m1[1] : null;
            $avail = preg_match('/^MemAvailable:\s+(\d+)/m', $mem, $m2) ? (int)$m2[1] : $total;
            if ($total !== null) {
                $info['memory_mb'] = intdiv($total, 1024);
                $info['memory_used_mb'] = max(0, intdiv($total - (int)$avail, 1024));
            }
        }
        return $info;
    }
}

function fw_err_m06(string $field, string $allowed): FwProtocolError
{
    $e = new FwProtocolError('M06', FwProtocol::messageText('M06', ['field' => $field, 'allowed' => $allowed]));
    $e->fwField = $field;  // форма правила показывает ошибку рядом с этим полем
    return $e;
}

function fw_check_int($raw, string $field, int $lo, int $hi): int
{
    $s = is_int($raw) ? (string)$raw : (is_string($raw) ? trim($raw) : '');
    if ($s === '' || !ctype_digit($s)) {
        throw fw_err_m06($field, "целое число $lo–$hi");
    }
    $n = (int)$s;
    if ($n < $lo || $n > $hi) {
        throw fw_err_m06($field, "целое число $lo–$hi");
    }
    return $n;
}

function fw_ipv4_num(string $s): ?float
{
    if (!preg_match('/^\d{1,3}(?:\.\d{1,3}){3}$/', $s)) {
        return null;
    }
    foreach (explode('.', $s) as $oct) {
        if ((int)$oct > 255) {
            return null;
        }
    }
    $l = ip2long($s);
    return $l === false ? null : (float)sprintf('%u', $l);
}

function fw_check_ipv4_expr(string $v, string $field, bool $allowAny = true): string
{
    $allowed = 'адрес, адрес/маска (0–32), диапазон адрес-адрес' . ($allowAny ? ' или any' : '');
    if ($allowAny && $v === 'any') {
        return 'any';
    }
    if (str_contains($v, '/')) {
        [$a, $b] = array_pad(explode('/', $v, 2), 2, '');
        if (fw_ipv4_num($a) === null || $b === '' || !ctype_digit($b) || (int)$b > 32) {
            throw fw_err_m06($field, $allowed);
        }
        return $v;
    }
    if (str_contains($v, '-')) {
        [$a, $b] = array_pad(explode('-', $v, 2), 2, '');
        $ia = fw_ipv4_num($a);
        $ib = fw_ipv4_num($b);
        if ($ia === null || $ib === null || $ia > $ib) {
            throw fw_err_m06($field, $allowed);
        }
        return $v;
    }
    if (fw_ipv4_num($v) === null) {
        throw fw_err_m06($field, $allowed);
    }
    return $v;
}

function fw_check_mac_expr(string $v, string $field, bool $allowAny = true): string
{
    if ($allowAny && $v === 'any') {
        return 'any';
    }
    if (!preg_match('/^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/', $v)) {
        throw fw_err_m06($field, 'XX:XX:XX:XX:XX:XX' . ($allowAny ? ' или any' : ''));
    }
    return strtoupper($v);
}

function fw_check_port_expr(string $v, string $field, int $lo = 1, int $hi = 65535, bool $allowAny = true): string
{
    $allowed = "порт $lo–$hi или диапазон, например 1024-2000";
    if ($allowAny && $v === 'any') {
        return 'any';
    }
    $parts = explode('-', $v, 2);
    try {
        $pa = fw_check_int($parts[0], $field, $lo, $hi);
        $pb = isset($parts[1]) ? fw_check_int($parts[1], $field, $lo, $hi) : $pa;
    } catch (FwProtocolError $e) {
        throw fw_err_m06($field, $allowed);
    }
    if ($pa > $pb) {
        throw fw_err_m06($field, $allowed);
    }
    return $v;
}

function fw_check_datetime_str(string $v, string $field): string
{
    if (!preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $v)) {
        throw fw_err_m06($field, 'ГГГГ-ММ-ДД чч:мм:сс');
    }
    $dt = DateTimeImmutable::createFromFormat('Y-m-d H:i:s', $v);
    if ($dt === false || $dt->format('Y-m-d H:i:s') !== $v) {
        throw fw_err_m06($field, 'ГГГГ-ММ-ДД чч:мм:сс');
    }
    return $v;
}

function fw_validate_rule($ruleId, array $fields, array $ifaces, array $existingIds = [], ?array $base = null): array
{
    $spec = FwProtocol::validationSpec()['rule'] ?? [];
    $rid = fw_check_int($ruleId, 'N', (int)($spec['id']['min'] ?? 1), (int)($spec['id']['max'] ?? 65535));
    $rule = $base ?? [];
    if ($base === null) {
        foreach ($spec as $k => $fs) {
            if ($k !== 'id' && array_key_exists('default', $fs)) {
                $rule[$k] = $fs['default'];
            }
        }
    }
    $protoNames = [1 => 'icmp', 6 => 'tcp', 17 => 'udp'];
    foreach ($fields as $name => $raw) {
        if ($name === 'id' || !isset($spec[$name])) {
            throw fw_err_m06((string)$name, implode(', ', array_filter(array_keys($spec), fn($k) => $k !== 'id')));
        }
        $fs = $spec[$name];
        $val = trim((string)$raw);
        switch ($fs['type']) {
            case 'int':
                $rule[$name] = ($val === 'any' && ($fs['default'] ?? null) === 'any')
                    ? 'any' : fw_check_int($val, $name, (int)$fs['min'], (int)$fs['max']);
                break;
            case 'enum':
                if (!in_array($val, $fs['values'], true)) {
                    throw fw_err_m06($name, implode(', ', $fs['values']));
                }
                $rule[$name] = $val;
                break;
            case 'enum_or_int':
                if (in_array($val, $fs['values'], true)) {
                    $rule[$name] = $val;
                } else {
                    try {
                        $num = fw_check_int($val, $name, (int)$fs['int_min'], (int)$fs['int_max']);
                    } catch (FwProtocolError $e) {
                        throw fw_err_m06($name, implode(', ', $fs['values']) . " или номер {$fs['int_min']}–{$fs['int_max']}");
                    }
                    $rule[$name] = $protoNames[$num] ?? $num;
                }
                break;
            case 'iface_or_any':
                if ($val !== 'any' && !in_array($val, $ifaces, true)) {
                    throw fw_err_m06($name, implode(', ', array_merge($ifaces, ['any'])));
                }
                $rule[$name] = $val;
                break;
            case 'mac_or_any':
                $rule[$name] = fw_check_mac_expr($val, $name);
                break;
            case 'ipv4_expr':
                $rule[$name] = fw_check_ipv4_expr($val, $name);
                break;
            case 'port_expr':
                $rule[$name] = fw_check_port_expr($val, $name, (int)$fs['min'], (int)$fs['max']);
                break;
            case 'iface_list':
                $items = $val === '' ? [] : explode(',', $val);
                if ($items === [] || count(array_unique($items)) !== count($items)
                    || array_diff($items, $ifaces) !== []) {
                    throw fw_err_m06($name, 'интерфейсы через запятую без пробелов: ' . implode(', ', $ifaces));
                }
                $rule[$name] = $items;
                break;
            case 'rule_ref':
                $rule[$name] = fw_check_int($val, $name, 1, 65535);
                break;
            case 'string':
                $maxLen = (int)($fs['max_len'] ?? 64);
                if ((preg_match_all('/./su', $val) ?: 0) > $maxLen) {
                    throw fw_err_m06($name, "строка до $maxLen символов");
                }
                $rule[$name] = $val;
                break;
        }
    }
    $rule['id'] = $rid;
    if (!isset($rule['action'])) {
        throw fw_err_m06('action', implode(', ', $spec['action']['values'] ?? ['accept', 'goto', 'drop']));
    }
    $proto = $rule['proto'] ?? 'any';
    foreach (['sport', 'dport', 'icmp-type', 'icmp-code', 'state'] as $f) {
        $only = $spec[$f]['only_if'] ?? null;
        $def = $spec[$f]['default'] ?? null;
        if (!$only || ($rule[$f] ?? $def) === $def) {
            continue;
        }
        $key = (string)array_key_first($only);
        $allowedVals = $only[$key];
        $actual = $key === 'proto' ? $proto : ($rule[$key] ?? null);
        if (in_array($actual, $allowedVals, true)) {
            continue;
        }
        if (array_key_exists($f, $fields)) {
            throw fw_err_m06($f, "только при $key=" . implode(' или ', $allowedVals));
        }
        $rule[$f] = $def;
    }
    $act = $rule['action'];
    if ($act === 'accept') {
        $out = $rule['out'] ?? [];
        if ($out === []) {
            throw fw_err_m06('out', 'список интерфейсов, обязателен при action=accept');
        }
        if (in_array($rule['in'] ?? 'any', $out, true)) {
            throw fw_err_m06('out', 'не включает входной интерфейс');
        }
    } elseif (array_key_exists('out', $fields)) {
        throw fw_err_m06('out', 'только при action=accept');
    } else {
        unset($rule['out']);
    }
    if ($act === 'goto') {
        $to = $rule['to'] ?? null;
        if (!is_int($to) || $to <= $rid || !in_array($to, $existingIds, true)) {
            throw fw_err_m06('to', 'номер существующего правила, больший номера текущего');
        }
    } elseif (array_key_exists('to', $fields)) {
        throw fw_err_m06('to', 'только при action=goto');
    } else {
        unset($rule['to']);
    }
    return $rule;
}

function fw_rule_to_filter(array $r, array $ifaces): array
{
    $idx = array_flip($ifaces);
    $out = ['id' => (int)$r['id'], 'active' => ($r['active'] ?? 'yes') === 'yes',
            'log' => ($r['log'] ?? 'no') === 'yes', 'action' => $r['action'],
            'conntrack' => ($r['state'] ?? 'off') === 'on'];
    if (($r['in'] ?? 'any') !== 'any' && isset($idx[$r['in']])) {
        $out['in_iface'] = $idx[$r['in']];
    }
    foreach (['smac', 'dmac', 'src', 'dst'] as $k) {
        if (($r[$k] ?? 'any') !== 'any') {
            $out[$k] = $r[$k];
        }
    }
    if (($r['proto'] ?? 'any') !== 'any') {
        $out['proto'] = $r['proto'];
    }
    if (($r['eth-proto'] ?? 'any') !== 'any') {
        $out['eth_proto'] = $r['eth-proto'];
    }
    foreach (['sport', 'dport'] as $k) {
        $v = $r[$k] ?? 'any';
        if ($v !== 'any') {
            $out[$k] = str_contains((string)$v, '-') ? (string)$v : (int)$v;
        }
    }
    foreach (['icmp-type' => 'icmp_type', 'icmp-code' => 'icmp_code'] as $k => $fk) {
        if (($r[$k] ?? 'any') !== 'any') {
            $out[$fk] = (int)$r[$k];
        }
    }
    if (!empty($r['out'])) {
        $out['out_ifaces'] = array_values(array_map(fn($n) => $idx[$n], $r['out']));
    }
    if (isset($r['to'])) {
        $out['to_rule'] = (int)$r['to'];
    }
    if (!empty($r['comment'])) {
        $out['comment'] = $r['comment'];
    }
    return $out;
}

function fw_rule_from_filter(array $rec, array $ifaces): array
{
    $pnames = [1 => 'icmp', 6 => 'tcp', 17 => 'udp'];
    $r = ['id' => (int)$rec['id'], 'in' => 'any', 'smac' => 'any', 'dmac' => 'any',
          'src' => 'any', 'dst' => 'any', 'proto' => 'any', 'eth-proto' => 'any',
          'sport' => 'any', 'dport' => 'any', 'icmp-type' => 'any', 'icmp-code' => 'any',
          'action' => $rec['action'] ?? 'drop',
          'state' => !empty($rec['conntrack']) ? 'on' : 'off',
          'active' => ($rec['active'] ?? true) ? 'yes' : 'no',
          'log' => !empty($rec['log']) ? 'yes' : 'no', 'comment' => $rec['comment'] ?? ''];
    $ii = $rec['in_iface'] ?? -1;
    if (is_int($ii) && isset($ifaces[$ii])) {
        $r['in'] = $ifaces[$ii];
    }
    foreach (['smac', 'dmac', 'src', 'dst'] as $k) {
        if (!in_array($rec[$k] ?? null, [null, '', 'any'], true)) {
            $r[$k] = $rec[$k];
        }
    }
    if (!in_array($rec['proto'] ?? null, [null, 0, 'any'], true)) {
        $r['proto'] = is_int($rec['proto']) ? ($pnames[$rec['proto']] ?? $rec['proto']) : $rec['proto'];
    }
    if (!in_array($rec['eth_proto'] ?? null, [null, 'any'], true)) {
        $r['eth-proto'] = $rec['eth_proto'];
    }
    foreach (['sport', 'dport'] as $k) {
        if (!in_array($rec[$k] ?? null, [null, 0, 'any'], true)) {
            $r[$k] = (string)$rec[$k];
        }
    }
    foreach (['icmp-type' => 'icmp_type', 'icmp-code' => 'icmp_code'] as $k => $fk) {
        if (!in_array($rec[$fk] ?? null, [null, 255], true)) {
            $r[$k] = $rec[$fk];
        }
    }
    if (!empty($rec['out_ifaces'])) {
        $r['out'] = array_values(array_filter(array_map(fn($i) => $ifaces[$i] ?? null, $rec['out_ifaces'])));
    }
    if (!empty($rec['to_rule'])) {
        $r['to'] = $rec['to_rule'];
    }
    if (isset($rec['hits'])) {
        $r['hits'] = $rec['hits'];
    }
    return $r;
}

function fw_write_json_safe(string $path, array $data, int $mode): void
{
    $bytes = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    $dir = dirname($path);
    if (is_writable($dir)) {
        $tmp = "$path.tmp." . getmypid();
        $old = umask(0);
        try {
            $ok = @file_put_contents($tmp, $bytes);
            if ($ok === false || !@chmod($tmp, file_exists($path) ? (fileperms($path) & 0777) : $mode)
                || !@rename($tmp, $path)) {
                @unlink($tmp);
                throw new RuntimeException("не удалось записать $path");
            }
        } finally {
            umask($old);
        }
    } else {
        $fh = @fopen($path, 'c+b');
        if ($fh === false || !flock($fh, LOCK_EX) || !ftruncate($fh, 0)
            || fwrite($fh, $bytes) === false) {
            if ($fh !== false) {
                flock($fh, LOCK_UN);
                fclose($fh);
            }
            throw new RuntimeException("не удалось обновить $path");
        }
        fflush($fh);
        flock($fh, LOCK_UN);
        fclose($fh);
    }
}
