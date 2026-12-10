<?php
/**
 * Система:     ПО межсетевого экрана (ПО МЭ)
 * Подсистема:  ПС-4 WEB
 * Модуль:      pages
 * Назначение:  разделы меню (таблица 7, столбец Web) и разметка страниц: шапка
 *              (идентификатор, роль, IP-адрес, режим, «Выход»), левое меню,
 *              область сообщений (ошибки — красным, M09 — зелёным), баннеры M04
 *              и M08, рабочая область. В режиме аварийной поддержки доступны
 *              только «Состояние», «Журналы», «Конфигурация» (просмотр) и
 *              «Система»; остальные запросы отклоняются с M10 (FR-49).
 * Методы:
 *   - FW_SECTIONS — разделы меню: идентификатор -> название (ТЗ, «Web-интерфейс»)
 *   - FW_READY_SECTIONS — разделы, страницы которых уже реализованы
 *   - FW_EMERGENCY_SECTIONS — разделы аварийного режима: true — с изменениями, false — просмотр
 *   - fw_page_denied — код отказа для раздела: null или M10
 *   - fw_h — экранирование HTML
 *   - fw_table — таблица данных
 *   - fw_form — форма действия с CSRF-токеном (и подтверждением, если нужно)
 *   - fw_rule_form — форма добавления и изменения правила: поля по действию и протоколу,
 *     выходы галочками, ошибки проверки рядом с полем (ТЗ, «Web-интерфейс»)
 *   - fw_layout — страница целиком
 *   - fw_login_page — форма входа
 */

declare(strict_types=1);

require_once __DIR__ . '/protocol.php';

const FW_SECTIONS = [
    'status' => 'Состояние',
    'policy' => 'Политика доступа',
    'conntrack' => 'Контроль состояний',
    'logs' => 'Журналы',
    'config' => 'Конфигурация',
    'admins' => 'Администраторы',
    'network' => 'Сеть',
    'system' => 'Система',
];

const FW_READY_SECTIONS = ['status', 'policy', 'conntrack', 'logs', 'config', 'admins', 'network', 'system'];

const FW_EMERGENCY_SECTIONS = [
    'status' => true,
    'logs' => true,
    'config' => false,  // только просмотр
    'system' => true,
];

/**
 * Можно ли открыть раздел section; modify — запрос изменяет данные (POST),
 * emergency — режим аварийной поддержки. null — можно, M10 — нет.
 */
function fw_page_denied(string $section, bool $modify, bool $emergency): ?string
{
    if (!$emergency) {
        return null;
    }
    if (!array_key_exists($section, FW_EMERGENCY_SECTIONS)) {
        return 'M10';
    }
    return ($modify && !FW_EMERGENCY_SECTIONS[$section]) ? 'M10' : null;
}

function fw_h($v): string
{
    return htmlspecialchars($v === null ? '-' : (is_bool($v) ? ($v ? 'yes' : 'no') : (string)$v),
                            ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Таблица: columns — [ключ => заголовок], rows — список ассоциативных массивов. */
function fw_table(array $columns, array $rows, ?callable $actions = null): string
{
    if ($rows === []) {
        return '<p class="empty">' . fw_h(FwProtocol::messageText('M13')) . '</p>';
    }
    $html = '<table><tr>';
    foreach ($columns as $title) {
        $html .= '<th>' . fw_h($title) . '</th>';
    }
    if ($actions) {
        $html .= '<th></th>';
    }
    $html .= '</tr>';
    foreach ($rows as $r) {
        $html .= '<tr>';
        foreach (array_keys($columns) as $k) {
            $html .= '<td>' . fw_h($r[$k] ?? null) . '</td>';
        }
        if ($actions) {
            $html .= '<td>' . $actions($r) . '</td>';
        }
        $html .= '</tr>';
    }
    return $html . '</table>';
}

/**
 * Форма действия: скрытые поля, CSRF-токен; confirm — текст подтверждения
 * (действия, требующие подтверждения в CLI, требуют его и в web).
 */
function fw_form(string $section, string $action, array $hidden, string $button, string $csrf,
                 string $fields = '', ?string $confirm = null): string
{
    $html = '<form method="post" action="?page=' . fw_h($section) . '"'
          . ($confirm ? ' onsubmit="return confirm(' . fw_h(json_encode($confirm, JSON_UNESCAPED_UNICODE)) . ')"' : '')
          . '><input type="hidden" name="action" value="' . fw_h($action) . '">'
          . '<input type="hidden" name="csrf" value="' . fw_h($csrf) . '">';
    foreach ($hidden as $k => $v) {
        $html .= '<input type="hidden" name="' . fw_h($k) . '" value="' . fw_h($v) . '">';
    }
    return $html . $fields . '<button>' . fw_h($button) . '</button></form>';
}

const FW_CSS = <<<'CSS'
body{font-family:sans-serif;margin:0;color:#222;background:#fafafa}
header{display:flex;gap:1.5em;align-items:center;padding:.6em 1em;background:#2d3e50;color:#fff;flex-wrap:wrap}
header .mode{padding:.1em .6em;border-radius:3px;background:#2e7d32}
header .mode.emergency{background:#c62828}
header form{margin-left:auto}
nav{float:left;width:13em;padding:1em}
nav a,nav span{display:block;padding:.3em .5em;color:#2d3e50;text-decoration:none}
nav a.current{font-weight:bold;background:#e3e8ee}
nav span{color:#aaa}
main{margin-left:15em;padding:1em;max-width:70em}
.banner{padding:.6em 1em;background:#fdecea;color:#b71c1c;border-bottom:1px solid #f5c6cb}
.banner.warn{background:#fff8e1;color:#7a5c00;border-color:#ffe08a}
.msg{padding:.5em .8em;margin:.5em 0;border-radius:3px}
.msg.error{background:#fdecea;color:#b71c1c}
.msg.ok{background:#e8f5e9;color:#1b5e20}
table{border-collapse:collapse;margin:.5em 0}
th,td{border:1px solid #ccc;padding:.25em .6em;text-align:left;vertical-align:top}
th{background:#eef1f4}
form{display:inline}
.box{margin:1em 0;padding:.8em;background:#fff;border:1px solid #ddd;border-radius:3px}
.box label{display:inline-block;margin:.3em .6em .3em 0}
.tabs{margin:.6em 0 1em}
.tabs a{display:inline-block;padding:.3em .8em;margin-right:.3em;border:1px solid #ccc;background:#eef1f4;color:#222;text-decoration:none}
.tabs a.current{background:#2d3e50;color:#fff;border-color:#2d3e50}
.empty{color:#777}
.login{max-width:22em;margin:5em auto;padding:1.5em;background:#fff;border:1px solid #ddd}
.login form{display:block}
.login label{display:block;margin:.6em 0}
.login input{width:100%;box-sizing:border-box}
a.btn{display:inline-block;padding:.05em .5em;border:1px solid #bbb;border-radius:3px;background:#f6f7f9;color:#222;text-decoration:none;font-size:.9em}
.box.rule{max-width:62em}
.box.rule.edit{border-color:#2d3e50;box-shadow:0 0 0 3px #e3e8ee}
.box.rule h2{margin:.2em 0 .1em}
.box.rule .sub{margin:0 0 .6em;color:#555;font-size:.92em}
.rf{display:block}
.rf [hidden]{display:none!important}
.rf fieldset{border:0;padding:0;margin:0;min-width:0}
.rf fieldset.sect{border:1px solid #e3e6ea;border-radius:4px;padding:.5em .8em .7em;margin:.6em 0}
.rf fieldset.sect>legend{font-weight:bold;padding:0 .3em;color:#2d3e50}
.rf .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(14em,1fr));gap:.5em 1.2em;align-items:start}
.rf .grid>fieldset{display:contents}
.rf .f{display:flex;flex-direction:column;gap:.15em}
.box .rf label{margin:0}
.rf .f>label,.rf .lbl{font-size:.88em;color:#444}
.rf input[type=text],.rf input[type=number],.rf select{padding:.32em .4em;border:1px solid #bbb;border-radius:3px;font:inherit;background:#fff;min-width:0}
.rf .hint{font-size:.78em;color:#7a7a7a}
.rf .ferr{font-size:.85em;color:#b71c1c;font-weight:bold}
.rf .bad{border-color:#c62828!important;background:#fff5f5!important}
.rf .seg{display:flex;flex-wrap:wrap;gap:.4em}
.rf .seg label{display:flex;flex-direction:column;border:1px solid #bbb;border-radius:4px;padding:.35em .8em;cursor:pointer;background:#f6f7f9;min-width:9em}
.rf .seg label small{color:#666}
.rf .seg input{position:absolute;opacity:0;pointer-events:none}
.rf .seg label:has(input:checked){background:#2d3e50;color:#fff;border-color:#2d3e50}
.rf .seg label:has(input:checked) small{color:#dfe5ec}
.rf .seg label:has(input:focus-visible){outline:2px solid #5b8def}
.box .rf .chk{display:inline-flex;align-items:center;gap:.35em;margin:.15em 1.4em .15em 0;cursor:pointer}
.rf .chk.off{opacity:.4;cursor:not-allowed}
.rf .outs{display:flex;flex-wrap:wrap;padding:.2em 0}
.rf details.more{margin-top:.6em}
.rf details.more summary{cursor:pointer;color:#2d3e50}
.rf .acts{margin-top:.9em;display:flex;gap:1em;align-items:center}
.rf .acts button{padding:.45em 1.4em;font:inherit;background:#2d3e50;color:#fff;border:0;border-radius:3px;cursor:pointer}
.rf .wide{grid-column:1/-1}
CSS;

/**
 * Страница целиком. $s — сеанс (username, role, ip), $mode — ['emergency', 'banner'],
 * $messages — [['error'|'ok', текст]], $body — рабочая область.
 */
function fw_layout(string $section, array $s, array $mode, array $messages, string $body,
                   string $csrf): string
{
    $title = FW_SECTIONS[$section] ?? 'ПО МЭ';
    $html = '<!doctype html><html lang="ru"><head><meta charset="utf-8">'
          . '<meta name="viewport" content="width=device-width, initial-scale=1">'
          . '<title>' . fw_h($title) . ' — ПО МЭ</title><style>' . FW_CSS . '</style></head><body>';
    $html .= '<header><strong>ПО МЭ</strong><span>' . fw_h($s['username']) . '</span>'
           . '<span>роль: ' . fw_h($s['role']) . '</span><span>IP: ' . fw_h($s['ip']) . '</span>'
           . '<span class="mode' . ($mode['emergency'] ? ' emergency' : '') . '">'
           . ($mode['emergency'] ? 'Аварийная поддержка' : 'Штатный') . '</span>'
           . fw_form('logout', 'logout', [], 'Выход', $csrf) . '</header>';
    if ($mode['banner'] !== null) {
        $html .= '<div class="banner">' . fw_h($mode['banner']) . '</div>';  // M08 (или M16 от ПС-6)
    }
    if (!empty($s['warning'])) {
        $html .= '<div class="banner warn">' . fw_h($s['warning']) . '</div>';  // M04
    }
    $html .= '<nav>';
    foreach (FW_SECTIONS as $id => $name) {
        $html .= in_array($id, FW_READY_SECTIONS, true)
            ? '<a href="?page=' . $id . '"' . ($id === $section ? ' class="current"' : '') . '>' . fw_h($name) . '</a>'
            : '<span title="раздел пока не реализован">' . fw_h($name) . '</span>';
    }
    $html .= '</nav><main><h1>' . fw_h($title) . '</h1>';
    foreach ($messages as [$kind, $text]) {
        $html .= '<div class="msg ' . ($kind === 'ok' ? 'ok' : 'error') . '">' . fw_h($text) . '</div>';
    }
    return $html . $body . '</main></body></html>';
}

function fw_login_page(?string $message, string $csrf): string
{
    return '<!doctype html><html lang="ru"><head><meta charset="utf-8">'
         . '<meta name="viewport" content="width=device-width, initial-scale=1">'
         . '<title>Вход — ПО МЭ</title><style>' . FW_CSS . '</style></head><body><div class="login">'
         . '<h1>Вход</h1>'
         . ($message !== null ? '<div class="msg error">' . fw_h($message) . '</div>' : '')
         . '<form method="post" action="?page=login"><input type="hidden" name="csrf" value="' . fw_h($csrf) . '">'
         . '<label>Идентификатор <input name="id" autocomplete="username" required></label>'
         . '<label>Пароль <input name="password" type="password" autocomplete="current-password" required></label>'
         . '<button>Войти</button></form></div></body></html>';
}

/**
 * Форма добавления (rule_add) и изменения (rule_edit) правила.
 *
 * $ifaces — фильтрующие интерфейсы (без управляющих); $rules — текущие правила
 * (подсказка номера, список для перехода); $edit — изменяемое правило (из «Изменить»);
 * $state — неудачная отправка: action, values (POST), field и message ошибки проверки.
 *
 * Поля, зависящие от действия и протокола, скрывает сценарий на странице, и они не
 * отправляются (ТЗ, «Web-интерфейс»). Без сценария видны все поля, а проверку всё
 * равно выполняет сервер. Флажки шлют пару «скрытое значение выкл + флажок вкл», чтобы
 * снятый флажок при изменении правила означал «выключить», а не «оставить как было».
 */
function fw_rule_form(string $csrf, array $ifaces, array $rules, ?array $edit, ?array $state): string
{
    $mode = $state['action'] ?? ($edit !== null ? 'rule_edit' : 'rule_add');
    $isEdit = $mode === 'rule_edit';
    $ids = array_map(fn($r) => (int)$r['id'], $rules);
    $v = ['id' => (string)($ids ? max($ids) + 1 : 1), 'rule_action' => 'accept', 'in' => 'any',
          'src' => 'any', 'dst' => 'any', 'proto' => 'any', 'sport' => 'any', 'dport' => 'any',
          'icmp-type' => 'any', 'icmp-code' => 'any', 'smac' => 'any', 'dmac' => 'any',
          'eth-proto' => 'any', 'out' => [], 'to' => '', 'state' => 'on', 'active' => 'yes',
          'log' => 'no', 'comment' => ''];
    if ($state !== null) {
        foreach ($v as $k => $_) {
            if ($k !== 'out' && is_scalar($state['values'][$k] ?? null)) {
                $v[$k] = (string)$state['values'][$k];
            }
        }
        $out = $state['values']['out'] ?? [];
        $v['out'] = is_array($out) ? array_map('strval', $out) : explode(',', (string)$out);
    } elseif ($edit !== null) {
        foreach ($v as $k => $_) {
            if (isset($edit[$k]) && is_scalar($edit[$k])) {
                $v[$k] = (string)$edit[$k];
            }
        }
        $v['id'] = (string)$edit['id'];
        $v['rule_action'] = (string)$edit['action'];
        $v['out'] = $edit['out'] ?? [];
    }
    $errField = $state['field'] ?? null;
    $errField = ['N' => 'id', 'action' => 'rule_action'][$errField] ?? $errField;
    $errMsg = (string)($state['message'] ?? '');

    $err = fn(string $name): string => $name === $errField ? '<div class="ferr">' . fw_h($errMsg) . '</div>' : '';
    $bad = fn(string $name): string => $name === $errField ? ' class="bad" autofocus' : '';
    $text = fn(string $name, string $label, string $hint, string $extra = ''): string =>
        '<div class="f"><label for="rf-' . $name . '">' . fw_h($label) . '</label>'
        . '<input type="text" id="rf-' . $name . '" name="' . $name . '" value="' . fw_h($v[$name]) . '"'
        . $bad($name) . $extra . '>' . ($hint !== '' ? '<div class="hint">' . fw_h($hint) . '</div>' : '')
        . $err($name) . '</div>';
    $select = function (string $name, string $label, array $opts, string $hint = '') use ($v, $bad, $err): string {
        if (!isset($opts[$v[$name]])) {
            $opts[$v[$name]] = $v[$name];  // значение вне списка (например, номер протокола) не теряется
        }
        $o = '';
        foreach ($opts as $val => $title) {
            $o .= '<option value="' . fw_h($val) . '"' . ((string)$val === $v[$name] ? ' selected' : '') . '>'
                . fw_h($title) . '</option>';
        }
        return '<div class="f"><label for="rf-' . $name . '">' . fw_h($label) . '</label>'
             . '<select id="rf-' . $name . '" name="' . $name . '"' . $bad($name) . '>' . $o . '</select>'
             . ($hint !== '' ? '<div class="hint">' . fw_h($hint) . '</div>' : '') . $err($name) . '</div>';
    };
    $check = fn(string $name, string $on, string $off, string $label): string =>
        '<input type="hidden" name="' . $name . '" value="' . $off . '">'
        . '<label class="chk"><input type="checkbox" name="' . $name . '" value="' . $on . '"'
        . ($v[$name] === $on ? ' checked' : '') . '> ' . fw_h($label) . '</label>';

    // действие — крупные переключатели с пояснением
    $acts = ['accept' => ['Пропустить', 'передать на выходные порты'],
             'drop' => ['Отбросить', 'удалить пакет без ответа'],
             'goto' => ['Перейти', 'продолжить с правила N']];
    $seg = '';
    foreach ($acts as $a => [$title, $sub]) {
        $seg .= '<label><input type="radio" name="rule_action" value="' . $a . '"'
              . ($v['rule_action'] === $a ? ' checked' : '') . '>' . fw_h($title) . ' <small>' . fw_h($sub)
              . ' (' . $a . ')</small></label>';
    }

    $ifOpts = ['any' => 'любой'] + array_combine($ifaces, $ifaces);
    $outs = '';
    foreach ($ifaces as $n) {
        $outs .= '<label class="chk"><input type="checkbox" name="out[]" value="' . fw_h($n) . '"'
               . (in_array($n, $v['out'], true) ? ' checked' : '') . '> ' . fw_h($n) . '</label>';
    }
    $idList = '';
    foreach ($rules as $r) {
        $idList .= '<option value="' . (int)$r['id'] . '">' . fw_h(trim($r['id'] . ' ' . ($r['comment'] ?? ''))) . '</option>';
    }
    $advanced = $v['smac'] !== 'any' || $v['dmac'] !== 'any' || $v['eth-proto'] !== 'any'
             || in_array($errField, ['smac', 'dmac', 'eth-proto'], true);

    $html = '<div class="box rule' . ($isEdit ? ' edit' : '') . '" id="rule-form">'
          . '<h2>' . ($isEdit ? 'Изменение правила ' . fw_h($v['id']) : 'Новое правило') . '</h2>'
          . '<p class="sub">Правила проверяются по возрастанию номера, срабатывает первое подходящее. '
          . ($isEdit ? 'Поля заполнены текущими значениями правила.' : 'Пакет, не подошедший ни под одно правило, удаляется.')
          . '</p>'
          . '<form method="post" action="?page=policy" class="rf" id="rf">'
          . '<input type="hidden" name="action" value="' . $mode . '">'
          . '<input type="hidden" name="csrf" value="' . fw_h($csrf) . '">'
          . '<input type="hidden" name="form_full" value="1">';

    $html .= '<fieldset class="sect"><legend>Номер и действие</legend><div class="grid">'
           . ($isEdit
              ? '<div class="f"><span class="lbl">Номер</span><b>' . fw_h($v['id']) . '</b>'
                . '<input type="hidden" name="id" value="' . fw_h($v['id']) . '"></div>'
              : '<div class="f"><label for="rf-id">Номер N</label><input type="number" id="rf-id" name="id" min="1" max="65535"'
                . ' value="' . fw_h($v['id']) . '" required' . $bad('id') . '><div class="hint">1–65535, свободный номер</div>'
                . $err('id') . '</div>')
           . '<div class="f wide"><span class="lbl">Действие</span><div class="seg">' . $seg . '</div>'
           . $err('rule_action') . '</div>'
           . '<div class="f">' . $check('active', 'yes', 'no', 'Правило включено')
           . $check('log', 'yes', 'no', 'Записывать в журнал пакетов') . '</div>'
           . '</div></fieldset>';

    $html .= '<fieldset class="sect"><legend>Какие пакеты</legend><div class="grid">'
           . $select('in', 'Входной интерфейс', $ifOpts)
           . $select('proto', 'Протокол', ['any' => 'любой', 'tcp' => 'TCP', 'udp' => 'UDP', 'icmp' => 'ICMP'])
           . $text('src', 'IP-адрес источника', 'адрес, подсеть 10.0.0.0/24, диапазон a-b или any')
           . $text('dst', 'IP-адрес получателя', 'адрес, подсеть, диапазон или any')
           . '<fieldset data-proto="tcp udp">'
           . $text('sport', 'Порт источника', '80, диапазон 1000-2000 или any')
           . $text('dport', 'Порт получателя', '80, диапазон 1000-2000 или any')
           . '</fieldset><fieldset data-proto="icmp">'
           . $text('icmp-type', 'Тип ICMP', '8 — эхо-запрос, 0 — эхо-ответ, any')
           . $text('icmp-code', 'Код ICMP', '0–255 или any')
           . '</fieldset></div>'
           . '<details class="more"' . ($advanced ? ' open' : '') . '><summary>Дополнительно: MAC-адреса и протокол канального уровня</summary>'
           . '<div class="grid">'
           . $text('smac', 'MAC источника', 'aa:bb:cc:dd:ee:ff или any')
           . $text('dmac', 'MAC получателя', 'aa:bb:cc:dd:ee:ff или any')
           . $select('eth-proto', 'Протокол Ethernet', ['any' => 'любой', 'arp' => 'ARP', 'other' => 'не IPv4 и не ARP'])
           . '</div></details></fieldset>';

    $html .= '<fieldset class="sect" data-act="accept"><legend>Куда передать</legend>'
           . '<div class="outs">' . ($outs !== '' ? $outs : '<span class="empty">нет фильтрующих интерфейсов</span>') . '</div>'
           . '<div class="hint">Хотя бы один выходной интерфейс; входной выбрать нельзя.</div>' . $err('out')
           . '<div style="margin-top:.5em">' . $check('state', 'on', 'off', 'Контролировать соединение')
           . '<div class="hint">Ответы на разрешённое соединение проходят обратно сами, по таблице состояний — '
           . 'обратное правило не нужно.</div>' . $err('state') . '</div></fieldset>';

    $html .= '<fieldset class="sect" data-act="goto"><legend>Переход</legend><div class="grid">'
           . '<div class="f"><label for="rf-to">К правилу N</label><input type="number" id="rf-to" name="to" min="1" max="65535"'
           . ' list="rf-ids" value="' . fw_h($v['to']) . '"' . $bad('to') . '>'
           . '<datalist id="rf-ids">' . $idList . '</datalist>'
           . '<div class="hint">Существующее правило с номером больше текущего.</div>' . $err('to') . '</div>'
           . '</div></fieldset>';

    $html .= '<div class="grid"><div class="f wide"><label for="rf-comment">Комментарий</label>'
           . '<input type="text" id="rf-comment" name="comment" maxlength="255" value="' . fw_h($v['comment']) . '"'
           . $bad('comment') . '>' . $err('comment') . '</div></div>';

    $html .= '<div class="acts"><button>' . ($isEdit ? 'Сохранить изменения' : 'Добавить правило') . '</button>'
           . ($isEdit ? '<a href="?page=policy">Отмена</a>' : '') . '</div></form></div>';

    // скрыть и не отправлять поля, не подходящие к действию и протоколу; входной порт — не выход
    $html .= <<<'JS'
<script>
(function () {
  var f = document.getElementById('rf');
  if (!f) return;
  function cur(n) {
    var c = f.querySelector('input[name="' + n + '"]:checked');
    if (c) return c.value;
    var s = f.querySelector('select[name="' + n + '"]');
    return s ? s.value : '';
  }
  function sync() {
    var a = cur('rule_action'), p = cur('proto'), i = cur('in');
    f.querySelectorAll('[data-act]').forEach(function (el) {
      var on = el.getAttribute('data-act').split(' ').indexOf(a) >= 0;
      el.hidden = !on; el.disabled = !on;
    });
    f.querySelectorAll('[data-proto]').forEach(function (el) {
      var on = el.getAttribute('data-proto').split(' ').indexOf(p) >= 0;
      el.hidden = !on; el.disabled = !on;
    });
    f.querySelectorAll('input[name="out[]"]').forEach(function (cb) {
      var same = cb.value === i;
      cb.parentNode.classList.toggle('off', same);
      if (same) cb.checked = false;
      cb.disabled = same;
    });
  }
  f.addEventListener('change', sync);
  sync();
})();
</script>
JS;
    return $html;
}
