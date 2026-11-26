#!/bin/bash
# ==============================================================================
# Система:     ПО межсетевого экрана (ПО МЭ)
# Модуль:      install.sh (в составе fw-bundle.tar.gz)
# Назначение:  установка ПО МЭ на Debian 12 x86_64:
#              - системные зависимости (опционально --no-apt);
#              - группа fw-mgmt и 5 непривилегированных пользователей ОС;
#              - раскладка rootfs с сохранением прав/владельцев и ACL (setfacl);
#              - CAP_NET_RAW для fw-filter, sudoers (visudo -c), sysctl ip_forward=0;
#              - настройка SSH ForceCommand для пользователя fw-cli;
#              - запуск служб systemd (fw-logd -> fw-authd/fw-integrityd -> fw-filter).
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTFS="$SCRIPT_DIR/rootfs"
SKIP_APT=0
SSH_PUBKEY=""

usage() {
    cat <<EOF
Использование: sudo $0 [ОПЦИИ]
  --no-apt                  не вызывать apt-get (для закрытого контура без интернета)
  --ssh-pubkey PATH         файл публичного ключа SSH для входа под fw-cli
  -h, --help                показать справку
EOF
    exit "${1:-0}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --no-apt)     SKIP_APT=1; shift ;;
        --ssh-pubkey) SSH_PUBKEY="$2"; shift 2 ;;
        -h|--help)    usage 0 ;;
        *)            echo "install.sh: неизвестный параметр $1" >&2; usage 2 ;;
    esac
done

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "Ошибка: запустите установку от имени root (sudo $0)" >&2
    exit 1
fi

if [ ! -d "$ROOTFS/usr/lib/fw" ]; then
    echo "Ошибка: каталог $ROOTFS/usr/lib/fw не найден" >&2
    exit 1
fi

# 1. Проверка и установка пакетов ОС
if [ "$SKIP_APT" -eq 0 ]; then
    echo "[1/7] Проверка и установка системных пакетов..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
        python3 sqlite3 acl ethtool iproute2 sudo libcap2-bin openssh-server \
        nginx php-fpm php-cli openssl
else
    echo "[1/7] Пропуск apt-get (--no-apt)..."
fi

# 2. Создание группы и 5 непривилегированных пользователей ОС
echo "[2/7] Настройка группы fw-mgmt и пользователей подсистем..."
getent group fw-mgmt >/dev/null || groupadd --system fw-mgmt

ensure_sys_user() {
    local u="$1" home="$2" shell="$3"
    if ! id "$u" >/dev/null 2>&1; then
        useradd --system --user-group --groups fw-mgmt --home-dir "$home" --shell "$shell" "$u"
    else
        usermod -a -G fw-mgmt "$u"
    fi
}

ensure_sys_user fw-filter     /nonexistent    /usr/sbin/nologin
ensure_sys_user fw-logd       /nonexistent    /usr/sbin/nologin
ensure_sys_user fw-authd      /nonexistent    /usr/sbin/nologin
ensure_sys_user fw-integrityd /nonexistent    /usr/sbin/nologin
ensure_sys_user fw-web        /nonexistent    /usr/sbin/nologin
ensure_sys_user fw-cli        /var/lib/fw-cli /bin/sh
mkdir -p /var/lib/fw-cli && chown fw-cli:fw-cli /var/lib/fw-cli && chmod 0750 /var/lib/fw-cli

# 3. Остановка прежних служб при повторной установке
echo "[3/7] Копирование файлов ПО МЭ в систему..."
systemctl stop fw-filter.service fw-integrityd.service fw-authd.service fw-web-listener.service fw-logd.service 2>/dev/null || true
rm -rf /run/fw

cp -a "$ROOTFS/usr/lib/fw" /usr/lib/
mkdir -p /usr/share/fw
rm -rf /usr/share/fw/web
cp -a "$ROOTFS/usr/share/fw/web" /usr/share/fw/web
cp -a "$ROOTFS/etc/fw" /etc/
cp -a "$ROOTFS/etc/systemd/system/fw-"*.service /etc/systemd/system/
if [ -f "$ROOTFS/etc/tmpfiles.d/fw.conf" ]; then
    cp -a "$ROOTFS/etc/tmpfiles.d/fw.conf" /etc/tmpfiles.d/fw.conf
fi
mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
cp -a "$ROOTFS/etc/nginx/sites-available/fw-web.conf" /etc/nginx/sites-available/fw-web.conf
ln -sfn /etc/nginx/sites-available/fw-web.conf /etc/nginx/sites-enabled/fw-web.conf
rm -f /etc/nginx/sites-enabled/default
cp -a "$ROOTFS/etc/sudoers.d/fw" /etc/sudoers.d/fw
mkdir -p /etc/ssh/sshd_config.d
cp -a "$ROOTFS/etc/ssh/sshd_config.d/fw-cli.conf" /etc/ssh/sshd_config.d/fw-cli.conf
mkdir -p /var/lib/fw
cp -a "$ROOTFS/var/lib/fw/baseline.json" /var/lib/fw/baseline.json
rm -rf /var/lib/fw/backup
cp -a "$ROOTFS/var/lib/fw/backup" /var/lib/fw/backup

# 4. Назначение прав доступа строго по спецификации (с. 29–30 ТЗ)
echo "[4/7] Назначение владельцев, прав доступа и CAP_NET_RAW..."
chown -R root:root /usr/lib/fw
find /usr/lib/fw -type d -exec chmod 0755 {} +
find /usr/lib/fw -type f -exec chmod 0644 {} +
chmod 0755 /usr/lib/fw/bin/*
if command -v setcap >/dev/null 2>&1; then
    setcap cap_net_raw+ep /usr/lib/fw/bin/fw-filter
fi

chown -R root:root /usr/share/fw/web
find /usr/share/fw/web -type d -exec chmod 0755 {} +
find /usr/share/fw/web -type f -exec chmod 0644 {} +

chown root:fw-mgmt /etc/fw
chmod 0750 /etc/fw
chown -R root:root /etc/fw/default
chmod 0755 /etc/fw/default
chmod 0644 /etc/fw/default/*

chown fw-cli:fw-mgmt /etc/fw/config.json && chmod 0660 /etc/fw/config.json
chown fw-cli:fw-mgmt /etc/fw/policy.json && chmod 0640 /etc/fw/policy.json
setfacl -m u:fw-web:rw /etc/fw/policy.json
chown fw-authd:fw-authd /etc/fw/accounts.json && chmod 0600 /etc/fw/accounts.json
chown fw-integrityd:fw-integrityd /etc/fw/hmac.key && chmod 0400 /etc/fw/hmac.key

chown root:root /var/lib/fw && chmod 0755 /var/lib/fw
chown fw-integrityd:fw-integrityd /var/lib/fw/baseline.json && chmod 0600 /var/lib/fw/baseline.json
chown -R fw-integrityd:fw-integrityd /var/lib/fw/backup
chmod 0700 /var/lib/fw/backup
find /var/lib/fw/backup -type d -exec chmod 0700 {} +
find /var/lib/fw/backup -type f -exec chmod 0600 {} +

# Право записи в /var/lib/fw только для fw-integrityd и fw-logd
setfacl -m u:fw-integrityd:rwx,u:fw-logd:rwx /var/lib/fw

chown root:root /etc/systemd/system/fw-*.service && chmod 0644 /etc/systemd/system/fw-*.service
if [ -f /etc/tmpfiles.d/fw.conf ]; then
    chown root:root /etc/tmpfiles.d/fw.conf && chmod 0644 /etc/tmpfiles.d/fw.conf
    systemd-tmpfiles --create /etc/tmpfiles.d/fw.conf
fi
chown root:root /etc/nginx/sites-available/fw-web.conf && chmod 0644 /etc/nginx/sites-available/fw-web.conf
chown root:root /etc/ssh/sshd_config.d/fw-cli.conf && chmod 0644 /etc/ssh/sshd_config.d/fw-cli.conf
chown root:root /etc/sudoers.d/fw && chmod 0440 /etc/sudoers.d/fw
visudo -c -f /etc/sudoers.d/fw

# Самоподписанный TLS-сертификат для nginx (HTTPS 8443, FR-03) и пул PHP-FPM от fw-web
mkdir -p /etc/fw/ssl
chown root:www-data /etc/fw/ssl && chmod 0750 /etc/fw/ssl
if [ ! -f /etc/fw/ssl/web.crt ] || [ ! -f /etc/fw/ssl/web.key ]; then
    openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
        -keyout /etc/fw/ssl/web.key -out /etc/fw/ssl/web.crt \
        -subj "/CN=fw-mgmt/O=FW/C=RU" 2>/dev/null
fi
chown root:www-data /etc/fw/ssl/web.key && chmod 0640 /etc/fw/ssl/web.key
chown root:root /etc/fw/ssl/web.crt && chmod 0644 /etc/fw/ssl/web.crt

PHP_FPM_SERVICE=""
for pool_dir in /etc/php/*/fpm/pool.d; do
    [ -d "$pool_dir" ] || continue
    cat > "$pool_dir/fw-web.conf" <<'FPM'
[fw-web]
user = fw-web
group = fw-mgmt
listen = /run/php/fw-web-fpm.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = dynamic
pm.max_children = 8
pm.start_servers = 2
pm.min_spare_servers = 1
pm.max_spare_servers = 3
clear_env = no
FPM
    ver="$(basename "$(dirname "$(dirname "$pool_dir")")")"
    PHP_FPM_SERVICE="php${ver}-fpm.service"
done

# Права чтения для fw-integrityd на все контролируемые файлы из config.json
# и право прохода (x) в /etc/sudoers.d (0750 root:root на Debian)
echo "[5/7] Выдача ACL чтения (setfacl) для fw-integrityd..."
setfacl -m u:fw-integrityd:x /etc/sudoers.d
python3 - <<'PY'
import json
import subprocess

with open("/etc/fw/config.json", encoding="utf-8") as f:
    files = json.load(f).get("integrityd", {}).get("files", [])

for p in files:
    subprocess.run(["setfacl", "-m", "u:fw-integrityd:r", p], check=True)
print(f"      ACL установлен для {len(files)} файлов")
PY
visudo -c -f /etc/sudoers.d/fw

# 6. Настройка SSH-доступа в fw-cli и системной сети L2-моста
echo "[6/7] Настройка SSH для fw-cli и sysctl (net.ipv4.ip_forward=0)..."
mkdir -p /var/lib/fw-cli/.ssh
if [ -n "$SSH_PUBKEY" ] && [ -f "$SSH_PUBKEY" ]; then
    cp "$SSH_PUBKEY" /var/lib/fw-cli/.ssh/authorized_keys
elif [ -n "${SUDO_USER:-}" ]; then
    SUDO_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
    if [ -n "$SUDO_HOME" ] && [ -f "$SUDO_HOME/.ssh/authorized_keys" ]; then
        cp "$SUDO_HOME/.ssh/authorized_keys" /var/lib/fw-cli/.ssh/authorized_keys
        echo "      Скопированы SSH-ключи из $SUDO_HOME/.ssh/authorized_keys"
    fi
fi
chown -R fw-cli:fw-cli /var/lib/fw-cli/.ssh
chmod 0700 /var/lib/fw-cli/.ssh
[ -f /var/lib/fw-cli/.ssh/authorized_keys ] && chmod 0600 /var/lib/fw-cli/.ssh/authorized_keys

cat > /etc/sysctl.d/99-fw-l2.conf <<'SYSCTL'
# Прозрачный L2 МЭ: отключаем маршрутизацию ядра между фильтрующими портами
net.ipv4.ip_forward = 0
SYSCTL
sysctl -p /etc/sysctl.d/99-fw-l2.conf >/dev/null

# Подготовка фильтрующих интерфейсов (управляющий не затрагивается)
/usr/lib/fw/bin/fw-ifprep /etc/fw/config.json

# Перечитываем sshd только если конфигурация валидна
if sshd -t 2>/dev/null; then
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
fi

# 7. Запуск служб systemd в порядке зависимостей
echo "[7/7] Включение и запуск служб systemd, php-fpm и nginx..."
systemctl daemon-reload
systemctl enable --now fw-logd.service
systemctl enable --now fw-authd.service
systemctl enable --now fw-web-listener.service
systemctl enable --now fw-integrityd.service
systemctl enable --now fw-filter.service
if [ -n "$PHP_FPM_SERVICE" ]; then
    systemctl enable --now "$PHP_FPM_SERVICE"
    systemctl restart "$PHP_FPM_SERVICE"
fi
if command -v nginx >/dev/null 2>&1 && nginx -t 2>/dev/null; then
    systemctl enable --now nginx.service
    systemctl reload nginx.service || systemctl restart nginx.service
fi

echo ""
echo "=================================================================="
echo " ПО МЭ УСПЕШНО УСТАНОВЛЕНО И ЗАПУЩЕНО (ВСЕ 6 ПОДСИСТЕМ)"
echo "=================================================================="
systemctl --no-pager --plain status fw-logd.service fw-authd.service fw-web-listener.service fw-integrityd.service fw-filter.service | grep -E "●|Active:" || true
echo ""
echo "  Вход в консоль администратора (CLI по SSH):"
echo "    - По SSH:       ssh fw-cli@<IP_УПРАВЛЯЮЩЕГО_ИНТЕРФЕЙСА>"
echo "    - Локально:     sudo -u fw-cli /usr/lib/fw/bin/fw-cli"
echo "  Вход в Web-интерфейс (ПС-4 PHP + HTTPS):"
echo "    - В браузере:   https://<IP_УПРАВЛЯЮЩЕГО_ИНТЕРФЕЙСА>:8443/"
echo "  Если SSH по ключу не настроен, задайте пароль для ОС-пользователя fw-cli:"
echo "    sudo passwd fw-cli"
echo "=================================================================="
