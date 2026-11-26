#!/bin/bash
# ==============================================================================
# Система:     ПО межсетевого экрана (ПО МЭ)
# Модуль:      build_bundle.sh
# Назначение:  сборка установочного архива ПО МЭ в доверенной среде (FR-50):
#              1) компиляция fw-filter;
#              2) раскладка rootfs (без PHP/web);
#              3) генерация /etc/fw/accounts.json (mkaccounts);
#              4) формирование эталонов SHA-256, ключа HMAC и резервных копий
#                 внутри staging-каталога (fw_integrityd.mkbaseline --root);
#              5) упаковка архива fw-bundle.tar.gz с install.sh.
#
# Использование:
#   ./scripts/build_bundle.sh [--mgmt eth0] [--ifaces eth1,eth2] \
#       [--admin-pass-file FILE] [--output dist/fw-bundle.tar.gz] [--skip-build]
# ==============================================================================

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MGMT_IF="eth0"
FILTER_IFACES="eth1,eth2"
ADMIN_PASS_FILE=""
OUTPUT="$REPO/dist/fw-bundle.tar.gz"
SKIP_BUILD=0

usage() {
    cat <<EOF
Использование: $0 [ОПЦИИ]
  --mgmt IFACE              управляющий интерфейс ВМ (по умолчанию: eth0)
  --ifaces IF1,IF2,...      фильтрующие интерфейсы через запятую (по умолчанию: eth1,eth2)
  --admin-pass-file PATH    файл с начальным паролем для учётной записи admin (>= 8 символов)
  --output PATH             путь к итоговому архиву (по умолчанию: dist/fw-bundle.tar.gz)
  --skip-build              не пересобирать filter/fw-filter (использовать уже собранный)
  -h, --help                показать справку
EOF
    exit "${1:-0}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --mgmt)            MGMT_IF="$2"; shift 2 ;;
        --ifaces)          FILTER_IFACES="$2"; shift 2 ;;
        --admin-pass-file) ADMIN_PASS_FILE="$2"; shift 2 ;;
        --output)          OUTPUT="$2"; shift 2 ;;
        --skip-build)      SKIP_BUILD=1; shift ;;
        -h|--help)         usage 0 ;;
        *)                 echo "build_bundle: неизвестный параметр $1" >&2; usage 2 ;;
    esac
done

# 1. Сборка C-подсистемы ПС-1 Фильтрация
if [ "$SKIP_BUILD" -eq 0 ]; then
    echo "[1/5] Сборка filter/fw-filter..."
    make -C "$REPO/filter" clean
    make -C "$REPO/filter"
else
    echo "[1/5] Проверка готового filter/fw-filter (--skip-build)..."
fi

if [ ! -x "$REPO/filter/fw-filter" ]; then
    echo "Ошибка: исполняемый файл $REPO/filter/fw-filter не найден" >&2
    exit 1
fi

STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT
ROOTFS="$STAGING/rootfs"

echo "[2/5] Подготовка структуры rootfs..."
mkdir -p \
    "$ROOTFS/usr/lib/fw/bin" \
    "$ROOTFS/usr/lib/fw/common/fwcommon" \
    "$ROOTFS/usr/lib/fw/logd/fw_logd" \
    "$ROOTFS/usr/lib/fw/cli/fw_cli" \
    "$ROOTFS/usr/lib/fw/authd/fw_authd" \
    "$ROOTFS/usr/lib/fw/integrityd/fw_integrityd" \
    "$ROOTFS/usr/share/fw/web/public" \
    "$ROOTFS/usr/share/fw/web/src" \
    "$ROOTFS/etc/fw/default" \
    "$ROOTFS/etc/systemd/system" \
    "$ROOTFS/etc/tmpfiles.d" \
    "$ROOTFS/etc/sudoers.d" \
    "$ROOTFS/etc/ssh/sshd_config.d" \
    "$ROOTFS/etc/nginx/sites-available" \
    "$ROOTFS/var/lib/fw/backup"

# Бинарник и служебные утилиты
cp "$REPO/filter/fw-filter"        "$ROOTFS/usr/lib/fw/bin/fw-filter"
cp "$REPO/integrityd/bin/fw-restore" "$ROOTFS/usr/lib/fw/bin/fw-restore"
cp "$REPO/scripts/fw-cli"          "$ROOTFS/usr/lib/fw/bin/fw-cli"
cp "$REPO/scripts/fw-ifprep"       "$ROOTFS/usr/lib/fw/bin/fw-ifprep"
chmod 0755 "$ROOTFS/usr/lib/fw/bin/"*

# Общие модули и спецификации
cp "$REPO/common/fwcommon/"*.py "$ROOTFS/usr/lib/fw/common/fwcommon/"
cp "$REPO/common/events.json" "$REPO/common/messages.json" "$REPO/common/validation.json" \
    "$ROOTFS/usr/lib/fw/common/"

# Модули Python-подсистем (без __pycache__)
cp "$REPO/logd/fw_logd/"*.py             "$ROOTFS/usr/lib/fw/logd/fw_logd/"
cp "$REPO/cli/fw_cli/"*.py               "$ROOTFS/usr/lib/fw/cli/fw_cli/"
cp "$REPO/authd/fw_authd/"*.py           "$ROOTFS/usr/lib/fw/authd/fw_authd/"
cp "$REPO/integrityd/fw_integrityd/"*.py "$ROOTFS/usr/lib/fw/integrityd/fw_integrityd/"

# ПС-4 WEB (PHP)
cp "$REPO/web/public/"*.php "$ROOTFS/usr/share/fw/web/public/"
cp "$REPO/web/src/"*.php    "$ROOTFS/usr/share/fw/web/src/"

# Юниты systemd, nginx, sudoers, sshd ForceCommand
cp "$REPO/etc/systemd/fw-logd.service" \
   "$REPO/etc/systemd/fw-authd.service" \
   "$ROOTFS/etc/systemd/system/"
cp "$REPO/etc/systemd/fw-integrityd.service" \
   "$REPO/etc/systemd/fw-filter.service" \
   "$REPO/etc/systemd/fw-web-listener.service" \
   "$ROOTFS/etc/systemd/system/"
cp "$REPO/etc/tmpfiles.d/fw.conf" "$ROOTFS/etc/tmpfiles.d/fw.conf"
cp "$REPO/etc/nginx/fw-web.conf" "$ROOTFS/etc/nginx/sites-available/fw-web.conf"
cp "$REPO/etc/sudoers.d/fw"      "$ROOTFS/etc/sudoers.d/fw"
cp "$REPO/etc/ssh/fw-cli.conf"   "$ROOTFS/etc/ssh/sshd_config.d/fw-cli.conf"

# Конфигурация и политика по умолчанию
cp "$REPO/etc/default/config.json" "$ROOTFS/etc/fw/default/config.json"
cp "$REPO/etc/default/policy.json" "$ROOTFS/etc/fw/default/policy.json"
cp "$REPO/etc/default/policy.json" "$ROOTFS/etc/fw/policy.json"

echo "[3/5] Генерация /etc/fw/accounts.json (mkaccounts)..."
MKACC_ARGS=(--output "$ROOTFS/etc/fw/accounts.json" --force)
if [ -n "$ADMIN_PASS_FILE" ]; then
    MKACC_ARGS+=(--password-file "$ADMIN_PASS_FILE")
fi
PYTHONPATH="$REPO/common:$REPO/authd" python3 -m fw_authd.mkaccounts "${MKACC_ARGS[@]}"

echo "[4/5] Формирование config.json и эталонов целостности (FR-50, mkbaseline)..."
python3 - "$REPO/etc/default/config.json" "$ROOTFS" "$MGMT_IF" "$FILTER_IFACES" <<'PY'
import json
import os
import sys

base_cfg_path, rootfs, mgmt_if, filter_ifaces_csv = sys.argv[1:5]
with open(base_cfg_path, encoding="utf-8") as f:
    cfg = json.load(f)

ifaces = [{"name": mgmt_if, "addr": "", "mask": "", "enabled": True, "is_mgmt": True}]
for name in [x.strip() for x in filter_ifaces_csv.split(",") if x.strip()]:
    if name == mgmt_if:
        continue
    ifaces.append({"name": name, "addr": "", "mask": "", "enabled": True, "is_mgmt": False})

cfg["ifaces"] = ifaces
cfg["conntrack"]["arp_forwarding"] = True

controlled = []
for dirpath, _, filenames in os.walk(rootfs):
    for fn in sorted(filenames):
        full = os.path.join(dirpath, fn)
        rel = "/" + os.path.relpath(full, rootfs).replace(os.sep, "/")
        if rel.startswith("/var/lib/fw/") or rel == "/etc/fw/hmac.key":
            continue
        controlled.append(rel)

controlled.sort()
if len(controlled) > 64:
    raise SystemExit(f"Ошибка: контролируемых файлов ({len(controlled)}) больше лимита MAX_CONTROLLED_FILES=64")

cfg["integrityd"]["files"] = controlled

with open(os.path.join(rootfs, "etc/fw/config.json"), "w", encoding="utf-8") as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)

# В /etc/fw/default/config.json дублируем утверждённый список контролируемых файлов
with open(os.path.join(rootfs, "etc/fw/default/config.json"), "w", encoding="utf-8") as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)

print(f"      Учтено контролируемых файлов: {len(controlled)} / 64")
PY

PYTHONPATH="$REPO/common:$REPO/integrityd" python3 -m fw_integrityd.mkbaseline \
    --root "$ROOTFS" --config "$ROOTFS/etc/fw/config.json"

echo "[5/5] Упаковка архива $OUTPUT..."
cp "$REPO/scripts/install_bundle.sh" "$STAGING/install.sh"
chmod 0755 "$STAGING/install.sh"

mkdir -p "$(dirname "$OUTPUT")"
tar -C "$STAGING" -czf "$OUTPUT" install.sh rootfs

echo ""
echo "==> Установочный архив успешно собран: $OUTPUT"
echo "    Перенесите на ВМ кластера (scp) и выполните:"
echo "      mkdir -p fw-install && tar -xzf $(basename "$OUTPUT") -C fw-install"
echo "      cd fw-install && sudo ./install.sh"
