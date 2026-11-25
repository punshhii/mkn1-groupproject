"""
Система:     ПО межсетевого экрана (ПО МЭ)
Подсистема:  ПС-5 Авторизация
Модуль:      accounts
Назначение:  учётные записи, accounts.json, PBKDF2-HMAC-SHA-256
Методы:
  - validate_username — проверка формата идентификатора пользователя
  - validate_password — проверка сложности пароля
  - validate_role — проверка допустимости роли пользователя
  - hash_password — вычисление хэша пароля с солью (PBKDF2-HMAC-SHA-256)
  - verify_password — безопасная сверка пароля с хэшем
  - load_accounts — загрузка файла учётных записей accounts.json
  - save_accounts — сохранение файла учётных записей accounts.json
  - mkaccounts — создание начального accounts.json с учётной записью admin
  - list_users — получение списка учётных записей (без хэшей)
  - get_user — получение информации об учётной записи
  - add_user — добавление новой учётной записи
  - edit_user — изменение роли или пароля учётной записи
  - delete_user — удаление учётной записи
"""
import hashlib
import hmac
import json
import os
import re
import secrets
from typing import Any, Dict, List, Optional, Tuple

ID_MIN_LEN = 3
ID_MAX_LEN = 32
ID_PATTERN = r"^[A-Za-z0-9_]+$"
PWD_MIN_LEN = 8
PWD_MAX_LEN = 128
ALLOWED_ROLES = ("rw", "ro")
BUILTIN_ADMIN_ID = "admin"
DEFAULT_ACCOUNTS_PATH = "/etc/fw/accounts.json"
DEFAULT_HASH_ALGO = "pbkdf2_sha256"
DEFAULT_HASH_ITERATIONS = 200000
DEFAULT_SALT_BYTES = 16

_RE_USERNAME = re.compile(ID_PATTERN)

# Кэш учётных записей в памяти для стенда / тестов
_accounts_cache: Dict[str, Dict[str, Any]] = {}


def _path(path: Optional[str]) -> str:
    """Путь к accounts.json: явно переданный или текущий DEFAULT_ACCOUNTS_PATH.

    Значение по умолчанию читается в момент вызова, а не при импорте модуля,
    поэтому путь из /etc/fw/config.json (authd.accounts_path), заданный
    в __main__.load_config, действует на все функции модуля.
    """
    return path or DEFAULT_ACCOUNTS_PATH


def validate_username(username: str) -> Tuple[bool, Optional[str]]:
    """Проверка формата идентификатора пользователя (FR-36)."""
    if not isinstance(username, str):
        return False, "M06"
    if not (ID_MIN_LEN <= len(username) <= ID_MAX_LEN):
        return False, "M06"
    if not _RE_USERNAME.match(username):
        return False, "M06"
    return True, None


def validate_password(password: str) -> Tuple[bool, Optional[str]]:
    """Проверка длины пароля (FR-36)."""
    if not isinstance(password, str):
        return False, "M06"
    if not (PWD_MIN_LEN <= len(password) <= PWD_MAX_LEN):
        return False, "M06"
    return True, None


def validate_role(role: str) -> Tuple[bool, Optional[str]]:
    """Проверка допустимости роли пользователя (FR-36)."""
    if role not in ALLOWED_ROLES:
        return False, "M06"
    return True, None


def hash_password(
    password: str,
    salt_hex: Optional[str] = None,
    iterations: Optional[int] = None,
) -> Tuple[str, str]:
    """Вычисление хэша пароля с солью по алгоритму PBKDF2-HMAC-SHA-256 (FR-37)."""
    if iterations is None:
        iterations = DEFAULT_HASH_ITERATIONS
    if salt_hex is None:
        salt_bytes = secrets.token_bytes(DEFAULT_SALT_BYTES)
        salt_hex = salt_bytes.hex()
    else:
        salt_bytes = bytes.fromhex(salt_hex)

    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_bytes,
        iterations,
    )
    return derived.hex(), salt_hex


def verify_password(
    password: str,
    stored_hash_hex: str,
    salt_hex: str,
    iterations: Optional[int] = None,
) -> bool:
    """Безопасная сверка пароля с сохранённым хэшем без утечки по времени (FR-37)."""
    computed_hash_hex, _ = hash_password(password, salt_hex, iterations)
    return hmac.compare_digest(computed_hash_hex, stored_hash_hex)


def load_accounts(path: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Загрузка файла учётных записей accounts.json."""
    global _accounts_cache
    path = _path(path)
    if not os.path.exists(path):
        # Если файла нет, возвращаем текущий кэш или пустой словарь
        return _accounts_cache
    try:
        with open(path, "r", encoding="utf-8") as f:
            _accounts_cache = json.load(f)
            return _accounts_cache
    except Exception:
        return _accounts_cache


def save_accounts(
    accounts: Dict[str, Dict[str, Any]],
    path: Optional[str] = None,
) -> None:
    """Сохранение словаря учётных записей в accounts.json."""
    global _accounts_cache
    path = _path(path)
    _accounts_cache = accounts
    dir_name = os.path.dirname(path)
    if dir_name:
        os.makedirs(dir_name, exist_ok=True)
    # Атомарная запись: временный файл с правами 0600 + os.replace.
    # Если каталог (/etc/fw, 0750 root:fw-mgmt) закрыт на запись для fw-authd,
    # а целевой файл уже существует — перезаписываем его на месте, сохраняя ACL.
    can_replace = os.access(dir_name or ".", os.W_OK)
    if not can_replace and os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(accounts, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        return

    tmp_path = path + ".tmp"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(accounts, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def mkaccounts(
    admin_password: str,
    path: Optional[str] = None,
    iterations: Optional[int] = None,
    overwrite: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Создать начальный accounts.json с предустановленным admin (FR-33)."""
    if not validate_password(admin_password)[0]:
        raise ValueError(
            "пароль admin должен содержать от %d до %d символов"
            % (PWD_MIN_LEN, PWD_MAX_LEN)
        )

    if iterations is None:
        iterations = DEFAULT_HASH_ITERATIONS
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 100000:
        raise ValueError("число итераций PBKDF2 должно быть целым и не меньше 100000")

    output_path = _path(path)
    if os.path.exists(output_path) and not overwrite:
        raise FileExistsError("файл уже существует: %s" % output_path)

    password_hash, salt = hash_password(admin_password, iterations=iterations)
    initial_accounts = {
        BUILTIN_ADMIN_ID: {
            "role": "rw",
            "password_hash": password_hash,
            "salt": salt,
            "iterations": iterations,
            "algo": DEFAULT_HASH_ALGO,
            "builtin": True,
        }
    }
    save_accounts(initial_accounts, output_path)
    return initial_accounts


def get_user(username: str, path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Получение записи пользователя по идентификатору."""
    accounts = load_accounts(path)
    user = accounts.get(username)
    if user is not None:
        return dict(user)
    return None


def list_users(path: Optional[str] = None) -> List[Dict[str, str]]:
    """Получение списка учётных записей без вывода паролей и хэшей (FR-37)."""
    accounts = load_accounts(path)
    return [
        {"id": uid, "role": udata.get("role", "ro")}
        for uid, udata in sorted(accounts.items())
    ]


def add_user(
    username: str,
    password: str,
    role: str,
    path: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Добавление новой учётной записи (FR-36).
    Возвращает (успех, код ошибки M..).
    """
    ok, err = validate_username(username)
    if not ok:
        return False, err
    ok, err = validate_password(password)
    if not ok:
        return False, err
    ok, err = validate_role(role)
    if not ok:
        return False, err

    accounts = load_accounts(path)
    if username in accounts:
        return False, "M06"

    iterations = DEFAULT_HASH_ITERATIONS
    p_hash, salt = hash_password(password, iterations=iterations)
    accounts[username] = {
        "role": role,
        "password_hash": p_hash,
        "salt": salt,
        "iterations": iterations,
        "algo": DEFAULT_HASH_ALGO,
        "builtin": (username == BUILTIN_ADMIN_ID),
    }
    save_accounts(accounts, path)
    return True, None


def edit_user(
    username: str,
    new_password: Optional[str] = None,
    new_role: Optional[str] = None,
    path: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Изменение роли или пароля учётной записи (FR-33, FR-36).
    Запрещено менять роль предустановленного admin (M05).
    """
    accounts = load_accounts(path)
    if username not in accounts:
        return False, "M06"

    # Сначала проверяем ВСЕ поля, и только потом меняем запись: иначе при
    # неверном пароле новая роль уже оказалась бы в кэше в памяти.
    if new_role is not None:
        # Запрет изменения роли для предустановленного администратора (FR-33)
        if username == BUILTIN_ADMIN_ID and new_role != "rw":
            return False, "M05"
        ok, err = validate_role(new_role)
        if not ok:
            return False, err
    if new_password is not None:
        ok, err = validate_password(new_password)
        if not ok:
            return False, err

    user = dict(accounts[username])
    if new_role is not None:
        user["role"] = new_role
    if new_password is not None:
        iterations = DEFAULT_HASH_ITERATIONS
        p_hash, salt = hash_password(new_password, iterations=iterations)
        user["password_hash"] = p_hash
        user["salt"] = salt
        user["iterations"] = iterations
        user["algo"] = DEFAULT_HASH_ALGO

    accounts[username] = user
    save_accounts(accounts, path)
    return True, None


def delete_user(
    username: str,
    path: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Удаление учётной записи (FR-33).
    Удаление предустановленного admin блокируется с M05.
    """
    if username == BUILTIN_ADMIN_ID:
        return False, "M05"

    accounts = load_accounts(path)
    if username not in accounts:
        return False, "M06"

    del accounts[username]
    save_accounts(accounts, path)
    return True, None
