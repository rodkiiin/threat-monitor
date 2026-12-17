"""
Загрузка конфигурации приложения и настройка логирования.

Все секреты читаются из .env (по умолчанию config/.env),
все не-секретные настройки — из config.yaml
(по умолчанию config/config.yaml).

Отсутствие файлов или некорректные значения не приводят
к падению приложения: используются значения по умолчанию,
а проблемы фиксируются в логах.
"""

from __future__ import annotations
import copy
import logging
import math
import os
import threading
from pathlib import Path
from typing import Any, Optional

import yaml
from dotenv import dotenv_values


# ============================================================
# Глобальные настройки
# ============================================================

DEFAULT_CONFIG_PATH = "config/config.yaml"
DEFAULT_ENV_PATH = "config/.env"

REQUIRED_SECTIONS = (
    "paths",
    "report",
    "thresholds",
    "risk_weights",
    "risk_levels",
    "network",
    "logging",
)

SECRET_KEYS = (
    "VT_API_KEY",
    "VULNERS_API_KEY",
    "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_CHAT_ID",
)

VALID_LOG_LEVELS = {
    "DEBUG",
    "INFO",
    "WARNING",
    "ERROR",
    "CRITICAL",
}

VALID_REPORT_FORMATS = {
    "json",
    "csv",
}

DEFAULTS: dict[str, Any] = {
    "paths": {
        "logs": "data/suricata/eve.json",
        "reports_dir": "reports",
        "log_file": "logs/app.log",
    },
    "report": {
        "format": "json",
    },
    "thresholds": {
        "cvss": 7.0,
        "vt_suspicious": 3,
        "dns_frequency": 20,
        "alert_frequency": 5,
        "dns_name_length": 50,
    },
    "risk_weights": {
        "cvss": 0.4,
        "vt": 0.4,
        "freq": 0.2,
    },
    "risk_levels": {
        "medium_from": 25,
        "high_from": 50,
        "critical_from": 75,
    },
    "network": {
        "timeout": 10,
        "vt_rate_limit_pause": 15,
    },
    "logging": {
        "level": "INFO",
    },
}


# ============================================================
# Состояние логирования
# ============================================================

_LOGGING_LOCK = threading.RLock()

_CONSOLE_HANDLER: Optional[logging.Handler] = None
_FILE_HANDLER: Optional[logging.FileHandler] = None
_FILE_HANDLER_PATH: Optional[str] = None


# ============================================================
# Вспомогательные функции
# ============================================================

def _is_number(value: Any) -> bool:
    """
    Проверяет, является ли значение конечным числом.

    Отклоняет:
    - bool;
    - строки;
    - None;
    - NaN;
    - +inf и -inf;
    - слишком большие целые числа,
      вызывающие OverflowError.
    """
    if isinstance(value, bool):
        return False

    if not isinstance(value, (int, float)):
        return False

    try:
        return math.isfinite(value)

    except (OverflowError, TypeError, ValueError):
        return False


def _is_valid_string(value: Any) -> bool:
    """Проверяет непустую строку."""
    return isinstance(value, str) and bool(value.strip())


def _warn_invalid(
    section: str,
    key: str,
    value: Any,
    default: Any,
) -> None:
    """Фиксирует некорректное значение параметра."""
    logging.warning(
        "Некорректное значение %s.%s=%r. Используем default: %r",
        section,
        key,
        value,
        default,
    )


# ============================================================
# Логирование
# ============================================================

def setup_logging(
    level: str = "INFO",
    log_file: str = "logs/app.log",
) -> None:
    """
    Настраивает корневой логгер: консоль + файл.

    Повторный вызов:
    - не добавляет дублирующие обработчики;
    - обновляет уровень логирования;
    - заменяет файловый обработчик при изменении пути;
    - не удаляет обработчики сторонних библиотек.
    """
    global _CONSOLE_HANDLER
    global _FILE_HANDLER
    global _FILE_HANDLER_PATH

    with _LOGGING_LOCK:
        root = logging.getLogger()

        # Проверяем уровень логирования.
        level_upper = (
            level.upper()
            if isinstance(level, str)
            else ""
        )

        if level_upper not in VALID_LOG_LEVELS:
            logging.warning(
                "Некорректный уровень логирования %r. Используем INFO",
                level,
            )
            level_upper = "INFO"

        root.setLevel(level_upper)

        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        # Консольный обработчик.
        if _CONSOLE_HANDLER is None:
            _CONSOLE_HANDLER = logging.StreamHandler()

        if _CONSOLE_HANDLER not in root.handlers:
            root.addHandler(_CONSOLE_HANDLER)

        _CONSOLE_HANDLER.setFormatter(formatter)

        # Файловый обработчик.
        try:
            if not isinstance(log_file, str) or not log_file.strip():
                raise ValueError(
                    "Путь к файлу лога должен быть непустой строкой"
                )

            log_path = Path(log_file)
            normalized_path = os.path.abspath(log_path)

            if normalized_path != _FILE_HANDLER_PATH:

                log_path.parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )

                # Открываем новый файл до удаления старого обработчика.
                new_handler = logging.FileHandler(
                    log_path,
                    encoding="utf-8",
                )

                new_handler.setFormatter(formatter)

                old_handler = _FILE_HANDLER

                root.addHandler(new_handler)

                _FILE_HANDLER = new_handler
                _FILE_HANDLER_PATH = normalized_path

                if old_handler is not None:
                    root.removeHandler(old_handler)
                    old_handler.close()

            elif _FILE_HANDLER is not None:
                # Восстанавливаем обработчик, если его удалили извне.
                if _FILE_HANDLER not in root.handlers:
                    root.addHandler(_FILE_HANDLER)

        except (OSError, ValueError, TypeError) as exc:
            root.warning(
                "Не удалось настроить файловое логирование %r: %s",
                log_file,
                exc,
            )

        if _FILE_HANDLER is not None:
            _FILE_HANDLER.setFormatter(formatter)

        logging.getLogger("urllib3").setLevel(logging.WARNING)
        # matplotlib в DEBUG спамит поиском шрифтов — приглушаем.
        logging.getLogger("matplotlib").setLevel(logging.WARNING)
        logging.getLogger("matplotlib.font_manager").setLevel(logging.WARNING)


# ============================================================
# Загрузка конфигурации
# ============================================================

def load_config(
    config_path: str = DEFAULT_CONFIG_PATH,
    env_path: str = DEFAULT_ENV_PATH,
) -> dict[str, Any]:
    """
    Загружает YAML и .env.

    Возвращает единый словарь настроек.
    При ошибках используются defaults.
    """
    config = _load_yaml_with_defaults(config_path)

    config["secrets"] = _load_secrets(env_path)

    _validate_config(config)

    return config


# ============================================================
# Загрузка YAML
# ============================================================

def _load_yaml_with_defaults(
    config_path: str,
) -> dict[str, Any]:
    """
    Читает YAML и объединяет его с DEFAULTS.
    Некорректные секции не перезаписывают defaults.
    Неизвестные секции и параметры игнорируются с WARNING.
    """
    defaults = copy.deepcopy(DEFAULTS)

    if not os.path.isfile(config_path):
        logging.warning(
            "Конфиг %s не найден — используются значения по умолчанию",
            config_path,
        )
        return defaults

    try:
        with open(config_path, "r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}

    except (yaml.YAMLError, OSError) as exc:
        logging.warning(
            "Ошибка чтения конфига %s: %s. Используем defaults",
            config_path,
            exc,
        )
        return defaults

    if not isinstance(loaded, dict):
        logging.warning(
            "Конфиг %s имеет неверную структуру. "
            "Ожидался словарь. Используем defaults",
            config_path,
        )
        return defaults

    # Проверяем отсутствующие обязательные секции.
    for section in REQUIRED_SECTIONS:
        if section not in loaded:
            logging.warning(
                "Отсутствует секция конфига: %s. Используем defaults",
                section,
            )

    # Проверяем неизвестные секции.
    for section in loaded:
        if section not in defaults:
            logging.warning(
                "Неизвестная секция конфигурации: %r. Игнорируем",
                section,
            )

    merged = copy.deepcopy(DEFAULTS)

    for section, values in loaded.items():

        if section not in DEFAULTS:
            continue

        # Секция должна быть словарём.
        if not isinstance(values, dict):
            if values is not None:
                logging.warning(
                    "Секция %s должна быть словарём. "
                    "Используем defaults",
                    section,
                )
            continue

        # Проверяем неизвестные параметры.
        for key in values:
            if key not in DEFAULTS[section]:
                logging.warning(
                    "Неизвестный параметр %s.%s. Игнорируем",
                    section,
                    key,
                )

        # Объединяем только известные параметры.
        for key, value in values.items():
            if key in DEFAULTS[section]:
                merged[section][key] = value

    return merged


# ============================================================
# Загрузка секретов
# ============================================================

def _load_secrets(
    env_path: str,
) -> dict[str, Optional[str]]:
    """
    Читает секреты из .env.
    Пустые и отсутствующие значения преобразуются в None.
    Ошибки чтения не приводят к падению приложения.
    """
    secrets: dict[str, Optional[str]] = {
        key: None for key in SECRET_KEYS
    }

    if not os.path.isfile(env_path):
        logging.warning(
            ".env не найден по пути %s — API в mock-режиме",
            env_path,
        )
        return secrets

    try:
        values = dotenv_values(env_path)

    except Exception as exc:
        logging.error(
            "Ошибка чтения .env %s: %s",
            env_path,
            exc,
        )
        return secrets

    for key in SECRET_KEYS:
        raw = values.get(key)

        if isinstance(raw, str) and raw.strip():
            secrets[key] = raw.strip()
        else:
            secrets[key] = None

    return secrets


# ============================================================
# Валидация конфигурации
# ============================================================

def _validate_config(
    config: dict[str, Any],
) -> None:
    """
    Мягкая валидация конфигурации.
    При некорректных значениях используются defaults.
    """

    # --------------------------------------------------------
    # 0. Проверка структуры секций
    # --------------------------------------------------------

    if not isinstance(config, dict):
        raise TypeError("config должен быть словарём")

    for section in REQUIRED_SECTIONS:
        if not isinstance(config.get(section), dict):
            logging.warning(
                "Секция %s отсутствует или имеет неверный тип. "
                "Используем defaults",
                section,
            )
            config[section] = copy.deepcopy(DEFAULTS[section])

    # --------------------------------------------------------
    # 1. Пути
    # --------------------------------------------------------

    paths = config["paths"]

    for key, default in DEFAULTS["paths"].items():
        value = paths.get(key)

        if not _is_valid_string(value):
            _warn_invalid("paths", key, value, default)
            paths[key] = default

    # --------------------------------------------------------
    # 2. Формат отчёта
    # --------------------------------------------------------

    report = config["report"]

    value = report.get("format")

    normalized = (
        value.strip().lower()
        if _is_valid_string(value)
        else ""
    )

    if normalized not in VALID_REPORT_FORMATS:
        _warn_invalid(
            "report",
            "format",
            value,
            DEFAULTS["report"]["format"],
        )
        report["format"] = DEFAULTS["report"]["format"]
    else:
        report["format"] = normalized

    # --------------------------------------------------------
    # 3. Пороговые значения
    # --------------------------------------------------------

    thresholds = config["thresholds"]

    for key, default in DEFAULTS["thresholds"].items():
        value = thresholds.get(key)

        valid = (
            _is_number(value)
            and value >= 0
        )

        if key == "cvss":
            valid = valid and value <= 10

        if not valid:
            _warn_invalid("thresholds", key, value, default)
            thresholds[key] = default

    # --------------------------------------------------------
    # 4. Весовые коэффициенты риска
    # --------------------------------------------------------

    weights = config["risk_weights"]

    valid_weights = (
        bool(weights)
        and all(
            _is_number(value) and value >= 0
            for value in weights.values()
        )
    )

    if not valid_weights:
        logging.warning(
            "risk_weights содержат некорректные значения. "
            "Используем defaults"
        )

        config["risk_weights"] = copy.deepcopy(
            DEFAULTS["risk_weights"]
        )

    else:
        # Сначала проверяем ИСХОДНУЮ сумму весов.
        original_total = math.fsum(weights.values())

        if not math.isfinite(original_total) or original_total <= 0:
            logging.warning(
                "Сумма risk_weights некорректна (%r). Используем defaults",
                original_total,
            )
            config["risk_weights"] = copy.deepcopy(DEFAULTS["risk_weights"])

        else:
            if not math.isclose(original_total, 1.0, rel_tol=0.0, abs_tol=1e-6):
                logging.warning(
                    "Сумма risk_weights = %.6f, ожидалось 1.0. Нормализуем",
                    original_total,
                )

            # Нормализация через максимум (защита от переполнения),
            # затем деление на сумму — приведение к 1.0.
            max_weight = max(weights.values())

            if max_weight <= 0:
                logging.warning(
                    "Все значения risk_weights равны нулю. Используем defaults"
                )
                config["risk_weights"] = copy.deepcopy(DEFAULTS["risk_weights"])
            else:
                normalized = {
                    key: value / max_weight
                    for key, value in weights.items()
                }
                total = math.fsum(normalized.values())
                config["risk_weights"] = {
                    key: value / total
                    for key, value in normalized.items()
                }

    # --------------------------------------------------------
    # 5. Уровни риска
    # --------------------------------------------------------

    levels = config["risk_levels"]

    try:
        m = levels["medium_from"]
        h = levels["high_from"]
        c = levels["critical_from"]

        valid = (
            all(_is_number(v) for v in (m, h, c))
            and 0 < m < h < c <= 100
        )

    except (KeyError, TypeError):
        valid = False

    if not valid:
        logging.warning(
            "Некорректные risk_levels: %r. Используем defaults",
            levels,
        )

        config["risk_levels"] = copy.deepcopy(
            DEFAULTS["risk_levels"]
        )

    # --------------------------------------------------------
    # 6. Сетевые настройки
    # --------------------------------------------------------

    network = config["network"]

    timeout = network.get("timeout")

    if not _is_number(timeout) or timeout <= 0:
        _warn_invalid(
            "network",
            "timeout",
            timeout,
            DEFAULTS["network"]["timeout"],
        )
        network["timeout"] = DEFAULTS["network"]["timeout"]

    pause = network.get("vt_rate_limit_pause")

    if not _is_number(pause) or pause < 0:
        _warn_invalid(
            "network",
            "vt_rate_limit_pause",
            pause,
            DEFAULTS["network"]["vt_rate_limit_pause"],
        )

        network["vt_rate_limit_pause"] = (
            DEFAULTS["network"]["vt_rate_limit_pause"]
        )

    # --------------------------------------------------------
    # 7. Уровень логирования
    # --------------------------------------------------------

    logging_config = config["logging"]

    level = logging_config.get("level")

    if (
        not isinstance(level, str)
        or level.upper() not in VALID_LOG_LEVELS
    ):
        _warn_invalid(
            "logging",
            "level",
            level,
            DEFAULTS["logging"]["level"],
        )

        logging_config["level"] = DEFAULTS["logging"]["level"]

    else:
        logging_config["level"] = level.upper()