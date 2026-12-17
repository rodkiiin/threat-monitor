"""Точка входа: оркестрация пайплайна анализа угроз.

Последовательность:
1. Ранняя настройка логирования с дефолтами.
2. Разбор CLI и загрузка config.yaml + .env.
3. Применение CLI-переопределений и настройка логирования из конфига.
4. Загрузка событий Suricata.
5. Агрегация, детектирование и обогащение кандидатов.
6. Реагирование по уровню риска.
7. Сохранение отчёта и построение графиков.
8. Итоговая сводка.

Код возврата:
    0 — пайплайн завершён; отсутствие событий само по себе не является ошибкой.
    1 — ошибка конфигурации или непредвиденная ошибка пайплайна.
"""

from __future__ import annotations

import argparse
import logging
import math
import sys
from typing import Any, Optional

from src.analysis import aggregate_by_ip, detect_candidates, enrich_candidates
from src.config_loader import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_ENV_PATH,
    load_config,
    setup_logging,
)
from src.report import plot_risk_levels, plot_top_ips, save_report
from src.response import respond
from src.sources.suricata_source import load_events, split_by_type


logger = logging.getLogger(__name__)

_VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_VALID_REPORT_FORMATS = {"json", "csv"}


# ============================================================
# Аргументы командной строки
# ============================================================


def build_argparse() -> argparse.ArgumentParser:
    """Создаёт CLI-парсер; None означает «не переопределять конфиг»."""
    parser = argparse.ArgumentParser(
        prog="threat-monitor",
        description=(
            "Автоматизированный мониторинг и реагирование на угрозы: "
            "анализ логов Suricata, проверка IP через VirusTotal, "
            "поиск уязвимостей через Vulners, отчёт и графики."
        ),
    )

    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG_PATH,
        help=f"Путь к config.yaml (по умолчанию: {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument(
        "--env",
        default=DEFAULT_ENV_PATH,
        help=f"Путь к .env (по умолчанию: {DEFAULT_ENV_PATH})",
    )
    parser.add_argument(
        "--logs",
        default=None,
        help="Путь к eve.json (переопределяет paths.logs)",
    )
    parser.add_argument(
        "--report-format",
        choices=sorted(_VALID_REPORT_FORMATS),
        default=None,
        help="Формат отчёта (переопределяет report.format)",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Директория для отчёта и графиков (переопределяет paths.reports_dir)",
    )
    parser.add_argument(
        "--cvss-threshold",
        type=float,
        default=None,
        help="Переопределяет thresholds.cvss (допустимый диапазон: 0–10)",
    )
    parser.add_argument(
        "--log-level",
        choices=sorted(_VALID_LOG_LEVELS),
        default=None,
        help="Уровень логирования (переопределяет logging.level)",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        default=False,
        help=(
            "Использовать mock-ответы VT/Vulners и отключить Telegram; "
            "имитация блокировки critical сохраняется"
        ),
    )

    return parser


# ============================================================
# Наложение CLI на конфиг
# ============================================================


def _apply_cli_overrides(
    config: dict[str, Any],
    args: argparse.Namespace,
) -> None:
    """Накладывает явно переданные CLI-значения на конфиг.

    Изменяет config на месте. Проверки здесь нужны в том числе потому,
    что CLI-значения применяются уже после валидации в load_config().
    """
    if not isinstance(config, dict):
        raise ValueError("Загруженная конфигурация должна быть словарём")

    required_sections = ("paths", "report", "thresholds", "logging")
    for section in required_sections:
        if not isinstance(config.get(section), dict):
            raise ValueError(f"Секция config.{section} должна быть словарём")

    logs = getattr(args, "logs", None)
    if logs is not None:
        if not isinstance(logs, str) or not logs.strip():
            raise ValueError("--logs должен содержать непустой путь")
        config["paths"]["logs"] = logs.strip()

    report_format = getattr(args, "report_format", None)
    if report_format is not None:
        normalized_format = str(report_format).strip().lower()
        if normalized_format not in _VALID_REPORT_FORMATS:
            raise ValueError("--report-format должен быть json или csv")
        config["report"]["format"] = normalized_format

    output_dir = getattr(args, "output_dir", None)
    if output_dir is not None:
        if not isinstance(output_dir, str) or not output_dir.strip():
            raise ValueError("--output-dir должен содержать непустой путь")
        config["paths"]["reports_dir"] = output_dir.strip()

    cvss_threshold = getattr(args, "cvss_threshold", None)
    if cvss_threshold is not None:
        if (
            isinstance(cvss_threshold, bool)
            or not isinstance(cvss_threshold, (int, float))
            or not math.isfinite(cvss_threshold)
            or not 0 <= cvss_threshold <= 10
        ):
            raise ValueError("--cvss-threshold должен быть конечным числом от 0 до 10")
        config["thresholds"]["cvss"] = float(cvss_threshold)

    log_level = getattr(args, "log_level", None)
    if log_level is not None:
        normalized_level = str(log_level).strip().upper()
        if normalized_level not in _VALID_LOG_LEVELS:
            raise ValueError("Некорректный --log-level")
        config["logging"]["level"] = normalized_level


# ============================================================
# Итоговая сводка
# ============================================================


def _print_summary(
    threats: list[dict[str, Any]],
    report_path: Optional[str],
    plot_paths: list[Optional[str]],
) -> None:
    """Печатает сводку в консоль и дублирует краткий итог в лог."""
    level_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for threat in threats:
        if not isinstance(threat, dict):
            continue
        level = threat.get("risk_level")
        if isinstance(level, str):
            level = level.strip().lower()
            if level in level_counts:
                level_counts[level] += 1

    valid_threat_count = sum(level_counts.values())
    summary_lines = [
        "",
        "=" * 60,
        (
            f"Готово. Угроз: {len(threats)} "
            f"(critical: {level_counts['critical']}, "
            f"high: {level_counts['high']}, "
            f"medium: {level_counts['medium']}, "
            f"low: {level_counts['low']})"
        ),
    ]

    if valid_threat_count != len(threats):
        summary_lines.append(
            f"Угроз с неизвестным уровнем риска: {len(threats) - valid_threat_count}"
        )

    summary_lines.append(f"Отчёт: {report_path if report_path else 'не создан'}")
    existing_plots = [path for path in plot_paths if isinstance(path, str) and path]
    if existing_plots:
        summary_lines.append(f"Графики: {', '.join(existing_plots)}")
    else:
        summary_lines.append("Графики: не созданы (нет данных или ошибка построения)")
    summary_lines.append("=" * 60)

    summary = "\n".join(summary_lines)
    print(summary)
    logger.info(
        "Итог: угроз=%d, отчёт=%s, графиков=%d",
        len(threats),
        report_path,
        len(existing_plots),
    )


# ============================================================
# Основной пайплайн
# ============================================================


def main(argv: Optional[list[str]] = None) -> int:
    """Запускает пайплайн и возвращает код завершения 0 или 1."""
    # 1. Ранняя настройка логирования нужна для фиксации ошибок загрузки конфига.
    try:
        setup_logging()
    except Exception:
        # Не допускаем, чтобы ошибка настройки логгера скрыла исходную проблему.
        logging.basicConfig(level=logging.INFO)
        logger.exception("Не удалось выполнить раннюю настройку логирования")

    parser = build_argparse()
    args = parser.parse_args(argv)

    # 2. Конфигурация и секреты.
    try:
        config = load_config(config_path=args.config, env_path=args.env)
        _apply_cli_overrides(config, args)

        logging_config = config.get("logging")
        paths_config = config.get("paths")
        if not isinstance(logging_config, dict) or not isinstance(paths_config, dict):
            raise ValueError("Некорректная структура секций logging/paths")

        setup_logging(
            level=logging_config.get("level", "INFO"),
            log_file=paths_config.get("log_file", "logs/app.log"),
        )

    except (OSError, TypeError, ValueError, KeyError) as exc:
        logger.exception("Ошибка конфигурации: %s", exc)
        return 1
    except Exception:
        logger.exception("Не удалось загрузить или применить конфигурацию")
        return 1

    logger.info("Запуск threat-monitor")
    logger.info("Конфиг: %s", args.config)
    logger.info("Логи Suricata: %s", config["paths"]["logs"])
    logger.info("Порог CVSS: %s", config["thresholds"]["cvss"])
    logger.info("Mock-режим внешних интеграций: %s", bool(args.mock))

    try:
        # 3. Загрузка и распределение событий.
        events = load_events(config["paths"]["logs"])
        dns_events, alert_events, flow_events = split_by_type(events)

        # 4. Агрегация и детектирование.
        aggregated = aggregate_by_ip(dns_events, alert_events, flow_events)
        candidates = detect_candidates(aggregated, config)
        logger.info(
            "Анализ завершён: IP=%d, кандидатов=%d",
            len(aggregated),
            len(candidates),
        )

        # 5. Внешнее обогащение + risk score.
        secrets = config.get("secrets", {})
        if not isinstance(secrets, dict):
            logger.warning("config.secrets имеет неверный тип; продолжаем без секретов")
            secrets = {}

        enriched = enrich_candidates(
            candidates,
            config,
            secrets,
            mock=bool(args.mock),
        )

        # 6. Реагирование. Ошибка по одной угрозе не должна терять саму угрозу
        # из итогового отчёта и не должна останавливать обработку остальных.
        final_threats: list[dict[str, Any]] = []
        for threat in enriched:
            if not isinstance(threat, dict):
                logger.warning("Пропущен некорректный результат обогащения: ожидался dict")
                continue

            try:
                final_threats.append(
                    respond(
                        threat,
                        config,
                        secrets,
                        mock=bool(args.mock),
                    )
                )
            except Exception as exc:
                logger.exception(
                    "Ошибка реагирования для IP %s; угроза останется в отчёте",
                    threat.get("src_ip", "unknown"),
                )
                fallback_threat = dict(threat)
                fallback_threat["response_taken"] = "response_error"
                fallback_threat["tg_sent"] = False
                fallback_threat["blocked"] = False
                fallback_threat["response_error"] = type(exc).__name__
                final_threats.append(fallback_threat)

        # 7. Отчёт и графики. Отсутствие данных не является ошибкой.
        report_dir = config["paths"]["reports_dir"]
        report_format = config["report"]["format"]

        report_path = save_report(final_threats, report_dir, report_format)
        top_ips_path = plot_top_ips(aggregated, report_dir)
        risk_levels_path = plot_risk_levels(final_threats, report_dir)

        # 8. Сводка.
        _print_summary(
            final_threats,
            report_path,
            [top_ips_path, risk_levels_path],
        )

        # save_report сообщает о проблеме через None; фиксируем её ненулевым
        # кодом, чтобы автоматический запуск/CI не считал отчёт сохранённым.
        if report_path is None:
            logger.error("Пайплайн завершил анализ, но отчёт сохранить не удалось")
            return 1

        return 0

    except ValueError as exc:
        logger.exception("Ошибка конфигурации или данных: %s", exc)
        return 1
    except Exception:
        logger.exception("Непредвиденная ошибка пайплайна")
        return 1


if __name__ == "__main__":
    sys.exit(main())