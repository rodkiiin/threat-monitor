"""Сохранение отчётов об угрозах и построение графиков.

Модуль предоставляет:
- save_report       — сохранение списка угроз в JSON или CSV;
- plot_top_ips      — график топ-5 IP по числу DNS- и alert-событий;
- plot_risk_levels  — график распределения угроз по уровням риска.

Для построения графиков используется backend Matplotlib Agg, поэтому модуль
можно запускать на сервере и в CI без графического окружения.
"""

from __future__ import annotations

import json
import logging
import math
import numbers
import os
import tempfile
from decimal import Decimal, InvalidOperation
from io import BytesIO
from typing import Any, Optional

import matplotlib

# Backend задаётся до импорта pyplot: GUI и DISPLAY не требуются.
matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402


logger = logging.getLogger(__name__)

_RISK_LEVEL_COLORS = {
    "low": "#4caf50",
    "medium": "#ff9800",
    "high": "#f4511e",
    "critical": "#d32f2f",
}
_RISK_LEVEL_ORDER = ("low", "medium", "high", "critical")


# ============================================================
# Нормализация и файловые операции
# ============================================================

def _normalize_for_json(obj: Any) -> Any:
    """Рекурсивно приводит объект к JSON-совместимым типам.

    Нестандартные скалярные типы (например, numpy) преобразуются через
    ``item()``. NaN и +/-Infinity заменяются на ``None``.
    """
    if obj is None or isinstance(obj, (str, bool)):
        return obj

    if isinstance(obj, numbers.Integral):
        return int(obj)

    if isinstance(obj, numbers.Real):
        try:
            number = float(obj)
        except (TypeError, ValueError, OverflowError):
            return None
        return number if math.isfinite(number) else None

    if isinstance(obj, Decimal):
        if not obj.is_finite():
            return None
        try:
            number = float(obj)
        except (TypeError, ValueError, OverflowError):
            return None
        return number if math.isfinite(number) else None

    if isinstance(obj, dict):
        return {str(key): _normalize_for_json(value) for key, value in obj.items()}

    if isinstance(obj, (list, tuple)):
        return [_normalize_for_json(value) for value in obj]

    if isinstance(obj, set):
        return [
            _normalize_for_json(value)
            for value in sorted(
                obj, key=lambda value: (type(value).__name__, repr(value))
            )
        ]

    # pandas.NA, numpy.nan, NaT и т.п.
    try:
        missing = pd.isna(obj)
        if isinstance(missing, bool) and missing:
            return None
        if type(missing).__name__ == "bool_" and bool(missing):
            return None
    except (TypeError, ValueError):
        pass

    # numpy scalar и прочие типы с item()
    try:
        item = obj.item()
        if item is not obj:
            return _normalize_for_json(item)
    except (AttributeError, TypeError, ValueError, OverflowError):
        pass

    try:
        return str(obj)
    except Exception:
        return None


def _coerce_output_dir(output_dir: Any) -> Optional[str]:
    """Проверяет путь и поддерживает строку и os.PathLike."""
    try:
        path = os.fspath(output_dir)
    except TypeError:
        return None
    if not isinstance(path, str):
        return None
    return path or "."


def _ensure_dir(path: str) -> None:
    """Создаёт директорию для результата, если она отсутствует."""
    os.makedirs(path, exist_ok=True)


def _atomic_temp_path(output_dir: str, suffix: str) -> str:
    """Создаёт временный файл в той же директории для атомарной замены."""
    fd, temp_path = tempfile.mkstemp(
        prefix=".report-",
        suffix=suffix,
        dir=output_dir,
    )
    os.close(fd)
    return temp_path


def _replace_atomically(temp_path: str, destination: str) -> None:
    """Атомарно заменяет итоговый файл временным (в пределах одной FS)."""
    os.replace(temp_path, destination)


def _valid_threat_rows(threats: list[Any]) -> list[dict[str, Any]]:
    """Оставляет словари угроз и нормализует их содержимое."""
    rows: list[dict[str, Any]] = []
    skipped = 0
    for threat in threats:
        if not isinstance(threat, dict):
            skipped += 1
            continue
        normalized = _normalize_for_json(threat)
        if isinstance(normalized, dict):
            rows.append(normalized)
        else:
            skipped += 1

    if skipped:
        logger.warning("Пропущено некорректных записей угроз: %d", skipped)
    return rows


def _prepare_csv_rows(threats: list[Any]) -> list[dict[str, Any]]:
    """Готовит CSV-строки; вложенные списки и словари кодируются как JSON."""
    prepared: list[dict[str, Any]] = []
    for threat in _valid_threat_rows(threats):
        row: dict[str, Any] = {}
        for key, value in threat.items():
            if isinstance(value, (list, dict)):
                row[key] = json.dumps(
                    value,
                    ensure_ascii=False,
                    allow_nan=False,
                    separators=(",", ":"),
                )
            else:
                row[key] = value
        prepared.append(row)
    return prepared


# ============================================================
# Сохранение отчёта
# ============================================================

def save_report(
    threats: list[dict[str, Any]],
    output_dir: str,
    fmt: str = "json",
) -> Optional[str]:
    """Сохраняет угрозы в ``report.json`` или ``report.csv``.

    Некорректные элементы списка, не являющиеся словарями, пропускаются.
    Файл сначала записывается во временный путь, затем атомарно заменяет
    предыдущий отчёт. При ошибке возвращается ``None``.
    """
    if not isinstance(threats, list):
        logger.error("save_report: threats должен быть списком")
        return None

    fmt_normalized = fmt.strip().lower() if isinstance(fmt, str) else ""
    if fmt_normalized not in {"json", "csv"}:
        logger.error("save_report: неизвестный формат %r", fmt)
        return None

    directory = _coerce_output_dir(output_dir)
    if directory is None:
        logger.error("save_report: output_dir должен быть строкой или PathLike")
        return None

    filepath = os.path.join(directory, f"report.{fmt_normalized}")
    temp_path: Optional[str] = None
    rows: list[dict[str, Any]] = []

    try:
        _ensure_dir(directory)
        temp_path = _atomic_temp_path(directory, f".{fmt_normalized}")

        if fmt_normalized == "json":
            rows = _valid_threat_rows(threats)
            with open(temp_path, "w", encoding="utf-8", newline="") as stream:
                json.dump(
                    rows,
                    stream,
                    ensure_ascii=False,
                    indent=2,
                    allow_nan=False,
                )
                stream.write("\n")
        else:
            rows = _prepare_csv_rows(threats)
            if rows:
                dataframe = pd.DataFrame(rows)
            else:
                dataframe = pd.DataFrame(
                    columns=[
                        "src_ip",
                        "threat_type",
                        "risk_score",
                        "risk_level",
                        "response_taken",
                    ]
                )
            dataframe.to_csv(temp_path, index=False, encoding="utf-8")

        _replace_atomically(temp_path, filepath)
        temp_path = None

    except (OSError, TypeError, ValueError, OverflowError) as exc:
        logger.error(
            "save_report: не удалось сохранить %s (%s)",
            filepath,
            type(exc).__name__,
        )
        return None
    except Exception:
        logger.exception(
            "save_report: непредвиденная ошибка при сохранении %s",
            filepath,
        )
        return None
    finally:
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                logger.warning(
                    "Не удалось удалить временный файл отчёта: %s",
                    temp_path,
                )

    logger.info("Отчёт сохранён: %s (записей: %d)", filepath, len(rows))
    return filepath


# ============================================================
# Общие функции графиков
# ============================================================

def _safe_nonnegative_int(value: Any) -> Optional[int]:
    """Безопасно разбирает целое неотрицательное число без потери точности."""
    if isinstance(value, bool) or value is None:
        return None

    try:
        number = Decimal(str(value).strip())
    except (InvalidOperation, TypeError, ValueError, OverflowError):
        return None

    if not number.is_finite() or number < 0:
        return None
    if number != number.to_integral_value():
        return None
    try:
        return int(number)
    except (ValueError, OverflowError):
        return None


def _save_figure(fig: Any, filepath: str, output_dir: str) -> None:
    """Сохраняет PNG атомарно через BytesIO.

    Использование BytesIO + прямой записи байтов через open(..., "wb")
    обходит известную проблему PIL на Windows + Python 3.14, когда
    fig.savefig(filename) падает с OSError [Errno 22] Invalid argument.
    """
    buffer = BytesIO()
    temp_path: Optional[str] = None
    try:
        fig.savefig(buffer, format="png", bbox_inches="tight")
        buffer.seek(0)
        temp_path = _atomic_temp_path(output_dir, ".png")
        with open(temp_path, "wb") as fh:
            fh.write(buffer.getvalue())
        _replace_atomically(temp_path, filepath)
        temp_path = None
    finally:
        plt.close(fig)
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                logger.warning(
                    "Не удалось удалить временный график: %s",
                    temp_path,
                )


# ============================================================
# График топ-IP
# ============================================================

def plot_top_ips(
    aggregated: dict[str, dict[str, Any]],
    output_dir: str,
) -> Optional[str]:
    """Строит топ-5 IP по сумме ``dns_count + alert_count``."""
    if not isinstance(aggregated, dict) or not aggregated:
        logger.warning("plot_top_ips: нет данных для графика — пропускаем")
        return None

    directory = _coerce_output_dir(output_dir)
    if directory is None:
        logger.error("plot_top_ips: некорректный output_dir")
        return None

    counts: list[tuple[str, int]] = []
    for ip_value, data in aggregated.items():
        if not isinstance(data, dict):
            continue

        dns_count = _safe_nonnegative_int(data.get("dns_count", 0))
        alert_count = _safe_nonnegative_int(data.get("alert_count", 0))
        if dns_count is None or alert_count is None:
            logger.debug(
                "plot_top_ips: пропущены некорректные счётчики для IP %r",
                ip_value,
            )
            continue

        try:
            ip = str(ip_value).strip()
        except Exception:
            continue
        if not ip:
            continue
        counts.append((ip, dns_count + alert_count))

    if not counts:
        logger.warning("plot_top_ips: нет валидных записей — пропускаем")
        return None

    # При одинаковом количестве событий порядок стабилен и воспроизводим.
    counts.sort(key=lambda item: (-item[1], item[0]))
    top5 = counts[:5]
    ips = [ip for ip, _ in top5]
    values = [value for _, value in top5]

    fig = None
    filepath = os.path.join(directory, "top_ips.png")
    try:
        _ensure_dir(directory)
        fig, ax = plt.subplots(figsize=(10, 6), dpi=150)
        bars = ax.bar(ips, values, color="steelblue")
        ax.set_title("Топ-5 IP по числу событий (DNS + Alert)")
        ax.set_xlabel("IP-адрес")
        ax.set_ylabel("Число событий")
        ax.bar_label(bars, padding=3)
        ax.tick_params(axis="x", labelrotation=30)
        for label in ax.get_xticklabels():
            label.set_horizontalalignment("right")
        fig.tight_layout()
        _save_figure(fig, filepath, directory)
        fig = None  # _save_figure уже закрыл фигуру.
    except Exception as exc:
        if fig is not None:
            plt.close(fig)
        logger.exception(
            "plot_top_ips: ошибка построения графика (%s)",
            type(exc).__name__,
        )
        return None

    logger.info("График сохранён: %s", filepath)
    return filepath


# ============================================================
# График распределения уровней риска
# ============================================================

def plot_risk_levels(
    threats: list[dict[str, Any]],
    output_dir: str,
) -> Optional[str]:
    """Строит распределение угроз по уровням риска."""
    if not isinstance(threats, list) or not threats:
        logger.warning("plot_risk_levels: нет данных для графика — пропускаем")
        return None

    directory = _coerce_output_dir(output_dir)
    if directory is None:
        logger.error("plot_risk_levels: некорректный output_dir")
        return None

    counts = {level: 0 for level in _RISK_LEVEL_ORDER}
    valid = 0
    for threat in threats:
        if not isinstance(threat, dict):
            continue
        level = threat.get("risk_level")
        if not isinstance(level, str):
            continue
        level = level.strip().lower()
        if level in counts:
            counts[level] += 1
            valid += 1

    if valid == 0:
        logger.warning("plot_risk_levels: нет угроз с корректным risk_level")
        return None

    labels = list(_RISK_LEVEL_ORDER)
    values = [counts[level] for level in labels]
    colors = [_RISK_LEVEL_COLORS[level] for level in labels]
    filepath = os.path.join(directory, "risk_levels.png")
    fig = None

    try:
        _ensure_dir(directory)
        fig, ax = plt.subplots(figsize=(10, 6), dpi=150)
        bars = ax.bar(labels, values, color=colors)
        ax.set_title("Распределение угроз по уровням риска")
        ax.set_xlabel("Уровень риска")
        ax.set_ylabel("Количество угроз")
        ax.bar_label(bars, padding=3)
        ax.set_ylim(bottom=0)
        fig.tight_layout()
        _save_figure(fig, filepath, directory)
        fig = None  # _save_figure уже закрыл фигуру.
    except Exception as exc:
        if fig is not None:
            plt.close(fig)
        logger.exception(
            "plot_risk_levels: ошибка построения графика (%s)",
            type(exc).__name__,
        )
        return None

    logger.info("График сохранён: %s", filepath)
    return filepath