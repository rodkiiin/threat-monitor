"""Загрузка и разбор логов Suricata (EVE JSON).

Формат eve.json — JSON Lines: каждая строка — самостоятельный
JSON-объект. Один объект = одно событие (dns, alert, flow, ...).

Модуль не выполняет анализ, а только:
- читает файл;
- отбрасывает битые строки (с WARNING и номером строки);
- раскладывает события по типам.

Ошибка чтения (нет файла / нет прав / битый JSON / битый UTF-8)
не приводит к аварийному завершению: пишем ERROR/WARNING в лог
и возвращаем пустой список.
"""
from __future__ import annotations
import json
import logging
from typing import Any


logger = logging.getLogger(__name__)


def load_events(path: str) -> list[dict[str, Any]]:
    """Читает eve.json построчно и возвращает список событий.

    При ошибках чтения возвращает пустой список.
    Битые JSON-строки и некорректные UTF-8-данные пропускаются.
    """
    events: list[dict[str, Any]] = []
    total_lines = 0
    skipped = 0

    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line_no, raw in enumerate(fh, start=1):
                total_lines += 1
                line = raw.strip()

                if not line:
                    continue

                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    logger.warning(
                        "Битая JSON-строка %s:%d (%s) — пропускаем",
                        path,
                        line_no,
                        exc,
                    )
                    skipped += 1
                    continue

                if not isinstance(event, dict):
                    logger.warning(
                        "Строка %s:%d — не объект (тип %s) — пропускаем",
                        path,
                        line_no,
                        type(event).__name__,
                    )
                    skipped += 1
                    continue

                events.append(event)

    except (OSError, UnicodeDecodeError) as exc:
        logger.error(
            "Не удалось прочитать файл логов %s: %s — "
            "продолжаем без логов Suricata",
            path,
            exc,
        )
        return []

    logger.info(
        "Прочитано %s: строк %d, событий %d, пропущено %d",
        path,
        total_lines,
        len(events),
        skipped,
    )

    return events


def split_by_type(
    events: list[dict[str, Any]],
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    """Распределяет события по типам.

    Возвращает (dns_events, alert_events, flow_events).
    Неизвестные типы пропускаются с WARNING.
    """
    dns_events: list[dict[str, Any]] = []
    alert_events: list[dict[str, Any]] = []
    flow_events: list[dict[str, Any]] = []

    for idx, event in enumerate(events, start=1):
        event_type = event.get("event_type")

        if event_type == "dns":
            dns_events.append(event)
        elif event_type == "alert":
            alert_events.append(event)
        elif event_type == "flow":
            flow_events.append(event)
        else:
            logger.warning(
                "Событие #%d имеет неизвестный event_type=%r — пропускаем",
                idx,
                event_type,
            )

    logger.info(
        "Распределение по типам: dns=%d, alert=%d, flow=%d",
        len(dns_events),
        len(alert_events),
        len(flow_events),
    )

    return dns_events, alert_events, flow_events