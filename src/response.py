"""Реагирование на угрозы по уровню риска.

Таблица реагирования:
    critical -> WARNING в лог + имитация блокировки + попытка Telegram;
    high     -> WARNING в лог + попытка Telegram;
    medium   -> WARNING в лог (флаг для ручной проверки);
    low      -> INFO в лог.

Поле response_taken описывает выбранную политику реагирования, а поля
blocked и tg_sent отдельно показывают фактический результат действий.
Имитация блокировки не изменяет сетевые правила операционной системы.

Отправка в Telegram выполняется через safe_api_call (ретраи, 429,
таймауты). Дополнительно проверяется поле Telegram Bot API ``ok``:
HTTP 200 с {"ok": false} не считается успешной отправкой.
"""

from __future__ import annotations
import logging
import math
from typing import Any, Optional

import requests

from src.sources.http_client import safe_api_call


logger = logging.getLogger(__name__)

TELEGRAM_API_URL = "https://api.telegram.org/bot{token}/sendMessage"
TELEGRAM_MAX_MESSAGE_LENGTH = 4096

_LEVEL_EMOJI = {
    "critical": "🚨",
    "high": "⚠️",
    "medium": "🔶",
    "low": "ℹ️",
}
_VALID_LEVELS = frozenset(_LEVEL_EMOJI)


# ============================================================
# Вспомогательные функции
# ============================================================

def _safe_float(value: Any, default: Optional[float] = None) -> Optional[float]:
    """Преобразует значение в конечный float; bool и некорректные числа отклоняет."""
    if isinstance(value, bool) or value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return number if math.isfinite(number) else default


def _safe_nonnegative_int(value: Any) -> Optional[int]:
    """Возвращает целое неотрицательное число либо None."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if number < 0:
        return None

    # Не допускаем молчаливого округления дробных значений.
    try:
        as_float = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(as_float) or not as_float.is_integer():
        return None
    return number


def _safe_text(value: Any, default: str, max_length: int = 256) -> str:
    """Безопасно преобразует значение в однострочный текст ограниченной длины."""
    if value is None:
        return default
    try:
        result = str(value)
    except Exception:
        return default

    # Убираем управляющие символы и переносы, чтобы поля не подменяли строки.
    result = "".join(
        char if ord(char) >= 32 and ord(char) != 127 else " "
        for char in result
    ).strip()
    if not result:
        return default
    if len(result) > max_length:
        result = result[: max_length - 1] + "…"
    return result


def _format_telegram_message(threat: dict[str, Any]) -> str:
    """Формирует устойчивое к некорректным полям текстовое уведомление."""
    if not isinstance(threat, dict):
        raise ValueError("threat должен быть словарём")

    ip = _safe_text(threat.get("src_ip"), "unknown", 128)
    level = _safe_text(threat.get("risk_level"), "unknown", 32).lower()
    score = _safe_float(threat.get("risk_score"))
    threat_type = _safe_text(threat.get("threat_type"), "unknown", 256)
    emoji = _LEVEL_EMOJI.get(level, "•")

    vt_detections = _safe_nonnegative_int(threat.get("vt_detections"))
    vt_part = (
        f"{vt_detections} детектов"
        if vt_detections is not None
        else "n/a"
    )

    max_cvss = _safe_float(threat.get("max_cvss"))
    cvss_part = f"{max_cvss:.1f}" if max_cvss is not None else "n/a"

    raw_cves = threat.get("cve_list")
    cves: list[str] = []
    if isinstance(raw_cves, (list, tuple)):
        for item in raw_cves:
            cve = _safe_text(item, "", 80)
            if cve:
                cves.append(cve)
            if len(cves) == 4:
                break

    if cves:
        cve_part = ", ".join(cves[:3])
        if len(cves) > 3:
            cve_part += " (+ещё)"
    else:
        cve_part = "нет"

    score_part = f"{score:.2f}" if score is not None else "n/a"
    lines = [
        f"{emoji} [{level.upper()}] {ip}",
        f"Тип: {threat_type}",
        f"Risk score: {score_part} ({level})",
        f"VT: {vt_part} | CVSS: {cvss_part} | CVE: {cve_part}",
    ]
    message = "\n".join(lines)

    if len(message) > TELEGRAM_MAX_MESSAGE_LENGTH:
        message = message[: TELEGRAM_MAX_MESSAGE_LENGTH - 1] + "…"
    return message


def _simulate_block(ip: str, score: float) -> None:
    """Имитация блокировки IP (не меняет реальные сетевые правила)."""
    print(f"[BLOCK] Имитация блокировки IP {ip} (уровень critical, score={score:.2f})")
    logger.warning("Имитация блокировки IP %s (score=%.2f)", ip, score)


# ============================================================
# Telegram
# ============================================================

def send_telegram(
    message: str,
    token: Optional[str],
    chat_id: Optional[str],
    timeout: float = 10,
    rate_limit_pause: float = 15,
) -> bool:
    """Отправляет сообщение в Telegram Bot API.

    Возвращает True только при транспортном успехе и ``data['ok'] is True``.
    При отсутствии настроек, ошибке транспорта или ошибке Telegram API
    возвращает False.
    """
    if not isinstance(token, str) or not token.strip():
        logger.warning("Telegram не настроен: отсутствует bot token")
        return False
    if not isinstance(chat_id, str) or not chat_id.strip():
        logger.warning("Telegram не настроен: отсутствует chat_id")
        return False
    if not isinstance(message, str) or not message.strip():
        logger.warning("Telegram: пустое или некорректное сообщение")
        return False

    # Не передаём токен в лог; он присутствует в URL Bot API.
    url = TELEGRAM_API_URL.format(token=token.strip())
    payload = {
        "chat_id": chat_id.strip(),
        "text": message[:TELEGRAM_MAX_MESSAGE_LENGTH],
    }

    try:
        result = safe_api_call(
            requests.post,
            url,
            json=payload,
            timeout=timeout,
            rate_limit_pause=rate_limit_pause,
        )
    except Exception as exc:
        # Не логируем текст исключения: он потенциально может содержать URL с токеном.
        logger.error("Telegram: неожиданная ошибка транспорта (%s)", type(exc).__name__)
        return False

    if not isinstance(result, dict) or result.get("ok") is not True:
        error = result.get("error") if isinstance(result, dict) else None
        logger.warning(
            "Telegram: транспортная ошибка — %s",
            _safe_text(error, "неизвестная ошибка", 160),
        )
        return False

    # HTTP 2xx сам по себе не гарантирует успех операции Telegram.
    data = result.get("data")
    if not isinstance(data, dict) or data.get("ok") is not True:
        description = data.get("description") if isinstance(data, dict) else None
        logger.warning(
            "Telegram: API вернул ошибку — %s",
            _safe_text(description, "неизвестная ошибка", 200),
        )
        return False

    logger.info("Telegram: уведомление успешно отправлено")
    return True


# ============================================================
# Основная функция реагирования
# ============================================================

def _is_finite_config_number(value: Any) -> bool:
    """Проверяет числовой параметр конфига без bool и переполнения."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except (OverflowError, TypeError, ValueError):
        return False


def _get_network_settings(config: dict[str, Any]) -> tuple[float, float]:
    """Читает и валидирует параметры HTTP-клиента из config.network."""
    network = config.get("network")
    if not isinstance(network, dict):
        raise ValueError("Конфигурация не содержит корректную секцию network")

    timeout_raw = network.get("timeout")
    pause_raw = network.get("vt_rate_limit_pause")

    if not _is_finite_config_number(timeout_raw) or timeout_raw <= 0:
        raise ValueError("network.timeout должен быть конечным числом больше 0")

    if not _is_finite_config_number(pause_raw) or pause_raw < 0:
        raise ValueError("network.vt_rate_limit_pause должен быть конечным числом >= 0")

    return float(timeout_raw), float(pause_raw)


def respond(
    threat: dict[str, Any],
    config: dict[str, Any],
    secrets: dict[str, Optional[str]],
    mock: bool = False,
) -> dict[str, Any]:
    """Выполняет реагирование на одну угрозу по её risk_level.

    Args:
        threat: обогащённый кандидат с risk_level, risk_score и src_ip.
        config: полный конфиг приложения; необходима секция network.
        secrets: словарь секретов с TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID.
        mock: True отключает отправку в Telegram; имитация блокировки
            для critical сохраняется.

    Returns:
        Новая копия threat с response_taken, tg_sent и blocked.
        response_taken обозначает выбранную политику; фактические результаты
        отправки и имитации блокировки отражены в tg_sent и blocked.
    """
    if not isinstance(config, dict):
        raise ValueError("config должен быть словарём")
    if not isinstance(threat, dict):
        raise ValueError("threat должен быть словарём")
    if not isinstance(mock, bool):
        raise ValueError("mock должен быть bool")

    timeout, pause = _get_network_settings(config)
    secrets = secrets if isinstance(secrets, dict) else {}

    new_threat = dict(threat)

    ip_value = new_threat.get("src_ip")
    if not isinstance(ip_value, str) or not ip_value.strip():
        raise ValueError("Угроза должна содержать непустой src_ip")
    # Убираем управляющие символы и переносы строк перед логированием/печатью.
    ip = _safe_text(ip_value, "", 128)
    if not ip:
        raise ValueError("Угроза должна содержать корректный src_ip")
    new_threat["src_ip"] = ip

    level_value = new_threat.get("risk_level", "low")
    if not isinstance(level_value, str):
        raise ValueError("risk_level должен быть строкой")
    level = level_value.strip().lower()
    if level not in _VALID_LEVELS:
        raise ValueError(f"Неизвестный risk_level: {level_value!r}")
    new_threat["risk_level"] = level

    # Логи и Telegram не должны падать из-за строки, None, NaN или Infinity.
    score = _safe_float(new_threat.get("risk_score"), default=0.0)
    if score is None:
        score = 0.0
    new_threat["risk_score"] = score
    threat_type = _safe_text(new_threat.get("threat_type"), "unknown", 256)

    tg_token = secrets.get("TELEGRAM_BOT_TOKEN")
    tg_chat_id = secrets.get("TELEGRAM_CHAT_ID")
    tg_sent = False
    blocked = False

    if level == "critical":
        logger.warning(
            "КРИТИЧЕСКАЯ УГРОЗА: IP %s, score=%.2f, тип=%s",
            ip,
            score,
            threat_type,
        )

        try:
            _simulate_block(ip, score)
            blocked = True
        except Exception as exc:
            logger.error(
                "Ошибка имитации блокировки для IP %s (%s)",
                ip,
                type(exc).__name__,
            )

        if not mock:
            try:
                tg_sent = send_telegram(
                    _format_telegram_message(new_threat),
                    token=tg_token,
                    chat_id=tg_chat_id,
                    timeout=timeout,
                    rate_limit_pause=pause,
                )
            except Exception as exc:
                logger.error(
                    "Ошибка отправки в Telegram для IP %s (%s)",
                    ip,
                    type(exc).__name__,
                )

        new_threat["response_taken"] = "blocked_and_notified"

    elif level == "high":
        logger.warning(
            "ВЫСОКАЯ УГРОЗА: IP %s, score=%.2f, тип=%s",
            ip,
            score,
            threat_type,
        )

        if not mock:
            try:
                tg_sent = send_telegram(
                    _format_telegram_message(new_threat),
                    token=tg_token,
                    chat_id=tg_chat_id,
                    timeout=timeout,
                    rate_limit_pause=pause,
                )
            except Exception as exc:
                logger.error(
                    "Ошибка отправки в Telegram для IP %s (%s)",
                    ip,
                    type(exc).__name__,
                )

        new_threat["response_taken"] = "notified"

    elif level == "medium":
        logger.warning(
            "СРЕДНЯЯ УГРОЗА: IP %s, score=%.2f, тип=%s — требует ручной проверки",
            ip,
            score,
            threat_type,
        )
        new_threat["response_taken"] = "flagged_for_review"

    else:  # low
        logger.info(
            "Низкий риск: IP %s, score=%.2f — событие зафиксировано",
            ip,
            score,
        )
        new_threat["response_taken"] = "logged"

    new_threat["tg_sent"] = tg_sent
    new_threat["blocked"] = blocked
    return new_threat