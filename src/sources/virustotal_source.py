"""Проверка IP-адресов через VirusTotal API v3.

Эндпоинт: GET https://www.virustotal.com/api/v3/ip_addresses/{ip}
Заголовок аутентификации: x-apikey: <VT_API_KEY>

Модуль не выполняет HTTP-запросы напрямую — транспорт и обработка
ошибок делегированы safe_api_call из http_client.py.

Особенности результата:
- при ошибке vt_detections=None, чтобы ошибка не маскировалась
  под «чистый IP» при расчёте risk score;
- поле is_mock=True для синтетических результатов (mock-режим),
  чтобы их можно было отличить от реальных проверок.
"""

from __future__ import annotations
import hashlib
import ipaddress
import logging
import math
from typing import Any, Optional

import requests

from src.sources.http_client import safe_api_call


logger = logging.getLogger(__name__)

VT_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

# Наборы для mock-ответа (чтобы as_owner/country выглядели правдоподобно)
_MOCK_AS_OWNERS = [
    "GOOGLE-ASN",
    "CLOUDFLARENET",
    "AMAZON-02",
    "MICROSOFT-CORP",
    "DIGITALOCEAN-ASN",
    "OVH SAS",
    "HETZNER-AS",
]
_MOCK_COUNTRIES = ["US", "DE", "NL", "GB", "FR", "SG"]


# ============================================================
# Вспомогательные функции
# ============================================================

def _make_result(
    vt_detections: Optional[int],
    as_owner: Optional[str],
    country: Optional[str],
    error: Optional[str],
    is_mock: bool = False,
) -> dict[str, Any]:
    """Конструктор унифицированного результата."""
    return {
        "vt_detections": vt_detections,
        "as_owner": as_owner,
        "country": country,
        "error": error,
        "is_mock": is_mock,
    }


def _is_valid_ip(ip: Any) -> bool:
    """Проверяет, что ip — валидный IPv4 или IPv6 адрес."""
    if not isinstance(ip, str) or not ip.strip():
        return False
    try:
        ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return True


def _is_non_negative_number(value: Any) -> bool:
    """Проверяет, что значение — конечное неотрицательное число (не bool)."""
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value) and value >= 0
    except (OverflowError, TypeError, ValueError):
        return False


def _mock_result(ip: str) -> dict[str, Any]:
    """Детерминированный mock-ответ по хешу IP.

    vt_detections в диапазоне 0–9 — достаточный разброс для графика
    и проверки формулы risk score.
    """
    digest = int(hashlib.md5(ip.encode("utf-8")).hexdigest(), 16)

    return _make_result(
        vt_detections=digest % 10,
        as_owner=_MOCK_AS_OWNERS[digest % len(_MOCK_AS_OWNERS)],
        country=_MOCK_COUNTRIES[digest % len(_MOCK_COUNTRIES)],
        error=None,
        is_mock=True,
    )


def _parse_vt_response(data: Any) -> dict[str, Any]:
    """Строго разбирает ответ VT.

    Возвращает результат с error='invalid_response' при любом
    несоответствии структуры, либо успешный результат.
    """
    if not isinstance(data, dict):
        return _make_result(None, None, None, "invalid_response")

    inner = data.get("data")
    if not isinstance(inner, dict):
        return _make_result(None, None, None, "invalid_response")

    attributes = inner.get("attributes")
    if not isinstance(attributes, dict):
        return _make_result(None, None, None, "invalid_response")

    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        return _make_result(None, None, None, "invalid_response")

    malicious = stats.get("malicious")
    suspicious = stats.get("suspicious")

    if (
        not _is_non_negative_number(malicious)
        or not _is_non_negative_number(suspicious)
    ):
        return _make_result(None, None, None, "invalid_response")

    vt_detections = int(malicious) + int(suspicious)

    as_owner = attributes.get("as_owner")
    if as_owner is not None and not isinstance(as_owner, str):
        as_owner = None

    country = attributes.get("country")
    if country is not None and not isinstance(country, str):
        country = None

    return _make_result(vt_detections, as_owner, country, error=None)


# ============================================================
# Основная функция
# ============================================================

def check_ip(
    ip: str,
    api_key: Optional[str] = None,
    timeout: float = 10,
    rate_limit_pause: float = 15,
    mock: bool = False,
) -> dict[str, Any]:
    """Проверяет IP-адрес через VirusTotal API v3.

    Args:
        ip: IP-адрес (IPv4 или IPv6).
        api_key: ключ VirusTotal. Если None/пустой — mock-режим.
        timeout: таймаут HTTP-запроса, сек.
        rate_limit_pause: пауза при 429 без Retry-After, сек.
        mock: принудительный mock-режим.

    Returns:
        {
            "vt_detections": int | None,   # None при ошибке
            "as_owner": str | None,
            "country": str | None,
            "error": str | None,
            "is_mock": bool,
        }

        Возможные error:
            invalid_ip       — ip не является валидным IP;
            invalid_response — неожиданная структура ответа VT;
            timeout, connection, rate_limit, http_<N>,
            invalid_json, request, invalid_config — из http_client.
    """
    # --- Валидация IP ---
    if not _is_valid_ip(ip):
        logger.error("VT: некорректный IP-адрес %r", ip)
        return _make_result(None, None, None, "invalid_ip")

    # --- Mock-режим ---
    if mock or not api_key:
        if not mock:
            logger.warning(
                "VT_API_KEY не задан — IP %s проверен в mock-режиме",
                ip,
            )
        else:
            logger.debug("VT: mock-режим для IP %s", ip)
        return _mock_result(ip)

    # --- Реальный запрос ---
    url = VT_API_URL.format(ip=ip)
    headers = {"x-apikey": api_key}

    result = safe_api_call(
        requests.get,
        url,
        headers=headers,
        timeout=timeout,
        rate_limit_pause=rate_limit_pause,
    )

    if not result["ok"]:
        logger.warning(
            "VT: не удалось проверить IP %s — %s",
            ip,
            result["error"],
        )
        return _make_result(None, None, None, result["error"])

    parsed = _parse_vt_response(result["data"])

    if parsed["error"]:
        logger.error(
            "VT: некорректная структура ответа для IP %s — %s",
            ip,
            parsed["error"],
        )
    else:
        logger.debug(
            "VT: IP %s — detections=%d, as_owner=%s, country=%s",
            ip,
            parsed["vt_detections"],
            parsed["as_owner"],
            parsed["country"],
        )

    return parsed