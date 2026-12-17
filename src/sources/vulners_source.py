"""Поиск уязвимостей через Vulners API v3.

Эндпоинт: POST https://vulners.com/api/v3/search/lucene/
Заголовок аутентификации: X-Api-Key: <VULNERS_API_KEY>

HTTP-транспорт и обработка ошибок делегированы safe_api_call.

Особенности:
- бизнес-ошибки Vulners обрабатываются отдельно от HTTP-ошибок;
- приоритет CVSS: 4.0 > 3.x > 2.0;
- CVSS проверяется в диапазоне 0.0–10.0;
- max_cvss=None при ошибке или отсутствии CVSS;
- дубликаты CVE удаляются;
- в cve_list попадают только корректные CVE ID;
- битые элементы результатов пропускаются (не портят весь поиск);
- поддерживаются оба формата ответа: results (список словарей) и
  search + occurrences (Lucene-формат);
- элементы search могут быть строками, словарями с _id/id или
  словарями с вложенным _source._id/_source.id;
- mock-результаты помечаются is_mock=True;
- search_status различает состояние поиска.
"""

from __future__ import annotations
import hashlib
import logging
import math
import re
from typing import Any, Optional

import requests

from src.sources.http_client import safe_api_call


logger = logging.getLogger(__name__)

VULNERS_API_URL = "https://vulners.com/api/v3/search/lucene/"

_REQUEST_FIELDS = ["id", "title", "cvss", "cvss3", "cvss4"]

_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

# Диапазон допустимых CVSS
CVSS_MIN = 0.0
CVSS_MAX = 10.0


# ============================================================
# Вспомогательные функции
# ============================================================

def _make_result(
    max_cvss: Optional[float],
    cve_list: list[str],
    error: Optional[str],
    is_mock: bool = False,
    search_status: str = "error",
) -> dict[str, Any]:
    """Создаёт унифицированный результат."""
    return {
        "max_cvss": max_cvss,
        "cve_list": cve_list,
        "error": error,
        "is_mock": is_mock,
        "search_status": search_status,
    }


def _is_valid_cvss(value: Any) -> bool:
    """Проверяет числовой CVSS в диапазоне 0–10."""
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value) and CVSS_MIN <= value <= CVSS_MAX
    except (OverflowError, TypeError, ValueError):
        return False


def _normalize_keyword(keyword: Any) -> Optional[str]:
    """Проверяет и нормализует поисковый запрос."""
    if not isinstance(keyword, str):
        return None
    keyword = keyword.strip()
    return keyword or None


def _normalize_api_key(api_key: Any) -> Optional[str]:
    """Нормализует API-ключ."""
    if not isinstance(api_key, str):
        return None
    api_key = api_key.strip()
    return api_key or None


def _is_valid_cve_id(value: Any) -> bool:
    """Проверяет формат идентификатора CVE."""
    return (
        isinstance(value, str)
        and _CVE_PATTERN.fullmatch(value) is not None
    )


def _extract_cvss_score(item: dict[str, Any]) -> Optional[float]:
    """Извлекает CVSS с приоритетом CVSS 4 > 3 > 2.

    Поддерживаемые структуры:

    CVSS 4:
        cvss4.cvssV4.baseScore
        cvss4.baseScore

    CVSS 3:
        cvss3.cvssV3.baseScore
        cvss3.baseScore

    CVSS 2:
        cvss.score
    """
    # --- CVSS 4.0 ---
    cvss4 = item.get("cvss4")
    if isinstance(cvss4, dict):
        cvss_v4 = cvss4.get("cvssV4")
        if isinstance(cvss_v4, dict):
            score = cvss_v4.get("baseScore")
            if _is_valid_cvss(score):
                return float(score)
        score = cvss4.get("baseScore")
        if _is_valid_cvss(score):
            return float(score)

    # --- CVSS 3.x ---
    cvss3 = item.get("cvss3")
    if isinstance(cvss3, dict):
        cvss_v3 = cvss3.get("cvssV3")
        if isinstance(cvss_v3, dict):
            score = cvss_v3.get("baseScore")
            if _is_valid_cvss(score):
                return float(score)
        score = cvss3.get("baseScore")
        if _is_valid_cvss(score):
            return float(score)

    # --- CVSS 2.0 ---
    cvss2 = item.get("cvss")
    if isinstance(cvss2, dict):
        score = cvss2.get("score")
        if _is_valid_cvss(score):
            return float(score)

    return None


def _mock_result(keyword: str) -> dict[str, Any]:
    """Детерминированный mock-ответ."""
    digest = int(
        hashlib.sha256(keyword.encode("utf-8")).hexdigest(),
        16,
    )
    max_cvss = 5.0 + (digest % 51) / 10.0
    cve_id = f"CVE-2024-{digest % 10000:04d}"
    return _make_result(
        max_cvss=round(max_cvss, 1),
        cve_list=[cve_id],
        error=None,
        is_mock=True,
        search_status="found",
    )


# ============================================================
# Разбор ответа Vulners
# ============================================================

def _parse_results_list(results: list) -> dict[str, Any]:
    """Старый формат: results — список словарей (или строк-ID)."""
    max_cvss: Optional[float] = None
    cve_list: list[str] = []
    seen_cves: set[str] = set()
    valid_items = 0
    skipped_items = 0

    for idx, item in enumerate(results, start=1):
        # Строка — просто ID (если results — список строк)
        if isinstance(item, str):
            item_id = item.strip()
            if item_id:
                valid_items += 1
                if _is_valid_cve_id(item_id):
                    normalized_id = item_id.upper()
                    if normalized_id not in seen_cves:
                        seen_cves.add(normalized_id)
                        cve_list.append(normalized_id)
            continue

        if not isinstance(item, dict):
            logger.warning(
                "Vulners: элемент результата #%d не словарь (тип %s) — пропускаем",
                idx,
                type(item).__name__,
            )
            skipped_items += 1
            continue

        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id.strip():
            logger.warning(
                "Vulners: элемент результата #%d без корректного id — пропускаем",
                idx,
            )
            skipped_items += 1
            continue

        valid_items += 1
        item_id = item_id.strip()

        if _is_valid_cve_id(item_id):
            normalized_id = item_id.upper()
            if normalized_id not in seen_cves:
                seen_cves.add(normalized_id)
                cve_list.append(normalized_id)

        score = _extract_cvss_score(item)
        if score is not None and (max_cvss is None or score > max_cvss):
            max_cvss = score

    if valid_items == 0:
        logger.error(
            "Vulners: все %d элементов результата некорректны",
            len(results),
        )
        return _make_result(None, [], "invalid_response")

    if skipped_items:
        logger.warning(
            "Vulners: пропущено некорректных элементов результата: %d из %d",
            skipped_items,
            len(results),
        )

    search_status = "found" if max_cvss is not None else "score_unavailable"
    return _make_result(
        max_cvss=max_cvss,
        cve_list=cve_list,
        error=None,
        search_status=search_status,
    )


def _extract_search_id(item: Any) -> Optional[str]:
    """Извлекает ID из элемента search.

    Поддерживает:
    - str → сам ID;
    - dict с ключами _id / id;
    - dict с вложенным _source._id / _source.id.
    """
    if isinstance(item, str):
        return item.strip() or None

    if isinstance(item, dict):
        for key in ("_id", "id"):
            value = item.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()

        source = item.get("_source")
        if isinstance(source, dict):
            for key in ("_id", "id"):
                value = source.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()

    return None


def _parse_search_occurrences(
    search_ids: list,
    occurrences: Any,
) -> dict[str, Any]:
    """Lucene-формат: search (список ID) + occurrences (детали)."""
    if not search_ids:
        return _make_result(
            None,
            [],
            error=None,
            search_status="no_results",
        )

    occ_map = occurrences if isinstance(occurrences, dict) else {}

    max_cvss: Optional[float] = None
    cve_list: list[str] = []
    seen_cves: set[str] = set()
    valid_items = 0
    skipped_items = 0

    for idx, item in enumerate(search_ids, start=1):
        item_id = _extract_search_id(item)
        if item_id is None:
            logger.warning(
                "Vulners: search[%d] без корректного id — пропускаем",
                idx,
            )
            skipped_items += 1
            continue

        valid_items += 1

        if _is_valid_cve_id(item_id):
            normalized_id = item_id.upper()
            if normalized_id not in seen_cves:
                seen_cves.add(normalized_id)
                cve_list.append(normalized_id)

        # Ищем детали в occurrences: по точному ключу, по strip, по upper.
        details = None
        for key in (item, item_id, item_id.upper()):
            if isinstance(key, str) and key in occ_map:
                details = occ_map[key]
                break

        if details is None:
            continue

        # occurrences[id] может быть словарём или списком словарей.
        candidates: list[dict] = []
        if isinstance(details, dict):
            candidates = [details]
        elif isinstance(details, list):
            candidates = [d for d in details if isinstance(d, dict)]

        for cand in candidates:
            score = _extract_cvss_score(cand)
            if score is not None and (max_cvss is None or score > max_cvss):
                max_cvss = score

    if valid_items == 0:
        logger.error(
            "Vulners: все %d ID в search некорректны",
            len(search_ids),
        )
        return _make_result(None, [], "invalid_response")

    if skipped_items:
        logger.warning(
            "Vulners: пропущено некорректных ID: %d из %d",
            skipped_items,
            len(search_ids),
        )

    search_status = "found" if max_cvss is not None else "score_unavailable"
    return _make_result(
        max_cvss=max_cvss,
        cve_list=cve_list,
        error=None,
        search_status=search_status,
    )


def _parse_vulners_response(data: Any) -> dict[str, Any]:
    """Строго разбирает ответ Vulners API v3.

    Поддерживает оба формата:
    - results — список словарей с id и полями (старый);
    - search + occurrences — Lucene-формат (новый).
    """
    if not isinstance(data, dict):
        return _make_result(None, [], "invalid_response")

    result_status = data.get("result")

    # --- Бизнес-ошибка ---
    if result_status == "error":
        error_data = data.get("data")
        if isinstance(error_data, dict):
            logger.error(
                "Vulners: business-ошибка — %s",
                error_data.get("error", "unknown"),
            )
        return _make_result(None, [], "vulners_error")

    if "result" in data and result_status != "OK":
        return _make_result(None, [], "invalid_response")

    inner = data.get("data") if result_status == "OK" else data

    if not isinstance(inner, dict):
        return _make_result(None, [], "invalid_response")

    # Формат 1: results = список словарей
    results = inner.get("results")
    if isinstance(results, list):
        return _parse_results_list(results)

    # Формат 2 (Lucene): search = список ID + occurrences = словарь деталей
    search_ids = inner.get("search")
    if isinstance(search_ids, list):
        return _parse_search_occurrences(
            search_ids,
            inner.get("occurrences"),
        )

    return _make_result(None, [], "invalid_response")


# ============================================================
# Основная функция
# ============================================================

def search_cve(
    keyword: str,
    api_key: Optional[str] = None,
    timeout: float = 10,
    rate_limit_pause: float = 15,
    mock: bool = False,
) -> dict[str, Any]:
    """Ищет уязвимости через Vulners API v3.

    Args:
        keyword: поисковый запрос Lucene.
        api_key: API-ключ Vulners.
        timeout: HTTP timeout.
        rate_limit_pause: пауза при HTTP 429.
        mock: принудительный mock-режим.

    Returns:
        max_cvss: float | None
        cve_list: list[str]
        error: str | None
        is_mock: bool
        search_status: found | no_results | score_unavailable | error
    """
    # --- Валидация keyword ---
    keyword = _normalize_keyword(keyword)
    if keyword is None:
        logger.error("Vulners: некорректный keyword")
        return _make_result(None, [], "invalid_keyword")

    # --- Нормализация API-ключа ---
    api_key = _normalize_api_key(api_key)

    # --- Mock-режим ---
    if mock or not api_key:
        if not mock:
            logger.warning(
                "VULNERS_API_KEY не задан — mock-режим"
            )
        else:
            logger.debug("Vulners: принудительный mock-режим")
        return _mock_result(keyword)

    # --- Подготовка запроса ---
    headers = {
        "X-Api-Key": api_key,
        "Content-Type": "application/json",
    }
    payload = {
        "query": keyword,
        "size": 20,
        "fields": _REQUEST_FIELDS,
    }

    # --- HTTP-запрос ---
    result = safe_api_call(
        requests.post,
        VULNERS_API_URL,
        headers=headers,
        json=payload,
        timeout=timeout,
        rate_limit_pause=rate_limit_pause,
        # Отключаем редиректы: POST с API-ключом в заголовке не должен
        # уходить на другой хост. Если сервер отвечает 3xx — это ошибка.
        allow_redirects=False,
    )

    # --- Проверка транспортного результата ---
    if not isinstance(result, dict) or "ok" not in result:
        logger.error("Vulners: некорректный результат HTTP-клиента")
        return _make_result(None, [], "invalid_response")

    if not result["ok"]:
        error = result.get("error") or "request"
        logger.warning("Vulners: поиск не выполнен — %s", error)
        return _make_result(None, [], error)

    # --- Разбор ответа ---
    parsed = _parse_vulners_response(result.get("data"))

    if parsed["error"]:
        logger.error(
            "Vulners: ошибка разбора ответа — %s",
            parsed["error"],
        )
    else:
        logger.debug(
            "Vulners: keyword=%r, max_cvss=%s, CVE=%d, status=%s",
            keyword,
            parsed["max_cvss"],
            len(parsed["cve_list"]),
            parsed["search_status"],
        )

    return parsed