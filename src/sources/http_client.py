"""Универсальный HTTP-клиент для работы с внешними API.

Отвечает ТОЛЬКО за транспорт:
- отправка запроса через requests;
- обработка таймаутов и сетевых ошибок (ретраи с backoff);
- обработка HTTP 429 (пауза по Retry-After или из конфига, повтор);
- обработка 5xx (ретрай);
- обработка 4xx кроме 429 (без ретрая);
- возврат унифицированного результата {"ok", "data", "error"}.

Не знает специфики конкретных API и их бизнес-логики.
"""

from __future__ import annotations
import logging
import math
import time
from typing import Any, Callable, Dict, Optional

import requests


logger = logging.getLogger(__name__)

HttpResult = Dict[str, Any]

# Потолок для паузы по Retry-After.
# Если сервер просит ждать больше — ждём не больше этого,
# чтобы скрипт не «завис» на час из-за одного заголовка.
MAX_RETRY_AFTER = 120


def _make_error(error: str) -> HttpResult:
    """Собирает результат-ошибку."""
    return {"ok": False, "data": None, "error": error}


def _make_success(data: Any) -> HttpResult:
    """Собирает результат-успех."""
    return {"ok": True, "data": data, "error": None}


def _get_retry_after(response: requests.Response) -> Optional[float]:
    """Возвращает числовое значение Retry-After в секундах."""
    raw = response.headers.get("Retry-After")

    if raw is None:
        return None

    try:
        pause = float(raw)
    except (TypeError, ValueError):
        return None

    if not math.isfinite(pause) or pause < 0:
        return None

    return pause


def safe_api_call(
    func: Callable[..., requests.Response],
    *args: Any,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 10,
    rate_limit_pause: float = 15,
    retries: int = 3,
    **kwargs: Any,
) -> HttpResult:
    """Универсальная обёртка над HTTP-запросом.

    Возможные значения error:
        timeout      — превышен таймаут;
        connection   — сетевая ошибка;
        rate_limit   — HTTP 429 после всех попыток;
        http_<N>     — HTTP-ошибка;
        request      — прочая ошибка requests;
        invalid_json — некорректный JSON;
        invalid_config — некорректные параметры клиента.
    """

    # --- Валидация конфигурации ---

    if isinstance(retries, bool) or not isinstance(retries, int) or retries < 1:
        logger.error("Некорректное количество попыток retries=%r", retries)
        return _make_error("invalid_config")

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        logger.error("Некорректный timeout=%r", timeout)
        return _make_error("invalid_config")

    if (
        isinstance(rate_limit_pause, bool)
        or not isinstance(rate_limit_pause, (int, float))
        or not math.isfinite(rate_limit_pause)
        or rate_limit_pause < 0
    ):
        logger.error(
            "Некорректный rate_limit_pause=%r",
            rate_limit_pause,
        )
        return _make_error("invalid_config")

    attempt = 0

    while attempt < retries:
        attempt += 1

        try:
            response = func(
                *args,
                headers=headers,
                timeout=timeout,
                **kwargs,
            )

            # --- HTTP 429 ---

            if response.status_code == 429:
                server_pause = _get_retry_after(response)

                if server_pause is not None:
                    # Уважаем сервер, но не ждём больше MAX_RETRY_AFTER.
                    if server_pause > MAX_RETRY_AFTER:
                        logger.warning(
                            "Retry-After=%.1f с превышает потолок %d с — "
                            "обрезаем паузу",
                            server_pause,
                            MAX_RETRY_AFTER,
                        )
                        pause = float(MAX_RETRY_AFTER)
                    else:
                        pause = server_pause
                else:
                    pause = rate_limit_pause

                if attempt < retries:
                    logger.warning(
                        "HTTP 429, попытка %d/%d — ждём %.1f с",
                        attempt,
                        retries,
                        pause,
                    )
                    time.sleep(pause)
                    continue

                logger.warning(
                    "HTTP 429 после %d попыток",
                    retries,
                )
                return _make_error("rate_limit")

            # --- HTTP 5xx ---

            if 500 <= response.status_code < 600:
                if attempt < retries:
                    backoff = 2 ** (attempt - 1)

                    logger.warning(
                        "HTTP %d, попытка %d/%d — ждём %d с",
                        response.status_code,
                        attempt,
                        retries,
                        backoff,
                    )
                    time.sleep(backoff)
                    continue

                logger.error(
                    "HTTP %d после %d попыток",
                    response.status_code,
                    retries,
                )
                return _make_error(f"http_{response.status_code}")

            # --- HTTP 4xx ---

            if 400 <= response.status_code < 500:
                logger.error(
                    "HTTP %d — клиентская ошибка, ретрай не выполняется",
                    response.status_code,
                )
                return _make_error(f"http_{response.status_code}")

            # --- HTTP 3xx ---

            if 300 <= response.status_code < 400:
                logger.warning(
                    "HTTP %d — перенаправление не считается успехом",
                    response.status_code,
                )
                return _make_error(f"http_{response.status_code}")

            # --- HTTP 204: успешный ответ без тела ---

            if response.status_code == 204:
                return _make_success(None)

            # --- HTTP 2xx: успешный ответ ---

            if 200 <= response.status_code < 300:
                try:
                    data = response.json()
                except ValueError as exc:
                    logger.error(
                        "Некорректный JSON ответа (%s)",
                        type(exc).__name__,
                    )
                    return _make_error("invalid_json")

                return _make_success(data)

            # --- Неожиданный HTTP-статус ---

            logger.error(
                "Неожиданный HTTP-статус: %d",
                response.status_code,
            )
            return _make_error(f"http_{response.status_code}")

        except requests.exceptions.Timeout:
            if attempt < retries:
                backoff = 2 ** (attempt - 1)

                logger.warning(
                    "Таймаут, попытка %d/%d — ждём %d с",
                    attempt,
                    retries,
                    backoff,
                )
                time.sleep(backoff)
                continue

            logger.error(
                "Таймаут после %d попыток",
                retries,
            )
            return _make_error("timeout")

        except requests.exceptions.ConnectionError as exc:
            if attempt < retries:
                backoff = 2 ** (attempt - 1)

                logger.warning(
                    "Сетевая ошибка (%s), попытка %d/%d — ждём %d с",
                    type(exc).__name__,
                    attempt,
                    retries,
                    backoff,
                )
                time.sleep(backoff)
                continue

            logger.error(
                "Сетевая ошибка после %d попыток — API недоступен",
                retries,
            )
            return _make_error("connection")

        except requests.exceptions.RequestException as exc:
            # Не выводим текст исключения: он может содержать URL
            # с API-ключом в query-параметрах.
            logger.error(
                "Ошибка HTTP-запроса: %s",
                type(exc).__name__,
            )
            return _make_error("request")

    return _make_error("request")