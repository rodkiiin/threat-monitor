"""Анализ событий Suricata: агрегация, детект угроз, risk score.

Модуль содержит:
- aggregate_by_ip      — агрегация счётчиков по src_ip (через pandas);
- detect_candidates    — применение 5 критериев детекта;
- calculate_risk_score — формула risk score (Блок А);
- assign_risk_level    — уровень риска по score;
- enrich_candidates    — обогащение через VT и Vulners + расчёт risk score.

Функции aggregate_by_ip, detect_candidates, calculate_risk_score
и assign_risk_level — чистые (без сети и файлов), пригодны для
юнит-тестов. enrich_candidates — единственная функция с сетевыми
вызовами (через virustotal_source и vulners_source).
"""

from __future__ import annotations
import logging
import math
import time
from numbers import Integral
from typing import Any, Optional

import pandas as pd

from src.sources.virustotal_source import check_ip
from src.sources.vulners_source import search_cve


logger = logging.getLogger(__name__)

# Допустимые статусы Vulners, при которых ошибки нет
_VULNERS_OK_STATUSES = {
    "found",
    "no_results",
    "score_unavailable",
    "skipped",
}


# ============================================================
# Вспомогательные функции
# ============================================================

def _safe_int(
    value: Any,
    default: Optional[int] = 0,
) -> Optional[int]:
    """Безопасно приводит конечное числовое значение к int."""
    if isinstance(value, bool) or value is None:
        return default
    try:
        # Не пропускаем int через float: большие flow_id/counters
        # иначе теряют точность выше 2**53.
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return default
            try:
                return int(text, 10)
            except ValueError:
                pass
        number = float(value)
        if not math.isfinite(number):
            return default
        return int(number)
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_float_or_none(value: Any) -> Optional[float]:
    """Приводит значение к конечному float или возвращает None."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if math.isfinite(result) else None


def _normalize_flow_id(value: Any) -> Optional[int]:
    """Нормализует числовой flow_id; некорректные идентификаторы игнорирует."""
    if isinstance(value, bool) or value is None:
        return None
    # Сохраняем точность целочисленных ID, не преобразуя их в float.
    if isinstance(value, Integral):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 10)
        except ValueError:
            value = text
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(number) or not number.is_integer():
        return None
    return int(number)


# ============================================================
# Расплющивание событий в плоские записи
# ============================================================

def _dns_to_row(event: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Расплющивает dns-событие в плоскую запись."""
    if not isinstance(event, dict):
        return None

    src_ip = event.get("src_ip")
    if not isinstance(src_ip, str) or not src_ip:
        return None

    dns_obj = event.get("dns")
    rrname = dns_obj.get("rrname") if isinstance(dns_obj, dict) else None
    rrname_len = len(rrname) if isinstance(rrname, str) else 0

    return {
        "src_ip": src_ip,
        "rrname_len": rrname_len,
        "flow_id": _normalize_flow_id(event.get("flow_id")),
    }


def _alert_to_row(event: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Расплющивает alert-событие в плоскую запись."""
    if not isinstance(event, dict):
        return None

    src_ip = event.get("src_ip")
    if not isinstance(src_ip, str) or not src_ip:
        return None

    alert_obj = event.get("alert")
    severity = alert_obj.get("severity") if isinstance(alert_obj, dict) else None
    signature = alert_obj.get("signature") if isinstance(alert_obj, dict) else None

    severity = _safe_float_or_none(severity)
    if not isinstance(signature, str) or not signature:
        signature = None

    return {
        "src_ip": src_ip,
        "severity": severity,
        "signature": signature,
        "flow_id": _normalize_flow_id(event.get("flow_id")),
    }


def _flow_to_row(event: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Расплющивает flow-событие в плоскую запись."""
    if not isinstance(event, dict):
        return None

    src_ip = event.get("src_ip")
    if not isinstance(src_ip, str) or not src_ip:
        return None

    flow_obj = event.get("flow")
    bytes_ts = flow_obj.get("bytes_toserver", 0) if isinstance(flow_obj, dict) else 0

    # Suricata отдаёт счётчик байтов как целое число. Не переводим его
    # во float: это теряет точность для значений больше 2**53.
    bytes_ts = _safe_int(bytes_ts, default=0)
    if bytes_ts is None or bytes_ts < 0:
        bytes_ts = 0

    return {
        "src_ip": src_ip,
        "bytes_toserver": bytes_ts,
        "flow_id": _normalize_flow_id(event.get("flow_id")),
    }


# ============================================================
# Агрегация по IP
# ============================================================

def _build_df(
    rows: list[dict[str, Any]],
    columns: list[str],
) -> pd.DataFrame:
    """Создаёт DataFrame с гарантированными колонками.

    flow_id и bytes_toserver хранятся как object, чтобы pandas не
    переводил большие целые числа во float при наличии пропусков
    и не переполнял int64 при суммировании счётчиков.
    """
    if not rows:
        return pd.DataFrame(columns=columns)

    data: dict[str, Any] = {}
    exact_integer_columns = {"flow_id", "bytes_toserver"}
    for column in columns:
        values = [row.get(column) for row in rows]
        if column in exact_integer_columns:
            data[column] = pd.Series(values, dtype=object)
        else:
            data[column] = values

    return pd.DataFrame(data, columns=columns)


def _compute_shared_flow_ids(
    dns_df: pd.DataFrame,
    alert_df: pd.DataFrame,
    flow_df: pd.DataFrame,
) -> dict[str, list[int]]:
    """Для каждого IP — flow_id, встречающиеся в ≥2 разных типах событий.

    Возвращает {ip: [flow_id, ...]} только для IP, у которых есть
    хотя бы один общий flow_id между двумя типами.
    """
    all_ips: set[str] = set()
    for df in (dns_df, alert_df, flow_df):
        if not df.empty:
            all_ips.update(df["src_ip"].unique())

    result: dict[str, list[int]] = {}

    for ip in all_ips:
        dns_fids = set(
            dns_df.loc[dns_df["src_ip"] == ip, "flow_id"].dropna()
        ) if not dns_df.empty else set()

        alert_fids = set(
            alert_df.loc[alert_df["src_ip"] == ip, "flow_id"].dropna()
        ) if not alert_df.empty else set()

        flow_fids = set(
            flow_df.loc[flow_df["src_ip"] == ip, "flow_id"].dropna()
        ) if not flow_df.empty else set()

        shared = (
            (dns_fids & alert_fids)
            | (dns_fids & flow_fids)
            | (alert_fids & flow_fids)
        )

        if shared:
            result[ip] = sorted(int(fid) for fid in shared)

    return result


def _compute_top_signature(
    alert_df: pd.DataFrame,
) -> dict[str, str]:
    """Для каждого IP — сигнатура самой критичной alert-а.

    Критичность определяется минимальной severity (1 = high).
    """
    if alert_df.empty:
        return {}

    valid = alert_df.dropna(subset=["severity", "signature"]).copy()
    if valid.empty:
        return {}

    idx = valid.groupby("src_ip")["severity"].idxmin()
    top = valid.loc[idx]

    return top.set_index("src_ip")["signature"].to_dict()


def aggregate_by_ip(
    dns_events: list[dict[str, Any]],
    alert_events: list[dict[str, Any]],
    flow_events: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Агрегирует события по src_ip.

    Возвращает словарь {ip: {...}}. Для каждого IP:
        dns_count            — число dns-событий;
        alert_count          — число alert-событий;
        max_severity         — минимальная severity среди alert'ов (1=high);
        max_dns_name_length  — макс. длина rrname;
        bytes_toserver       — суммарные байты исходящих из flow;
        correlated           — есть ли flow_id, общий между типами;
        shared_flow_ids      — список таких flow_id;
        top_signature        — сигнатура самой критичной alert-а.

    События без корректного src_ip пропускаются.
    """
    dns_rows = [r for e in dns_events if (r := _dns_to_row(e)) is not None]
    alert_rows = [r for e in alert_events if (r := _alert_to_row(e)) is not None]
    flow_rows = [r for e in flow_events if (r := _flow_to_row(e)) is not None]

    dns_df = _build_df(dns_rows, ["src_ip", "rrname_len", "flow_id"])
    alert_df = _build_df(alert_rows, ["src_ip", "severity", "signature", "flow_id"])
    flow_df = _build_df(flow_rows, ["src_ip", "bytes_toserver", "flow_id"])

    if not alert_df.empty:
        alert_df["severity"] = pd.to_numeric(alert_df["severity"], errors="coerce")


    if not dns_df.empty:
        dns_df["rrname_len"] = pd.to_numeric(
            dns_df["rrname_len"], errors="coerce"
        ).fillna(0)

    # --- все уникальные IP ---
    all_ips: set[str] = set()
    for df in (dns_df, alert_df, flow_df):
        if not df.empty:
            all_ips.update(df["src_ip"].unique())

    # --- агрегаты через pandas groupby ---
    dns_agg = (
        dns_df.groupby("src_ip").agg(
            dns_count=("flow_id", "size"),
            max_dns_name_length=("rrname_len", "max"),
        )
        if not dns_df.empty
        else pd.DataFrame(columns=["dns_count", "max_dns_name_length"])
    )

    alert_agg = (
        alert_df.groupby("src_ip").agg(
            alert_count=("flow_id", "size"),
            max_severity=("severity", "min"),
        )
        if not alert_df.empty
        else pd.DataFrame(columns=["alert_count", "max_severity"])
    )

    flow_agg = (
        flow_df.groupby("src_ip").agg(
            bytes_toserver=("bytes_toserver", "sum"),
        )
        if not flow_df.empty
        else pd.DataFrame(columns=["bytes_toserver"])
    )

    # --- корреляция по flow_id и top signature ---
    shared_by_ip = _compute_shared_flow_ids(dns_df, alert_df, flow_df)
    top_sig_by_ip = _compute_top_signature(alert_df)

    # --- сборка результата ---
    result: dict[str, dict[str, Any]] = {}

    for ip in all_ips:
        dns_count = _safe_int(
            dns_agg.loc[ip, "dns_count"] if ip in dns_agg.index else 0
        )
        max_dns_len = _safe_int(
            dns_agg.loc[ip, "max_dns_name_length"] if ip in dns_agg.index else 0
        )
        alert_count = _safe_int(
            alert_agg.loc[ip, "alert_count"] if ip in alert_agg.index else 0
        )
        max_sev = _safe_float_or_none(
            alert_agg.loc[ip, "max_severity"] if ip in alert_agg.index else None
        )
        bytes_ts = _safe_int(
            flow_agg.loc[ip, "bytes_toserver"] if ip in flow_agg.index else 0
        )

        shared = shared_by_ip.get(ip, [])

        result[ip] = {
            "dns_count": dns_count,
            "alert_count": alert_count,
            "max_severity": int(max_sev) if max_sev is not None else None,
            "max_dns_name_length": max_dns_len,
            "bytes_toserver": bytes_ts,
            "correlated": len(shared) > 0,
            "shared_flow_ids": shared,
            "top_signature": top_sig_by_ip.get(ip),
        }

    return result


# ============================================================
# Детект кандидатов в угрозы
# ============================================================

def detect_candidates(
    aggregated: dict[str, dict[str, Any]],
    config: dict[str, Any],
) -> list[dict[str, Any]]:
    """Применяет 5 критериев детекта к агрегированным данным.

    Критерии:
        dns_flood        — dns_count > thresholds.dns_frequency;
        scanner          — alert_count > thresholds.alert_frequency;
        critical_alert   — max_severity == 1;
        long_dns_name    — max_dns_name_length > thresholds.dns_name_length;
        correlated       — есть общий flow_id между типами событий.

    Возвращает список кандидатов. У каждого кандидата:
        threat_types — список сработавших критериев;
        threat_type  — строка через '+';
        + все поля из aggregated.
    """
    thresholds = config.get("thresholds", {})
    if not isinstance(thresholds, dict):
        raise ValueError("config.thresholds должен быть словарём")
    try:
        dns_threshold = thresholds["dns_frequency"]
        alert_threshold = thresholds["alert_frequency"]
        dns_len_threshold = thresholds["dns_name_length"]
    except KeyError as exc:
        raise ValueError(f"Отсутствует порог детектирования: {exc.args[0]}") from None

    parsed_thresholds = {
        "dns_frequency": _safe_float_or_none(dns_threshold),
        "alert_frequency": _safe_float_or_none(alert_threshold),
        "dns_name_length": _safe_float_or_none(dns_len_threshold),
    }
    if any(value is None or value < 0 for value in parsed_thresholds.values()):
        raise ValueError("Пороги детектирования должны быть конечными числами >= 0")

    dns_threshold = parsed_thresholds["dns_frequency"]
    alert_threshold = parsed_thresholds["alert_frequency"]
    dns_len_threshold = parsed_thresholds["dns_name_length"]

    candidates: list[dict[str, Any]] = []

    if not isinstance(aggregated, dict):
        raise ValueError("aggregated должен быть словарём")

    for ip, data in aggregated.items():
        if not isinstance(data, dict):
            logger.warning("Пропущены агрегированные данные для IP %r: ожидался dict", ip)
            continue

        dns_count = _safe_int(data.get("dns_count"))
        alert_count = _safe_int(data.get("alert_count"))
        max_dns_length = _safe_int(data.get("max_dns_name_length"))
        severity = _safe_float_or_none(data.get("max_severity"))
        correlated = data.get("correlated") is True

        threat_types: list[str] = []

        if dns_count > dns_threshold:
            threat_types.append("dns_flood")

        if alert_count > alert_threshold:
            threat_types.append("scanner")

        if severity == 1:
            threat_types.append("critical_alert")

        if max_dns_length > dns_len_threshold:
            threat_types.append("long_dns_name")

        if correlated:
            threat_types.append("correlated")

        if not threat_types:
            continue

        candidate = dict(data)
        candidate["src_ip"] = ip
        candidate["threat_types"] = threat_types
        candidate["threat_type"] = "+".join(threat_types)

        candidates.append(candidate)

    logger.info("Найдено кандидатов в угрозы: %d", len(candidates))
    return candidates


# ============================================================
# Risk score
# ============================================================

def calculate_risk_score(
    factors: dict[str, Any],
    weights: dict[str, float],
) -> float:
    """Считает risk score (0–100), перенормируя веса доступных факторов.

    Недоступный CVSS/VT исключается из формулы. Частотный фактор считается
    доступным только при корректных входных значениях.
    """
    if not isinstance(factors, dict) or not isinstance(weights, dict):
        return 0.0

    def valid_weight(name: str) -> float:
        value = _safe_float_or_none(weights.get(name))
        return value if value is not None and value > 0 else 0.0

    active: dict[str, tuple[float, float]] = {}

    cvss = _safe_float_or_none(factors.get("cvss"))
    if cvss is not None and valid_weight("cvss") > 0:
        active["cvss"] = (min(max(cvss, 0.0), 10.0) * 10.0,
                          valid_weight("cvss"))

    vt = _safe_float_or_none(factors.get("vt_detections"))
    if vt is not None and vt >= 0 and valid_weight("vt") > 0:
        active["vt"] = (min(vt / 10.0, 1.0) * 100.0,
                        valid_weight("vt"))

    dns_count = _safe_float_or_none(factors.get("dns_count", 0))
    alert_count = _safe_float_or_none(factors.get("alert_count", 0))
    dns_threshold = _safe_float_or_none(factors.get("dns_threshold", 0))
    alert_threshold = _safe_float_or_none(factors.get("alert_threshold", 0))

    if (
        dns_count is not None and dns_count >= 0
        and alert_count is not None and alert_count >= 0
        and dns_threshold is not None and dns_threshold >= 0
        and alert_threshold is not None and alert_threshold >= 0
        and valid_weight("freq") > 0
    ):
        # Нулевой порог означает, что любое положительное количество
        # событий уже превышает его; такой фактор должен давать максимум.
        dns_ratio = (
            dns_count / dns_threshold
            if dns_threshold > 0
            else (3.0 if dns_count > 0 else 0.0)
        )
        alert_ratio = (
            alert_count / alert_threshold
            if alert_threshold > 0
            else (3.0 if alert_count > 0 else 0.0)
        )
        max_ratio = max(dns_ratio, alert_ratio)
        norm_freq = min(max_ratio / 3.0, 1.0) * 100.0
        active["freq"] = (norm_freq, valid_weight("freq"))

    if not active:
        return 0.0

    # Масштабируем веса до [0, 1] перед суммированием: это сохраняет
    # пропорции и не допускает переполнения даже при очень больших весах.
    weight_scale = max(weight for _, weight in active.values())
    scaled = [
        (normalized, weight / weight_scale)
        for normalized, weight in active.values()
    ]
    total_weight = math.fsum(weight for _, weight in scaled)
    if not math.isfinite(total_weight) or total_weight <= 0:
        return 0.0

    weighted_score = math.fsum(
        normalized * weight for normalized, weight in scaled
    ) / total_weight

    if not math.isfinite(weighted_score):
        return 0.0
    return round(min(max(weighted_score, 0.0), 100.0), 2)


def assign_risk_level(
    score: float,
    levels: dict[str, float],
) -> str:
    """Возвращает уровень риска по score и границам из конфига."""
    numeric_score = _safe_float_or_none(score)
    if numeric_score is None:
        raise ValueError("score должен быть конечным числом")

    try:
        medium = _safe_float_or_none(levels["medium_from"])
        high = _safe_float_or_none(levels["high_from"])
        critical = _safe_float_or_none(levels["critical_from"])
    except (KeyError, TypeError):
        raise ValueError("Некорректная конфигурация risk_levels") from None

    if (
        medium is None or high is None or critical is None
        or not (0 < medium < high < critical <= 100)
    ):
        raise ValueError("Некорректные границы risk_levels")

    if numeric_score < medium:
        return "low"
    if numeric_score < high:
        return "medium"
    if numeric_score < critical:
        return "high"
    return "critical"


# ============================================================
# Обогащение кандидатов (VT + Vulners + risk score)
# ============================================================

def _keyword_for_threat(candidate: dict[str, Any]) -> Optional[str]:
    """Ключевое слово для поиска в Vulners, если нет alert-сигнатуры.

    Используется fallback-логика по типу угрозы.
    """
    types = candidate.get("threat_types", [])
    if not isinstance(types, (list, tuple, set)):
        types = []

    if any(t in types for t in ("correlated", "dns_flood", "long_dns_name")):
        return "DNS tunnel"
    if "scanner" in types:
        return "port scan"
    if "critical_alert" in types:
        return "malware"

    return None


def _make_empty_vulners_result() -> dict[str, Any]:
    """Пустой результат Vulners для случая, когда поиск не выполнялся."""
    return {
        "max_cvss": None,
        "cve_list": [],
        "error": None,
        "is_mock": False,
        "search_status": "skipped",
    }


def enrich_candidates(
    candidates: list[dict[str, Any]],
    config: dict[str, Any],
    secrets: dict[str, Optional[str]],
    mock: bool = False,
) -> list[dict[str, Any]]:
    """Обогащает кандидатов через VirusTotal и Vulners, считает risk score.

    Для каждого кандидата:
    - check_ip (VT) — проверка IP;
    - search_cve (Vulners) — поиск по сигнатуре alert'а или fallback-keyword;
    - расчёт cvss_significant по порогу thresholds.cvss;
    - calculate_risk_score + assign_risk_level.

    Если max_cvss ниже thresholds.cvss, то cvss_significant=False,
    и CVSS-фактор исключается из формулы risk score (остальные веса
    перенормируются). Сам max_cvss и cve_list остаются в отчёте.

    Args:
        candidates: список кандидатов из detect_candidates.
        config: полный конфиг.
        secrets: config["secrets"] (VT_API_KEY, VULNERS_API_KEY).
        mock: принудительный mock-режим для API.

    Returns:
        Список обогащённых кандидатов (новые словари, исходные не мутируются).
    """
    secrets = secrets if isinstance(secrets, dict) else {}
    if not isinstance(config, dict):
        raise ValueError("config должен быть словарём")
    try:
        network = config["network"]
        thresholds = config["thresholds"]
        weights = config["risk_weights"]
        levels = config["risk_levels"]
        timeout = network["timeout"]
        pause = network["vt_rate_limit_pause"]
    except (KeyError, TypeError):
        raise ValueError("Конфигурация не содержит обязательные секции analysis") from None

    if not all(isinstance(section, dict) for section in (network, thresholds, weights, levels)):
        raise ValueError("Секции network, thresholds, risk_weights и risk_levels должны быть словарями")
    if not isinstance(candidates, list):
        raise ValueError("candidates должен быть списком")

    vt_key = secrets.get("VT_API_KEY")
    vulners_key = secrets.get("VULNERS_API_KEY")

    # Порог значимости CVSS. Если в конфиге не задан — используем 7.0.
    cvss_threshold = _safe_float_or_none(thresholds.get("cvss", 7.0))
    if cvss_threshold is None or not 0.0 <= cvss_threshold <= 10.0:
        logger.warning(
            "thresholds.cvss некорректен (%r) — используем 7.0",
            thresholds.get("cvss"),
        )
        cvss_threshold = 7.0

    enriched: list[dict[str, Any]] = []
    total = len(candidates)

    for idx, cand in enumerate(candidates, start=1):
        # Проверка кандидата ДО обращения к его полям.
        if not isinstance(cand, dict) or not cand.get("src_ip"):
            logger.warning("Пропущен некорректный кандидат #%d", idx)
            continue

        ip = cand["src_ip"]

        # --- VirusTotal ---
        try:
            vt_result = check_ip(
                ip,
                api_key=vt_key,
                timeout=timeout,
                rate_limit_pause=pause,
                mock=mock,
            )
        except Exception as exc:
            logger.exception("Необработанная ошибка VirusTotal для IP %s", ip)
            vt_result = {
                "vt_detections": None,
                "as_owner": None,
                "country": None,
                "error": f"source_exception: {type(exc).__name__}",
                "is_mock": bool(mock),
            }

        # Пауза между запросами к VT (только если реальный API и есть ключ).
        if not mock and vt_key and idx < total:
            try:
                time.sleep(pause)
            except (OverflowError, OSError, TypeError, ValueError):
                logger.warning(
                    "Некорректная network.vt_rate_limit_pause=%r; пауза пропущена",
                    pause,
                )

        # --- Vulners ---
        keyword = cand.get("top_signature") or _keyword_for_threat(cand)

        if keyword:
            try:
                vulners_result = search_cve(
                    keyword,
                    api_key=vulners_key,
                    timeout=timeout,
                    rate_limit_pause=pause,
                    mock=mock,
                )
            except Exception as exc:
                logger.exception("Необработанная ошибка Vulners для IP %s", ip)
                vulners_result = {
                    "max_cvss": None,
                    "cve_list": [],
                    "error": f"source_exception: {type(exc).__name__}",
                    "is_mock": bool(mock),
                    "search_status": "error",
                }
        else:
            vulners_result = _make_empty_vulners_result()

        # Нормализуем ответы источников.
        if not isinstance(vt_result, dict):
            vt_result = {}
        if not isinstance(vulners_result, dict):
            vulners_result = _make_empty_vulners_result()

        # --- обновлённый кандидат ---
        new_cand = dict(cand)

        new_cand["vt_detections"] = _safe_int(
            vt_result.get("vt_detections"), default=None
        )
        if new_cand["vt_detections"] is not None and new_cand["vt_detections"] < 0:
            new_cand["vt_detections"] = None

        if vt_result.get("error") is None and new_cand["vt_detections"] is not None:
            new_cand["vt_error"] = None
        else:
            new_cand["vt_error"] = vt_result.get("error") or "invalid_response"
        new_cand["vt_checked"] = new_cand["vt_error"] is None
        new_cand["vt_is_mock"] = bool(vt_result.get("is_mock", False))
        new_cand["as_owner"] = vt_result.get("as_owner")
        new_cand["country"] = vt_result.get("country")

        new_cand["max_cvss"] = _safe_float_or_none(
            vulners_result.get("max_cvss")
        )
        vulners_status = vulners_result.get("search_status", "error")
        if not isinstance(vulners_status, str):
            vulners_status = "error"
        if vulners_status in _VULNERS_OK_STATUSES:
            new_cand["vulners_error"] = vulners_result.get("error")
        else:
            new_cand["vulners_error"] = (
                vulners_result.get("error") or "invalid_response"
            )
        new_cand["vulners_status"] = vulners_status
        cves = vulners_result.get("cve_list", [])
        new_cand["cve_list"] = cves if isinstance(cves, list) else []
        new_cand["vulners_is_mock"] = bool(vulners_result.get("is_mock", False))

        # --- значимость CVSS по порогу ---
        max_cvss = new_cand["max_cvss"]
        if max_cvss is None:
            new_cand["cvss_significant"] = None
        elif max_cvss >= cvss_threshold:
            new_cand["cvss_significant"] = True
        else:
            new_cand["cvss_significant"] = False

        # Для формулы: если уязвимость ниже порога значимости —
        # CVSS-фактор исключается (как при None). Веса перенормируются
        # на остальные факторы.
        cvss_for_score = (
            max_cvss if new_cand["cvss_significant"] is True else None
        )

        # --- risk score ---
        factors = {
            "cvss": cvss_for_score,
            "vt_detections": new_cand["vt_detections"],
            "dns_count": new_cand["dns_count"],
            "alert_count": new_cand["alert_count"],
            "dns_threshold": thresholds["dns_frequency"],
            "alert_threshold": thresholds["alert_frequency"],
        }
        new_cand["risk_score"] = calculate_risk_score(
            factors, weights
        )
        new_cand["risk_level"] = assign_risk_level(
            new_cand["risk_score"], levels
        )

        # Поле для response.py — заполняется позже.
        new_cand["response_taken"] = None

        enriched.append(new_cand)

        logger.info(
            "Обогащён IP %s: threat_type=%s, risk_score=%.2f, level=%s, "
            "cvss=%s (significant=%s)",
            ip,
            new_cand["threat_type"],
            new_cand["risk_score"],
            new_cand["risk_level"],
            max_cvss,
            new_cand["cvss_significant"],
        )

    return enriched