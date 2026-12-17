"""Автотесты для чистых функций из src/analysis.py.

Покрытие:
- aggregate_by_ip      — базовый сценарий + пустые списки;
- detect_candidates    — все 5 критериев + нормальный IP + граница порога;
- calculate_risk_score — все факторы + отсутствие части факторов;
- assign_risk_level    — границы уровней + некорректный вход.

Все функции — чистые (без сети и файлов), тесты быстрые и детерминированные.
"""

import pytest

from src.analysis import (
    aggregate_by_ip,
    assign_risk_level,
    calculate_risk_score,
    detect_candidates,
)


# ============================================================
# Фикстуры
# ============================================================

@pytest.fixture
def minimal_config() -> dict:
    """Минимальный конфиг с нужными секциями для тестов."""
    return {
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
    }


@pytest.fixture
def risk_levels() -> dict:
    """Границы уровней риска (как в config.yaml по умолчанию)."""
    return {"medium_from": 25, "high_from": 50, "critical_from": 75}


@pytest.fixture
def risk_weights() -> dict:
    """Веса формулы risk score (как в config.yaml по умолчанию)."""
    return {"cvss": 0.4, "vt": 0.4, "freq": 0.2}


# ============================================================
# aggregate_by_ip
# ============================================================

def test_aggregate_by_ip_basic():
    """Базовый сценарий: 3 DNS, 2 alert, 1 flow с одного IP.

    Проверяем счётчики, max_severity, max длину rrname, bytes_toserver,
    корреляцию по flow_id и top_signature.
    """
    dns_events = [
        {"src_ip": "192.168.1.10", "dns": {"rrname": "example.com"}, "flow_id": 111},
        {"src_ip": "192.168.1.10", "dns": {"rrname": "test.org"}, "flow_id": 112},
        {"src_ip": "192.168.1.10", "dns": {"rrname": "a" * 60 + ".com"}, "flow_id": 113},
    ]
    alert_events = [
        {
            "src_ip": "192.168.1.10",
            "alert": {"severity": 1, "signature": "ET TEST CRITICAL"},
            "flow_id": 111,
        },
        {
            "src_ip": "192.168.1.10",
            "alert": {"severity": 3, "signature": "ET INFO"},
            "flow_id": 114,
        },
    ]
    flow_events = [
        {
            "src_ip": "192.168.1.10",
            "flow": {"bytes_toserver": 5000},
            "flow_id": 111,
        },
    ]

    result = aggregate_by_ip(dns_events, alert_events, flow_events)

    assert "192.168.1.10" in result
    data = result["192.168.1.10"]

    assert data["dns_count"] == 3
    assert data["alert_count"] == 2
    assert data["max_severity"] == 1          # минимальная severity = 1 (high)
    assert data["max_dns_name_length"] == 64  # len("a"*60 + ".com") = 64
    assert data["bytes_toserver"] == 5000
    assert data["correlated"] is True         # flow_id 111 общий для dns/alert/flow
    assert 111 in data["shared_flow_ids"]
    assert data["top_signature"] == "ET TEST CRITICAL"  # сигнатура с min severity


def test_aggregate_by_ip_empty():
    """Пустые списки событий → пустой словарь."""
    result = aggregate_by_ip([], [], [])
    assert result == {}


# ============================================================
# detect_candidates
# ============================================================

def test_detect_candidates_all_criteria(minimal_config):
    """IP, у которого срабатывают все 5 критериев."""
    aggregated = {
        "192.168.1.42": {
            "dns_count": 25,               # > 20 (dns_frequency)
            "alert_count": 6,              # > 5 (alert_frequency)
            "max_severity": 1,             # == 1 → critical_alert
            "max_dns_name_length": 64,     # > 50 (dns_name_length)
            "bytes_toserver": 1000,
            "correlated": True,            # → correlated
            "shared_flow_ids": [111],
            "top_signature": "ET TROJAN",
        },
    }

    candidates = detect_candidates(aggregated, minimal_config)

    assert len(candidates) == 1
    cand = candidates[0]

    assert cand["src_ip"] == "192.168.1.42"
    assert set(cand["threat_types"]) == {
        "dns_flood",
        "scanner",
        "critical_alert",
        "long_dns_name",
        "correlated",
    }
    assert "+" in cand["threat_type"]  # составной тип через '+'


def test_detect_candidates_no_threats(minimal_config):
    """Нормальный IP — ни один критерий не срабатывает → не кандидат."""
    aggregated = {
        "192.168.1.10": {
            "dns_count": 3,
            "alert_count": 1,
            "max_severity": 3,             # не 1 → critical_alert не сработает
            "max_dns_name_length": 11,     # < 50
            "bytes_toserver": 500,
            "correlated": False,
            "shared_flow_ids": [],
            "top_signature": "ET INFO",
        },
    }

    candidates = detect_candidates(aggregated, minimal_config)

    assert candidates == []


def test_detect_candidates_threshold_boundary(minimal_config):
    """Значение ровно на пороге не считается срабатыванием (сравнение строгое >)."""
    aggregated = {
        "192.168.1.20": {
            "dns_count": 20,               # == dns_frequency (20)
            "alert_count": 5,              # == alert_frequency (5)
            "max_severity": 3,
            "max_dns_name_length": 50,     # == dns_name_length (50)
            "bytes_toserver": 1000,
            "correlated": False,
            "shared_flow_ids": [],
            "top_signature": "ET INFO",
        },
    }

    candidates = detect_candidates(aggregated, minimal_config)

    # Ни один критерий не сработал → IP не кандидат
    assert candidates == []


# ============================================================
# calculate_risk_score
# ============================================================

def test_calculate_risk_score_all_factors(risk_weights):
    """Все три фактора на максимуме → score = 100.0."""
    factors = {
        "cvss": 10.0,                    # norm_cvss = 100
        "vt_detections": 10,             # norm_vt = 100 (10/10 → 100)
        "dns_count": 60,                 # 60/20 = 3 → norm_freq = 100
        "alert_count": 0,
        "dns_threshold": 20,
        "alert_threshold": 5,
    }

    score = calculate_risk_score(factors, risk_weights)

    assert score == 100.0


def test_calculate_risk_score_missing_factors(risk_weights):
    """CVSS и VT недоступны (None) → считается только freq с перенормированным весом."""
    factors = {
        "cvss": None,
        "vt_detections": None,
        "dns_count": 60,                 # 60/20 = 3 → norm_freq = 100
        "alert_count": 0,
        "dns_threshold": 20,
        "alert_threshold": 5,
    }

    score = calculate_risk_score(factors, risk_weights)

    # Остался один фактор freq с нормированным значением 100 → score = 100.0
    assert score == 100.0


# ============================================================
# assign_risk_level
# ============================================================

def test_assign_risk_level_boundaries(risk_levels):
    """Проверяем границы уровней: 0, 24.99, 25, 49.99, 50, 74.99, 75, 100."""
    assert assign_risk_level(0, risk_levels) == "low"
    assert assign_risk_level(24.99, risk_levels) == "low"
    assert assign_risk_level(25, risk_levels) == "medium"
    assert assign_risk_level(49.99, risk_levels) == "medium"
    assert assign_risk_level(50, risk_levels) == "high"
    assert assign_risk_level(74.99, risk_levels) == "high"
    assert assign_risk_level(75, risk_levels) == "critical"
    assert assign_risk_level(100, risk_levels) == "critical"


def test_assign_risk_level_invalid(risk_levels):
    """Некорректный score (None / нечисло) → ValueError."""
    with pytest.raises(ValueError):
        assign_risk_level(None, risk_levels)

    with pytest.raises(ValueError):
        assign_risk_level("abc", risk_levels)