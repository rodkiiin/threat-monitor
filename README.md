# Автоматизированный мониторинг и реагирование на угрозы

Инструмент на Python, который анализирует логи Suricata (EVE JSON), проверяет
подозрительные IP через VirusTotal, ищет уязвимости через Vulners, реагирует
на угрозы по уровню риска и сохраняет отчёт с графиками.

## О проекте

Скрипт получает события сетевой безопасности из логов Suricata, находит
потенциальные угрозы (DNS-флуд, сканеры, критичные alert'ы, длинные DNS-имена,
коррелированные события), обогащает данные из внешних API, рассчитывает
итоговый риск и выполняет действие в зависимости от уровня риска.

Дополнительно реализовано задание повышенной сложности: корреляция данных и
оценка уровня риска (Блок А), а также надёжность и качество кода (Блок Б).

## Возможности

- **Сбор данных:** логи Suricata (`eve.json`, JSON Lines) + API VirusTotal + API Vulners.
- **Детектирование:** DNS-флуд, сканеры, критичные alert'ы, длинные DNS-имена,
  корреляция событий по `flow_id`.
- **Оценка риска:** взвешенная формула (CVSS + VirusTotal + частота событий),
  уровни `low` / `medium` / `high` / `critical`.
- **Реагирование по уровню:** логирование, имитация блокировки IP, Telegram-уведомления.
- **Отчётность:** `.json` или `.csv` + два графика `.png`.
- **Надёжность:** ключи и настройки вне кода, `argparse`, обработка ошибок источников,
  `logging`, автотесты.

## Структура проекта

```
.
├── config/
│   ├── config.yaml          # настройки (пути, пороги, веса, уровни)
│   └── .env.example         # шаблон секретов (коммитится; .env — нет)
├── data/
│   └── suricata/
│       └── eve.json         # демонстрационный лог Suricata (JSON Lines)
├── src/
│   ├── config_loader.py     # загрузка config.yaml + .env, настройка logging
│   ├── analysis.py          # агрегация, детект, risk score, уровни
│   ├── response.py          # реагирование по уровню риска, Telegram
│   ├── report.py            # сохранение .json/.csv, построение графиков
│   ├── main.py              # точка входа, argparse, оркестрация пайплайна
│   └── sources/
│       ├── http_client.py       # HTTP-транспорт: ретраи, 429, таймауты
│       ├── suricata_source.py   # парсинг eve.json
│       ├── virustotal_source.py # проверка IP через VirusTotal (+ mock)
│       └── vulners_source.py    # поиск CVE через Vulners (+ mock)
├── tests/
│   ├── conftest.py          # добавляет корень проекта в sys.path
│   └── test_analysis.py     # автотесты чистых функций analysis.py
├── reports/                 # результаты работы (в .gitignore)
├── logs/                    # файл журнала (в .gitignore)
├── requirements.txt
├── .gitignore
└── README.md
```

## Установка

Требуется Python 3.8+.

```bash
# Из корня проекта
pip install -r requirements.txt
```

## Настройка

Скопируйте шаблон секретов и при необходимости заполните ключи:

```bash
cp config/.env.example config/.env
```

Переменные в `config/.env`:

| Переменная | Назначение |
|---|---|
| `VT_API_KEY` | ключ VirusTotal (https://www.virustotal.com/gui/my-apikey) |
| `VULNERS_API_KEY` | ключ Vulners (https://vulners.com/userinfo) |
| `TELEGRAM_BOT_TOKEN` | токен бота Telegram (опционально) |
| `TELEGRAM_CHAT_ID` | ID чата для уведомлений (опционально) |

Если ключи не заданы, соответствующий источник автоматически работает в
**mock-режиме** (детерминированные синтетические данные) — скрипт не падает и
отчёт формируется. Файл `config/.env` **не коммитится** в репозиторий.

Не-секретные настройки — в `config/config.yaml`: пути, пороги детекта,
веса формулы risk score, границы уровней, таймауты.

## Запуск

Все команды выполняются **из корня проекта**.

```bash
# Обычный запуск (использует config/config.yaml и config/.env)
python -m src.main

# Принудительный mock-режим для API (без реальных запросов)
python -m src.main --mock
```

После запуска в `reports/` появятся:

- `report.json` или `report.csv` — отчёт по угрозам;
- `top_ips.png` — топ-5 IP по числу событий;
- `risk_levels.png` — распределение угроз по уровням риска.

Лог работы пишется в `logs/app.log` и дублируется в консоль.

## Примеры использования CLI

```bash
# Другой файл логов и CSV-отчёт в отдельную директорию
python -m src.main --logs data/suricata/eve.json --report-format csv --output-dir reports_csv

# Другой порог CVSS и уровень логирования
python -m src.main --cvss-threshold 9.0 --log-level DEBUG

# Справка по всем аргументам
python -m src.main --help
```

Поддерживаемые аргументы: `--config`, `--env`, `--logs`, `--report-format`,
`--output-dir`, `--cvss-threshold`, `--log-level`, `--mock`.

## Как это работает

1. **Загрузка:** `config_loader` читает `config.yaml` и `.env`, настраивает `logging`.
2. **Логи:** `suricata_source.load_events` читает `eve.json` построчно (битые
   строки пропускаются), `split_by_type` делит события на `dns` / `alert` / `flow`.
3. **Агрегация:** `analysis.aggregate_by_ip` (через pandas) считает по каждому
   `src_ip` счётчики событий, максимальную severity, длину DNS-имён, байты,
   корреляцию по `flow_id`.
4. **Детект:** `analysis.detect_candidates` применяет 5 критериев и формирует
   `threat_type` (например, `dns_flood+critical_alert+correlated`).
5. **Обогащение:** `enrich_candidates` проверяет IP через VirusTotal, ищет CVE
   через Vulners, считает risk score и уровень.
6. **Реагирование:** `response.respond` действует по уровню риска.
7. **Отчёт и графики:** `report.save_report`, `plot_top_ips`, `plot_risk_levels`.

## Формула risk score (Блок А)

Каждый фактор нормализуется в шкалу 0–100:

```
norm_cvss = (max_cvss / 10) * 100                      # 0..100
norm_vt   = min(vt_detections / 10, 1) * 100           # 0..100
norm_freq = min(max_ratio / 3, 1) * 100                # 0..100
    где max_ratio = max(dns_count / dns_threshold,
                        alert_count / alert_threshold)

risk_score = (w_cvss * norm_cvss + w_vt * norm_vt + w_freq * norm_freq)
             / (w_cvss + w_vt + w_freq)
```

Веса по умолчанию: `cvss: 0.4`, `vt: 0.4`, `freq: 0.2` (из `config.yaml`).

**Недоступные факторы исключаются, а оставшиеся веса перенормируются.**
Так ошибка API (например, `vt_detections = None` при 429/таймауте) не
превращается в нулевой вклад фактора.

**Порог CVSS:** если `max_cvss < thresholds.cvss` (по умолчанию 7.0), то
`cvss_significant = False`, и CVSS-фактор не участвует в формуле.

Уровни риска (`risk_levels`):

| Уровень | Диапазон score |
|---|---|
| `low` | 0 – 25 |
| `medium` | 25 – 50 |
| `high` | 50 – 75 |
| `critical` | 75 – 100 |

Политика реагирования:

| Уровень | Действие | `response_taken` |
|---|---|---|
| `critical` | лог + имитация блокировки + Telegram | `blocked_and_notified` |
| `high` | лог + Telegram | `notified` |
| `medium` | лог (флаг ручной проверки) | `flagged_for_review` |
| `low` | лог | `logged` |

Фактические результаты отражаются отдельно в полях `blocked` и `tg_sent`.

## Тестирование (Блок Б)

```bash
# Из корня проекта
pytest tests/ -v
```

Тесты покрывают чистые функции `analysis.py`: `aggregate_by_ip`,
`detect_candidates`, `calculate_risk_score`, `assign_risk_level` (9 тестов).

## Задание повышенной сложности

### Блок А. Корреляция данных и оценка уровня риска — выполнено

- **Корреляция по общему признаку:** события `dns`, `alert` и `flow` сопоставляются
  по `flow_id` (общий поток) и по `src_ip`. IP считается коррелированным, если у
  него есть `flow_id`, встречающийся в ≥2 типах событий.
- **Risk score:** формула выше, учитывает 3 фактора (CVSS, детекты VirusTotal,
  частота событий в логах). Описана в разделе «Формула risk score».
- **Уровни риска:** `low` / `medium` / `high` / `critical` присваиваются по score.
- **Реагирование зависит от уровня:** см. таблицу выше (`critical` → блокировка +
  уведомление, `high` → уведомление, `medium` → флаг, `low` → лог).
- **Отчёт:** каждая угроза содержит `risk_score`, `risk_level`, `cvss_significant`,
  `response_taken`, `blocked`, `tg_sent`.
- **Дополнительный график:** `reports/risk_levels.png` — распределение угроз по
  уровням риска.

### Блок Б. Надёжность и качество кода — выполнено

- **Секреты и настройки вне кода:** ключи — в `config/.env` (в репозиторий
  коммитится только `config/.env.example`); пороги, пути, веса — в
  `config/config.yaml`. `.env` исключён в `.gitignore`.
- **CLI через `argparse`:** `--config`, `--env`, `--logs`, `--report-format`,
  `--output-dir`, `--cvss-threshold`, `--log-level`, `--mock`.
- **Обработка ошибок:** недоступность API, таймауты, HTTP 429 (пауза по
  `Retry-After` или из конфига), 5xx, 4xx, битый JSON, отсутствие/повреждение
  логов — скрипт не завершается аварийно, а пишет в лог и продолжает работу с
  доступными источниками.
- **Журнал через `logging`:** консоль + `logs/app.log`, модульные логгеры.
- **Автотесты:** `pytest`, 9 тестов, все проходят.

## Ограничения и допущения

- **Блокировка IP — имитация** (вывод в консоль и запись в лог), реальные сетевые
  правила не изменяются — по условию задания.
- **Telegram опционален:** если токен/chat_id не заданы, уведомление не
  отправляется (`tg_sent = false`), скрипт продолжает работу.
- **Лимиты бесплатных тарифов:** VirusTotal (4 запроса/мин) и Vulners учитываются
  паузой `network.vt_rate_limit_pause` (по умолчанию 15 сек) между запросами.
- **Mock-режим:** при отсутствии ключей API или флаге `--mock` возвращаются
  детерминированные синтетические данные (по хешу IP / ключевого слова).
- **Демонстрационный лог:** `data/suricata/eve.json` сгенерирован и лежит в
  репозитории; реальный Suricata для запуска не требуется.