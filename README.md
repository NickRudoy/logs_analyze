# Log Analyzer Pro

Инструмент для анализа web access-логов с фокусом на bounce/direct-трафик, подозрительные паттерны и всплески нагрузки.

## Что умеет

- Парсит Apache/Nginx/extended-форматы (включая `$http_x_forwarded_for`, `$request_time`, `.gz`).
- Автоматически извлекает реальный клиентский IP из `X-Forwarded-For` при работе за прокси/Cloudflare.
- Автоматически подхватывает access-логи с именами вроде `*access*`, `*-acc-*`, `*-acc`.
- Считает direct-трафик, bounce rate, сессии, подозрительные IP/User-Agent.
- Анализирует трафик из поисковых систем (Google, Yandex, Bing, Mail.ru, DuckDuckGo, Rambler и др.).
- Выявляет паттерны атак и сканирования (Spring Actuator, Docker API, Bitrix, Adminer, дампы БД, веб-шеллы, SQLi, XSS, Log4j, SSTI).
- Выявляет периоды аномальной нагрузки и всплески ошибок.
- Быстрая геолокация с персистентным дисковым SQLite-кэшем и поддержкой локальной базы GeoLite2 (`.mmdb`).
- Генерирует отчеты:
  - Excel (`.xlsx`)
  - HTML
  - PDF для прикрепления к задаче
  - брендированный AI PDF в фирменном стиле RBRU
  - краткий текстовый итог (`.txt`)
  - пакет артефактов расследования (IOC: правила nginx `deny`, iptables `DROP`, списки IP)
- Делает AI-анализ (GigaChat) по готовым результатам: Excel + TXT summary.

## Установка

```bash
./setup.sh
```

Скрипт поднимет виртуальное окружение и установит зависимости.

## Базовый запуск

```bash
./venv/bin/python3 main.py logs/
```

> Если используете другое окружение, замените путь к Python.

## Частые сценарии

### Анализ error-логов

```bash
./venv/bin/python3 main.py logs/ --mode error
```

Режим отдельно анализирует `*error.log*` и `*php_errors.log*`, включая `.gz`.
Он ищет признаки сканирования, DDoS/аномальной нагрузки, повторения 504, проблем
с диском/PHP-FPM и PHP-ошибок после установки капчи. Результаты сохраняются в
`results/<domain>/` как:

- `<domain>_error_report_<timestamp>.xlsx`
- `<domain>_error_summary_<timestamp>.txt`

### Анализ за конкретный период

```bash
./venv/bin/python3 main.py logs/ --start-date 2025-12-01 --end-date 2025-12-31
```

### Анализ конкретной страницы

```bash
./venv/bin/python3 main.py logs/ --domain mygiftcard.ru \
  --path /catalog/items/bally_kh5_kluba/ \
  --start-date 2026-07-01 --end-date 2026-07-24
```

Можно передать полный URL — путь извлечётся автоматически. Режимы `--path-mode`:

- `prefix` (по умолчанию) — страница и вложенные пути, query игнорируется
- `exact` — только этот path (со/без trailing slash)
- `contains` — подстрока в URL

### Ограничить объем данных в памяти

```bash
./venv/bin/python3 main.py logs/ --max-entries 5000000
```

### Выбрать формат отчета

```bash
./venv/bin/python3 main.py logs/ --format excel
./venv/bin/python3 main.py logs/ --format html
./venv/bin/python3 main.py logs/ --format pdf
./venv/bin/python3 main.py logs/ --format all
```

## Кэш и производительность

По умолчанию включен дисковый кэш распарсенных записей:

- путь: `<папка_логов>/.log_analyz_cache/`
- файлы: `entries.db` (SQLite), `progress.json`
- уже обработанные файлы пропускаются при повторном запуске
- для разных `--start-date`/`--end-date`/`--path`/`--path-mode` используются отдельные подкаталоги кэша

Флаги:

- `--no-cache` — отключить кэш (все парсится заново)
- `--cache-dir <DIR>` — указать свою папку кэша
- `--max-entries N` — ограничить число записей, загружаемых для анализа

## Отчеты

После запуска результаты появляются в `results/<domain>/`:

- `<domain>_report_<timestamp>.xlsx`
- `<domain>_report_<timestamp>.html` (если выбран `html`/`all`)
- `<domain>_report_<timestamp>.pdf` (если выбран `pdf`/`all`)
- `<domain>_summary_<timestamp>.txt` (краткий итог)

### Что есть в Excel

- `Сводка`
- метрики Google-трафика: запросы с Google referer, доля, сессии, bounce rate
- `Заключение` — человекочитаемый вывод для проверки direct/bounce
- `Вклад в bounce` — оценка доли подозрительных отказов и bounce rate после их исключения
- `Сравнение периодов` — весь период, база до последних 7 дней, последние 7 дней
- `Рекомендации IP` и `Рекомендации UA` — block/monitor/allow с причинами
- `Категории атак` — типы сканирования (`.env`, `wp-config`, webshell, credentials и т.д.)
- `Готовые правила` — примеры nginx/iptables/rate limit
- `Не блокировать` — allowlist-пояснения для поисковых ботов, prefetch и внутренних IP
- `Матрица угроз` — SOC/MITRE-подобное разложение по стадиям атаки
- `Возможные успехи` — чувствительные URL, вернувшие 2xx/3xx
- `Payload findings` — признаки SQLi/XSS/LFI/path traversal/command injection
- `Kill chain IP` — последовательность стадий по IP
- `Кампании` — волны активности по часам
- `Обзор по датам` — дневной срез:
  - всего запросов
  - прямых заходов
  - отказов
  - процент отказов
- `Google / Yandex / Bing / DuckDuckGo по датам`, `URL`, `referers`, `IP`, `детали` — срезы органического трафика по каждой обнаруженной поисковой системе
- сессии считаются с тайм-аутом 30 минут для одного IP + User-Agent
- листы по suspicious IP/UA, ошибкам, нагрузке и аномалиям

Дополнительно создаётся папка `<domain>_iocs_<timestamp>/`:

- `blocklist_ips.txt`
- `monitor_ips.txt`
- `suspicious_user_agents.txt`
- `suspicious_paths.txt`
- `nginx_security_rules.conf`
- `iptables_drop.sh`
- `ioc_summary.md`

## Кастомизация брендинга (логотип в PDF)

Для отображения логотипа вашей компании в шапке брендированного AI PDF отчёта положите изображение в папку `img/` в корне проекта (папка добавлена в `.gitignore`):

- `img/logo_white.png` (или файл со словом `white` в имени) — рекомендуется для контрастной тёмной шапки отчёта;
- либо `img/logo.png` / `img/logo.jpg` — основной логотип компании.

Если папка `img/` отсутствует или в ней нет изображений, PDF-отчёт формируется аккуратно и без ошибок без логотипа.

## AI анализ

AI-отчёт — единый профессиональный документ (вердикт → проблемы → гипотезы → IP/меры → план → ответ клиенту).
Строится по FACT SHEET из Excel/TXT: полный сайт + актуальный page-отчёт, если оба есть.

Полный цикл:

```bash
./venv/bin/python3 main.py logs/ --ai --auth-key <ВАШ_КЛЮЧ>
```

AI по уже сохранённым результатам:

```bash
./venv/bin/python3 main.py --ai-report results/mygiftcard_ru/ --auth-key <ВАШ_КЛЮЧ>
```

В папке скрипт сам берёт:
- последний **full** отчёт (`*_report_*` без `_path_`)
- последний **page** отчёт (`*_path_*_report_*`), если есть
- парные TXT summary для обоих

Итоги сохраняются в `results/<domain>/`:
- `<domain>_ai_<scope>_<timestamp>.txt` (текстовый отчёт)
- `<domain>_ai_<scope>_<timestamp>.pdf` (брендированный PDF-документ)

## Основные CLI флаги

- `log_path` — файл или директория логов
- `--mode access|error` — обычный access-анализ или отдельный анализ error-логов
- `--error-analysis` — короткий alias для `--mode error`
- `--domain` — домен (или `auto`)
- `--start-date YYYY-MM-DD`
- `--end-date YYYY-MM-DD`
- `--path PATH` — анализ только по странице (путь или полный URL), например `/catalog/items/foo/`
- `--path-mode prefix|exact|contains` — как сопоставлять `--path` (по умолчанию `prefix`)
- `--config PATH` — путь к файлу конфигурации YAML (переопределяет настройки по умолчанию)
- `--format excel|html|pdf|all`
- `--max-entries N`
- `--no-cache`
- `--cache-dir DIR`
- `--no-geoip` — отключить геолокацию
- `--geoip-cache PATH` — путь к SQLite-кэшу GeoIP (по умолчанию `<папка_кэша>/geoip_cache.db`)
- `--geoip-db PATH` — путь к локальной базе MaxMind GeoLite2 (`GeoLite2-City.mmdb`)
- `--ai`, `--ai-report PATH`, `--auth-key`, `--model` — AI по Excel+TXT (PATH: xlsx, summary txt или папка results)

## Структура проекта

- `main.py` — точка входа и CLI-интерфейс
- `config.py` — конфигурация по умолчанию и загрузка YAML
- `core/` — парсинг, анализ, кэш, geoip, error-анализ
- `report/` — генераторы Excel, HTML, PDF и брендированного AI PDF
- `ai/` — интеграция с GigaChat API
- `img/` — (опционально, в `.gitignore`) пользовательские логотипы для PDF
- `results/` — результаты анализа
