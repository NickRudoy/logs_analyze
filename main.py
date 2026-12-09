
import argparse
import re
import sys
from pathlib import Path
from datetime import datetime

from config import Config
from core.analyzer import DirectTrafficAnalyzer
from core.error_analyzer import ErrorLogAnalyzer
from report.error import ErrorExcelReporter, write_error_text_summary
from report.excel import ExcelReporter, load_excel_for_ai
from report.html import HtmlReporter
from report.pdf import PdfReporter
from report.ai_pdf import AiPdfReporter
from ai.gigachat import GigaChatAnalyzer


def _normalize_search_analyses(search_analyses: dict = None, google_analysis: dict = None, yandex_analysis: dict = None) -> dict:
    """Возвращает поисковые срезы в едином формате."""
    if search_analyses is not None:
        return {k: v for k, v in search_analyses.items() if v}
    result = {}
    if google_analysis:
        result['google'] = google_analysis
    if yandex_analysis:
        result['yandex'] = yandex_analysis
    return result


def _search_total(engine_key: str, analysis: dict) -> int:
    return analysis.get('total', analysis.get(f'total_{engine_key}', 0))


def _search_share(engine_key: str, analysis: dict) -> float:
    return analysis.get('share', analysis.get(f'{engine_key}_share', 0))


def _metric_rate(value: float, available: bool = True) -> str:
    return f"{value:.2f}%" if available else "н/д"


def _metric_count(value: int, available: bool = True) -> str:
    return f"{value:,}" if available else "н/д"


def write_text_summary(output_path: Path, analyzer: DirectTrafficAnalyzer, bounce_analysis: dict, suspicious_patterns: dict, load_analysis: dict, investigation: dict = None, google_analysis: dict = None, yandex_analysis: dict = None, search_analyses: dict = None, page_analysis: dict = None) -> None:
    """Сохраняет краткий текстовый итог анализа."""
    search_analyses = _normalize_search_analyses(search_analyses, google_analysis, yandex_analysis)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write("LOG ANALYSIS SUMMARY\n")
        f.write("====================\n")
        f.write(f"Домен: {analyzer.domain} ({analyzer.domain_source})\n")
        if getattr(analyzer, 'path_filter', None):
            f.write(f"Страница: {analyzer.path_filter} (режим: {analyzer.path_mode})\n")
        f.write(f"Всего записей обработано: {len(analyzer.entries):,}\n")
        f.write(f"Direct-хитов: {bounce_analysis.get('total_direct_hits', bounce_analysis['total_direct']):,}\n")
        bounce_available = bounce_analysis.get('bounce_rate_available', False)
        f.write(f"Direct-сессий: {_metric_count(bounce_analysis.get('direct_sessions', 0), bounce_available)}\n")
        f.write(f"Сессий с отказом: {_metric_count(bounce_analysis.get('bounce_sessions', 0), bounce_available)}\n")
        f.write(f"Сессионный Bounce Rate: {_metric_rate(bounce_analysis['bounce_rate'], bounce_available)}\n")
        f.write(f"Покрытие валидными IP: {bounce_analysis.get('valid_ip_share', 100):.2f}%\n")
        if not bounce_analysis.get('session_metrics_reliable', True):
            f.write("ВНИМАНИЕ: сессионные метрики ненадёжны из-за отсутствующих/некорректных IP.\n")
        if getattr(analyzer, 'path_filter', None):
            f.write(
                "Примечание: при анализе одной страницы Bounce Rate обычно завышен "
                "(большинство визитов — один хит).\n"
            )
        for engine_key, analysis in search_analyses.items():
            engine_name = analysis.get('engine_name', engine_key.capitalize())
            f.write(f"Запросов с {engine_name} referer: {_search_total(engine_key, analysis):,}\n")
            f.write(f"Доля {engine_name} referer: {_search_share(engine_key, analysis):.2f}%\n")
            search_bounce_available = analysis.get('bounce_rate_available', False)
            f.write(f"{engine_name}-сессий: {_metric_count(analysis.get('sessions', 0), search_bounce_available)}\n")
            f.write(f"Отказов {engine_name}-трафика: {_metric_count(analysis.get('bounces', 0), search_bounce_available)}\n")
            f.write(f"Bounce Rate {engine_name}-трафика: {_metric_rate(analysis.get('bounce_rate', 0), search_bounce_available)}\n")
        f.write(f"Подозрительных IP: {len(suspicious_patterns.get('suspicious_ips', []))}\n")
        f.write(f"Подозрительных запросов: {suspicious_patterns.get('suspicious_request_count', 0):,}\n")
        f.write(
            "Атрибуция подозрительных запросов по IP: "
            + ("доступна\n" if suspicious_patterns.get('ip_attribution_available') else "недоступна\n")
        )
        if investigation and not investigation.get('geoip_enabled', True):
            f.write("IP из датацентров: GeoIP отключён\n")
        else:
            f.write(f"IP из датацентров: {len(suspicious_patterns.get('datacenter_ips', []))}\n")
        f.write("\n")

        if page_analysis:
            f.write("ТРАФИК СТРАНИЦЫ (ключевые метрики)\n")
            f.write("---------------------------------\n")
            f.write(f"Хитов: {page_analysis['total_hits']:,}\n")
            f.write(f"Уникальных IP: {page_analysis['unique_ips']:,}\n")
            f.write(f"Хитов на IP: {page_analysis['hits_per_ip']}\n")
            rb = page_analysis['referer_breakdown']
            f.write(
                f"Referer empty: {rb['empty']:,} ({rb['empty_share']}%)\n"
                f"Referer Google: {rb['google']:,} ({rb['google_share']}%)\n"
                f"Referer Yandex: {rb['yandex']:,} ({rb['yandex_share']}%)\n"
                f"Referer other: {rb['other']:,} ({rb['other_share']}%)\n"
            )
            f.write(f"Bot-like UA: {page_analysis['bot_hits']:,} ({page_analysis['bot_share']}%)\n")
            f.write(f"Пустой UA: {page_analysis['empty_ua_hits']:,} ({page_analysis['empty_ua_share']}%)\n")
            if page_analysis.get('status_codes'):
                f.write("Статусы: " + ", ".join(f"{s}={c}" for s, c in page_analysis['status_codes'][:8]) + "\n")
            f.write(f"{page_analysis.get('note', '')}\n\n")

            if page_analysis.get('top_ips'):
                f.write("ТОП IP НА СТРАНИЦЕ\n")
                f.write("------------------\n")
                for ip, count in page_analysis['top_ips'][:20]:
                    f.write(f"{count:,} | {ip}\n")
                f.write("\n")

            if page_analysis.get('top_referers'):
                f.write("ТОП REFERER НА СТРАНИЦЕ\n")
                f.write("-----------------------\n")
                for referer, count in page_analysis['top_referers'][:15]:
                    f.write(f"{count:,} | {referer}\n")
                f.write("\n")

            if page_analysis.get('top_user_agents'):
                f.write("ТОП USER-AGENT НА СТРАНИЦЕ\n")
                f.write("--------------------------\n")
                for ua, count in page_analysis['top_user_agents'][:15]:
                    f.write(f"{count:,} | {ua}\n")
                f.write("\n")

        if investigation:
            f.write("ЗАКЛЮЧЕНИЕ ДЛЯ ПРОВЕРКИ\n")
            f.write("-----------------------\n")
            f.write(investigation.get('conclusion', '') + "\n\n")

            contrib = investigation.get('bounce_contribution', {})
            f.write("ВКЛАД ПОДОЗРИТЕЛЬНОГО ТРАФИКА В DIRECT BOUNCE\n")
            f.write("---------------------------------------------\n")
            contrib_available = contrib.get('available', False)
            f.write(f"Сырые отказы direct: {_metric_count(contrib.get('total_bounces', 0), contrib_available)}\n")
            f.write(f"Подозрительные отказы: {_metric_count(contrib.get('suspicious_bounces', 0), contrib_available)}\n")
            f.write(f"Доля подозрительных отказов: {_metric_rate(contrib.get('suspicious_bounce_share', 0), contrib_available)}\n")
            f.write(f"Bounce Rate после исключения подозрительных: {_metric_rate(contrib.get('cleaned_bounce_rate', 0), contrib_available)}\n\n")

            if investigation.get('recommendations'):
                f.write("РЕКОМЕНДОВАНО К БЛОКИРОВКЕ / МОНИТОРИНГУ\n")
                f.write("----------------------------------------\n")
                for row in investigation['recommendations'][:15]:
                    f.write(
                        f"{row['ip']} | action={row['action']} | severity={row['severity']} | "
                        f"bounces={row['bounce_count']} | categories={row['attack_categories']}\n"
                    )
                f.write("\n")

            if investigation.get('rules'):
                f.write("ГОТОВЫЕ ПРАВИЛА\n")
                f.write("---------------\n")
                for rule in investigation['rules']:
                    f.write(f"[{rule['type']}] {rule['description']}\n{rule['rule']}\n\n")

            security = investigation.get('security', {})
            if security.get('mitre_matrix'):
                f.write("МАТРИЦА УГРОЗ\n")
                f.write("-------------\n")
                for row in security['mitre_matrix'][:10]:
                    f.write(
                        f"{row['stage']} | {row['mitre_tactic']} | "
                        f"events={row['events']} | risk={row['risk']} | {row['evidence']}\n"
                    )
                f.write("\n")

            if security.get('successful_sensitive'):
                f.write("ВОЗМОЖНЫЕ УСПЕШНЫЕ ОБРАЩЕНИЯ К ЧУВСТВИТЕЛЬНЫМ ПУТЯМ\n")
                f.write("----------------------------------------------------\n")
                for row in security['successful_sensitive'][:15]:
                    f.write(
                        f"{row['time'].strftime('%Y-%m-%d %H:%M:%S')} | {row['ip']} | "
                        f"{row['status']} | {row['risk']} | {row['category']} | {row['url']} | "
                        f"{row.get('interpretation', '')}\n"
                    )
                f.write("\n")

            if security.get('payload_summary'):
                f.write("PAYLOAD-ПАТТЕРНЫ\n")
                f.write("----------------\n")
                for row in security['payload_summary'][:10]:
                    f.write(f"{row['payload_type']}: {row['count']}\n")
                f.write("\n")

            if security.get('manual_checklist'):
                f.write("ЧЕКЛИСТ РУЧНОЙ ПРОВЕРКИ\n")
                f.write("-----------------------\n")
                for row in security['manual_checklist']:
                    f.write(f"[{row['priority']}] {row['check']}\n")
                    f.write(f"  Зачем: {row['why']}\n")
                    f.write(f"  Как: {row['how']}\n")
                f.write("\n")

        if bounce_analysis.get('daily_stats'):
            f.write("КРАТКИЙ ОБЗОР ПО ДАТАМ\n")
            f.write("----------------------\n")
            for row in bounce_analysis['daily_stats']:
                f.write(
                    f"{row['date']}: "
                    f"всего={row['total_requests']:,}, "
                    f"direct_hits={row.get('direct_hits', row['direct']):,}, "
                    f"direct_sessions={_metric_count(row['direct'], row.get('bounce_rate_available', False))}, "
                    f"bounce_sessions={_metric_count(row['bounces'], row.get('bounce_rate_available', False))}, "
                    f"rate={_metric_rate(row['bounce_rate'], row.get('bounce_rate_available', False))}\n"
                )
            f.write("\n")

        for engine_key, analysis in search_analyses.items():
            engine_name = analysis.get('engine_name', engine_key.capitalize())
            f.write(f"{engine_name.upper()} TRAFFIC (REFERER {engine_name.upper()})\n")
            f.write("-" * (len(engine_name) + 27) + "\n")
            request_key = f"{engine_key}_requests"
            share_key = f"{engine_key}_share"
            for row in analysis.get('daily_stats', []):
                f.write(
                    f"{row['date']}: "
                    f"{engine_key}={row.get(request_key, row.get('search_requests', 0)):,}, "
                    f"share={row.get(share_key, row.get('search_share', 0)):.2f}%, "
                    f"bounce={_metric_count(row['bounces'], row.get('bounce_rate_available', False))}, "
                    f"rate={_metric_rate(row['bounce_rate'], row.get('bounce_rate_available', False))}\n"
                )
            if analysis.get('top_urls'):
                f.write(f"\nТоп URL из {engine_name}:\n")
                for url, count in analysis['top_urls'][:10]:
                    f.write(f"{count:,} | {url}\n")
            if analysis.get('top_referers'):
                f.write(f"\nТоп {engine_name} referer:\n")
                for referer, count in analysis['top_referers'][:10]:
                    f.write(f"{count:,} | {referer}\n")
            f.write("\n")

        top_suspicious = sorted(
            suspicious_patterns.get('suspicious_ips', []),
            key=lambda x: x.get('score', 0),
            reverse=True
        )[:10]
        if top_suspicious:
            f.write("ТОП ПОДОЗРИТЕЛЬНЫХ IP\n")
            f.write("---------------------\n")
            for ip in top_suspicious:
                f.write(
                    f"{ip['ip']} | score={ip['score']} | "
                    f"bounces={ip['bounce_count']} | country={ip.get('country', 'Unknown')}\n"
                )
            f.write("\n")

        if suspicious_patterns.get('attack_categories'):
            f.write("КАТЕГОРИИ ПОДОЗРИТЕЛЬНЫХ ЗАПРОСОВ\n")
            f.write("--------------------------------\n")
            for row in suspicious_patterns['attack_categories'][:15]:
                f.write(f"{row['count']:,} | {row['category']}\n")
            f.write("\n")

        if suspicious_patterns.get('top_suspicious_paths'):
            f.write("ТОП ПОДОЗРИТЕЛЬНЫХ URL\n")
            f.write("-----------------------\n")
            for path, count in suspicious_patterns['top_suspicious_paths'][:20]:
                f.write(f"{count:,} | {path}\n")
            f.write("\n")

        if load_analysis and load_analysis.get('high_load_periods'):
            f.write("НАГРУЗКА\n")
            f.write("--------\n")
            f.write(f"Периодов высокой нагрузки: {len(load_analysis['high_load_periods'])}\n")
            f.write(f"Порог нагрузки: {load_analysis.get('threshold', 0):.0f} запросов/{load_analysis.get('window_minutes', 15)}мин\n")
            if load_analysis.get('anomalies'):
                f.write(f"Аномалий нагрузки: {len(load_analysis['anomalies'])}\n")


def _json_safe(value):
    """Убирает datetime/set и длинные вложенности из AI context."""
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, set):
        return sorted(str(v) for v in value)
    if hasattr(value, 'strftime'):
        return value.strftime('%Y-%m-%d %H:%M:%S')
    return value


def _limit_rows(rows, limit):
    return _json_safe(list(rows or [])[:limit])


def build_ai_context(analyzer: DirectTrafficAnalyzer, bounce_analysis: dict, suspicious_patterns: dict, load_analysis: dict, investigation: dict, search_analyses: dict, page_analysis: dict = None) -> dict:
    """Собирает полный структурированный контекст для AI без сырых логов."""
    context = {
        'summary': {
            'Домен': analyzer.domain,
            'Источник домена': analyzer.domain_source,
            'Страница': getattr(analyzer, 'path_filter', None) or 'весь сайт',
            'Режим фильтра страницы': getattr(analyzer, 'path_mode', None) if getattr(analyzer, 'path_filter', None) else None,
            'Всего записей в логе': len(analyzer.entries),
            'Direct-хитов': bounce_analysis.get('total_direct_hits', bounce_analysis.get('total_direct', 0)),
            'Direct-сессий': _metric_count(bounce_analysis.get('direct_sessions', 0), bounce_analysis.get('bounce_rate_available', False)),
            'Сессий с отказом': _metric_count(bounce_analysis.get('bounce_sessions', 0), bounce_analysis.get('bounce_rate_available', False)),
            'Сессионный Bounce Rate (%)': _metric_rate(bounce_analysis.get('bounce_rate', 0), bounce_analysis.get('bounce_rate_available', False)),
            'Покрытие валидными IP (%)': f"{bounce_analysis.get('valid_ip_share', 100):.2f}%",
            'Сессионные метрики надёжны': 'да' if bounce_analysis.get('session_metrics_reliable', True) else 'нет',
            'Подозрительных IP': len(suspicious_patterns.get('suspicious_ips', [])),
            'Подозрительных запросов': suspicious_patterns.get('suspicious_request_count', 0),
            'Атрибуция по IP': 'да' if suspicious_patterns.get('ip_attribution_available') else 'нет',
            'IP из датацентров': len(suspicious_patterns.get('datacenter_ips', [])),
            'Аномалий нагрузки': len(load_analysis.get('anomalies', [])) if load_analysis else 0,
        },
        'bounce_analysis': {
            'daily_stats': _limit_rows(bounce_analysis.get('daily_stats', []), 30),
            'bounce_contribution': _json_safe((investigation or {}).get('bounce_contribution', {})),
        },
        'search_traffic': {},
        'page_traffic': _json_safe(page_analysis) if page_analysis else None,
        'suspicious_ips': _limit_rows(suspicious_patterns.get('suspicious_ips', []), 40),
        'suspicious_user_agents': _limit_rows(suspicious_patterns.get('suspicious_user_agents', []), 25),
        'country_stats': _json_safe([
            {'country': country, 'count': stats.get('count', 0), 'unique_ips': len(stats.get('ips', []))}
            for country, stats in suspicious_patterns.get('country_stats', {}).items()
        ]),
        'datacenter_ips': _limit_rows(suspicious_patterns.get('datacenter_ips', []), 40),
        'load_anomalies': _limit_rows((load_analysis or {}).get('anomalies', []), 30),
        'investigation': {
            'conclusion': (investigation or {}).get('conclusion', ''),
            'recommendations': _limit_rows((investigation or {}).get('recommendations', []), 40),
            'ua_recommendations': _limit_rows((investigation or {}).get('ua_recommendations', []), 25),
            'rules': _limit_rows((investigation or {}).get('rules', []), 20),
            'allowlist_notes': _limit_rows((investigation or {}).get('allowlist_notes', []), 20),
        },
        'security': {},
    }

    for engine_key, analysis in _normalize_search_analyses(search_analyses).items():
        engine_name = analysis.get('engine_name', engine_key.capitalize())
        context['summary'][f'Запросов с {engine_name} referer'] = _search_total(engine_key, analysis)
        context['summary'][f'Доля {engine_name} referer (%)'] = f"{_search_share(engine_key, analysis):.2f}%"
        context['summary'][f'Bounce Rate {engine_name}-трафика (%)'] = _metric_rate(
            analysis.get('bounce_rate', 0), analysis.get('bounce_rate_available', False)
        )
        context['search_traffic'][engine_key] = {
            'engine_name': engine_name,
            'total': _search_total(engine_key, analysis),
            'share': _search_share(engine_key, analysis),
            'sessions': analysis.get('sessions', 0),
            'bounces': analysis.get('bounces', 0),
            'bounce_rate': analysis.get('bounce_rate', 0),
            'top_urls': _limit_rows(analysis.get('top_urls', []), 20),
            'top_referers': _limit_rows(analysis.get('top_referers', []), 20),
            'top_ips': _limit_rows(analysis.get('top_ips', []), 20),
            'daily_stats': _limit_rows(analysis.get('daily_stats', []), 30),
        }

    security = (investigation or {}).get('security', {})
    context['security'] = {
        'mitre_matrix': _limit_rows(security.get('mitre_matrix', []), 20),
        'successful_sensitive': _limit_rows(security.get('successful_sensitive', []), 30),
        'payload_summary': _limit_rows(security.get('payload_summary', []), 20),
        'sensitive_summary': _limit_rows(security.get('sensitive_summary', []), 20),
        'campaigns': _limit_rows(security.get('campaigns', []), 20),
        'manual_checklist': _limit_rows(security.get('manual_checklist', []), 20),
        'iocs': _json_safe(security.get('iocs', {})),
    }
    return context


def _read_text_summary(path: Path, max_chars: int = 25000) -> str:
    """Читает txt-summary для AI (с обрезкой очень длинных файлов)."""
    text = path.read_text(encoding='utf-8', errors='ignore')
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n... [text summary truncated]"


def _is_path_report(path: Path) -> bool:
    """True для отчётов по конкретной странице (*_path_*_report_*)."""
    return '_path_' in path.stem


def _sibling_summary_for_excel(excel_path: Path) -> Path | None:
    """Ищет TXT summary с тем же timestamp, что и Excel-отчёт."""
    if not excel_path:
        return None
    stem = excel_path.stem
    if '_report_' in stem:
        candidate = excel_path.with_name(stem.replace('_report_', '_summary_', 1) + '.txt')
        if candidate.exists():
            return candidate
    return None


def _latest_report(files, *, path_report: bool | None = None) -> Path | None:
    """Самый свежий *_report_*.xlsx; path_report фильтрует page/full."""
    candidates = []
    for path in files:
        if path_report is True and not _is_path_report(path):
            continue
        if path_report is False and _is_path_report(path):
            continue
        candidates.append(path)
    if not candidates:
        return None
    return sorted(candidates, key=lambda p: p.stat().st_mtime, reverse=True)[0]


def resolve_ai_report_bundle(source_path: Path) -> dict:
    """Собирает полный отчёт + актуальный page-отчёт (если есть) для AI.

    Логика:
    - папка results/<domain>/ → latest full + latest path
    - path-Excel/TXT → этот page + latest full из той же папки
    - full-Excel/TXT → этот full + latest path из той же папки
    """
    source_path = Path(source_path)
    bundle = {
        'results_dir': None,
        'full_excel': None,
        'full_summary': None,
        'page_excel': None,
        'page_summary': None,
    }

    if source_path.is_dir():
        results_dir = source_path
        reports = list(results_dir.glob('*_report_*.xlsx'))
        if not reports:
            reports = list(results_dir.glob('*.xlsx'))
        bundle['results_dir'] = results_dir
        bundle['full_excel'] = _latest_report(reports, path_report=False)
        bundle['page_excel'] = _latest_report(reports, path_report=True)
    elif source_path.exists():
        results_dir = source_path.parent
        bundle['results_dir'] = results_dir
        reports = list(results_dir.glob('*_report_*.xlsx'))
        suffix = source_path.suffix.lower()

        if suffix == '.xlsx':
            if _is_path_report(source_path):
                bundle['page_excel'] = source_path
                bundle['full_excel'] = _latest_report(reports, path_report=False)
            else:
                bundle['full_excel'] = source_path
                bundle['page_excel'] = _latest_report(reports, path_report=True)
        elif suffix == '.txt':
            paired = None
            stem = source_path.stem
            if '_summary_' in stem:
                candidate = source_path.with_name(stem.replace('_summary_', '_report_', 1) + '.xlsx')
                if candidate.exists():
                    paired = candidate
            if paired and _is_path_report(paired):
                bundle['page_excel'] = paired
                bundle['page_summary'] = source_path
                bundle['full_excel'] = _latest_report(reports, path_report=False)
            elif paired:
                bundle['full_excel'] = paired
                bundle['full_summary'] = source_path
                bundle['page_excel'] = _latest_report(reports, path_report=True)
            else:
                # txt без пары — считаем full summary, ищем excel отдельно
                bundle['full_summary'] = source_path
                bundle['full_excel'] = _latest_report(reports, path_report=False)
                bundle['page_excel'] = _latest_report(reports, path_report=True)
        else:
            bundle['full_excel'] = source_path
            bundle['page_excel'] = _latest_report(reports, path_report=True)
    else:
        return bundle

    if bundle['full_excel'] and not bundle['full_summary']:
        bundle['full_summary'] = _sibling_summary_for_excel(bundle['full_excel'])
    if bundle['page_excel'] and not bundle['page_summary']:
        bundle['page_summary'] = _sibling_summary_for_excel(bundle['page_excel'])

    return bundle


def _compact_page_context(page_ctx: dict) -> dict:
    """Ужимает page-Excel context, чтобы не раздувать промпт."""
    return {
        'summary': page_ctx.get('summary') or {},
        'page_traffic': page_ctx.get('page_traffic'),
        'search_traffic': page_ctx.get('search_traffic') or {},
        'suspicious_ips': (page_ctx.get('suspicious_ips') or [])[:15],
        'suspicious_user_agents': (page_ctx.get('suspicious_user_agents') or [])[:10],
        'load_anomalies': (page_ctx.get('load_anomalies') or [])[:10],
        'investigation': {
            'conclusion': (page_ctx.get('investigation') or {}).get('conclusion', ''),
            'recommendations': ((page_ctx.get('investigation') or {}).get('recommendations') or [])[:15],
        },
    }


def build_ai_context_from_bundle(bundle: dict) -> tuple[dict, str, Path]:
    """Строит AI context: full site (+ page, если есть). Возвращает (context, source_label, results_dir)."""
    full_excel = bundle.get('full_excel')
    page_excel = bundle.get('page_excel')
    results_dir = bundle.get('results_dir')

    if not full_excel and not page_excel:
        raise FileNotFoundError('Не найден Excel-отчёт (полный или по странице)')

    sources = {}
    source_parts = []

    # База — полный сайт; если его нет, fallback на page
    if full_excel and full_excel.exists():
        context = load_excel_for_ai(str(full_excel))
        sources['full_excel'] = str(full_excel)
        source_parts.append(str(full_excel))
        results_dir = results_dir or full_excel.parent
        if bundle.get('full_summary') and Path(bundle['full_summary']).exists():
            attach_text_summary_to_context(context, summary_path=Path(bundle['full_summary']))
            sources['full_summary_txt'] = str(bundle['full_summary'])
            source_parts.append(str(bundle['full_summary']))
    else:
        context = load_excel_for_ai(str(page_excel))
        sources['page_excel'] = str(page_excel)
        source_parts.append(str(page_excel))
        results_dir = results_dir or page_excel.parent
        if bundle.get('page_summary') and Path(bundle['page_summary']).exists():
            attach_text_summary_to_context(context, summary_path=Path(bundle['page_summary']))
            sources['page_summary_txt'] = str(bundle['page_summary'])
            source_parts.append(str(bundle['page_summary']))
        context['sources'] = sources
        return context, ' + '.join(source_parts), results_dir

    # Дополняем актуальным page-анализом
    if page_excel and page_excel.exists():
        page_ctx = load_excel_for_ai(str(page_excel))
        context['page_report'] = _compact_page_context(page_ctx)
        # page_traffic на верхнем уровне удобен промптам
        if page_ctx.get('page_traffic') and not context.get('page_traffic'):
            context['page_traffic'] = page_ctx.get('page_traffic')
        sources['page_excel'] = str(page_excel)
        source_parts.append(str(page_excel))
        if bundle.get('page_summary') and Path(bundle['page_summary']).exists():
            page_txt = _read_text_summary(Path(bundle['page_summary']), max_chars=18000)
            context['text_summary_page'] = page_txt
            sources['page_summary_txt'] = str(bundle['page_summary'])
            source_parts.append(str(bundle['page_summary']))

    context['sources'] = sources
    context['analysis_scope'] = {
        'has_full_site_report': bool(full_excel),
        'has_page_report': bool(page_excel and page_excel.exists()),
        'note': (
            'Комбинированный анализ: полный сайт (security/suspicious IP) + '
            'актуальный отчёт по странице (page traffic), если он есть.'
        ),
    }
    return context, ' + '.join(source_parts), results_dir


def attach_text_summary_to_context(context: dict, summary_path: Path = None, summary_text: str = None) -> dict:
    """Добавляет текст summary-отчёта в AI context."""
    if summary_text is None and summary_path and summary_path.exists():
        summary_text = _read_text_summary(summary_path)
    if summary_text:
        context['text_summary'] = summary_text
        sources = context.get('sources') or {}
        if summary_path:
            sources['summary_txt'] = str(summary_path)
        context['sources'] = sources
    return context


def _parse_ai_report_sections(report_text: str) -> dict:
    """Режет единый Markdown-отчёт на секции по заголовкам # / ## ..."""
    text = (report_text or '').strip()
    if not text:
        return {'ОТЧЁТ': 'Пустой ответ от AI'}

    sections = {}
    current_title = 'ОТЧЁТ'
    current_lines = []

    for line in text.splitlines():
        heading = re.match(r'^#{1,3}\s+(.+)$', line.strip())
        if heading:
            if current_lines:
                sections[current_title] = '\n'.join(current_lines).strip()
            current_title = heading.group(1).strip() or 'Раздел'
            current_lines = []
        else:
            current_lines.append(line)

    if current_lines or current_title not in sections:
        sections[current_title] = '\n'.join(current_lines).strip()

    if len(sections) == 1 and list(sections.keys())[0] == 'ОТЧЁТ' and not re.search(r'(?m)^#{1,3}\s+', text):
        return {'Профессиональный отчёт': text}
    return sections

def _generate_ai_sections(ai: GigaChatAnalyzer, context: dict) -> dict:
    """Один профессиональный отчёт → секции для TXT/PDF (без 5 повторяющихся вызовов)."""
    report = ai.generate_professional_report(context)
    return _parse_ai_report_sections(report)


def _write_ai_text_report(output_path: Path, source: str, sections: dict) -> None:
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write("AI PROFESSIONAL ANALYSIS REPORT\n")
        f.write("================================\n")
        f.write(f"Источник данных: {source}\n\n")
        for title, content in sections.items():
            f.write(f"# {title}\n")
            f.write("-" * (len(title) + 2) + "\n")
            f.write(str(content).strip() + "\n\n")


def run_ai_from_results(source_path: str, auth_key: str, cfg: Config) -> None:
    """AI-анализ по готовым результатам: полный отчёт + актуальный page-отчёт."""
    bundle = resolve_ai_report_bundle(Path(source_path))
    if not bundle.get('full_excel') and not bundle.get('page_excel'):
        print(f"Ошибка: не найден Excel-отчёт рядом с {source_path}")
        print("Укажите *.xlsx, *_summary_*.txt или папку results/<domain>/")
        sys.exit(1)

    print("AI-анализ по результатам проекта")
    if bundle.get('full_excel'):
        print(f"  Full Excel: {bundle['full_excel']}")
        if bundle.get('full_summary'):
            print(f"  Full TXT:   {bundle['full_summary']}")
    else:
        print("  Full Excel: не найден")
    if bundle.get('page_excel'):
        print(f"  Page Excel: {bundle['page_excel']}")
        if bundle.get('page_summary'):
            print(f"  Page TXT:   {bundle['page_summary']}")
    else:
        print("  Page Excel: не найден (только полный анализ)")

    try:
        context, source_label, results_dir = build_ai_context_from_bundle(bundle)
    except FileNotFoundError as exc:
        print(f"Ошибка: {exc}")
        sys.exit(1)

    ai = GigaChatAnalyzer(auth_key=auth_key, model=cfg.get('ai.model'))
    sections = _generate_ai_sections(ai, context)

    results_dir = Path(results_dir)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    domain_guess = results_dir.name
    scope = 'combined' if bundle.get('full_excel') and bundle.get('page_excel') else (
        'page' if bundle.get('page_excel') and not bundle.get('full_excel') else 'full'
    )
    ai_report_file = results_dir / f"{domain_guess}_ai_{scope}_{timestamp}.txt"

    _write_ai_text_report(ai_report_file, source_label, sections)
    ai_pdf_file = ai_report_file.with_suffix('.pdf')
    AiPdfReporter(ai_pdf_file).generate(
        sections,
        source=source_label,
        domain=results_dir.name,
    )

    print(f"AI-отчёт сохранён: {ai_report_file}")
    print(f"AI PDF отчёт сохранён: {ai_pdf_file}")


# backward-compatible alias
def run_ai_from_excel(excel_path: str, auth_key: str, cfg: Config) -> None:
    run_ai_from_results(excel_path, auth_key, cfg)


def export_iocs(results_dir: Path, domain_slug: str, timestamp: str, investigation: dict) -> Path:
    """Экспортирует IOC и готовые правила отдельными файлами для админа/SOC."""
    export_dir = results_dir / f"{domain_slug}_iocs_{timestamp}"
    export_dir.mkdir(parents=True, exist_ok=True)

    security = investigation.get('security', {})
    iocs = security.get('iocs', {})
    files = {
        'blocklist_ips.txt': iocs.get('block_ips', []),
        'monitor_ips.txt': iocs.get('monitor_ips', []),
        'suspicious_user_agents.txt': iocs.get('user_agents', []),
        'suspicious_paths.txt': iocs.get('paths', []),
    }
    for filename, rows in files.items():
        with open(export_dir / filename, 'w', encoding='utf-8') as f:
            for row in rows:
                f.write(str(row) + '\n')

    nginx_rules = []
    iptables_rules = []
    for rule in investigation.get('rules', []):
        if rule.get('type') == 'nginx deny':
            nginx_rules.append(rule.get('rule', ''))
        elif rule.get('type') == 'iptables':
            iptables_rules.append(rule.get('rule', ''))
        elif rule.get('type', '').startswith('nginx'):
            nginx_rules.append(rule.get('rule', ''))

    with open(export_dir / 'nginx_security_rules.conf', 'w', encoding='utf-8') as f:
        f.write('\n\n'.join(nginx_rules))
        f.write('\n')

    with open(export_dir / 'iptables_drop.sh', 'w', encoding='utf-8') as f:
        f.write('#!/bin/sh\n')
        f.write('\n'.join(iptables_rules))
        f.write('\n')

    with open(export_dir / 'ioc_summary.md', 'w', encoding='utf-8') as f:
        f.write(f"# IOC Summary: {domain_slug}\n\n")
        f.write(investigation.get('conclusion', '') + "\n\n")
        f.write("## MITRE / Kill Chain\n\n")
        for row in security.get('mitre_matrix', [])[:20]:
            f.write(f"- {row['stage']} ({row['mitre_tactic']}): {row['events']} events, risk={row['risk']}\n")
        f.write("\n## Possible Successful Sensitive Requests\n\n")
        for row in security.get('successful_sensitive', [])[:30]:
            f.write(f"- {row['time'].strftime('%Y-%m-%d %H:%M:%S')} {row['ip']} {row['status']} {row['risk']} {row['url']}\n")

    return export_dir


def run_error_analysis(args, cfg: Config) -> None:
    """Запускает отдельный анализ nginx/php error-логов."""
    start_date = datetime.strptime(args.start_date, '%Y-%m-%d') if args.start_date else None
    end_date = datetime.strptime(args.end_date, '%Y-%m-%d').replace(hour=23, minute=59, second=59) if args.end_date else None

    analyzer = ErrorLogAnalyzer(
        log_path=args.log_path,
        domain=args.domain,
        start_date=start_date,
        end_date=end_date,
    )
    analyzer.parse_logs()
    analyzer.ensure_domain()
    analysis = analyzer.analyze()

    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    domain_slug = analyzer._slugify_filename(analyzer.domain or 'site')
    results_dir = Path("results") / domain_slug
    results_dir.mkdir(parents=True, exist_ok=True)
    print(f"\nРезультаты error-анализа будут сохранены в папку: {results_dir}")

    report_file_excel = results_dir / f"{domain_slug}_error_report_{timestamp}.xlsx"
    ErrorExcelReporter(str(report_file_excel)).generate(analysis)

    summary_file_txt = results_dir / f"{domain_slug}_error_summary_{timestamp}.txt"
    write_error_text_summary(summary_file_txt, analyzer, analysis)
    print(f"Краткий error txt-отчёт сохранён: {summary_file_txt}")


def main():
    parser = argparse.ArgumentParser(description='Log Analyzer Pro')
    parser.add_argument('log_path', nargs='?', help='Path to access.log or directory (не нужен для --ai-report)')
    parser.add_argument('--mode', choices=['access', 'error'], default='access', help='Режим анализа: access-логи или error-логи')
    parser.add_argument('--error-analysis', action='store_true', help='Alias для --mode error')
    parser.add_argument('--domain', default='auto', help='Target domain')
    parser.add_argument('--start-date', help='YYYY-MM-DD')
    parser.add_argument('--end-date', help='YYYY-MM-DD')
    parser.add_argument(
        '--path',
        metavar='PATH',
        help='Анализ только по странице/пути (например /catalog/items/foo/ или полный URL)',
    )
    parser.add_argument(
        '--path-mode',
        choices=['prefix', 'exact', 'contains'],
        default='prefix',
        help='Как сопоставлять --path: prefix (по умолчанию), exact или contains',
    )
    parser.add_argument('--config', help='Path to config.yaml')
    parser.add_argument('--no-geoip', action='store_true', help='Disable GeoIP')
    parser.add_argument('--ai', action='store_true', help='Enable AI analysis (requires auth_key in config or args)')
    parser.add_argument('--ai-report', metavar='PATH', help='AI по готовым результатам: Excel, TXT summary или папка results/<domain>/')
    parser.add_argument('--auth-key', help='GigaChat auth key')
    parser.add_argument('--model', help='GigaChat model (e.g. GigaChat, GigaChat-Light)')
    parser.add_argument('--format', choices=['excel', 'html', 'pdf', 'all'], default='excel', help='Report format')
    parser.add_argument('--max-entries', type=int, default=None, metavar='N', help='Макс. число записей для анализа (для больших логов задайте и используйте --start-date/--end-date по частям)')
    parser.add_argument('--no-cache', action='store_true', help='Не сохранять распознанные логи на диск; каждый запуск парсит заново')
    parser.add_argument('--cache-dir', default=None, metavar='DIR', help='Папка кэша (по умолчанию: <лог_директория>/.log_analyz_cache)')
    parser.add_argument('--geoip-db', default=None, metavar='PATH', help='Путь к локальной базе MaxMind GeoLite2 (.mmdb)')
    parser.add_argument('--geoip-cache', default=None, metavar='PATH', help='Путь к файлу SQLite-кэша GeoIP (по умолчанию: <папка_кэша>/geoip_cache.db)')

    
    args = parser.parse_args()
    
    # Режим AI по готовому Excel-отчёту (без парсинга логов)
    if args.ai_report:
        cfg = Config(args.config)
        if args.auth_key:
            cfg.config['ai']['auth_key'] = args.auth_key
        if args.model:
            cfg.config['ai']['model'] = args.model
        auth_key = args.auth_key or cfg.get('ai.auth_key')
        if not auth_key:
            print("Ошибка: для AI-анализа укажите --auth-key или auth_key в config")
            sys.exit(1)
        run_ai_from_results(args.ai_report, auth_key, cfg)
        return
    
    if not args.log_path:
        print("Ошибка: укажите путь к логам (файл или папка)")
        sys.exit(1)
    
    # Init config
    cfg = Config(args.config)
    
    # Override config with args
    if args.no_geoip:
        cfg.config['geoip']['enabled'] = False
    
    if args.auth_key:
        cfg.config['ai']['auth_key'] = args.auth_key
    if args.model:
        cfg.config['ai']['model'] = args.model

    if args.error_analysis:
        args.mode = 'error'

    if args.mode == 'error':
        run_error_analysis(args, cfg)
        return
    
    start_date = datetime.strptime(args.start_date, '%Y-%m-%d') if args.start_date else None
    end_date = datetime.strptime(args.end_date, '%Y-%m-%d').replace(hour=23, minute=59, second=59) if args.end_date else None
    
    # Run Analysis
    analyzer = DirectTrafficAnalyzer(
        log_path=args.log_path,
        domain=args.domain,
        start_date=start_date,
        end_date=end_date,
        use_geoip=cfg.get('geoip.enabled'),
        max_entries=args.max_entries,
        use_cache=not args.no_cache,
        cache_dir=args.cache_dir,
        path_filter=args.path,
        path_mode=args.path_mode,
        geoip_db=args.geoip_db or cfg.get('geoip.mmdb_path'),
        geoip_cache=args.geoip_cache or cfg.get('geoip.cache_db'),
    )
    
    analyzer.parse_logs()
    analyzer.ensure_domain()
    analyzer.identify_direct_traffic()
    search_analyses = analyzer.analyze_all_search_engines()
    google_analysis = search_analyses.get('google')
    yandex_analysis = search_analyses.get('yandex')
    bounce_analysis = analyzer.analyze_bounce_rate()
    suspicious_patterns = analyzer.find_suspicious_patterns(bounce_analysis)
    page_analysis = analyzer.analyze_page_traffic()
    
    # Load analysis
    load_analysis = analyzer.analyze_load_periods(
        window_minutes=cfg.get('analyzer.load_window_minutes'),
        threshold_percentile=cfg.get('analyzer.load_threshold_percentile')
    )
    investigation = analyzer.build_investigation_report(bounce_analysis, suspicious_patterns, load_analysis)
    
    analyzer.print_summary(
        bounce_analysis,
        suspicious_patterns,
        load_analysis,
        search_analyses=search_analyses,
        page_analysis=page_analysis,
    )
    
    # Generate Report
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    domain_slug = analyzer._slugify_filename(analyzer.domain or 'site')
    report_prefix = domain_slug
    if analyzer.path_filter:
        path_slug = analyzer._slugify_filename(analyzer.path_filter)[:80] or 'page'
        report_prefix = f"{domain_slug}_path_{path_slug}"
    
    # Create results directory
    results_dir = Path("results") / domain_slug
    results_dir.mkdir(parents=True, exist_ok=True)
    print(f"\nРезультаты будут сохранены в папку: {results_dir}")
    
    report_file_excel = results_dir / f"{report_prefix}_report_{timestamp}.xlsx"
    
    formats = [args.format] if args.format != 'all' else ['excel', 'html', 'pdf']
    
    summary_extra = {}
    if analyzer.path_filter:
        summary_extra['Страница'] = analyzer.path_filter
        summary_extra['Режим фильтра страницы'] = analyzer.path_mode
    if page_analysis:
        summary_extra.update({
            'Хитов на странице': page_analysis['total_hits'],
            'Уникальных IP на странице': page_analysis['unique_ips'],
            'Хитов на IP': page_analysis['hits_per_ip'],
            'Referer empty (%)': page_analysis['referer_breakdown']['empty_share'],
            'Referer Google (%)': page_analysis['referer_breakdown']['google_share'],
            'Referer Yandex (%)': page_analysis['referer_breakdown']['yandex_share'],
            'Referer other (%)': page_analysis['referer_breakdown']['other_share'],
            'Bot-like UA (%)': page_analysis['bot_share'],
            'Пустой UA (%)': page_analysis['empty_ua_share'],
        })
    summary_extra = summary_extra or None

    if 'excel' in formats:
        # Convert path to string for compatibility with openpyxl/pandas if needed, though pathlib usually works
        reporter = ExcelReporter(str(report_file_excel))
        reporter.generate(
            bounce_analysis,
            suspicious_patterns,
            load_analysis,
            summary_extra=summary_extra,
            investigation=investigation,
            google_analysis=google_analysis,
            yandex_analysis=yandex_analysis,
            search_analyses=search_analyses,
            page_analysis=page_analysis,
        )
        
    if 'html' in formats:
        reporter = HtmlReporter(str(report_file_excel))
        reporter.generate(
            bounce_analysis,
            suspicious_patterns,
            load_analysis,
            summary_extra=summary_extra,
            investigation=investigation,
            google_analysis=google_analysis,
            yandex_analysis=yandex_analysis,
            search_analyses=search_analyses,
        )

    if 'pdf' in formats:
        reporter = PdfReporter(str(report_file_excel))
        reporter.generate(
            bounce_analysis,
            suspicious_patterns,
            load_analysis,
            investigation=investigation,
            summary_extra=summary_extra,
            search_analyses=search_analyses,
        )

    # Краткий итоговый txt-отчёт
    summary_file_txt = results_dir / f"{report_prefix}_summary_{timestamp}.txt"
    write_text_summary(
        summary_file_txt,
        analyzer,
        bounce_analysis,
        suspicious_patterns,
        load_analysis,
        investigation,
        search_analyses=search_analyses,
        page_analysis=page_analysis,
    )
    print(f"Краткий txt-отчёт сохранён: {summary_file_txt}")

    ioc_dir = export_iocs(results_dir, report_prefix, timestamp, investigation)
    print(f"IOC и правила сохранены: {ioc_dir}")
    
    # AI Analysis: полный отчёт + актуальный page-отчёт из results/
    if args.ai or cfg.get('ai.enabled'):
        auth_key = cfg.get('ai.auth_key')
        if not auth_key:
            print("AI analysis skipped: No auth_key provided")
        else:
            print("\nAI-анализ по результатам (full + page, если есть)...")
            bundle = resolve_ai_report_bundle(results_dir)
            if bundle.get('full_excel'):
                print(f"  Full Excel: {bundle['full_excel']}")
            if bundle.get('page_excel'):
                print(f"  Page Excel: {bundle['page_excel']}")
            try:
                context, source_label, _ = build_ai_context_from_bundle(bundle)
            except FileNotFoundError:
                # fallback на только что сгенерированный отчёт текущего запуска
                context = build_ai_context(
                    analyzer,
                    bounce_analysis,
                    suspicious_patterns,
                    load_analysis,
                    investigation,
                    search_analyses,
                    page_analysis=page_analysis,
                )
                context['sources'] = {
                    'excel': str(report_file_excel),
                    'summary_txt': str(summary_file_txt),
                }
                attach_text_summary_to_context(context, summary_path=summary_file_txt)
                source_label = f"{report_file_excel} + {summary_file_txt}"

            ai = GigaChatAnalyzer(auth_key=auth_key, model=cfg.get('ai.model'))
            sections = _generate_ai_sections(ai, context)

            scope = 'combined' if bundle.get('full_excel') and bundle.get('page_excel') else 'full'
            ai_report_file = results_dir / f"{domain_slug}_ai_{scope}_{timestamp}.txt"
            _write_ai_text_report(ai_report_file, source_label, sections)
            ai_pdf_file = ai_report_file.with_suffix('.pdf')
            AiPdfReporter(ai_pdf_file).generate(
                sections,
                source=source_label,
                domain=domain_slug,
            )

            print(f"AI-отчёт сохранён: {ai_report_file}")
            print(f"AI PDF отчёт сохранён: {ai_pdf_file}")

if __name__ == '__main__':
    main()
