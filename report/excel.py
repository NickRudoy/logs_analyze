
import pandas as pd
from datetime import datetime
from pathlib import Path


def _safe_int(val, default=0):
    """Безопасное преобразование в int (pandas NaN/NA → default)."""
    if pd.isna(val):
        return default
    try:
        return int(float(val))
    except (ValueError, TypeError):
        return default


def _safe_str(val, default=''):
    """Безопасное преобразование в str."""
    if pd.isna(val):
        return default
    return str(val).strip() or default


def _normalize_search_analyses(search_analyses=None, google_analysis=None, yandex_analysis=None):
    """Возвращает поисковые срезы в едином формате для отчетов."""
    if search_analyses is not None:
        return {k: v for k, v in search_analyses.items() if v}
    result = {}
    if google_analysis:
        result['google'] = google_analysis
    if yandex_analysis:
        result['yandex'] = yandex_analysis
    return result


def _search_total(engine_key, analysis):
    return analysis.get('total', analysis.get(f'total_{engine_key}', 0))


def _search_share(engine_key, analysis):
    return analysis.get('share', analysis.get(f'{engine_key}_share', 0))


def _rate_or_na(value, available=True):
    return f"{value:.2f}%" if available else "н/д"


def _count_or_na(value, available=True):
    return value if available else "н/д"


def load_excel_for_ai(excel_path: str) -> dict:
    """Загружает данные из Excel-отчёта для передачи в AI анализатор.
    
    AI-отчёт строится на основании таблицы (Excel), а не сырых логов — 
    это проще и позволяет генерировать AI-отчёт по уже готовому отчёту.
    """
    excel_path = Path(excel_path)
    if not excel_path.exists():
        raise FileNotFoundError(f"Файл не найден: {excel_path}")
    
    xl = pd.ExcelFile(excel_path)
    
    context = {
        'summary': {},
        'suspicious_ips': [],
        'suspicious_user_agents': [],
        'country_stats': [],
        'datacenter_ips': [],
        'load_anomalies': [],
        'search_traffic': {},
        'page_traffic': None,
        'investigation': {
            'conclusion': '',
            'recommendations': [],
            'ua_recommendations': [],
            'rules': [],
            'allowlist_notes': []
        },
        'security': {
            'mitre_matrix': [],
            'successful_sensitive': [],
            'payload_summary': [],
            'sensitive_summary': [],
            'campaigns': [],
            'manual_checklist': []
        }
    }
    
    # Сводка
    if 'Сводка' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Сводка')
        if 'Метрика' in df.columns and 'Значение' in df.columns:
            for _, row in df.iterrows():
                m, v = row['Метрика'], row['Значение']
                context['summary'][str(m)] = v
            # Прямых заходов = отказов + не отказов
            direct = context['summary'].get('Прямых заходов')
            bounces = context['summary'].get('Отказов')
            non_bounces = context['summary'].get('Не отказов')
            if direct is not None or (bounces is not None and non_bounces is not None):
                total = direct if direct is not None else (int(bounces or 0) + int(non_bounces or 0))
                context['summary']['Всего записей в логе'] = total
    
    if 'Страница сводка' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Страница сводка')
        page = {}
        if 'Метрика' in df.columns and 'Значение' in df.columns:
            for _, row in df.iterrows():
                page[str(row['Метрика'])] = row['Значение']
        context['page_traffic'] = {
            'summary': page,
            'top_ips': [],
            'top_referers': [],
            'top_user_agents': [],
            'status_codes': [],
        }
        if 'Страница IP' in xl.sheet_names:
            df = pd.read_excel(xl, sheet_name='Страница IP')
            for _, row in df.iterrows():
                context['page_traffic']['top_ips'].append({
                    'ip': _safe_str(row.get('IP')),
                    'count': _safe_int(row.get('Запросов')),
                })
        if 'Страница referers' in xl.sheet_names:
            df = pd.read_excel(xl, sheet_name='Страница referers')
            for _, row in df.iterrows():
                context['page_traffic']['top_referers'].append({
                    'referer': _safe_str(row.get('Referer')),
                    'count': _safe_int(row.get('Запросов')),
                })
        if 'Страница UA' in xl.sheet_names:
            df = pd.read_excel(xl, sheet_name='Страница UA')
            for _, row in df.iterrows():
                context['page_traffic']['top_user_agents'].append({
                    'user_agent': _safe_str(row.get('User-Agent')),
                    'count': _safe_int(row.get('Запросов')),
                })
        if 'Страница статусы' in xl.sheet_names:
            df = pd.read_excel(xl, sheet_name='Страница статусы')
            for _, row in df.iterrows():
                context['page_traffic']['status_codes'].append({
                    'status': _safe_str(row.get('Статус')),
                    'count': _safe_int(row.get('Запросов')),
                })

    # Подозрительные IP
    if 'Подозрительные IP' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Подозрительные IP')
        for _, row in df.iterrows():
            reasons_raw = row.get('Причины', '')
            reasons = str(reasons_raw).split('; ') if pd.notna(reasons_raw) and str(reasons_raw).strip() else []
            context['suspicious_ips'].append({
                'ip': _safe_str(row.get('IP'), ''),
                'country': _safe_str(row.get('Страна'), 'Unknown'),
                'country_code': _safe_str(row.get('Код страны'), 'XX'),
                'city': _safe_str(row.get('Город'), 'Unknown'),
                'isp': _safe_str(row.get('Провайдер'), 'Unknown'),
                'ip_type': _safe_str(row.get('Тип IP'), 'Unknown'),
                'is_datacenter': _safe_str(row.get('Датацентр'), 'Нет').lower() == 'да',
                'bounce_count': _safe_int(row.get('Количество отказов')),
                'unique_urls': _safe_int(row.get('Уникальных URL')),
                'unique_user_agents': _safe_int(row.get('Уникальных User-Agent')),
                'user_agents': [_safe_str(row.get('User-Agent'))[:200]],
                'score': _safe_int(row.get('Оценка подозрительности')),
                'reasons': reasons
            })
    
    # Статистика по странам
    if 'Статистика по странам' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Статистика по странам')
        for _, row in df.iterrows():
            context['country_stats'].append({
                'country': _safe_str(row.get('Страна')),
                'count': _safe_int(row.get('Количество отказов')),
                'ips': []  # пустой список (set не сериализуется в JSON)
            })
    
    # IP из датацентров
    if 'IP из датацентров' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='IP из датацентров')
        for _, row in df.iterrows():
            context['datacenter_ips'].append({
                'ip': _safe_str(row.get('IP')),
                'country': _safe_str(row.get('Страна'), 'Unknown'),
                'isp': _safe_str(row.get('Провайдер'), 'Unknown'),
                'bounce_count': _safe_int(row.get('Количество отказов'))
            })
    
    # Аномалии нагрузки
    if 'Аномалии нагрузки' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Аномалии нагрузки')
        for _, row in df.iterrows():
            err_str = _safe_str(row.get('Процент ошибок'), '0').replace('%', '').replace(',', '.')
            try:
                error_rate = float(err_str) if err_str else 0.0
            except ValueError:
                error_rate = 0.0
            reasons_raw = row.get('Причины аномалии', '')
            reasons = str(reasons_raw).split('; ') if pd.notna(reasons_raw) and str(reasons_raw).strip() else []
            context['load_anomalies'].append({
                'period_start': row.get('Начало периода'),
                'period_end': row.get('Конец периода'),
                'request_count': _safe_int(row.get('Количество запросов')),
                'unique_ips': _safe_int(row.get('Уникальных IP')),
                'error_rate': error_rate,
                'reasons': reasons,
                'top_ips': {},
                'top_urls': {}
            })

    # Поисковый трафик: Google/Yandex листы имеют одинаковую структуру.
    for engine_name in ('Google', 'Yandex'):
        engine_key = engine_name.lower()
        daily_sheet = f'{engine_name} по датам'
        traffic = {
            'engine_name': engine_name,
            'daily_stats': [],
            'top_urls': [],
            'top_referers': [],
            'top_ips': [],
            'total': 0,
            'share': 0.0,
            'sessions': 0,
            'bounces': 0,
            'bounce_rate': 0.0,
        }
        if daily_sheet in xl.sheet_names:
            df = pd.read_excel(xl, sheet_name=daily_sheet)
            request_col = f'Запросов с {engine_name} referer'
            share_col = f'Доля {engine_name} referer (%)'
            bounce_col = f'Отказов {engine_name}-трафика'
            rate_col = f'Bounce Rate {engine_name}-трафика (%)'
            for _, row in df.iterrows():
                share_raw = _safe_str(row.get(share_col), '0').replace('%', '').replace(',', '.')
                rate_raw = _safe_str(row.get(rate_col), '0').replace('%', '').replace(',', '.')
                try:
                    share = float(share_raw)
                except ValueError:
                    share = 0.0
                try:
                    rate = float(rate_raw)
                except ValueError:
                    rate = 0.0
                requests = _safe_int(row.get(request_col))
                bounces = _safe_int(row.get(bounce_col))
                traffic['daily_stats'].append({
                    'date': _safe_str(row.get('Дата')),
                    'total_requests': _safe_int(row.get('Всего запросов')),
                    f'{engine_key}_requests': requests,
                    f'{engine_key}_share': share,
                    'search_requests': requests,
                    'search_share': share,
                    'bounces': bounces,
                    'bounce_rate': rate,
                })
                traffic['total'] += requests
                traffic['bounces'] += bounces
            if traffic['total']:
                total_requests = sum(row.get('total_requests', 0) for row in traffic['daily_stats'])
                traffic['share'] = (traffic['total'] / total_requests * 100) if total_requests else 0.0
                traffic['bounce_rate'] = traffic['bounces'] / traffic['total'] * 100
                traffic[f'total_{engine_key}'] = traffic['total']
                traffic[f'{engine_key}_share'] = traffic['share']

        if f'{engine_name} URL' in xl.sheet_names:
            df = pd.read_excel(xl, sheet_name=f'{engine_name} URL')
            traffic['top_urls'] = [
                (_safe_str(row.get('URL')), _safe_int(row.get('Количество запросов')))
                for _, row in df.iterrows()
            ]
        if f'{engine_name} referers' in xl.sheet_names:
            df = pd.read_excel(xl, sheet_name=f'{engine_name} referers')
            traffic['top_referers'] = [
                (_safe_str(row.get('Referer')), _safe_int(row.get('Количество запросов')))
                for _, row in df.iterrows()
            ]
        if f'{engine_name} IP' in xl.sheet_names:
            df = pd.read_excel(xl, sheet_name=f'{engine_name} IP')
            traffic['top_ips'] = [
                (_safe_str(row.get('IP')), _safe_int(row.get('Количество запросов')))
                for _, row in df.iterrows()
            ]
        if traffic['total'] or traffic['top_urls'] or traffic['top_referers']:
            context['search_traffic'][engine_key] = traffic

    # Investigation/security листы для более доказательного AI-отчета.
    if 'Заключение' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Заключение')
        if not df.empty:
            context['investigation']['conclusion'] = _safe_str(df.iloc[0].get('Заключение'))

    if 'Рекомендации IP' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Рекомендации IP')
        for _, row in df.iterrows():
            context['investigation']['recommendations'].append({
                'ip': _safe_str(row.get('IP')),
                'action': _safe_str(row.get('Действие')),
                'severity': _safe_str(row.get('Критичность')),
                'bounce_count': _safe_int(row.get('Отказов')),
                'score': _safe_int(row.get('Score')),
                'country': _safe_str(row.get('Страна')),
                'isp': _safe_str(row.get('Провайдер')),
                'is_datacenter': _safe_str(row.get('Датацентр')).lower() == 'да',
                'attack_categories': _safe_str(row.get('Категории атак')),
                'reason': _safe_str(row.get('Причина')),
                'sample_urls': _safe_str(row.get('Примеры URL')),
            })

    if 'Рекомендации UA' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Рекомендации UA')
        for _, row in df.iterrows():
            context['investigation']['ua_recommendations'].append({
                'user_agent': _safe_str(row.get('User-Agent')),
                'action': _safe_str(row.get('Действие')),
                'bounce_count': _safe_int(row.get('Отказов')),
                'unique_ips': _safe_int(row.get('Уникальных IP')),
                'attack_categories': _safe_str(row.get('Категории атак')),
                'sample_ips': _safe_str(row.get('Примеры IP')),
                'sample_urls': _safe_str(row.get('Примеры URL')),
            })

    if 'Готовые правила' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Готовые правила')
        for _, row in df.iterrows():
            context['investigation']['rules'].append({
                'type': _safe_str(row.get('Тип')),
                'description': _safe_str(row.get('Описание')),
                'rule': _safe_str(row.get('Правило')),
            })

    if 'Не блокировать' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Не блокировать')
        for _, row in df.iterrows():
            context['investigation']['allowlist_notes'].append({
                'item': _safe_str(row.get('Объект')),
                'action': _safe_str(row.get('Действие')),
                'note': _safe_str(row.get('Комментарий')),
            })

    if 'Матрица угроз' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Матрица угроз')
        for _, row in df.iterrows():
            context['security']['mitre_matrix'].append({
                'stage': _safe_str(row.get('Стадия')),
                'mitre_tactic': _safe_str(row.get('MITRE tactic')),
                'technique': _safe_str(row.get('Technique')),
                'events': _safe_int(row.get('Событий')),
                'evidence': _safe_str(row.get('Доказательства')),
                'risk': _safe_str(row.get('Риск')),
            })

    if 'Возможные успехи' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Возможные успехи')
        for _, row in df.iterrows():
            context['security']['successful_sensitive'].append({
                'time': _safe_str(row.get('Время')),
                'ip': _safe_str(row.get('IP')),
                'status': _safe_int(row.get('Статус')),
                'method': _safe_str(row.get('Метод')),
                'url': _safe_str(row.get('URL')),
                'category': _safe_str(row.get('Категория')),
                'risk': _safe_str(row.get('Риск')),
                'interpretation': _safe_str(row.get('Интерпретация')),
                'user_agent': _safe_str(row.get('User-Agent')),
                'note': _safe_str(row.get('Комментарий')),
            })

    if 'Payload summary' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Payload summary')
        for _, row in df.iterrows():
            context['security']['payload_summary'].append({
                'payload_type': _safe_str(row.get('Payload')),
                'count': _safe_int(row.get('Количество')),
            })

    if 'Sensitive summary' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Sensitive summary')
        for _, row in df.iterrows():
            context['security']['sensitive_summary'].append({
                'category': _safe_str(row.get('Категория')),
                'count': _safe_int(row.get('Количество')),
            })

    if 'Кампании' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Кампании')
        for _, row in df.iterrows():
            context['security']['campaigns'].append({
                'period_start': _safe_str(row.get('Начало часа')),
                'request_count': _safe_int(row.get('Запросов')),
                'unique_ips': _safe_int(row.get('Уникальных IP')),
                'top_ips': _safe_str(row.get('Топ IP')),
                'top_categories': _safe_str(row.get('Категории')),
                'payloads': _safe_str(row.get('Payload')),
                'sample_urls': _safe_str(row.get('Примеры URL')),
            })

    if 'Чеклист проверки' in xl.sheet_names:
        df = pd.read_excel(xl, sheet_name='Чеклист проверки')
        for _, row in df.iterrows():
            context['security']['manual_checklist'].append({
                'priority': _safe_str(row.get('Приоритет')),
                'check': _safe_str(row.get('Проверка')),
                'why': _safe_str(row.get('Зачем')),
                'how': _safe_str(row.get('Как проверить')),
            })
    
    return context


class ExcelReporter:
    """Генератор отчетов в Excel"""
    
    def __init__(self, output_path):
        self.output_path = output_path
        
    def generate(self, bounce_analysis, suspicious_patterns, load_analysis=None, summary_extra=None, investigation=None, google_analysis=None, yandex_analysis=None, search_analyses=None, page_analysis=None):
        """Генерирует Excel отчет"""
        print(f"\nГенерация отчета: {self.output_path}")
        search_analyses = _normalize_search_analyses(search_analyses, google_analysis, yandex_analysis)
        
        with pd.ExcelWriter(self.output_path, engine='openpyxl') as writer:
            # Сводка
            bounce_available = bounce_analysis.get('bounce_rate_available', False)
            summary_data = {
                'Метрика': [
                    'Direct-хитов',
                    'Прямых сессий',
                    'Сессий с отказом',
                    'Сессий без отказа',
                    'Сессионный Bounce Rate (%)',
                    'Покрытие валидными IP (%)',
                    'Сессионные метрики надёжны',
                    'Подозрительных запросов',
                    'Подозрительных запросов без IP',
                    'Атрибуция атак по IP доступна',
                ],
                'Значение': [
                    bounce_analysis.get('total_direct_hits', bounce_analysis['total_direct']),
                    _count_or_na(bounce_analysis.get('direct_sessions', 0), bounce_available),
                    _count_or_na(bounce_analysis.get('bounce_sessions', 0), bounce_available),
                    _count_or_na(bounce_analysis['non_bounces'], bounce_available),
                    _rate_or_na(bounce_analysis['bounce_rate'], bounce_available),
                    f"{bounce_analysis.get('valid_ip_share', 100):.2f}%",
                    'Да' if bounce_analysis.get('session_metrics_reliable', True) else 'Нет',
                    suspicious_patterns.get('suspicious_request_count', 0),
                    suspicious_patterns.get('suspicious_requests_without_valid_ip', 0),
                    'Да' if suspicious_patterns.get('ip_attribution_available') else 'Нет',
                ]
            }

            for engine_key, analysis in search_analyses.items():
                engine_name = analysis.get('engine_name', engine_key.capitalize())
                summary_data['Метрика'].extend([
                    f'Запросов с {engine_name} referer',
                    f'Доля {engine_name} referer (%)',
                    f'{engine_name}-сессий',
                    f'Отказов {engine_name}-трафика',
                    f'Bounce Rate {engine_name}-трафика (%)',
                ])
                summary_data['Значение'].extend([
                    _search_total(engine_key, analysis),
                    f"{_search_share(engine_key, analysis):.2f}%",
                    _count_or_na(analysis.get('sessions', 0), analysis.get('bounce_rate_available', False)),
                    _count_or_na(analysis.get('bounces', 0), analysis.get('bounce_rate_available', False)),
                    _rate_or_na(analysis.get('bounce_rate', 0), analysis.get('bounce_rate_available', False)),
                ])
            
            if summary_extra:
                for k, v in summary_extra.items():
                    summary_data['Метрика'].append(k)
                    summary_data['Значение'].append(v)
            
            pd.DataFrame(summary_data).to_excel(writer, sheet_name='Сводка', index=False)

            if page_analysis:
                rb = page_analysis.get('referer_breakdown', {})
                page_summary = {
                    'Метрика': [
                        'Страница',
                        'Режим фильтра',
                        'Хитов',
                        'Уникальных IP',
                        'Хитов на IP',
                        'Referer empty',
                        'Referer empty (%)',
                        'Referer Google',
                        'Referer Google (%)',
                        'Referer Yandex',
                        'Referer Yandex (%)',
                        'Referer other',
                        'Referer other (%)',
                        'Bot-like UA',
                        'Bot-like UA (%)',
                        'Пустой UA',
                        'Пустой UA (%)',
                    ],
                    'Значение': [
                        page_analysis.get('path', ''),
                        page_analysis.get('path_mode', ''),
                        page_analysis.get('total_hits', 0),
                        page_analysis.get('unique_ips', 0),
                        page_analysis.get('hits_per_ip', 0),
                        rb.get('empty', 0),
                        rb.get('empty_share', 0),
                        rb.get('google', 0),
                        rb.get('google_share', 0),
                        rb.get('yandex', 0),
                        rb.get('yandex_share', 0),
                        rb.get('other', 0),
                        rb.get('other_share', 0),
                        page_analysis.get('bot_hits', 0),
                        page_analysis.get('bot_share', 0),
                        page_analysis.get('empty_ua_hits', 0),
                        page_analysis.get('empty_ua_share', 0),
                    ],
                }
                pd.DataFrame(page_summary).to_excel(writer, sheet_name='Страница сводка', index=False)
                if page_analysis.get('top_ips'):
                    pd.DataFrame([
                        {'IP': ip, 'Запросов': count}
                        for ip, count in page_analysis['top_ips']
                    ]).to_excel(writer, sheet_name='Страница IP', index=False)
                if page_analysis.get('top_referers'):
                    pd.DataFrame([
                        {'Referer': referer, 'Запросов': count}
                        for referer, count in page_analysis['top_referers']
                    ]).to_excel(writer, sheet_name='Страница referers', index=False)
                if page_analysis.get('top_user_agents'):
                    pd.DataFrame([
                        {'User-Agent': ua, 'Запросов': count}
                        for ua, count in page_analysis['top_user_agents']
                    ]).to_excel(writer, sheet_name='Страница UA', index=False)
                if page_analysis.get('status_codes'):
                    pd.DataFrame([
                        {'Статус': status, 'Запросов': count}
                        for status, count in page_analysis['status_codes']
                    ]).to_excel(writer, sheet_name='Страница статусы', index=False)
            if investigation:
                pd.DataFrame([{
                    'Заключение': investigation.get('conclusion', ''),
                }]).to_excel(writer, sheet_name='Заключение', index=False)

                contrib = investigation.get('bounce_contribution', {})
                contrib_available = contrib.get('available', False)
                contribution_data = [
                    {'Метрика': 'Сессионные показатели доступны', 'Значение': 'Да' if contrib_available else 'Нет'},
                    {'Метрика': 'Прямых сессий', 'Значение': _count_or_na(contrib.get('total_direct', 0), contrib_available)},
                    {'Метрика': 'Отказов direct', 'Значение': _count_or_na(contrib.get('total_bounces', 0), contrib_available)},
                    {'Метрика': 'Исходный Bounce Rate (%)', 'Значение': _rate_or_na(contrib.get('raw_bounce_rate', 0), contrib_available)},
                    {'Метрика': 'Подозрительных отказов', 'Значение': _count_or_na(contrib.get('suspicious_bounces', 0), contrib_available)},
                    {'Метрика': 'Доля подозрительных отказов (%)', 'Значение': _rate_or_na(contrib.get('suspicious_bounce_share', 0), contrib_available)},
                    {'Метрика': 'Отказов после исключения подозрительных', 'Значение': _count_or_na(contrib.get('cleaned_bounces', 0), contrib_available)},
                    {'Метрика': 'Bounce Rate после исключения (%)', 'Значение': _rate_or_na(contrib.get('cleaned_bounce_rate', 0), contrib_available)},
                ]
                pd.DataFrame(contribution_data).to_excel(writer, sheet_name='Вклад в bounce', index=False)

                if investigation.get('period_comparison'):
                    period_rows = []
                    for row in investigation['period_comparison']:
                        period_rows.append({
                            'Период': row['period'],
                            'Начало': row['start'],
                            'Конец': row['end'],
                            'Всего запросов': row['total_requests'],
                            'Direct-хитов': row.get('direct_hits', 0),
                            'Direct-сессий': _count_or_na(row['direct'], row.get('bounce_rate_available', False)),
                            'Отказы': _count_or_na(row['bounces'], row.get('bounce_rate_available', False)),
                            'Bounce Rate (%)': _rate_or_na(row['bounce_rate'], row.get('bounce_rate_available', False))
                        })
                    pd.DataFrame(period_rows).to_excel(writer, sheet_name='Сравнение периодов', index=False)

                if investigation.get('recommendations'):
                    rec_rows = []
                    for row in investigation['recommendations']:
                        rec_rows.append({
                            'IP': row['ip'],
                            'Действие': row['action'],
                            'Критичность': row['severity'],
                            'Отказов': row['bounce_count'],
                            'Score': row['score'],
                            'Страна': row['country'],
                            'Провайдер': row['isp'],
                            'Датацентр': 'Да' if row['is_datacenter'] else 'Нет',
                            'Категории атак': row['attack_categories'],
                            'Причина': row['reason'],
                            'Примеры URL': row['sample_urls'],
                        })
                    pd.DataFrame(rec_rows).to_excel(writer, sheet_name='Рекомендации IP', index=False)

                if investigation.get('ua_recommendations'):
                    ua_rec_rows = []
                    for row in investigation['ua_recommendations']:
                        ua_rec_rows.append({
                            'User-Agent': row['user_agent'],
                            'Действие': row['action'],
                            'Отказов': row['bounce_count'],
                            'Уникальных IP': row['unique_ips'],
                            'Категории атак': row['attack_categories'],
                            'Примеры IP': row['sample_ips'],
                            'Примеры URL': row['sample_urls'],
                        })
                    pd.DataFrame(ua_rec_rows).to_excel(writer, sheet_name='Рекомендации UA', index=False)

                if investigation.get('attack_categories'):
                    pd.DataFrame([
                        {'Категория': row['category'], 'Количество': row['count']}
                        for row in investigation['attack_categories']
                    ]).to_excel(writer, sheet_name='Категории атак', index=False)

                if investigation.get('rules'):
                    pd.DataFrame([
                        {
                            'Тип': row['type'],
                            'Описание': row['description'],
                            'Правило': row['rule'],
                        }
                        for row in investigation['rules']
                    ]).to_excel(writer, sheet_name='Готовые правила', index=False)

                if investigation.get('allowlist_notes'):
                    pd.DataFrame([
                        {
                            'Объект': row['item'],
                            'Действие': row['action'],
                            'Комментарий': row['note'],
                        }
                        for row in investigation['allowlist_notes']
                    ]).to_excel(writer, sheet_name='Не блокировать', index=False)

                security = investigation.get('security', {})
                if security.get('successful_sensitive'):
                    pd.DataFrame([
                        {
                            'Время': row['time'].strftime('%Y-%m-%d %H:%M:%S'),
                            'IP': row['ip'],
                            'Статус': row['status'],
                            'Метод': row['method'],
                            'URL': row['url'],
                            'Категория': row['category'],
                            'Риск': row['risk'],
                            'Интерпретация': row.get('interpretation', ''),
                            'User-Agent': row['user_agent'],
                            'Комментарий': row['note'],
                        }
                        for row in security['successful_sensitive']
                    ]).to_excel(writer, sheet_name='Возможные успехи', index=False)

                if security.get('payload_findings'):
                    pd.DataFrame([
                        {
                            'Время': row['time'].strftime('%Y-%m-%d %H:%M:%S'),
                            'IP': row['ip'],
                            'Статус': row['status'],
                            'Метод': row['method'],
                            'URL': row['url'],
                            'Payload': row['payload_types'],
                            'Риск': row['risk'],
                            'User-Agent': row['user_agent'],
                        }
                        for row in security['payload_findings']
                    ]).to_excel(writer, sheet_name='Payload findings', index=False)

                if security.get('kill_chain'):
                    pd.DataFrame([
                        {
                            'IP': row['ip'],
                            'Действие': row['action'],
                            'Критичность': row['severity'],
                            'Стадии': row['stages'],
                            'Число стадий': row['stage_count'],
                            'Событий': row['total_events'],
                        }
                        for row in security['kill_chain']
                    ]).to_excel(writer, sheet_name='Kill chain IP', index=False)

                if security.get('campaigns'):
                    pd.DataFrame([
                        {
                            'Начало часа': row['period_start'].strftime('%Y-%m-%d %H:%M:%S'),
                            'Запросов': row['request_count'],
                            'Уникальных IP': row['unique_ips'],
                            'Топ IP': row['top_ips'],
                            'Категории': row['top_categories'],
                            'Payload': row['payloads'],
                            'Примеры URL': row['sample_urls'],
                        }
                        for row in security['campaigns']
                    ]).to_excel(writer, sheet_name='Кампании', index=False)

                if security.get('mitre_matrix'):
                    pd.DataFrame([
                        {
                            'Стадия': row['stage'],
                            'MITRE tactic': row['mitre_tactic'],
                            'Technique': row['technique'],
                            'Событий': row['events'],
                            'Доказательства': row['evidence'],
                            'Риск': row['risk'],
                        }
                        for row in security['mitre_matrix']
                    ]).to_excel(writer, sheet_name='Матрица угроз', index=False)

                if security.get('sensitive_summary'):
                    pd.DataFrame([
                        {'Категория': row['category'], 'Количество': row['count']}
                        for row in security['sensitive_summary']
                    ]).to_excel(writer, sheet_name='Sensitive summary', index=False)

                if security.get('payload_summary'):
                    pd.DataFrame([
                        {'Payload': row['payload_type'], 'Количество': row['count']}
                        for row in security['payload_summary']
                    ]).to_excel(writer, sheet_name='Payload summary', index=False)

                if security.get('manual_checklist'):
                    pd.DataFrame([
                        {
                            'Приоритет': row['priority'],
                            'Проверка': row['check'],
                            'Зачем': row['why'],
                            'Как проверить': row['how'],
                        }
                        for row in security['manual_checklist']
                    ]).to_excel(writer, sheet_name='Чеклист проверки', index=False)

            # Краткий обзор по датам
            if bounce_analysis.get('daily_stats'):
                daily_data = []
                for row in bounce_analysis['daily_stats']:
                    daily_data.append({
                        'Дата': row['date'],
                        'Всего запросов': row['total_requests'],
                        'Direct-хитов': row.get('direct_hits', row['direct']),
                        'Direct-сессий': _count_or_na(row['direct'], row.get('bounce_rate_available', False)),
                        'Сессий с отказом': _count_or_na(row['bounces'], row.get('bounce_rate_available', False)),
                        'Хитов без валидного IP': row.get('invalid_ip_hits', 0),
                        'Сессионный Bounce Rate (%)': _rate_or_na(row['bounce_rate'], row.get('bounce_rate_available', False))
                    })
                pd.DataFrame(daily_data).to_excel(writer, sheet_name='Обзор по датам', index=False)

            if suspicious_patterns.get('attack_categories'):
                pd.DataFrame([
                    {'Категория': row['category'], 'Подозрительных запросов': row['count']}
                    for row in suspicious_patterns['attack_categories']
                ]).to_excel(writer, sheet_name='Подозрительные категории', index=False)
            if suspicious_patterns.get('top_suspicious_paths'):
                pd.DataFrame([
                    {'URL': path, 'Подозрительных запросов': count}
                    for path, count in suspicious_patterns['top_suspicious_paths']
                ]).to_excel(writer, sheet_name='Подозрительные URL', index=False)
            if suspicious_patterns.get('top_suspicious_user_agents'):
                pd.DataFrame([
                    {'User-Agent': ua, 'Подозрительных запросов': count}
                    for ua, count in suspicious_patterns['top_suspicious_user_agents']
                ]).to_excel(writer, sheet_name='Подозрительные UA', index=False)
            if suspicious_patterns.get('daily_suspicious'):
                pd.DataFrame([
                    {'Дата': row['date'], 'Подозрительных запросов': row['count']}
                    for row in suspicious_patterns['daily_suspicious']
                ]).to_excel(writer, sheet_name='Подозрительные по датам', index=False)

            for engine_key, analysis in search_analyses.items():
                engine_name = analysis.get('engine_name', engine_key.capitalize())
                request_key = f'{engine_key}_requests'
                share_key = f'{engine_key}_share'
                if analysis.get('daily_stats'):
                    daily_data = []
                    for row in analysis['daily_stats']:
                        daily_data.append({
                            'Дата': row['date'],
                            'Всего запросов': row['total_requests'],
                            f'Запросов с {engine_name} referer': row.get(request_key, row.get('search_requests', 0)),
                            f'Доля {engine_name} referer (%)': f"{row.get(share_key, row.get('search_share', 0)):.2f}%",
                            f'Отказов {engine_name}-трафика': _count_or_na(row['bounces'], row.get('bounce_rate_available', False)),
                            f'Bounce Rate {engine_name}-трафика (%)': _rate_or_na(row['bounce_rate'], row.get('bounce_rate_available', False))
                        })
                    pd.DataFrame(daily_data).to_excel(writer, sheet_name=f'{engine_name} по датам', index=False)

                if analysis.get('top_urls'):
                    pd.DataFrame([
                        {'URL': url, 'Количество запросов': count}
                        for url, count in analysis['top_urls']
                    ]).to_excel(writer, sheet_name=f'{engine_name} URL', index=False)

                if analysis.get('top_referers'):
                    pd.DataFrame([
                        {'Referer': referer, 'Количество запросов': count}
                        for referer, count in analysis['top_referers']
                    ]).to_excel(writer, sheet_name=f'{engine_name} referers', index=False)

                if analysis.get('top_ips'):
                    pd.DataFrame([
                        {'IP': ip, 'Количество запросов': count}
                        for ip, count in analysis['top_ips']
                    ]).to_excel(writer, sheet_name=f'{engine_name} IP', index=False)

                if analysis.get('sample_entries'):
                    samples = []
                    for entry in analysis['sample_entries'][:1000]:
                        samples.append({
                            'IP': entry['ip'],
                            'User-Agent': entry['user_agent'],
                            'URL': entry['url'],
                            'Статус': entry['status'],
                            'Referer': entry['referer'],
                            'Время': entry['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
                        })
                    pd.DataFrame(samples).to_excel(writer, sheet_name=f'{engine_name} детали', index=False)
            
            # Подозрительные IP
            if suspicious_patterns.get('suspicious_ips'):
                suspicious_ips_data = []
                for item in suspicious_patterns['suspicious_ips']:
                    suspicious_ips_data.append({
                        'IP': item['ip'],
                        'Страна': item.get('country', 'Unknown'),
                        'Код страны': item.get('country_code', 'XX'),
                        'Город': item.get('city', 'Unknown'),
                        'Провайдер': item.get('isp', 'Unknown'),
                        'Тип IP': item.get('ip_type', 'Unknown'),
                        'Датацентр': 'Да' if item.get('is_datacenter') else 'Нет',
                        'Количество отказов': item['bounce_count'],
                        'Уникальных URL': item['unique_urls'],
                        'Уникальных User-Agent': item['unique_user_agents'],
                        'User-Agent': '; '.join(item['user_agents'][:3])[:200],
                        'Оценка подозрительности': item['score'],
                        'Причины': '; '.join(item['reasons']),
                        'Категории атак': '; '.join(item.get('attack_categories', {}).keys()),
                        'Первый визит': item['first_seen'].strftime('%Y-%m-%d %H:%M:%S'),
                        'Последний визит': item['last_seen'].strftime('%Y-%m-%d %H:%M:%S'),
                        'Примеры URL': '; '.join(item['sample_urls'][:5])[:500]
                    })
                pd.DataFrame(suspicious_ips_data).to_excel(writer, sheet_name='Подозрительные IP', index=False)
            
            # Подозрительные User-Agent
            if suspicious_patterns.get('suspicious_user_agents'):
                ua_data = []
                for item in suspicious_patterns['suspicious_user_agents']:
                    ua_data.append({
                        'User-Agent': item['user_agent'][:200],
                        'Браузер': item.get('browser', 'Unknown'),
                        'Версия браузера': item.get('browser_version', 'Unknown'),
                        'ОС': item.get('os', 'Unknown'),
                        'Версия ОС': item.get('os_version', 'Unknown'),
                        'Тип устройства': item.get('device_type', 'Unknown'),
                        'Бот': 'Да' if item.get('is_bot') else 'Нет',
                        'Мобильное': 'Да' if item.get('is_mobile') else 'Нет',
                        'Количество отказов': item['bounce_count'],
                        'Уникальных IP': item['unique_ips'],
                        'Примеры IP': '; '.join(item['sample_ips'][:5]),
                        'Примеры URL': '; '.join(item['sample_urls'][:5])[:500],
                        'Категории атак': '; '.join(item.get('attack_categories', {}).keys())
                    })
                pd.DataFrame(ua_data).to_excel(writer, sheet_name='Подозрительные User-Agent', index=False)
            
            # Статистика по странам
            if suspicious_patterns.get('country_stats'):
                country_data = []
                for country, stats in sorted(suspicious_patterns['country_stats'].items(), 
                                           key=lambda x: x[1]['count'], reverse=True):
                    country_data.append({
                        'Страна': country,
                        'Количество отказов': stats['count'],
                        'Уникальных IP': len(stats['ips'])
                    })
                pd.DataFrame(country_data).to_excel(writer, sheet_name='Статистика по странам', index=False)
            
            # IP из датацентров
            if suspicious_patterns.get('datacenter_ips'):
                dc_data = []
                for item in suspicious_patterns['datacenter_ips']:
                    dc_data.append({
                        'IP': item['ip'],
                        'Страна': item['country'],
                        'Провайдер': item['isp'],
                        'Количество отказов': item['bounce_count']
                    })
                pd.DataFrame(dc_data).to_excel(writer, sheet_name='IP из датацентров', index=False)
            
            # Высокочастотные IP
            if suspicious_patterns.get('high_frequency_ips'):
                freq_data = []
                for item in suspicious_patterns['high_frequency_ips']:
                    freq_data.append({
                        'IP': item['ip'],
                        'Количество запросов': item['request_count'],
                        'Средний интервал (сек)': f"{item['avg_interval_seconds']:.2f}",
                        'Временной промежуток (сек)': f"{item['time_span']:.2f}"
                    })
                pd.DataFrame(freq_data).to_excel(writer, sheet_name='Высокочастотные IP', index=False)
            
            # Паттерны ошибок
            if suspicious_patterns.get('error_patterns'):
                error_data = []
                for item in suspicious_patterns['error_patterns']:
                    error_data.append({
                        'IP': item['ip'],
                        'HTTP статус': item['status'],
                        'Количество': item['count']
                    })
                pd.DataFrame(error_data).to_excel(writer, sheet_name='Паттерны ошибок', index=False)
            
            # Детали отказов (первые 1000)
            if bounce_analysis.get('bounce_entries'):
                bounce_data = []
                for entry in bounce_analysis['bounce_entries'][:1000]:
                    bounce_data.append({
                        'IP': entry['ip'],
                        'User-Agent': entry['user_agent'],
                        'URL': entry['url'],
                        'Статус': entry['status'],
                        'Referer': entry['referer'],
                        'Время': entry['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
                    })
                pd.DataFrame(bounce_data).to_excel(writer, sheet_name='Детали отказов', index=False)
            
            # Анализ нагрузки
            if load_analysis:
                # Периоды высокой нагрузки
                if load_analysis.get('high_load_periods'):
                    high_load_data = []
                    for period in load_analysis['high_load_periods']:
                        top_ips_str = ', '.join([f"{ip}({count})" for ip, count in list(period['top_ips'].items())[:5]])
                        top_urls_str = ', '.join([f"{url[:50]}({count})" for url, count in list(period['top_urls'].items())[:5]])
                        status_codes_str = ', '.join([f"{code}({count})" for code, count in list(period['status_codes'].items())[:5]])
                        
                        high_load_data.append({
                            'Начало периода': period['period_start'].strftime('%Y-%m-%d %H:%M:%S'),
                            'Конец периода': period['period_end'].strftime('%Y-%m-%d %H:%M:%S'),
                            'Количество запросов': period['request_count'],
                            'Уникальных IP': period['unique_ips'],
                            'Уникальных URL': period['unique_urls'],
                            'Запросов на IP': f"{period['requests_per_ip']:.2f}",
                            'Топ IP': top_ips_str[:200],
                            'Топ URL': top_urls_str[:300],
                            'Коды ответов': status_codes_str[:200],
                            'Методы': ', '.join([f"{m}({c})" for m, c in list(period['methods'].items())[:5]]),
                            'Общий размер (МБ)': f"{period['total_size_mb']:.2f}",
                            'Средний размер (КБ)': f"{period['avg_size_kb']:.2f}"
                        })
                    pd.DataFrame(high_load_data).to_excel(writer, sheet_name='Периоды высокой нагрузки', index=False)
                
                # Аномалии в периоды нагрузки
                if load_analysis.get('anomalies'):
                    anomalies_data = []
                    for anomaly in load_analysis['anomalies']:
                        top_ips_str = ', '.join([f"{ip}({count})" for ip, count in list(anomaly['top_ips'].items())[:5]])
                        top_urls_str = ', '.join([f"{url[:50]}({count})" for url, count in list(anomaly['top_urls'].items())[:5]])
                        
                        anomalies_data.append({
                            'Начало периода': anomaly['period_start'].strftime('%Y-%m-%d %H:%M:%S'),
                            'Конец периода': anomaly['period_end'].strftime('%Y-%m-%d %H:%M:%S'),
                            'Количество запросов': anomaly['request_count'],
                            'Уникальных IP': anomaly['unique_ips'],
                            'Процент ошибок': f"{anomaly['error_rate']:.2f}%",
                            'Причины аномалии': '; '.join(anomaly['reasons']),
                            'Топ IP': top_ips_str[:200],
                            'Топ URL': top_urls_str[:300]
                        })
                    pd.DataFrame(anomalies_data).to_excel(writer, sheet_name='Аномалии нагрузки', index=False)
                
                # Сравнение периодов
                if load_analysis.get('comparison'):
                    comp = load_analysis['comparison']
                    comparison_data = {
                        'Метрика': [
                            'Среднее количество запросов',
                            'Среднее уникальных IP',
                            'Среднее запросов на IP',
                            'Среднее уникальных URL',
                            'Количество периодов'
                        ],
                        'Высокая нагрузка': [
                            f"{comp['high_load']['avg_requests']:.0f}",
                            f"{comp['high_load']['avg_unique_ips']:.0f}",
                            f"{comp['high_load']['avg_requests_per_ip']:.2f}",
                            f"{comp['high_load']['avg_unique_urls']:.0f}",
                            comp['high_load']['total_periods']
                        ],
                        'Нормальная нагрузка': [
                            f"{comp['normal_load']['avg_requests']:.0f}",
                            f"{comp['normal_load']['avg_unique_ips']:.0f}",
                            f"{comp['normal_load']['avg_requests_per_ip']:.2f}",
                            f"{comp['normal_load']['avg_unique_urls']:.0f}",
                            comp['normal_load']['total_periods']
                        ],
                        'Разница (%)': [
                            f"{comp['difference'].get('avg_requests', 0):.1f}%",
                            f"{comp['difference'].get('avg_unique_ips', 0):.1f}%",
                            f"{comp['difference'].get('avg_requests_per_ip', 0):.1f}%",
                            f"{comp['difference'].get('avg_unique_urls', 0):.1f}%",
                            '-'
                        ]
                    }
                    pd.DataFrame(comparison_data).to_excel(writer, sheet_name='Сравнение нагрузки', index=False)
        
        print(f"Excel отчет сохранен: {self.output_path}")
        return self.output_path
