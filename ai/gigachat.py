
import json
import sys
import time
from typing import Dict, Any, List, Optional

HAS_GIGACHAT = False

# Маппинг имён моделей: опечатки и альтернативы → корректный ID для API
# API gigachat.devices.sberbank.ru (2026): GigaChat 2 Max, GigaChat 2 Pro, GigaChat 2 Lite
# Документация: https://developers.sber.ru/docs/ru/gigachat/models/main
MODEL_ALIASES = {
    # Lite (подписка: GigaChat Lite)
    "gigachat-light": "GigaChat-2",   # Light → Lite (опечатка)
    "gigachat light": "GigaChat-2",
    "gigachat lite": "GigaChat-2",
    "gigachat-lite": "GigaChat-2",
    "gigachat-2-lite": "GigaChat-2",
    # Pro (подписка: GigaChat Pro)
    "gigachat-pro": "GigaChat-2-Pro",
    "gigachat pro": "GigaChat-2-Pro",
    "gigachat-2-pro": "GigaChat-2-Pro",
    # Max (подписка: GigaChat Max)
    "gigachat-max": "GigaChat-2-Max",
    "gigachat max": "GigaChat-2-Max",
    "gigachat-2-max": "GigaChat-2-Max",
}


def _normalize_model(model: str) -> str:
    """Приводит название модели к формату, ожидаемому API."""
    key = model.strip().lower()
    return MODEL_ALIASES.get(key, model.strip())


def build_fact_sheet(context: Dict[str, Any]) -> str:
    """Сжимает context в факты, на которых должен строиться AI-отчёт."""
    lines: List[str] = []
    summary = context.get('summary') or {}
    investigation = context.get('investigation') or {}
    security = context.get('security') or {}
    page = context.get('page_traffic') or {}
    page_report = context.get('page_report') or {}
    bounce = context.get('bounce_analysis') or {}
    contrib = bounce.get('bounce_contribution') or investigation.get('bounce_contribution') or {}
    scope = context.get('analysis_scope') or {}
    sources = context.get('sources') or {}

    lines.append("=== FACT SHEET (использовать как источник истины) ===")
    if scope:
        lines.append(f"Scope: full={scope.get('has_full_site_report')} page={scope.get('has_page_report')}")
    if sources:
        lines.append("Sources: " + "; ".join(f"{k}={v}" for k, v in sources.items()))

    lines.append("\n[SITE SUMMARY]")
    for key in (
        'Домен', 'Страница', 'Всего записей в логе', 'Прямых заходов', 'Отказов',
        'Процент отказов (%)', 'Подозрительных IP', 'IP из датацентров', 'Аномалий нагрузки',
        'Запросов с Google referer', 'Доля Google referer (%)', 'Bounce Rate Google-трафика (%)',
        'Запросов с Yandex referer', 'Доля Yandex referer (%)', 'Bounce Rate Yandex-трафика (%)',
    ):
        if key in summary and summary[key] not in (None, ''):
            lines.append(f"- {key}: {summary[key]}")

    if contrib:
        lines.append("\n[BOUNCE CONTRIBUTION]")
        for key, value in contrib.items():
            lines.append(f"- {key}: {value}")

    suspicious = context.get('suspicious_ips') or []
    if suspicious:
        lines.append("\n[TOP SUSPICIOUS IPS]")
        for item in suspicious[:15]:
            if isinstance(item, dict):
                lines.append(
                    f"- {item.get('ip')} | score={item.get('score')} | "
                    f"bounces={item.get('bounce_count')} | "
                    f"dc={item.get('is_datacenter')} | "
                    f"reasons={'; '.join(item.get('reasons') or [])}"
                )
            else:
                lines.append(f"- {item}")

    recs = investigation.get('recommendations') or []
    if recs:
        lines.append("\n[IP RECOMMENDATIONS FROM ANALYZER]")
        for row in recs[:20]:
            if isinstance(row, dict):
                lines.append(
                    f"- {row.get('ip')} | action={row.get('action')} | "
                    f"severity={row.get('severity')} | bounces={row.get('bounce_count')} | "
                    f"categories={row.get('attack_categories')}"
                )

    rules = investigation.get('rules') or []
    if rules:
        lines.append("\n[READY RULES FROM ANALYZER]")
        for rule in rules[:10]:
            if isinstance(rule, dict):
                lines.append(f"- [{rule.get('type')}] {rule.get('description')}")
                if rule.get('rule'):
                    lines.append(str(rule['rule'])[:500])

    if investigation.get('conclusion'):
        lines.append("\n[ANALYZER CONCLUSION]")
        lines.append(str(investigation['conclusion'])[:1200])

    mitre = security.get('mitre_matrix') or []
    if mitre:
        lines.append("\n[MITRE / ATTACK CATEGORIES]")
        for row in mitre[:10]:
            if isinstance(row, dict):
                lines.append(
                    f"- {row.get('stage')} | {row.get('mitre_tactic')} | "
                    f"events={row.get('events')} | risk={row.get('risk')} | "
                    f"{row.get('evidence')}"
                )

    payloads = security.get('payload_summary') or []
    if payloads:
        lines.append("\n[PAYLOAD SUMMARY]")
        for row in payloads[:10]:
            if isinstance(row, dict):
                lines.append(f"- {row.get('payload_type')}: {row.get('count')}")

    sensitive = security.get('successful_sensitive') or []
    if sensitive:
        lines.append("\n[SENSITIVE PATH HITS]")
        for row in sensitive[:12]:
            if isinstance(row, dict):
                lines.append(
                    f"- {row.get('time')} | {row.get('ip')} | {row.get('status')} | "
                    f"{row.get('category')} | {row.get('url')}"
                )

    search = context.get('search_traffic') or {}
    if search:
        lines.append("\n[SEARCH TRAFFIC]")
        for engine, data in search.items():
            if not isinstance(data, dict):
                continue
            lines.append(
                f"- {data.get('engine_name', engine)}: total={data.get('total')} "
                f"share={data.get('share')} bounce_rate={data.get('bounce_rate')}"
            )

    # page metrics: live page_traffic or nested page_report
    page_block = page if page else (page_report.get('page_traffic') if isinstance(page_report, dict) else None)
    page_summary = None
    if isinstance(page_block, dict) and 'summary' in page_block and isinstance(page_block['summary'], dict):
        page_summary = page_block['summary']
        page_block = page_block
    if page_summary:
        lines.append("\n[PAGE SUMMARY]")
        for key, value in list(page_summary.items())[:25]:
            lines.append(f"- {key}: {value}")
    elif isinstance(page_block, dict) and page_block.get('total_hits') is not None:
        lines.append("\n[PAGE TRAFFIC]")
        lines.append(f"- path: {page_block.get('path')}")
        lines.append(f"- hits: {page_block.get('total_hits')}")
        lines.append(f"- unique_ips: {page_block.get('unique_ips')}")
        lines.append(f"- hits_per_ip: {page_block.get('hits_per_ip')}")
        lines.append(f"- bot_share: {page_block.get('bot_share')}%")
        lines.append(f"- empty_ua_share: {page_block.get('empty_ua_share')}%")
        rb = page_block.get('referer_breakdown') or {}
        if rb:
            lines.append(
                f"- referer empty/google/yandex/other: "
                f"{rb.get('empty_share')}% / {rb.get('google_share')}% / "
                f"{rb.get('yandex_share')}% / {rb.get('other_share')}%"
            )
        top_ips = page_block.get('top_ips') or []
        if top_ips:
            lines.append("- top IPs:")
            for item in top_ips[:10]:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    lines.append(f"  - {item[1]} | {item[0]}")
                elif isinstance(item, dict):
                    lines.append(f"  - {item.get('count')} | {item.get('ip')}")

    if isinstance(page_report, dict) and page_report.get('summary'):
        lines.append("\n[PAGE REPORT SUMMARY]")
        for key, value in list(page_report['summary'].items())[:20]:
            lines.append(f"- {key}: {value}")

    anomalies = context.get('load_anomalies') or []
    if anomalies:
        lines.append(f"\n[LOAD ANOMALIES]: count={len(anomalies)}")
        for row in anomalies[:5]:
            if isinstance(row, dict):
                lines.append(
                    f"- {row.get('period_start')}..{row.get('period_end')} | "
                    f"requests={row.get('request_count')} | "
                    f"reasons={row.get('reasons')}"
                )

    return "\n".join(lines)


class GigaChatAnalyzer:
    """Анализатор с использованием GigaChat API"""
    
    def __init__(self, auth_key: str, model: str = "GigaChat", verify_ssl: bool = False):
        self.auth_key = auth_key
        self.model = _normalize_model(model)
        self.verify_ssl = verify_ssl
        self.client = None
        self.initialize_client()

    def _dump(self, data: Any, limit: int = 14000) -> str:
        """Сериализует context для промпта без падения на datetime/set."""
        payload = dict(data) if isinstance(data, dict) else data
        text_blocks = []
        if isinstance(payload, dict):
            payload = dict(payload)
            # fact sheet / bulky text — отдельно
            for key in ('text_summary', 'text_summary_page'):
                if key in payload:
                    value = payload.pop(key, None)
                    if value:
                        title = 'FULL SITE TEXT SUMMARY' if key == 'text_summary' else 'PAGE TEXT SUMMARY'
                        text_blocks.append((title, str(value)))
            # убираем слишком длинные списки — они уже в fact sheet
            for heavy in ('suspicious_ips', 'datacenter_ips', 'load_anomalies', 'suspicious_user_agents'):
                if heavy in payload and isinstance(payload[heavy], list) and len(payload[heavy]) > 8:
                    payload[heavy] = payload[heavy][:8]
        text = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
        if len(text) > limit:
            text = text[:limit] + "\n... [context truncated]"
        for title, body in text_blocks:
            max_len = 12000 if title.startswith('FULL') else 10000
            if len(body) > max_len:
                body = body[:max_len] + "\n... [text summary truncated]"
            text += f"\n\n=== {title} ===\n" + body
        return text

    def _report_instructions(self) -> str:
        return """Правила качества (обязательны):
1. Пиши как senior SOC + web analytics analyst для владельца сайта и техлида.
2. Только факты из FACT SHEET / context / TEXT SUMMARY. Не выдумывай атаки без доказательств.
3. Каждый вывод = проблема → доказательства (цифры/IP/URL/категория) → вывод → действие.
4. Явно разделяй: ПОДТВЕРЖДЕНО ДАННЫМИ / ГИПОТЕЗА / ТРЕБУЕТ ПРОВЕРКИ.
5. Не повторяй одни и те же мысли и цифры в разных разделах. Каждый факт — один раз.
6. Без маркетинговой воды и общих советов без привязки к findings.
7. На одной странице высокий Bounce Rate сам по себе НЕ доказательство ботов.
8. Site-wide suspicious IP/payload не переноси на страницу без пересечения IP/UA/времени.
9. Действия: сначала готовые rules/IP из анализатора; иначе monitor/challenge/rate-limit.
10. Язык: только русский. Критичность: низкая/средняя/высокая/критическая.
11. Не используй английские ярлыки Evidence/Criticality/action=/severity=.
12. Внутри разделов НЕ используй символы # и ## — только обычный текст и списки.
13. Если есть page-отчёт: отдельно и подробно разбери страницу в контексте всего сайта."""

    def initialize_client(self):
        """Инициализирует клиент GigaChat"""
        global HAS_GIGACHAT
        
        try:
            from gigachat import GigaChat
            HAS_GIGACHAT = True
            
            self.client = GigaChat(
                credentials=self.auth_key,
                model=self.model,
                verify_ssl_certs=self.verify_ssl,
                scope="GIGACHAT_API_PERS"
            )
            print(f"GigaChat инициализирован (модель: {self.model})")
        except ImportError:
            print("Ошибка: библиотека gigachat не установлена")
            print("Установите: pip install gigachat")
            sys.exit(1)
        except Exception as e:
            print(f"Ошибка инициализации GigaChat: {e}")
            if "pydantic" in str(e).lower() or "configerror" in str(e).lower():
                print("Возможно, проблема совместимости с Python 3.14. Попробуйте использовать Python 3.12 или 3.11.")
            sys.exit(1)

    def generate_professional_report(self, context: Dict[str, Any]) -> str:
        """Один цельный профессиональный отчёт без повторов (основной AI-режим)."""
        print("\nГенерация профессионального AI-отчёта...")
        fact_sheet = build_fact_sheet(context)
        has_page = bool(
            context.get('page_traffic')
            or context.get('page_report')
            or context.get('text_summary_page')
            or (context.get('analysis_scope') or {}).get('has_page_report')
        )
        page_block = ""
        if has_page:
            page_block = """
Обязательные разделы про страницу (данные page_report / page_traffic / PAGE TEXT SUMMARY есть):

# Анализ целевой страницы
Отдельный разбор страницы — НЕ копируй site-wide выводы.
Укажи:
- путь страницы и объём (хиты, уникальные IP, хиты/IP);
- referer mix (пустой / Google / Yandex / other) и bot-like UA;
- топ IP/UA/referer на странице и что из этого похоже на людей, рекламу, ботов;
- статусы ответов, если есть;
- вердикт по странице: ботный трафик да/частично/нет — только по page-данным.

# Страница в контексте всего сайта
Сопоставь page vs full:
- доля хитов страницы от всего сайта (если можно оценить);
- пересекаются ли suspicious IP сайта с топ IP страницы;
- похож ли профиль страницы на site-wide сканирование или это отдельный феномен (direct/реклама/интерес к товару);
- что из site-wide угроз НЕ относится к этой странице;
- практический вывод: что делать именно по странице, а что — по сайту в целом.
"""
        else:
            page_block = """
Раздел про страницу не нужен (page-отчёта нет).
Вместо него короткий пункт в вердикте: «анализ выполнен по всему сайту».
"""

        prompt = f"""Ты готовишь единый профессиональный отчёт по результатам анализа access-логов.

{self._report_instructions()}

{fact_sheet}

ДОПОЛНИТЕЛЬНЫЙ КОНТЕКСТ (JSON + TXT summaries):
{self._dump(context)}

{page_block}

Сформируй ОДИН отчёт строго с такими заголовками первого уровня (и только ими):

# Вердикт
- Уровень риска: низкий | средний | высокий | критический
- 3–5 предложений: что происходит, что подтверждено, что нет
- Ответ клиенту про ботный трафик: да / частично / нет — с обоснованием
- Если есть страница: одной фразой отдели вывод по сайту и по странице

# Проблемы по всему сайту
Нумерованный список. Для каждой проблемы ровно 4 строки:
- Название: ...
- Доказательства: ...
- Почему это важно: ...
- Критичность: низкая|средняя|высокая|критическая
Без повторов. Если проблем нет — напиши, чего именно не найдено.

{"# Анализ целевой страницы" if has_page else ""}
{"(см. требования выше)" if has_page else ""}

{"# Страница в контексте всего сайта" if has_page else ""}
{"(см. требования выше)" if has_page else ""}

# Что не доказано
Только гипотезы. Без «срочно блокировать».

# IP и меры
Строки строго в формате:
IP | действие | критичность | доказательства
где действие = блокировать|мониторить|challenge|не требуется
Бери IP из рекомендаций анализатора. Не выдумывай.

# План действий
1) Сейчас (0–24ч)
2) На этой неделе
3) Контроль эффекта
Каждый шаг: действие → зачем → ожидаемый эффект.
Если есть страница — отдельные шаги для сайта и для страницы.
В конце — готовые правила из анализатора (если есть).

# Итог для клиента
5–8 коротких буллетов для ответа заказчику. Без повторения длинных кусков выше.

Запрещено:
- английские ярлыки Evidence/Criticality/action=/severity=/bounce rate как единственный вывод о ботах;
- символы # внутри разделов;
- пересказывать одни и те же findings в «Главное»-стиле несколько раз;
- приписывать странице site-wide сканы без пересечения IP.
"""
        # clean empty heading lines when no page
        prompt = "\n".join(line for line in prompt.splitlines() if line.strip() != "")
        return self._send_request(prompt)

    # --- legacy multi-call methods (оставлены для совместимости, предпочтителен generate_professional_report) ---

    def analyze_security_threats(self, context: Dict[str, Any]) -> str:
        return self.generate_professional_report(context)

    def generate_recommendations(self, context: Dict[str, Any], threat_analysis: str) -> str:
        return "(включено в единый профессиональный отчёт)"

    def analyze_business_impact(self, context: Dict[str, Any]) -> str:
        return "(включено в единый профессиональный отчёт)"

    def get_ips_to_block(self, context: Dict[str, Any], threat_analysis: str) -> str:
        return "(см. раздел «IP и меры» в едином отчёте)"

    def create_executive_summary(self, threat_analysis: str, recommendations: str = "", business_impact: str = "") -> str:
        return threat_analysis

    def _send_request(self, prompt: str, max_retries: int = 3) -> str:
        """Отправляет запрос в GigaChat с повторными попытками"""
        for attempt in range(max_retries):
            try:
                response = self.client.chat(prompt)
                
                if hasattr(response, 'choices') and len(response.choices) > 0:
                    content = response.choices[0].message.content
                    return content
                else:
                    return "Ошибка: пустой ответ от GigaChat"
            
            except Exception as e:
                error_msg = str(e)
                print(f"  Попытка {attempt + 1}/{max_retries} не удалась: {error_msg}")
                
                if "401" in error_msg or "Unauthorized" in error_msg:
                    print("  Ошибка авторизации. Проверьте ключ авторизации.")
                    break
                elif "429" in error_msg or "rate limit" in error_msg.lower():
                    time.sleep(5 * (attempt + 1))
                else:
                    if attempt < max_retries - 1:
                        time.sleep(2 ** attempt)
                    else:
                        return f"Ошибка при обращении к GigaChat после {max_retries} попыток: {error_msg}"
        
        return "Не удалось получить ответ от GigaChat"
