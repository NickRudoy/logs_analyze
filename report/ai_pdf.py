import html
import re
from datetime import datetime
from pathlib import Path


class AiPdfReporter:
    """PDF AI-отчёта в фирменном стиле Rocket Business."""

    # Brand palette (из шаблона SEO-аудита + логотип RBRU)
    COLOR_INK = "#171717"
    COLOR_MUTED = "#595959"
    COLOR_LINE = "#E0E0E0"
    COLOR_BG = "#F7F7F7"
    COLOR_CARD = "#FFFFFF"
    COLOR_ACCENT = "#F9743F"      # оранжевый акцент презентаций
    COLOR_TEAL = "#0097A7"       # вторичный акцент theme
    COLOR_HEADER_BG = "#171717"

    def __init__(self, output_path):
        self.output_path = str(output_path)
        self._logo_black = self._resolve_logo(prefer_white=False)
        self._logo_white = self._resolve_logo(prefer_white=True)

    def generate(self, sections, source="", domain=None):
        print(f"\nГенерация AI PDF отчета: {self.output_path}")
        self._domain = self._normalize_domain(domain) or self._guess_domain(source)
        self._source = source or ""
        # Если AI вернул один большой блок с внутренними # заголовками — разрежем
        sections = self._normalize_sections(sections)
        try:
            self._write_reportlab_pdf(sections, source)
        except Exception as exc:
            print(f"ReportLab AI PDF недоступен, используем простой PDF renderer: {exc}")
            self._write_simple_pdf(sections, source)
        print(f"AI PDF отчет сохранен: {self.output_path}")
        return self.output_path

    @staticmethod
    def _normalize_domain(domain):
        if not domain:
            return ""
        domain = str(domain).strip()
        # results folder slug: mygiftcard_ru
        if re.fullmatch(r"[a-z0-9]+(?:[_-][a-z0-9]+)+", domain, re.I) and "." not in domain:
            m = re.fullmatch(r"(.+)_([a-z]{2,4})", domain, re.I)
            if m:
                return f"{m.group(1).replace('_', '-')}.{m.group(2).lower()}"
            return domain.replace("_", ".")
        return domain

    def _normalize_sections(self, sections):
        """Если одна секция содержит несколько markdown # заголовков — разбиваем."""
        if not isinstance(sections, dict) or not sections:
            return sections

        # Сначала нормализуем каждую секцию: вычищаем вложенные # в отдельные секции
        flat = {}
        for title, content in sections.items():
            text = str(content or "")
            headings = re.findall(r"(?m)^#{1,3}\s+(.+)$", text)
            if len(headings) >= 1 and (
                text.lstrip().startswith("#") or "\n#" in text
            ):
                current = title if not text.lstrip().startswith("#") else None
                buf = []
                # preamble before first heading stays under original title
                for line in text.splitlines():
                    m = re.match(r"^#{1,3}\s+(.+)$", line.strip())
                    if m:
                        if current is not None:
                            chunk = "\n".join(buf).strip()
                            if chunk:
                                flat[self._human_title(current)] = chunk
                        current = m.group(1).strip()
                        buf = []
                    else:
                        buf.append(line)
                if current is not None:
                    chunk = "\n".join(buf).strip()
                    if chunk or current not in flat:
                        flat[self._human_title(current)] = chunk
            else:
                flat[self._human_title(title)] = self._strip_hash_noise(text)

        return flat or sections

    @staticmethod
    def _strip_hash_noise(text: str) -> str:
        """Убирает оставшиеся markdown-решётки из текста секции."""
        lines = []
        for line in str(text or "").splitlines():
            stripped = line.strip()
            m = re.match(r"^#{1,6}\s*(.*)$", stripped)
            if m and m.group(1):
                lines.append(m.group(1))
            else:
                lines.append(line)
        return "\n".join(lines)
    def _project_root(self):
        return Path(__file__).resolve().parent.parent

    def _resolve_logo(self, prefer_white=False):
        img_dir = self._project_root() / "img"
        if not img_dir.exists():
            return None
        # Проверяем стандартные имена логотипов
        candidates = (
            [
                "logo_white.png",
                "logo-white.png",
                "white_logo.png",
                "logo_white.jpg",
                "rbru logo white 1k.png",
                "rbru logo white 2k.png",
                "rbru logo white.svg",
            ]
            if prefer_white
            else [
                "logo.png",
                "logo.jpg",
                "logo_black.png",
                "logo-black.png",
                "rbru logo black 1k.png",
                "rbru logo black 2k.png",
                "rbru logo black.svg",
            ]
        )
        for name in candidates:
            path = img_dir / name
            if path.exists() and path.suffix.lower() in {".png", ".jpg", ".jpeg"}:
                return path

        # Fallback: берем любой доступный логотип в папке img
        try:
            for path in sorted(img_dir.iterdir()):
                if path.is_file() and path.suffix.lower() in {".png", ".jpg", ".jpeg"}:
                    name_lower = path.name.lower()
                    if prefer_white and "white" in name_lower:
                        return path
                    if not prefer_white and "white" not in name_lower:
                        return path
            # Если специфичный вариант не найден, берем первый попавшийся png/jpg
            for path in sorted(img_dir.iterdir()):
                if path.is_file() and path.suffix.lower() in {".png", ".jpg", ".jpeg"}:
                    return path
        except Exception:
            pass

        return None

    def _write_reportlab_pdf(self, sections, source):
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import SimpleDocTemplate, Spacer

        font_path = self._find_ttf_font()
        pdfmetrics.registerFont(TTFont("AiReportFont", str(font_path)))
        pdfmetrics.registerFont(TTFont("AiReportFontBold", str(font_path)))

        ink = colors.HexColor(self.COLOR_INK)
        muted = colors.HexColor(self.COLOR_MUTED)
        accent = colors.HexColor(self.COLOR_ACCENT)
        teal = colors.HexColor(self.COLOR_TEAL)

        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(
            name="AiBrand", parent=styles["BodyText"], fontName="AiReportFontBold",
            fontSize=8, leading=10, textColor=colors.white, alignment=TA_LEFT,
        ))
        styles.add(ParagraphStyle(
            name="AiDomain", parent=styles["BodyText"], fontName="AiReportFontBold",
            fontSize=16, leading=20, textColor=accent,
            alignment=TA_LEFT, spaceBefore=2, spaceAfter=6,
        ))
        styles.add(ParagraphStyle(
            name="AiTitle", parent=styles["Title"], fontName="AiReportFontBold",
            fontSize=20, leading=24, textColor=ink,
            alignment=TA_LEFT, spaceAfter=2,
        ))
        styles.add(ParagraphStyle(
            name="AiSubtitle", parent=styles["BodyText"], fontName="AiReportFont",
            fontSize=10, leading=13, textColor=muted,
            alignment=TA_LEFT, spaceAfter=6,
        ))
        styles.add(ParagraphStyle(
            name="AiAccentLabel", parent=styles["BodyText"], fontName="AiReportFontBold",
            fontSize=9, leading=12, textColor=accent, spaceAfter=2,
        ))
        styles.add(ParagraphStyle(
            name="AiH2", parent=styles["Heading2"], fontName="AiReportFontBold",
            fontSize=13, leading=16, textColor=ink,
            spaceBefore=8, spaceAfter=5,
        ))
        styles.add(ParagraphStyle(
            name="AiH3", parent=styles["Heading3"], fontName="AiReportFontBold",
            fontSize=10.5, leading=13.5, textColor=ink,
            spaceBefore=7, spaceAfter=3,
        ))
        styles.add(ParagraphStyle(
            name="AiBody", parent=styles["BodyText"], fontName="AiReportFont",
            fontSize=9.1, leading=12.3, textColor=ink, spaceAfter=4,
        ))
        styles.add(ParagraphStyle(
            name="AiLead", parent=styles["BodyText"], fontName="AiReportFont",
            fontSize=10, leading=13.5, textColor=ink,
            backColor=colors.HexColor(self.COLOR_BG),
            borderPadding=8, spaceAfter=8,
        ))
        styles.add(ParagraphStyle(
            name="AiBullet", parent=styles["BodyText"], fontName="AiReportFont",
            fontSize=9, leading=12, textColor=ink, spaceAfter=2,
        ))
        styles.add(ParagraphStyle(
            name="AiSmall", parent=styles["BodyText"], fontName="AiReportFont",
            fontSize=7.5, leading=9.5, textColor=muted,
        ))
        styles.add(ParagraphStyle(
            name="AiSmallRight", parent=styles["BodyText"], fontName="AiReportFont",
            fontSize=7.5, leading=9.5, textColor=muted, alignment=TA_RIGHT,
        ))
        styles.add(ParagraphStyle(
            name="AiCode", parent=styles["Code"], fontName="AiReportFont",
            fontSize=7.1, leading=9.1, textColor=ink,
            backColor=colors.HexColor(self.COLOR_BG),
            borderPadding=5, spaceAfter=5,
        ))
        styles.add(ParagraphStyle(
            name="AiMetaKey", parent=styles["BodyText"], fontName="AiReportFontBold",
            fontSize=8, leading=10, textColor=teal,
        ))
        styles.add(ParagraphStyle(
            name="AiMetaVal", parent=styles["BodyText"], fontName="AiReportFont",
            fontSize=8, leading=10, textColor=ink,
        ))
        # silence unused warning for TA_CENTER if not used elsewhere
        _ = TA_CENTER

        header_reserve = 16 * mm
        doc = SimpleDocTemplate(
            self.output_path,
            pagesize=A4,
            rightMargin=16 * mm,
            leftMargin=16 * mm,
            topMargin=header_reserve,
            bottomMargin=15 * mm,
            title=f"Анализ логов — {getattr(self, '_domain', '') or 'AI'}",
            author="RBRU",
        )

        story = []
        story.extend(self._cover_flowables(sections, source, styles))
        story.append(Spacer(1, 4))
        story.extend(self._navigation_flowables(sections, styles))

        for title, content in sections.items():
            story.extend(self._section_flowables(title, content, styles))

        doc.build(
            story,
            onFirstPage=self._draw_page_chrome,
            onLaterPages=self._draw_page_chrome,
        )

    def _cover_flowables(self, sections, source, styles):
        from reportlab.lib import colors
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

        generated = datetime.now().strftime("%d.%m.%Y %H:%M")
        domain = getattr(self, "_domain", None) or self._guess_domain(source)
        highlights = self._extract_highlights(
            sections.get("Вердикт")
            or sections.get("EXECUTIVE SUMMARY")
            or "\n".join(str(v) for v in sections.values()),
            limit=3,
        )

        flow = [
            Paragraph("AI-анализ access-логов", styles["AiTitle"]),
        ]
        if domain:
            flow.append(Paragraph(self._p(domain), styles["AiDomain"]))
        flow.append(Paragraph(
            "Профессиональный отчёт: вердикт, доказательства, IP и план действий",
            styles["AiSubtitle"],
        ))

        accent = Table([[""]], colWidths=[167 * mm], rowHeights=[2.0])
        accent.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(self.COLOR_ACCENT)),
        ]))
        flow.append(Spacer(1, 4))
        flow.append(accent)
        flow.append(Spacer(1, 6))

        meta_rows = [
            [Paragraph("Клиент / домен", styles["AiMetaKey"]),
             Paragraph(self._p(domain or "—"), styles["AiMetaVal"])],
            [Paragraph("Сформировано", styles["AiMetaKey"]),
             Paragraph(self._p(generated), styles["AiMetaVal"])],
            [Paragraph("Источник", styles["AiMetaKey"]),
             Paragraph(self._p(self._shorten(source, 110) or "Не указан"), styles["AiMetaVal"])],
            [Paragraph("Секций", styles["AiMetaKey"]),
             Paragraph(str(len(sections)), styles["AiMetaVal"])],
        ]
        meta = Table(meta_rows, colWidths=[38 * mm, 129 * mm], hAlign="LEFT")
        meta.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(self.COLOR_BG)),
            ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor(self.COLOR_LINE)),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LINEBELOW", (0, 0), (-1, -2), 0.25, colors.HexColor(self.COLOR_LINE)),
        ]))
        flow.append(meta)
        flow.append(Spacer(1, 10))

        if highlights:
            flow.append(Paragraph("Главное", styles["AiH2"]))
            cards = []
            for idx, item in enumerate(highlights, 1):
                cards.append([
                    Paragraph(f"{idx:02d}", styles["AiAccentLabel"]),
                    Paragraph(self._p(item), styles["AiBody"]),
                ])
            card_table = Table(cards, colWidths=[12 * mm, 155 * mm], hAlign="LEFT")
            card_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(self.COLOR_CARD)),
                ("BOX", (0, 0), (-1, -1), 0.45, colors.HexColor(self.COLOR_LINE)),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor(self.COLOR_LINE)),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LINEBEFORE", (1, 0), (1, -1), 2.2, colors.HexColor(self.COLOR_ACCENT)),
            ]))
            flow.append(card_table)
        return flow

    def _navigation_flowables(self, sections, styles):
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, Spacer

        rows = [["Раздел", "Содержание"]]
        hints = {
            "Вердикт": "Уровень риска и ответ по ботному трафику.",
            "Проблемы по всему сайту": "Site-wide проблемы с доказательствами.",
            "Подтверждённые проблемы": "Проблемы с доказательствами из логов.",
            "Анализ целевой страницы": "Отдельный разбор страницы: объём, referer, UA, IP.",
            "Страница в контексте всего сайта": "Связь page-среза с полным анализом сайта.",
            "Что не доказано": "Гипотезы без ложных обвинений.",
            "Что выглядит подозрительно, но не доказано": "Гипотезы без ложных обвинений.",
            "Site-wide vs страница": "Разделение полного и page-анализа.",
            "IP и меры": "Блокировать / мониторить / challenge.",
            "План действий": "Шаги 0–24ч / неделя / контроль эффекта.",
            "Итог для клиента": "Формулировки для ответа заказчику.",
        }
        for title in sections:
            rows.append([self._human_title(title), hints.get(title, "Детали анализа.")])
        return [
            Paragraph("Содержание отчёта", styles["AiH2"]),
            self._table(rows, [52 * mm, 115 * mm], styles, font_size=8.0),
            Spacer(1, 4),
        ]

    def _section_flowables(self, title, content, styles):
        from reportlab.lib import colors
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

        # Section title with orange accent bar
        title_table = Table(
            [[Paragraph(self._p(self._human_title(title)), styles["AiH2"])]],
            colWidths=[167 * mm],
            hAlign="LEFT",
        )
        title_table.setStyle(TableStyle([
            ("LINEBEFORE", (0, 0), (0, 0), 3, colors.HexColor(self.COLOR_ACCENT)),
            ("LEFTPADDING", (0, 0), (0, 0), 8),
            ("RIGHTPADDING", (0, 0), (0, 0), 0),
            ("TOPPADDING", (0, 0), (0, 0), 0),
            ("BOTTOMPADDING", (0, 0), (0, 0), 0),
        ]))
        flow = [Spacer(1, 2), title_table, Spacer(1, 3)]

        first_paragraph = self._first_paragraph(content)
        if title in {"Вердикт", "EXECUTIVE SUMMARY"} and first_paragraph:
            flow.append(Paragraph(self._p(first_paragraph), styles["AiLead"]))

        if title in {"IP и меры", "IP РЕКОМЕНДУЕМЫЕ ДЛЯ БЛОКИРОВКИ"}:
            ip_rows = self._ip_rows(content)
            if ip_rows:
                flow.append(self._table(ip_rows, [31 * mm, 28 * mm, 24 * mm, 84 * mm], styles, font_size=7.5))
                flow.append(Spacer(1, 5))

        # pipe-таблицы в тексте (IP | действие | ...)
        pipe_table = self._pipe_table_rows(content)
        if pipe_table and title not in {"IP и меры", "IP РЕКОМЕНДУЕМЫЕ ДЛЯ БЛОКИРОВКИ"}:
            widths = [167 * mm / len(pipe_table[0])] * len(pipe_table[0])
            flow.append(self._table(pipe_table, widths, styles, font_size=7.5))
            flow.append(Spacer(1, 5))

        pending_bullets = []
        for kind, text in self._content_blocks(content):
            if title in {"Вердикт", "EXECUTIVE SUMMARY"} and kind == "text" and text == first_paragraph:
                continue
            if title in {"IP и меры", "IP РЕКОМЕНДУЕМЫЕ ДЛЯ БЛОКИРОВКИ"} and self._looks_like_ip_row(text):
                continue
            if pipe_table and self._looks_like_pipe_row(text):
                continue

            if kind == "bullet":
                pending_bullets.append(text)
                continue
            if pending_bullets:
                flow.append(self._bullet_table(pending_bullets, styles))
                pending_bullets = []

            if kind == "heading":
                flow.append(Paragraph(self._p(text), styles["AiH3"]))
            elif kind == "code":
                flow.append(self._code_block(text, styles))
            else:
                flow.append(Paragraph(self._p(text), styles["AiBody"]))

        if pending_bullets:
            flow.append(self._bullet_table(pending_bullets, styles))

        flow.append(Spacer(1, 6))
        return flow

    def _logo_image(self, path, width_mm=36, height_mm=11):
        from reportlab.lib.units import mm
        from reportlab.platypus import Image

        if not path or not Path(path).exists():
            return None
        try:
            img = Image(str(path), width=width_mm * mm, height=height_mm * mm)
            img.hAlign = "RIGHT"
            return img
        except Exception:
            return None

    def _draw_page_chrome(self, canvas, doc):
        """Тёмная шапка + белый логотип справа сверху + футер RBRU."""
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import mm

        canvas.saveState()
        page_w, page_h = A4
        header_h = 11 * mm

        # Dark header bar
        canvas.setFillColorRGB(0.09, 0.09, 0.09)  # #171717
        canvas.rect(0, page_h - header_h, page_w, header_h, fill=1, stroke=0)

        # Orange accent under bar
        canvas.setFillColorRGB(0.976, 0.455, 0.247)  # #F9743F
        canvas.rect(0, page_h - header_h - 1.2 * mm, page_w, 1.2 * mm, fill=1, stroke=0)

        # Header label top-left
        canvas.setFillColorRGB(1, 1, 1)
        canvas.setFont("AiReportFontBold", 8)
        canvas.drawString(doc.leftMargin, page_h - 6.8 * mm, "Анализ логов")

        # Domain next to label if known
        domain = getattr(self, "_domain", "") or ""
        if domain:
            canvas.setFillColorRGB(0.976, 0.455, 0.247)
            canvas.setFont("AiReportFont", 7.5)
            canvas.drawString(doc.leftMargin + 28 * mm, page_h - 6.8 * mm, domain)

        # White logo top-right inside dark bar
        logo = self._logo_white or self._logo_black
        if logo and Path(logo).exists():
            try:
                logo_w = 30 * mm
                logo_h = 8.5 * mm
                x = page_w - doc.rightMargin - logo_w
                y = page_h - header_h + (header_h - logo_h) / 2
                canvas.drawImage(
                    str(logo),
                    x,
                    y,
                    width=logo_w,
                    height=logo_h,
                    preserveAspectRatio=True,
                    mask="auto",
                )
            except Exception:
                pass

        # Footer
        canvas.setStrokeColorRGB(0.88, 0.88, 0.88)
        canvas.setLineWidth(0.4)
        canvas.line(doc.leftMargin, 11 * mm, page_w - doc.rightMargin, 11 * mm)
        canvas.setFillColorRGB(0.35, 0.35, 0.35)
        canvas.setFont("AiReportFont", 7)
        canvas.drawString(doc.leftMargin, 6.5 * mm, "rbru.ru")
        canvas.setFillColorRGB(0.976, 0.455, 0.247)
        canvas.drawCentredString(page_w / 2, 6.5 * mm, "confidential")
        canvas.setFillColorRGB(0.35, 0.35, 0.35)
        canvas.drawRightString(page_w - doc.rightMargin, 6.5 * mm, f"{doc.page}")

        canvas.restoreState()

    def _table(self, rows, col_widths, styles, header=True, font_size=8):
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.platypus import Paragraph, Table, TableStyle

        body_style = ParagraphStyle(
            "AiTableCell", parent=styles["AiBody"], fontName="AiReportFont",
            fontSize=font_size, leading=font_size + 2,
        )
        header_style = ParagraphStyle(
            "AiTableHeader", parent=styles["AiBody"], fontName="AiReportFontBold",
            fontSize=font_size, leading=font_size + 2, textColor=colors.white,
        )
        data = []
        for row_idx, row in enumerate(rows):
            style = header_style if header and row_idx == 0 else body_style
            data.append([Paragraph(self._p(value), style) for value in row])
        table = Table(data, colWidths=col_widths, repeatRows=1 if header else 0, hAlign="LEFT")
        table_style = [
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor(self.COLOR_LINE)),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
        if header:
            table_style.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(self.COLOR_INK)))
            table_style.append(("TEXTCOLOR", (0, 0), (-1, 0), colors.white))
        table.setStyle(TableStyle(table_style))
        return table

    def _bullet_table(self, bullets, styles):
        from reportlab.lib import colors
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, Table, TableStyle

        rows = [["", Paragraph(self._p(self._clean_markdown(item)), styles["AiBullet"])] for item in bullets]
        table = Table(rows, colWidths=[4 * mm, 163 * mm], hAlign="LEFT")
        table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ("LINEBEFORE", (1, 0), (1, -1), 1.6, colors.HexColor(self.COLOR_ACCENT)),
        ]))
        return table

    def _code_block(self, text, styles):
        from reportlab.lib import colors
        from reportlab.lib.units import mm
        from reportlab.platypus import Preformatted, Table, TableStyle

        block = Preformatted(str(text), styles["AiCode"], maxLineLength=120)
        table = Table([[block]], colWidths=[167 * mm], hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(self.COLOR_BG)),
            ("BOX", (0, 0), (-1, -1), 0.35, colors.HexColor(self.COLOR_LINE)),
            ("LINEBEFORE", (0, 0), (0, 0), 2.5, colors.HexColor(self.COLOR_TEAL)),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        return table

    def _content_blocks(self, content):
        blocks = []
        in_code = False
        code_lines = []
        paragraph = []

        def flush_paragraph():
            if paragraph:
                text = "\n".join(paragraph).strip()
                paragraph.clear()
                if text:
                    blocks.append(("text", self._clean_markdown(text)))

        for raw_line in str(content).splitlines():
            line = raw_line.rstrip()
            if line.strip().startswith("```"):
                if in_code:
                    blocks.append(("code", "\n".join(code_lines).strip()))
                    code_lines = []
                    in_code = False
                else:
                    flush_paragraph()
                    in_code = True
                continue
            if in_code:
                code_lines.append(line)
                continue

            stripped = line.strip()
            if not stripped:
                flush_paragraph()
                continue

            heading = re.match(r"^#{1,6}\s*(.+)$", stripped)
            if heading and heading.group(1):
                flush_paragraph()
                blocks.append(("heading", self._clean_markdown(heading.group(1))))
                continue

            bullet = re.match(r"^([-*•]|\d+[.)])\s+(.*)$", stripped)
            if bullet:
                flush_paragraph()
                blocks.append(("bullet", self._clean_markdown(bullet.group(2))))
                continue
            paragraph.append(stripped)

        if in_code and code_lines:
            blocks.append(("code", "\n".join(code_lines).strip()))
        flush_paragraph()
        return [(kind, text) for kind, text in blocks if text]

    def _extract_highlights(self, content, limit=3):
        highlights = []
        for kind, text in self._content_blocks(content):
            if kind not in {"bullet", "text"}:
                continue
            clean = self._clean_markdown(text)
            sentences = re.split(r"(?<=[.!?…])\s+", clean)
            piece = " ".join(sentences[:2]).strip() if sentences else clean
            if len(piece) > 260:
                cut = piece[:260]
                piece = cut.rsplit(" ", 1)[0].rstrip(" ,;:") + "…"
            if piece and piece not in highlights:
                highlights.append(piece)
            if len(highlights) >= limit:
                break
        return highlights

    def _first_paragraph(self, content):
        for kind, text in self._content_blocks(content):
            if kind == "text":
                return text
        return ""

    def _ip_rows(self, content):
        rows = [["IP", "Действие", "Риск", "Доказательства"]]
        for kind, text in self._content_blocks(content):
            if kind not in {"bullet", "text"}:
                continue
            if not self._looks_like_ip_row(text):
                continue
            parsed = self._parse_ip_line(text)
            if not parsed:
                continue
            rows.append(parsed)
            if len(rows) >= 31:
                break
        return rows if len(rows) > 1 else []

    def _pipe_table_rows(self, content):
        lines = []
        for raw in str(content).splitlines():
            line = raw.strip()
            if "|" not in line or line.startswith("```"):
                continue
            if re.fullmatch(r"\|?[\s:-]+\|[\s|:-]*", line):
                continue
            cells = [self._clean_markdown(c.strip()) for c in line.strip("|").split("|")]
            if len(cells) >= 2 and any(cells):
                lines.append(cells)
        if len(lines) < 2:
            return []
        width = max(len(r) for r in lines)
        return [r + [""] * (width - len(r)) for r in lines]

    def _looks_like_pipe_row(self, text):
        return "|" in str(text) and len(str(text).split("|")) >= 3

    def _parse_ip_line(self, text):
        text = self._clean_markdown(text)
        ip_match = re.search(r"((?:\d{1,3}\.){3}\d{1,3})", text)
        if not ip_match:
            return None
        ip = ip_match.group(1)
        rest = text.replace(ip, "", 1).strip(" —-|:;")
        parts = [p.strip() for p in rest.split("|") if p.strip()]
        if len(parts) >= 3:
            action, severity, evidence = parts[0], parts[1], " | ".join(parts[2:])
        else:
            action_match = re.search(
                r"(?:action\s*=\s*|действие\s*=\s*)?(block|monitor|challenge|блокировать|мониторить|не требуется)",
                text, re.I,
            )
            severity_match = re.search(
                r"(?:severity\s*=\s*|критичность\s*=\s*)?(critical|high|medium|low|критическ\w*|высок\w*|средн\w*|низк\w*)",
                text, re.I,
            )
            action = action_match.group(1) if action_match else self._guess_action(text)
            severity = severity_match.group(1) if severity_match else self._guess_severity(text)
            evidence = rest
        return [
            ip,
            self._localize_action(action),
            self._localize_severity(severity),
            evidence,
        ]

    def _looks_like_ip_row(self, text):
        return re.search(r"(?:\d{1,3}\.){3}\d{1,3}", str(text)) is not None

    def _localize_action(self, value):
        mapping = {
            "block": "блокировать",
            "monitor": "мониторить",
            "challenge": "challenge",
            "none": "не требуется",
            "review": "проверить",
        }
        key = str(value or "").strip().lower()
        return mapping.get(key, value)

    def _localize_severity(self, value):
        mapping = {
            "critical": "критическая",
            "high": "высокая",
            "medium": "средняя",
            "low": "низкая",
        }
        key = str(value or "").strip().lower()
        if key in mapping:
            return mapping[key]
        if "крит" in key:
            return "критическая"
        if "высок" in key:
            return "высокая"
        if "сред" in key:
            return "средняя"
        if "низк" in key:
            return "низкая"
        return value

    def _guess_action(self, text):
        lowered = str(text).lower()
        if "block" in lowered or "блок" in lowered:
            return "блокировать"
        if "challenge" in lowered:
            return "challenge"
        if "monitor" in lowered or "монитор" in lowered:
            return "мониторить"
        return "проверить"

    def _guess_severity(self, text):
        lowered = str(text).lower()
        for en, ru in (
            ("critical", "критическая"),
            ("high", "высокая"),
            ("medium", "средняя"),
            ("low", "низкая"),
        ):
            if en in lowered:
                return ru
        if "крит" in lowered:
            return "критическая"
        if "высок" in lowered:
            return "высокая"
        if "сред" in lowered:
            return "средняя"
        return "средняя"

    def _human_title(self, title):
        mapping = {
            "Вердикт": "Вердикт",
            "Проблемы по всему сайту": "Проблемы по всему сайту",
            "Подтверждённые проблемы": "Проблемы по всему сайту",
            "Анализ целевой страницы": "Анализ целевой страницы",
            "Страница в контексте всего сайта": "Страница в контексте всего сайта",
            "Что не доказано": "Что не доказано",
            "Что выглядит подозрительно, но не доказано": "Что не доказано",
            "Site-wide vs страница": "Страница в контексте всего сайта",
            "IP и меры": "IP и меры",
            "План действий": "План действий",
            "Итог для клиента": "Итог для клиента",
            "EXECUTIVE SUMMARY": "Вердикт",
            "IP РЕКОМЕНДУЕМЫЕ ДЛЯ БЛОКИРОВКИ": "IP и меры",
            "THREAT ANALYSIS": "Проблемы по всему сайту",
            "RECOMMENDATIONS": "План действий",
            "BUSINESS IMPACT": "Итог для клиента",
        }
        return mapping.get(str(title).strip(), str(title).strip())

    def _clean_markdown(self, text):
        text = str(text).strip()
        text = re.sub(r"^#{1,6}\s*", "", text)
        text = re.sub(r"\*\*(.*?)\*\*", r"\1", text)
        text = re.sub(r"__(.*?)__", r"\1", text)
        text = re.sub(r"`([^`]*)`", r"\1", text)
        replacements = [
            (r"(?i)\bevidence\s*:", "Доказательства:"),
            (r"(?i)\bcriticality\s*:", "Критичность:"),
            (r"(?i)\bwhy this is a problem\s*:", "Почему это важно:"),
            (r"(?i)\bseverity\s*=\s*critical\b", "критичность=критическая"),
            (r"(?i)\bseverity\s*=\s*high\b", "критичность=высокая"),
            (r"(?i)\bseverity\s*=\s*medium\b", "критичность=средняя"),
            (r"(?i)\bseverity\s*=\s*low\b", "критичность=низкая"),
            (r"(?i)\baction\s*=\s*block\b", "действие=блокировать"),
            (r"(?i)\baction\s*=\s*monitor\b", "действие=мониторить"),
            (r"(?i)\baction\s*=\s*challenge\b", "действие=challenge"),
            (r"(?i)(Критичность:\s*)critical\b", r"\1критическая"),
            (r"(?i)(Критичность:\s*)high\b", r"\1высокая"),
            (r"(?i)(Критичность:\s*)medium\b", r"\1средняя"),
            (r"(?i)(Критичность:\s*)low\b", r"\1низкая"),
        ]
        for pattern, repl in replacements:
            text = re.sub(pattern, repl, text)
        return text.strip()

    def _guess_domain(self, source):
        text = str(source or "")
        match = re.search(r"results[/\\]([a-z0-9][a-z0-9_-]*)[/\\]", text, re.I)
        if match:
            normalized = self._normalize_domain(match.group(1))
            if normalized:
                return normalized
        for host in re.findall(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", text.lower()):
            if host.endswith((".xlsx", ".txt", ".pdf", ".csv")):
                continue
            if host in {"rbru.ru", "rocketbusiness.ru"}:
                continue
            if re.search(r"\.(ru|com|net|org|io|dev)$", host):
                return host
        return ""

    def _shorten(self, text, limit):
        text = str(text or "")
        if len(text) <= limit:
            return text
        return text[: limit - 1].rstrip() + "…"

    def _split_blocks(self, content):
        blocks = []
        in_code = False
        current = []
        for line in str(content).splitlines():
            if line.strip().startswith("```"):
                if current:
                    blocks.append(("code" if in_code else "text", "\n".join(current).strip()))
                    current = []
                in_code = not in_code
                continue
            current.append(line)
        if current:
            blocks.append(("code" if in_code else "text", "\n".join(current).strip()))

        normalized = []
        for kind, text in blocks:
            text = text.strip()
            if not text:
                continue
            if kind == "code":
                normalized.append((kind, text))
                continue
            paragraphs = re.split(r"\n\s*\n", text)
            normalized.extend(("text", p.strip()) for p in paragraphs if p.strip())
        return normalized

    def _write_simple_pdf(self, sections, source):
        from report.pdf import _SimpleUnicodePdf

        lines = [
            ("h1", "Rocket Business — AI Analysis Report"),
            ("p", f"Сформировано: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"),
        ]
        if source:
            lines.append(("p", f"Источник данных: {source}"))
        for title, content in sections.items():
            lines.append(("h2", title))
            for kind, text in self._split_blocks(content):
                line_kind = "code" if kind == "code" else "p"
                for part in str(text).splitlines():
                    if part.strip():
                        lines.append((line_kind, part))
        writer = _SimpleUnicodePdf(self.output_path)
        writer.write(lines)

    def _find_ttf_font(self):
        candidates = [
            "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/Library/Fonts/Arial Unicode.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        ]
        for candidate in candidates:
            path = Path(candidate)
            if path.exists():
                return path
        raise FileNotFoundError("Не найден TTF-шрифт с кириллицей")

    def _p(self, value):
        return html.escape(str(value), quote=True).replace("\n", "<br/>")
