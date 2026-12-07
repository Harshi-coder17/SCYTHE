import re

try:
    import mailparser
except ImportError:  # pragma: no cover - optional when computing body/HTML signals
    mailparser = None

from bs4 import BeautifulSoup

try:
    from langdetect import detect
except ImportError:  # pragma: no cover - optional language detection
    detect = None

try:
    from confusable_homoglyphs import confusables
except ImportError:  # pragma: no cover - optional homoglyph lookup
    confusables = None


class ContentParser:

    URL_PATTERN = re.compile(
        r'https?://[^\s<>"\']+'
    )
    _CREDENTIAL_RE = re.compile(
        r"\b(password|passcode|credentials|login|sign\s*in|verify your (?:account|identity|email)|confirm your (?:account|identity|password)|pin|ssn|social security)\b",
        re.IGNORECASE,
    )
    _FINANCIAL_RE = re.compile(
        r"\b(invoice|wire\s*transfer|bank\s*account|routing\s*number|payment\s*(?:failed|declined|pending|due)|billing|refund|gift\s*card|crypto|wallet|seed\s*phrase|prize|lottery|beneficiary)\b",
        re.IGNORECASE,
    )
    _URGENCY_RE = re.compile(
        r"\b(urgent|immediately|action\s*required|act\s*now|within\s*\d+\s*hours?|expires?|deadline|suspended?|deactivated?|locked|blocked|restricted|unauthorized|security\s*alert|last\s*chance)\b",
        re.IGNORECASE,
    )
    _SPAM_RE = re.compile(
        r"\b(congratulations|winner|claim\s*(?:now|your)|free\s*(?:gift|money|offer)|click\s*here|limited\s*time|guaranteed|risk[- ]free|act\s*fast)\b",
        re.IGNORECASE,
    )
    _KEYWORD_RE = re.compile(
        r"\b(verify|password|login|signin|account|suspended|urgent|confirm|billing|invoice|security|wallet|seed|click|update|unlock|limited)\b",
        re.IGNORECASE,
    )

    @staticmethod
    def analyze_signals(body_text: str, html_body: str) -> dict:
        text = (body_text or "").strip()
        html = html_body or ""
        if not text and html:
            text = BeautifulSoup(html, "html.parser").get_text(" ", strip=True)

        cred_hits = len(set(m.lower() for m in ContentParser._CREDENTIAL_RE.findall(text)))
        fin_hits = len(set(m.lower() for m in ContentParser._FINANCIAL_RE.findall(text)))
        urg_hits = len(set(m.lower() for m in ContentParser._URGENCY_RE.findall(text)))
        spam_hits = len(set(m.lower() for m in ContentParser._SPAM_RE.findall(text)))
        kw_count = len(set(m.lower() for m in ContentParser._KEYWORD_RE.findall(text)))

        lower_html = html.lower()
        html_obfuscation = bool(
            html and (
                len(re.findall(r"<!--[\s\S]*?-->", html)) >= 5
                or bool(re.search(r"[\u200b-\u200f\ufeff]", html))
                or bool(re.search(r"(?:fromCharCode|unescape\(|atob\(|data:text/html;base64)", html, re.IGNORECASE))
                or len(re.findall(r"&#(?:x[0-9a-f]+|\d+);", lower_html)) >= 12
            )
        )
        hidden_text = bool(
            re.search(
                r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0\b|font-size\s*:\s*0(?:px|pt|em|rem)?\b|color\s*:\s*(?:#fff(?:fff)?|white)\b",
                lower_html,
            )
        )
        login_form = bool(
            re.search(r"<form\b|<input[^>]+type\s*=\s*[\"']?password\b", lower_html)
        )
        javascript_present = bool(
            re.search(r"<script\b|\bon(?:load|click|submit|error|mouseover|focus)\s*=|javascript:", lower_html)
        )
        external_resources = bool(
            re.search(r"<(?:img|script|link|iframe|form)\b[^>]*(?:src|href|action)\s*=\s*[\"']?https?://", lower_html)
        )

        return {
            "credential_score": min(100, cred_hits * 40),
            "financial_score": min(100, fin_hits * 40),
            "urgency_score": min(100, urg_hits * 40),
            "spam_score": min(100, spam_hits * 40),
            "html_obfuscation": html_obfuscation,
            "hidden_text": hidden_text,
            "login_form": login_form,
            "javascript_present": javascript_present,
            "external_resources": external_resources,
            "suspicious_keyword_count": kw_count,
        }

    @staticmethod
    def get_body(mail):

        body_text = ""
        html_body = ""

        if mail.text_plain:
            body_text = "\n".join(mail.text_plain)

        if mail.text_html:
            html_body = "\n".join(mail.text_html)

        return body_text, html_body

    @staticmethod
    def extract_urls(body_text, html_body):

        urls = set()

        # URLs from plain text
        urls.update(
            ContentParser.URL_PATTERN.findall(
                body_text
            )
        )

        # URLs from HTML
        if html_body:

            soup = BeautifulSoup(
                html_body,
                "html.parser"
            )

            for tag in soup.find_all(
                "a",
                href=True
            ):

                urls.add(tag["href"])

        return list(urls)

    @staticmethod
    def detect_language(body_text):

        if not body_text.strip():
            return None

        try:
            return detect(body_text)

        except Exception:
            return None

    @staticmethod
    def contains_homoglyph(text):

        if not text:
            return False

        try:

            return bool(
                confusables.is_confusable(text)
            )

        except Exception:

            return False

    @staticmethod
    def tracking_pixel_count(html_body):

        if not html_body:
            return 0

        soup = BeautifulSoup(
            html_body,
            "html.parser"
        )

        count = 0

        for img in soup.find_all("img"):

            width = str(
                img.get("width", "")
            )

            height = str(
                img.get("height", "")
            )

            style = (
                img.get("style", "")
                .replace(" ", "")
                .lower()
            )

            if (
                width == "1"
                and
                height == "1"
            ):

                count += 1

            elif (
                "width:1px" in style
                and
                "height:1px" in style
            ):

                count += 1

        return count

    @staticmethod
    def parse(raw_email):
        if mailparser is None:
            raise ImportError("mailparser is required to parse raw MIME emails")

        mail = mailparser.parse_from_bytes(
            raw_email
        )

        body_text, html_body = (
            ContentParser.get_body(mail)
        )

        urls = ContentParser.extract_urls(
            body_text,
            html_body
        )
        signals = ContentParser.analyze_signals(body_text, html_body)

        return {

            "body_text":
                body_text,

            "html_body":
                html_body,

            "language":
                ContentParser.detect_language(
                    body_text
                ),

            "link_mentioned":
                len(urls) > 0,

            "extracted_urls":
                urls,

            "homoglyph_in_subject_or_body":
                ContentParser.contains_homoglyph(
                    body_text
                ),

            "embedded_tracking_pixel_count":
                ContentParser.tracking_pixel_count(
                    html_body
                ),

            **signals,
        }