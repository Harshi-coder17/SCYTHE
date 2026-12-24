# parser/authentication_parser.py

from email import message_from_bytes
from email.policy import default as default_email_policy
import re

try:
    import mailparser
except ImportError:  # pragma: no cover - optional when stdlib email handles headers
    mailparser = None


class AuthenticationParser:

    @staticmethod
    def _extract(pattern: str, text: str):
        match = re.search(
            pattern,
            text,
            re.IGNORECASE,
        )
        if match:
            return match.group(1)
        return None

    @staticmethod
    def _topmost_auth_header(raw_email: bytes) -> str:
        raw_bytes = (
            bytes(raw_email)
            if isinstance(raw_email, (bytes, bytearray))
            else str(raw_email).encode("utf-8", errors="replace")
        )
        msg = message_from_bytes(raw_bytes, policy=default_email_policy)
        raw_headers = msg.get_all("Authentication-Results") or []
        if raw_headers:
            return str(raw_headers[0]).strip()
        if mailparser is not None:
            mail = mailparser.parse_from_bytes(raw_email)
            header_val = mail.headers.get("Authentication-Results", "")
            if isinstance(header_val, list):
                return str(header_val[0]).strip() if header_val else ""
            return str(header_val or "").strip()
        return ""

    @staticmethod
    def parse(raw_email: bytes):
        auth_header = AuthenticationParser._topmost_auth_header(raw_email)

        authentication = {
            "spf_result":
                AuthenticationParser._extract(
                    r"spf=(pass|fail|softfail|neutral|none|temperror|permerror)",
                    auth_header,
                ) or "none",
            "spf_domain":
                AuthenticationParser._extract(
                    r"smtp\.mailfrom=([^\s;]+)",
                    auth_header,
                ) or "none",
            "dkim_result":
                AuthenticationParser._extract(
                    r"dkim=(pass|fail|none|temperror|permerror)",
                    auth_header,
                ) or "none",
            "dkim_domain":
                AuthenticationParser._extract(
                    r"header\.d=([^\s;]+)",
                    auth_header,
                ),
            "dkim_selector":
                AuthenticationParser._extract(
                    r"header\.s=([^\s;]+)",
                    auth_header,
                ),
            "dmarc_result":
                AuthenticationParser._extract(
                    r"dmarc=(pass|fail|bestguesspass|none)",
                    auth_header,
                ) or "none",
            "dmarc_policy":
                AuthenticationParser._extract(
                    r"policy\.p=([^\s;]+)",
                    auth_header,
                ),
            "alignment_status": None,
            "authentication_result":
                auth_header if auth_header else None,
        }

        ####################################################
        # SPF/DKIM alignment
        ####################################################
        if (
            authentication["spf_result"] == "pass"
            or authentication["dkim_result"] == "pass"
        ):
            authentication["alignment_status"] = True
        else:
            authentication["alignment_status"] = False

        return authentication
