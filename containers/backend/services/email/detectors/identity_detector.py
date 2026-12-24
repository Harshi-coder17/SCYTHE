"""
identity_detector.py

Identity Detector
-----------------
Checks:
    - Reply-To mismatch
    - Return-Path mismatch
    - Message-ID mismatch
    - Display Name spoofing
    - Typosquatting
    - Homoglyph / Punycode

Input:
    Parsed email JSON from output.py

Output:
{
    "detector": "Identity",
    "score": 65,
    "severity": "High",
    "reasons": [...]
}
"""


import re


def _extract_domain(value) -> str:
    """Normalize a domain string, email address, header value, or reply-to list into lowercase domain."""
    if not value:
        return ""
    if isinstance(value, list):
        for item in value:
            dom = _extract_domain(item)
            if dom:
                return dom
        return ""
    if isinstance(value, dict):
        return _extract_domain(value.get("email") or value.get("address") or "")
    text = str(value).strip()
    match = re.search(r"@([A-Za-z0-9.-]+)", text)
    if match:
        return match.group(1).rstrip(".").lower()
    if "." in text and " " not in text and "<" not in text:
        return text.rstrip(".").lower()
    return ""


def _has_spoofed_display_domain(display_name: str, from_domain: str) -> bool:
    """Detect when display name embeds an email or domain different from from_domain."""
    if not display_name or not from_domain:
        return False
    embedded = _extract_domain(display_name)
    if embedded and embedded != from_domain and not embedded.endswith("." + from_domain):
        return True
    domain_match = re.search(r"\b([a-z0-9-]+\.[a-z]{2,})\b", display_name.lower())
    if domain_match:
        disp_dom = domain_match.group(1)
        if disp_dom != from_domain and not from_domain.endswith("." + disp_dom):
            return True
    return False


class IdentityDetector:

    def __init__(self):

        self.weights = {

            "reply_to_mismatch": 25,

            "return_path_mismatch": 15,

            "message_id_mismatch": 15,

            "display_name_spoof": 20,

            "typosquatting": 30,

            "homoglyph": 30

        }

    def detect(self, email_json):

        metadata = email_json.get("metadata", {}) or {}
        domain_info = email_json.get("domain", {}) or {}
        authentication = email_json.get("authentication", {}) or {}
        content = email_json.get("content", {}) or {}

        score = 0
        reasons = []

        from_domain = (
            _extract_domain(metadata.get("from_domain"))
            or _extract_domain(domain_info.get("sender_domain"))
            or _extract_domain(metadata.get("from_address"))
        )
        reply_domain = (
            _extract_domain(metadata.get("reply_to_domain"))
            or _extract_domain(domain_info.get("reply_to_domain"))
            or _extract_domain(metadata.get("reply_to"))
        )
        return_domain = (
            _extract_domain(metadata.get("return_path_domain"))
            or _extract_domain(domain_info.get("return_path_domain"))
            or _extract_domain(metadata.get("return_path"))
        )
        message_domain = (
            _extract_domain(metadata.get("message_id_domain"))
            or _extract_domain(domain_info.get("message_id_domain"))
            or _extract_domain(metadata.get("message_id"))
        )

        raw_align = authentication.get("alignment_status", authentication.get("alignment", False))
        if isinstance(raw_align, bool):
            alignment = raw_align
        else:
            alignment = str(raw_align).strip().lower() in {"pass", "true", "1"}

        display_spoof = bool(
            metadata.get("display_name_spoof", False)
            or _has_spoofed_display_domain(metadata.get("display_name", ""), from_domain)
        )
        typosquatting = bool(metadata.get("typosquatting", False))
        homoglyph = bool(
            metadata.get("homoglyph_detected", False)
            or content.get("homoglyph_in_subject_or_body", False)
        )

        # ---------------------------------
        # Reply-To mismatch
        # ---------------------------------

        if (
            reply_domain and
            from_domain and
            reply_domain != from_domain
        ):

            score += self.weights["reply_to_mismatch"]

            reasons.append(
                f"Reply-To domain differs ({reply_domain})"
            )

        # ---------------------------------
        # Return-Path mismatch
        # ---------------------------------

        if (
            return_domain and
            from_domain and
            return_domain != from_domain and
            not alignment 
        ):

            score += self.weights["return_path_mismatch"]

            reasons.append(
                f"Return-Path differs ({return_domain})"
            )

        # ---------------------------------
        # Message-ID mismatch
        # ---------------------------------

        if (
            message_domain and
            from_domain and
            message_domain != from_domain
        ):

            score += self.weights["message_id_mismatch"]

            reasons.append(
                f"Message-ID domain differs ({message_domain})"
            )

        # ---------------------------------
        # Display Name Spoof
        # ---------------------------------

        if display_spoof:

            score += self.weights["display_name_spoof"]

            reasons.append(
                "Display Name spoof detected"
            )

        # ---------------------------------
        # Typosquatting
        # ---------------------------------

        if typosquatting:

            score += self.weights["typosquatting"]

            reasons.append(
                "Typosquatting detected"
            )

        # ---------------------------------
        # Homoglyph / Punycode
        # ---------------------------------

        if homoglyph:

            score += self.weights["homoglyph"]

            reasons.append(
                "Homoglyph domain detected"
            )

        score = min(score, 100)

        return {

            "detector": "Identity",

            "score": score,

            "severity": self.get_severity(score),

            "reasons": reasons

        }

    @staticmethod
    def get_severity(score):

        if score <= 20:
            return "Safe"

        elif score <= 40:
            return "Low"

        elif score <= 60:
            return "Medium"

        elif score <= 80:
            return "High"

        return "Critical"