"""URL policy shared by server-side capture and analysis entry points."""

import ipaddress
import logging
import os
import socket
import urllib.parse
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse, urlsplit

import tldextract

from config import settings

logger = logging.getLogger(__name__)
_tld_extractor = tldextract.TLDExtract(suffix_list_urls=())


_IPV6_TRANSLATION_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),
)


class UnsafeURL(ValueError):
    """Raised when a URL is not safe to fetch from the application network."""


@dataclass(frozen=True)
class FetchTarget:
    scheme: str
    hostname: str
    port: int
    addresses: tuple[str, ...]


def _resolved_addresses(hostname: str) -> set[ipaddress._BaseAddress]:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURL("URL host could not be resolved") from exc
    addresses = {ipaddress.ip_address(info[4][0]) for info in infos}
    if not addresses:
        raise UnsafeURL("URL host has no addresses")
    return addresses


def resolve_fetch_target(url: str) -> FetchTarget:
    """Resolve once and return only public addresses for the actual connection."""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as exc:
        raise UnsafeURL("URL contains an invalid authority or port") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise UnsafeURL("only HTTP and HTTPS URLs are allowed")
    if parsed.username or parsed.password:
        raise UnsafeURL("URLs with embedded credentials are not allowed")
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        raise UnsafeURL("URL must include a hostname")
    if port == 0 or any(c.isspace() or ord(c) < 32 for c in hostname):
        raise UnsafeURL("URL contains an invalid hostname or port")
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise UnsafeURL("URL contains an invalid hostname") from exc
    addresses = _resolved_addresses(hostname)
    if any(not address.is_global or address.is_multicast
           or (address.version == 6 and any(address in network for network in _IPV6_TRANSLATION_NETWORKS))
           for address in addresses):
        raise UnsafeURL("URL resolves to a non-public address")
    return FetchTarget(
        scheme=parsed.scheme.lower(), hostname=hostname,
        port=port or (443 if parsed.scheme.lower() == "https" else 80),
        addresses=tuple(sorted(str(address) for address in addresses)),
    )


def validate_fetch_url(url: str) -> str:
    """Validate without fetching. Fetchers must connect to resolve_fetch_target's IP."""
    resolve_fetch_target(url)
    return url


def hostname_matches(hostname: str, domain: str) -> bool:
    """Match an exact domain or its subdomains, never a string suffix."""
    host = (hostname or "").rstrip(".").lower()
    trusted = domain.strip().rstrip(".").lower()
    return bool(host and trusted and (host == trusted or host.endswith("." + trusted)))


def domain_from_url(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.netloc and not parsed.scheme:
        parsed = urlparse("http://" + url)
    hostname = parsed.hostname
    if hostname:
        return hostname.lower()
    netloc = parsed.netloc or url
    if "@" in netloc:
        netloc = netloc.split("@")[-1]
    return netloc.split(":")[0].lower()


# Subdomains and domains hosting arbitrary user-generated content (UGC),
# user file uploads, or public multi-tenant pages that must NEVER be
# auto-whitelisted purely on parent domain reputation:
_UGC_EXCLUSION_PATTERNS = frozenset({
    # File storage / raw file download endpoints:
    "files.slack.com",
    "drive.google.com",
    "docs.google.com",
    "sites.google.com",
    "storage.googleapis.com",
    "storage.cloud.google.com",
    "dl.dropboxusercontent.com",
    "dropbox.com",
    "1drv.ms",
    "onedrive.live.com",
    "sharepoint.com",
    "wetransfer.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "s3.amazonaws.com",
    "core.windows.net",
    "azureedge.net",
    "cloudapp.azure.com",
    "cloudapp.net",
    "digitaloceanspaces.com",
    "r2.dev",
    "r2.cloudflarestorage.com",
    "backblazeb2.com",
    "supabase.co",
    # Public multi-tenant hosting / PaaS / user website creators:
    "notion.site",
    "force.com",
    "my.site.com",
    "salesforce-sites.com",
    "github.io",
    "githubusercontent.com",
    "googleusercontent.com",
    "gitlab.io",
    "firebaseapp.com",
    "web.app",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "azurewebsites.net",
    "glitch.me",
    "replit.dev",
    "replit.app",
    # URL Shorteners & Dynamic Redirectors (hide arbitrary destinations):
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "is.gd",
    "buff.ly",
    "ow.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "s.id",
    "linktr.ee",
    "qrco.de",
    # Public Form Builders (frequently abused for credential harvesting):
    "forms.gle",
    "forms.office.com",
    "typeform.com",
    # Public Blogging / Website Builders / Tunnels:
    "blogspot.com",
    "wordpress.com",
    "wixsite.com",
    "weebly.com",
    "medium.com",
    "substack.com",
    "tumblr.com",
    "carrd.co",
    "webflow.io",
    "trycloudflare.com",
    "ngrok-free.app",
    "ngrok.io",
})


def _load_tranco_top10k() -> frozenset[str]:
    candidates = [
        os.path.join(os.path.dirname(__file__), "..", "data", "tranco_top10k.txt"),
        os.path.join(os.getcwd(), "data", "tranco_top10k.txt"),
        "/app/data/tranco_top10k.txt",
    ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    domains = {line.strip().lower() for line in f if line.strip() and not line.startswith("#")}
                logger.info("[url_policy] Loaded %d Tranco Top 10K domains from %s", len(domains), path)
                return frozenset(domains)
            except Exception as e:
                logger.warning("[url_policy] Failed reading Tranco file %s: %s", path, e)
    logger.warning("[url_policy] Tranco Top 10K list file not found in candidates: %s", candidates)
    return frozenset()


_TRANCO_TOP_10K = _load_tranco_top10k()

_REDIRECT_PARAMS = frozenset({
    "q", "url", "u", "redirect", "redirect_url", "redirect_uri",
    "target", "dest", "destination", "next", "r", "link", "to", "out",
    "goto", "return_url",
})


def _get_open_redirect_target(url: str, current_reg_domain: str) -> str | None:
    """
    Detects if a URL on a trusted domain wraps an outbound redirect to an external target.
    E.g. https://www.google.com/url?q=https://evil-phishing.com
    """
    try:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        for p, vals in qs.items():
            if p.lower() in _REDIRECT_PARAMS:
                for raw_val in vals:
                    val = raw_val.strip()
                    for _ in range(3):
                        unquoted = urllib.parse.unquote(val)
                        if unquoted == val:
                            break
                        val = unquoted.strip()
                    normalized_val = val.replace("\\", "/")
                    lower_val = normalized_val.lower()
                    if lower_val.startswith(("http://", "https://", "//")):
                        target_ext = _tld_extractor(normalized_val)
                        target_reg = getattr(target_ext, "top_domain_under_public_suffix", None) or target_ext.registered_domain
                        if target_reg:
                            if current_reg_domain and target_reg.lower() != current_reg_domain.lower():
                                return val
                        else:
                            target_host = domain_from_url("http:" + normalized_val if normalized_val.startswith("//") else normalized_val)
                            if (
                                target_host
                                and current_reg_domain
                                and target_host != current_reg_domain.lower()
                                and not target_host.endswith("." + current_reg_domain.lower())
                            ):
                                return val
    except Exception:
        pass
    return None


def _check_trusted_infrastructure(
    url: str,
    domain: str,
    tranco_domains: frozenset[str] | None = None,
) -> tuple[bool, str]:
    """
    Evaluates whether a URL belongs to verified core infrastructure of a trusted
    or top-ranked global domain, while explicitly refusing to auto-whitelist
    user-generated content (UGC), file downloads, or multi-tenant hosting endpoints.
    """
    try:
        parsed_url = urlsplit(str(url or "").strip())
    except ValueError:
        return False, "Malformed URL requires full scanning"
    if (
        parsed_url.scheme.lower() not in {"http", "https"}
        or not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
    ):
        return False, "Credentials or non-HTTP scheme require full scanning"

    try:
        ext = _tld_extractor(url)
        fqdn = (ext.fqdn or "").rstrip(".").lower()
        reg_domain = getattr(ext, "top_domain_under_public_suffix", None) or ext.registered_domain
        reg_domain = (reg_domain or "").rstrip(".").lower()
    except Exception:
        fqdn = (domain or "").rstrip(".").lower()
        reg_domain = (domain or "").rstrip(".").lower()

    # 1. UGC & Multi-Tenant gate: if the FQDN matches an excluded pattern,
    # never auto-whitelist — require full scanning.
    if any(fqdn == p or fqdn.endswith("." + p) for p in _UGC_EXCLUSION_PATTERNS):
        return False, "UGC/Shared-Hosting endpoint requires full scanning"

    # Exclude AWS S3 buckets in any region (*.s3.*.amazonaws.com, *.s3-*.amazonaws.com)
    if fqdn.endswith(".amazonaws.com") and ("s3" in fqdn.split(".amazonaws.com")[0]):
        return False, "AWS S3 storage endpoint requires full scanning"

    # 2. Open Redirect gate: if a trusted domain has a parameter redirecting
    # to an external destination, DO NOT auto-allowlist the wrapper!
    redirect_target = _get_open_redirect_target(url, reg_domain)
    if redirect_target:
        return False, f"Outbound redirect wrapper to external target: {redirect_target}"

    # 3. Check explicit trusted allowlist from settings
    raw_trusted = getattr(settings, "TRUSTED_ALLOWLIST_DOMAINS", []) or []
    trusted_list = [
        norm for td in raw_trusted
        if (norm := str(td).strip().rstrip(".").lower())
    ]
    if any(reg_domain == td or fqdn == td or fqdn.endswith("." + td) for td in trusted_list):
        return True, f"Verified infrastructure of trusted domain: {reg_domain or fqdn}"

    # 4. Broad Tranco Top 10K auto-allowlisting is disabled by default so top-ranked
    # domains with arbitrary hosted content are still evaluated by CyberIntel & ML.
    active_tranco = _TRANCO_TOP_10K if tranco_domains is None else tranco_domains
    if getattr(settings, "QUICKSCAN_AUTO_ALLOWLIST_TRANCO", False) and reg_domain and reg_domain in active_tranco:
        return True, f"Verified infrastructure of Tranco Top 10K global domain: {reg_domain}"

    return False, ""
