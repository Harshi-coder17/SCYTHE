"""SCYTHE Azure-Accelerated Data Salvage & Multi-Region Capture Orchestrator.

Implements Milestone M2 (R1) for candidate_fusion_v32:
1. Strict try/finally + SIGINT/SIGTERM cleanup guard that always deallocates
   persistent VMs (scythe-harvester-vm, scythe-harvester-vm-2) and deletes any
   temporary worker resource groups (scythe-tmp-w-*).
2. Quota-safe multi-region orchestration respecting 6-vCPU per-region limits
   (centralindia has 4/6 vCPUs occupied; secondary regions provision at most
   1x 4-vCPU Standard_D4s_v4 with Standard_F4s_v2 fallback).
3. Zero-leakage holdout exclusion loaded from holdout.jsonl (7,082 domains
   including example.com, canonical URLs, www.-stripped hosts, image SHA-256s)
   plus separate provenance tracking for exclusions.json.
4. Remote inspection and holdout-filtered salvage of scythe-vm2-data on
   scythe-harvester-vm-2 into C:\\Users\\armaa\\Desktop\\Project details\\training_v32\\salvaged\\.
5. Sharded two-stage (Playwright SwiftShader capture -> MobileCLIP-S0 batch
   encoding) capture across Azure workers producing paired screenshots, 512-dim
   L2-normalized embeddings, DOM/sandbox/consistency scan_signals, and
   contemporaneous scythe_observations.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import ipaddress
import json
import logging
from pathlib import Path, PurePosixPath
import random
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import zipfile

import numpy as np
from PIL import Image, ImageStat
import tldextract

logger = logging.getLogger("azure_train_orchestrator")

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_DIR = Path(r"C:\Users\armaa\Desktop\Project details\training_v32")
DEFAULT_V33_OUTPUT_DIR = Path(r"C:\Users\armaa\Desktop\Project details\training_v33")
TRAINING_PARTITION_BUCKETS: frozenset[int] = frozenset({0, 1, 2, 3, 4, 5})
BENCHMARK_PARTITION_BUCKETS: frozenset[int] = frozenset({6, 7, 8, 9})
DEFAULT_HOLDOUT_PATH = (
    REPO_ROOT / "models" / "releases" / "candidate_fusion_v31" / "evidence" / "holdout.jsonl"
)
DEFAULT_EXCLUSIONS_PATH = (
    REPO_ROOT / "models" / "releases" / "candidate_fusion_v31" / "evidence" / "exclusions.json"
)
DEFAULT_TRANCO_PATH = REPO_ROOT / "containers" / "backend" / "data" / "tranco_top10k.txt"
DEFAULT_VISUAL_CONTRACT_PATH = (
    REPO_ROOT / "models" / "releases" / "candidate_fusion_v31" / "visual_feature_contract.json"
)
DEFAULT_FEATURE_CONTRACT_PATH = (
    REPO_ROOT / "models" / "releases" / "candidate_fusion_v31" / "feature_contract.json"
)
DEFAULT_BOOTSTRAP_SCRIPT = REPO_ROOT / "scripts" / "bootstrap_mobileclip_encoder.py"
DEFAULT_LOCAL_MCLIP_DIR = REPO_ROOT.parent / "mobileclip-dataset"

DEFAULT_SUBSCRIPTION = "4507e648-5572-49e5-80a9-0bc979bdaf2a"
PERSISTENT_RG = "scythe-harvester-rg"
TEMP_RG_PREFIX = "scythe-tmp-w-"
PROTECTED_RESOURCE_GROUPS = frozenset(
    {"scythe-harvester-rg", "pratirodh-worker_group", "NetworkWatcherRG"}
)

PERSISTENT_VMS: dict[str, dict[str, Any]] = {
    "scythe-harvester-vm": {
        "rg": PERSISTENT_RG,
        "region": "centralindia",
        "vcpus": 2,
        "size": "Standard_B2s_v2",
        "public_ip": "20.219.131.69",
    },
    "scythe-harvester-vm-2": {
        "rg": PERSISTENT_RG,
        "region": "centralindia",
        "vcpus": 2,
        "size": "Standard_B2s_v2",
        "public_ip": "20.219.130.18",
    },
}

MAX_VCPUS_PER_REGION = 6
CENTRALINDIA_OCCUPIED_VCPUS = 4
SECONDARY_REGIONS = ("eastasia", "koreacentral", "indiasouthcentral", "malaysiawest")
WORKER_VM_SIZES = ("Standard_D4s_v4", "Standard_F4s_v2")
WORKER_VM_VCPUS = 4
UBUNTU_IMAGE = "Canonical:0001-com-ubuntu-server-jammy:22_04-lts-gen2:latest"

OBSERVATION_SPECS: dict[str, dict[str, str]] = {
    "brand_homoglyph_detected": {
        "provider": "scythe_url_intel",
        "algorithm": "confusable_homoglyph_v1",
        "unit": "boolean",
    },
    "url_shortener_used": {
        "provider": "scythe_url_intel",
        "algorithm": "shortener_domain_match_v1",
        "unit": "boolean",
    },
    "domain_expiration_duration_days": {
        "provider": "public_rdap",
        "algorithm": "rdap_expiration_days_v1",
        "unit": "days",
    },
}

_IPV6_BLOCKED_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("::/96"),
)
_IPV4_BLOCKED_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.0.0/24"),
)

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def _load_backend_module(rel_path: str, name: str):
    path = REPO_ROOT / "containers" / "backend" / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_URL_FEATURES = _load_backend_module(
    "services/model_features/url_features.py", "scythe_url_features"
)
_FUSION_SIGNALS = _load_backend_module(
    "services/model_features/fusion_signals.py", "scythe_fusion_signals"
)
_SCYTHE_OBS = _load_backend_module(
    "services/model_features/scythe_observations.py", "scythe_scythe_observations"
)

normalize_url = _URL_FEATURES.normalize_url
check_confusable_homoglyph = _URL_FEATURES.check_confusable_homoglyph
SHORTENERS = _URL_FEATURES.SHORTENERS
extract_scan_signals = _FUSION_SIGNALS.extract_scan_signals
extract_scythe_observations = _SCYTHE_OBS.extract_scythe_observations

MINIMAL_HTML_BENIGN_URLS: tuple[str, ...] = (
    "https://www.iana.org/",
    "https://www.iana.org/domains/reserved",
    "http://info.cern.ch/",
    "http://neverssl.com/",
    "https://www.ietf.org/",
    "https://www.gnu.org/",
    "https://www.gnu.org/licenses/gpl-3.0.html",
    "https://lite.cnn.com/",
    "https://text.npr.org/",
    "https://www.rfc-editor.org/",
    "https://www.rfc-editor.org/rfc/rfc9110.html",
    "https://68k.news/",
    "https://lobste.rs/",
    "https://suckless.org/",
    "https://www.sqlite.org/",
    "https://www.kernel.org/",
    "https://www.w3.org/",
    "https://news.ycombinator.com/",
    "https://bearblog.dev/",
    "https://marginalia-search.com/",
    "https://stallman.org/",
    "https://www.catb.org/esr/faqs/hacker-howto.html",
    "https://paulgraham.com/articles.html",
    "https://gwern.net/",
    "https://danluu.com/",
    "https://jvns.ca/",
    "https://norvig.com/",
    "https://www.openbsd.org/",
    "https://www.freebsd.org/",
    "https://www.debian.org/",
    "https://www.python.org/doc/",
    "https://docs.python.org/3/",
    "https://html.spec.whatwg.org/",
    "https://datatracker.ietf.org/",
    "https://www.postgresql.org/docs/",
    "https://man7.org/linux/man-pages/",
    "https://curl.se/",
    "https://git-scm.com/doc",
    "https://www.netbsd.org/",
    "https://alpinelinux.org/",
    "https://archlinux.org/",
    "https://www.gentoo.org/",
    "https://voidlinux.org/",
    "http://www.slackware.com/",
    "https://www.perl.org/",
    "https://www.lua.org/",
    "https://www.tcl-lang.org/",
    "https://www.erlang.org/",
    "https://www.haskell.org/",
    "https://ocaml.org/",
    "https://www.scheme.org/",
    "https://racket-lang.org/",
    "http://www.gnuplot.info/",
    "https://ffmpeg.org/",
    "https://pandoc.org/",
    "https://www.tug.org/",
    "https://ctan.org/",
    "https://www.cpan.org/",
    "https://pkg.go.dev/",
    "https://docs.rs/",
    "https://man.freebsd.org/cgi/man.cgi",
    "https://man.openbsd.org/",
    "https://pubs.opengroup.org/onlinepubs/9699919799/",
    "https://home.unicode.org/",
    "https://duckdb.org/docs/",
    "https://nginx.org/en/docs/",
    "https://httpd.apache.org/docs/2.4/",
    "https://www.haproxy.org/",
    "https://www.openssl.org/docs/",
    "https://www.openssh.com/",
    "https://gnupg.org/",
    "https://www.torproject.org/",
    "https://opensource.org/",
    "https://creativecommons.org/",
    "https://arxiv.org/",
    "https://www.gutenberg.org/",
    "https://standardebooks.org/",
    "https://oeis.org/",
    "https://plato.stanford.edu/",
    "https://lite.duckduckgo.com/lite/",
    "https://html.duckduckgo.com/html/",
    "https://motherfuckingwebsite.com/",
    "https://bettermotherfuckingwebsite.com/",
    "https://perfectmotherfuckingwebsite.com/",
    "https://brutalist.report/",
    "https://legiblenews.com/",
    "https://pinboard.in/",
    "https://wiki.c2.com/",
    "https://prog21.dadgum.com/",
    "https://rachelbythebay.com/w/",
    "https://www.chiark.greenend.org.uk/~sgtatham/putty/",
    "https://www.bell-labs.com/usr/dmr/www/",
    "https://mitpress.mit.edu/",
    "https://www.nongnu.org/",
    "https://sourceware.org/",
    "https://gcc.gnu.org/onlinedocs/",
    "https://clang.llvm.org/docs/",
    "https://llvm.org/docs/",
    "https://www.vim.org/",
    "https://neovim.io/doc/",
    "https://www.gnu.org/software/emacs/manual/html_node/emacs/",
    "https://www.latex-project.org/",
    "https://www.cygwin.com/",
    "https://www.mingw-w64.org/",
    "https://www.tcpdump.org/",
    "https://www.wireshark.org/docs/",
    "https://nmap.org/book/man.html",
    "https://www.samba.org/",
    "https://www.isc.org/bind/",
    "https://nlnetlabs.nl/projects/unbound/about/",
    "https://www.postfix.org/documentation.html",
    "https://www.exim.org/docs.html",
    "https://www.dovecot.org/",
    "https://www.mutt.org/",
    "https://lynx.invisible-island.net/",
    "https://invisible-island.net/ncurses/",
    "https://www.zlib.net/",
    "https://www.libpng.org/pub/png/libpng.html",
    "https://www.freetype.org/",
    "https://cairographics.org/documentation/",
    "https://www.gtk.org/",
    "https://www.x.org/wiki/",
    "https://wayland.freedesktop.org/",
    "https://www.freedesktop.org/wiki/",
    "https://systemd.io/",
)

AUTH_PORTAL_BENIGN_URLS: tuple[str, ...] = (
    "https://github.com/login",
    "https://gitlab.com/users/sign_in",
    "https://bitbucket.org/account/signin/",
    "https://stackoverflow.com/users/login",
    "https://accounts.google.com/",
    "https://login.microsoftonline.com/",
    "https://appleid.apple.com/",
    "https://auth.wikimedia.org/",
    "https://pypi.org/account/login/",
    "https://www.npmjs.com/login",
    "https://news.ycombinator.com/login",
    "https://store.steampowered.com/login/",
    "https://login.yahoo.com/",
    "https://login.live.com/",
    "https://discord.com/login",
    "https://www.reddit.com/login/",
    "https://www.linkedin.com/login",
    "https://www.dropbox.com/login",
    "https://dash.cloudflare.com/login",
    "https://en.wikipedia.org/wiki/Special:UserLogin",
    "https://wordpress.com/log-in",
    "https://zoom.us/signin",
    "https://accounts.spotify.com/en/login",
    "https://hub.docker.com/",
    "https://id.atlassian.com/login",
    "https://app.netlify.com/login",
    "https://vercel.com/login",
    "https://auth.services.adobe.com/",
    "https://signin.aws.amazon.com/",
    "https://console.cloud.google.com/",
    "https://portal.azure.com/",
    "https://login.salesforce.com/",
    "https://sso.redhat.com/",
    "https://login.ubuntu.com/",
    "https://account.jetbrains.com/login",
    "https://id.heroku.com/login",
    "https://signin.ebay.com/",
    "https://accounts.craigslist.org/login",
    "https://accounts.firefox.com/",
    "https://account.proton.me/login",
    "https://app.tuta.com/login",
    "https://app.fastmail.com/login/",
    "https://slack.com/signin",
    "https://www.notion.so/login",
    "https://www.figma.com/login",
    "https://linear.app/login",
    "https://supabase.com/dashboard/sign-in",
    "https://dashboard.render.com/login",
    "https://railway.app/login",
    "https://fly.io/app/sign-in",
    "https://cloud.digitalocean.com/login",
    "https://login.linode.com/login",
    "https://my.vultr.com/",
    "https://accounts.hetzner.com/login",
    "https://app.datadoghq.com/account/login",
    "https://sentry.io/auth/login/",
    "https://grafana.com/auth/sign-in",
    "https://quay.io/signin",
    "https://launchpad.net/+login",
    "https://savannah.gnu.org/account/login.php",
    "https://sourceforge.net/auth/",
    "https://codeberg.org/user/login",
    "https://gitea.com/user/login",
    "https://meta.sr.ht/login",
    "https://lichess.org/login",
    "https://www.chess.com/login",
    "https://myanimelist.net/login.php",
    "https://www.goodreads.com/user/sign_in",
    "https://id.twitch.tv/login",
    "https://vimeo.com/log_in",
    "https://www.flickr.com/signin",
    "https://imgur.com/signin",
    "https://medium.com/m/signin",
    "https://substack.com/sign-in",
    "https://www.patreon.com/login",
    "https://ko-fi.com/Account/Login",
    "https://app.gumroad.com/login",
    "https://dashboard.stripe.com/login",
    "https://www.paypal.com/signin",
    "https://squareup.com/login",
    "https://wise.com/login",
    "https://www.khanacademy.org/login",
    "https://www.overleaf.com/login",
    "https://www.zotero.org/user/login",
    "https://orcid.org/signin",
    "https://www.researchgate.net/login",
    "https://huggingface.co/login",
    "https://www.kaggle.com/account/login",
    "https://colab.research.google.com/",
    "https://wandb.ai/login",
    "https://mlflow.org/",
    "https://circleci.com/vcs-authorize/",
    "https://app.travis-ci.com/signin",
    "https://codecov.io/login",
    "https://sentry.io/signup/",
    "https://www.postman.com/login/",
    "https://app.getpostman.com/login",
    "https://www.twilio.com/login",
    "https://app.sendgrid.com/login",
    "https://login.mailchimp.com/",
    "https://accounts.shopify.com/login",
    "https://www.squarespace.com/login",
    "https://users.wix.com/signin",
    "https://app.hubspot.com/login",
    "https://app.intercom.com/admins/sign_in",
    "https://www.zendesk.com/login/",
    "https://auth0.com/login",
    "https://login.okta.com/",
    "https://signin.duo.com/",
    "https://vault.bitwarden.com/#/login",
    "https://my.1password.com/signin",
    "https://lastpass.com/?ac=1",
    "https://app.box.com/login",
    "https://mega.nz/login",
    "https://nextcloud.com/",
    "https://matrix.to/",
    "https://app.element.io/#/login",
    "https://mastodon.social/auth/sign_in",
    "https://bsky.app/",
)

TRUSTED_ALLOWLIST_FALLBACK: tuple[str, ...] = (
    "google.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "wikipedia.org",
    "wikimedia.org",
    "whatsapp.com",
    "facebook.com",
    "meta.com",
    "instagram.com",
    "youtube.com",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "reddit.com",
    "netflix.com",
    "chatgpt.com",
    "openai.com",
    "claude.ai",
    "discord.com",
    "spotify.com",
    "zoom.us",
    "telegram.org",
)


class QuotaExceededError(RuntimeError):
    """Raised when a regional Azure vCPU quota would be exceeded."""


def strip_www(host: str) -> str:
    h = (host or "").strip().rstrip(".").lower()
    while h.startswith("www."):
        h = h[4:]
    return h


def extract_registrable_domain(url_or_host: str) -> str:
    raw = (url_or_host or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            host = urlsplit(raw).hostname or ""
        except ValueError:
            host = ""
    else:
        head = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        try:
            ipaddress.ip_address(head.strip("[]"))
            host = head.strip("[]")
        except ValueError:
            try:
                host = urlsplit(f"//{raw}").hostname or ""
            except ValueError:
                host = head.split(":", 1)[0]
    host = host.strip().rstrip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host.strip("[]")
    except ValueError:
        pass
    ext = _TLD_EXTRACTOR(host)
    reg = (
        getattr(ext, "top_domain_under_public_suffix", None)
        or getattr(ext, "registered_domain", None)
        or host
    )
    return str(reg).strip().rstrip(".").lower()


def domain_partition_bucket(url_or_host: str) -> int | None:
    """Deterministic 10-bucket domain/IP hash partition shared across orchestrator & benchmark."""
    key = extract_registrable_domain(url_or_host)
    if not key:
        return None
    return int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16) % 10


def is_public_ip_address(addr: ipaddress._BaseAddress) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if not addr.is_global or addr.is_multicast or addr.is_loopback or addr.is_link_local:
        return False
    if addr.is_private or addr.is_reserved or addr.is_unspecified:
        return False
    if addr.version == 4:
        return not any(addr in net for net in _IPV4_BLOCKED_NETWORKS)
    return not any(addr in net for net in _IPV6_BLOCKED_NETWORKS)


def check_ssrf_url(url: str, resolve_dns: bool = True) -> tuple[bool, str]:
    """Validate HTTP(S) URL against SSRF rules (private/loopback/CGNAT/metadata IPs)."""
    if not isinstance(url, str) or not url.strip():
        return False, "empty_url"
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return False, "invalid_url"
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return False, f"disallowed_scheme:{scheme}"
    if parsed.username or parsed.password:
        return False, "embedded_credentials"
    try:
        port = parsed.port
    except ValueError:
        return False, "invalid_port"
    if port == 0:
        return False, "port_zero"
    raw_host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not raw_host or any(c.isspace() or ord(c) < 32 for c in raw_host):
        return False, "invalid_host"
    if raw_host in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
        return False, "blocked_hostname"
    try:
        ascii_host = raw_host.encode("idna").decode("ascii")
    except UnicodeError:
        return False, "invalid_idna_host"
    try:
        ip_literal = ipaddress.ip_address(ascii_host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if not is_public_ip_address(ip_literal):
            return False, f"non_public_ip:{ip_literal}"
        return True, "ok"

    if not resolve_dns:
        return True, "ok"

    try:
        infos = socket.getaddrinfo(ascii_host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False, "dns_resolution_failed"

    if not infos:
        return False, "dns_empty"
    for info in infos:
        ip_str = info[4][0].split("%")[0]
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, "invalid_resolved_ip"
        if not is_public_ip_address(addr):
            return False, f"non_public_resolved_ip:{addr}"
    return True, "ok"


@dataclass
class HoldoutExclusionFilter:
    """Zero-leakage holdout filter enforcing 0 overlap with holdout.jsonl."""

    holdout_domains: set[str] = field(default_factory=set)
    holdout_urls: set[str] = field(default_factory=set)
    holdout_hosts_no_www: set[str] = field(default_factory=set)
    holdout_image_sha256s: set[str] = field(default_factory=set)
    prior_exclusion_domains: set[str] = field(default_factory=set)
    prior_exclusion_manifests: list[Any] = field(default_factory=list)
    holdout_row_count: int = 0

    @classmethod
    def from_files(
        cls,
        holdout_path: Path = DEFAULT_HOLDOUT_PATH,
        exclusions_path: Path | None = DEFAULT_EXCLUSIONS_PATH,
    ) -> "HoldoutExclusionFilter":
        inst = cls()
        with holdout_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                inst.holdout_row_count += 1
                reg_dom = str(row.get("registrable_domain") or "").strip().rstrip(".").lower()
                if reg_dom:
                    inst.holdout_domains.add(reg_dom)
                raw_url = str(row.get("canonical_url") or "").strip()
                if raw_url:
                    inst.holdout_urls.add(raw_url)
                    canon = normalize_url(raw_url)
                    if canon:
                        inst.holdout_urls.add(canon)
                        host = (urlsplit(canon).hostname or "").strip().rstrip(".").lower()
                        if host:
                            inst.holdout_hosts_no_www.add(strip_www(host))
                            host_reg = extract_registrable_domain(host)
                            if host_reg:
                                inst.holdout_domains.add(host_reg)
                img = row.get("image") or {}
                img_sha = str(img.get("sha256") or "").strip().lower()
                if img_sha:
                    inst.holdout_image_sha256s.add(img_sha)

        if exclusions_path is not None and exclusions_path.is_file():
            excl = json.loads(exclusions_path.read_text(encoding="utf-8"))
            for dom in excl.get("registrable_domains") or []:
                d = str(dom).strip().rstrip(".").lower()
                if d:
                    inst.prior_exclusion_domains.add(d)
            inst.prior_exclusion_manifests = list(excl.get("source_manifests") or [])
        return inst

    def is_url_excluded(self, url: str) -> tuple[bool, str | None]:
        canon = normalize_url(url)
        if not canon:
            return True, "invalid_url"
        if canon in self.holdout_urls or url.strip() in self.holdout_urls:
            return True, "holdout_canonical_url"
        parsed = urlsplit(canon)
        host = (parsed.hostname or "").strip().rstrip(".").lower()
        host_no_www = strip_www(host)
        if host_no_www in self.holdout_hosts_no_www:
            return True, "holdout_www_stripped_host"
        reg_dom = extract_registrable_domain(host)
        if reg_dom and reg_dom in self.holdout_domains:
            return True, "holdout_registrable_domain"
        reg_no_www = extract_registrable_domain(host_no_www)
        if reg_no_www and reg_no_www in self.holdout_domains:
            return True, "holdout_registrable_domain"
        return False, None

    def is_image_excluded(self, sha256_hex: str) -> bool:
        if not sha256_hex:
            return False
        return sha256_hex.strip().lower() in self.holdout_image_sha256s

    def is_prior_excluded(self, url_or_domain: str) -> bool:
        reg_dom = extract_registrable_domain(url_or_domain)
        return bool(reg_dom and reg_dom in self.prior_exclusion_domains)

    def to_worker_payload(self) -> dict[str, list[str]]:
        return {
            "domains": sorted(self.holdout_domains),
            "urls": sorted(self.holdout_urls),
            "hosts_no_www": sorted(self.holdout_hosts_no_www),
            "image_sha256s": sorted(self.holdout_image_sha256s),
        }


def standardize_image(image: Image.Image) -> Image.Image:
    """Exact visual contract standardization matching release_components.standardize."""
    rgb = image.convert("RGB")
    if rgb.width < 400 or rgb.height < 250:
        raise ValueError("incompatible_viewport")
    width, height = rgb.size
    target_ratio = 960 / 401
    if width / height < target_ratio:
        height = round(width / target_ratio)
        rgb = rgb.crop((0, 0, width, height))
    else:
        width = round(height * target_ratio)
        left = (rgb.width - width) // 2
        rgb = rgb.crop((left, 0, left + width, height))
    rgb = rgb.resize((960, 401), Image.Resampling.LANCZOS)
    if ImageStat.Stat(rgb.convert("L")).stddev[0] < 2.0:
        raise ValueError("near_uniform_image")
    return rgb


def build_scythe_observations(
    url: str,
    capture_id: str,
    observed_at: str | None = None,
    rdap_days: float | None = None,
) -> dict[str, dict[str, Any]]:
    """Build unprefixed scythe_observations matching PROJECT.md Interface Contract #1."""
    ts = observed_at or datetime.now(timezone.utc).isoformat()
    canon = normalize_url(url) or url
    host = (urlsplit(canon).hostname or "").strip().rstrip(".").lower()
    reg_dom = extract_registrable_domain(host)
    homoglyph_info = check_confusable_homoglyph(host)
    is_shortener = 1.0 if (host in SHORTENERS or reg_dom in SHORTENERS) else 0.0

    obs: dict[str, dict[str, Any]] = {
        "brand_homoglyph_detected": {
            **OBSERVATION_SPECS["brand_homoglyph_detected"],
            "status": "observed",
            "value": 1.0 if homoglyph_info.get("detected") else 0.0,
            "label_derived": False,
            "capture_id": capture_id,
            "observed_at": ts,
        },
        "url_shortener_used": {
            **OBSERVATION_SPECS["url_shortener_used"],
            "status": "observed",
            "value": is_shortener,
            "label_derived": False,
            "capture_id": capture_id,
            "observed_at": ts,
        },
        "domain_expiration_duration_days": {
            **OBSERVATION_SPECS["domain_expiration_duration_days"],
            "status": "observed" if rdap_days is not None else "unavailable",
            "value": float(rdap_days) if rdap_days is not None else None,
            "label_derived": False,
            "capture_id": capture_id,
            "observed_at": ts,
        },
    }
    return obs


def run_az(cmd: list[str], timeout: int = 300) -> Any:
    """Invoke Azure CLI safely with shell=False and retry transient IPv6/network errors."""
    az_bin = shutil.which("az") or "az"
    full_cmd = [az_bin, *cmd]
    logger.info("Executing az: %s", " ".join(cmd))
    last_err = ""
    for attempt in range(1, 5):
        res = subprocess.run(
            full_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        if res.returncode == 0:
            out = res.stdout.strip()
            if not out:
                return {}
            try:
                return json.loads(out)
            except json.JSONDecodeError:
                return out
        last_err = res.stderr.strip()
        is_transient = any(
            marker in last_err
            for marker in ("WinError 10051", "Failed to establish a new connection", "ConnectionResetError", "timed out")
        )
        if is_transient and attempt < 4:
            logger.warning("Transient Azure CLI error (attempt %d/4): %s", attempt, last_err.splitlines()[-1] if last_err else "")
            time.sleep(3 * attempt)
            continue
        break
    raise RuntimeError(f"Azure CLI failed ({res.returncode}): {last_err}")


@dataclass
class WorkerVM:
    name: str
    rg: str
    region: str
    vcpus: int
    size: str
    public_ip: str
    is_persistent: bool = False
    ssh_user: str = "azureuser"


class AzureResourceManager:
    """Tracks all started persistent VMs and created temp RGs with mandatory cleanup."""

    def __init__(
        self,
        subscription_id: str = DEFAULT_SUBSCRIPTION,
        az_runner: Callable[[list[str], int], Any] = run_az,
        dry_run: bool = False,
    ) -> None:
        self.subscription_id = subscription_id
        self.az_runner = az_runner
        self.dry_run = dry_run
        self._lock = threading.Lock()
        self.started_persistent_vms: list[tuple[str, str]] = []
        self.created_temp_rgs: list[str] = []
        self.regional_vcpu_usage: dict[str, int] = {
            "centralindia": CENTRALINDIA_OCCUPIED_VCPUS,
        }
        self._deallocated: set[tuple[str, str]] = set()
        self._deleted_rgs: set[str] = set()
        self._prev_sigint = None
        self._prev_sigterm = None
        self._signals_installed = False

    def __enter__(self) -> "AzureResourceManager":
        self.install_signal_handlers()
        if not self.dry_run:
            self.az_runner(["account", "set", "--subscription", self.subscription_id], 60)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        try:
            self.cleanup()
        finally:
            self.restore_signal_handlers()

    def install_signal_handlers(self) -> None:
        if self._signals_installed or threading.current_thread() is not threading.main_thread():
            return
        self._prev_sigint = signal.getsignal(signal.SIGINT)
        self._prev_sigterm = signal.getsignal(signal.SIGTERM)

        def _handle_signal(signum, _frame):
            logger.warning("Received signal %s; executing mandatory Azure cleanup...", signum)
            self.cleanup()
            if signum == signal.SIGINT:
                raise KeyboardInterrupt("Interrupted by SIGINT after Azure cleanup")
            raise SystemExit(128 + signum)

        signal.signal(signal.SIGINT, _handle_signal)
        signal.signal(signal.SIGTERM, _handle_signal)
        self._signals_installed = True

    def restore_signal_handlers(self) -> None:
        if not self._signals_installed or threading.current_thread() is not threading.main_thread():
            return
        if self._prev_sigint is not None:
            signal.signal(signal.SIGINT, self._prev_sigint)
        if self._prev_sigterm is not None:
            signal.signal(signal.SIGTERM, self._prev_sigterm)
        self._signals_installed = False

    def can_allocate_vcpus(self, region: str, vcpus: int) -> bool:
        current = self.regional_vcpu_usage.get(region, 0)
        return (current + vcpus) <= MAX_VCPUS_PER_REGION

    def assert_quota_for_new_vm(self, region: str, vcpus: int) -> None:
        if region == "centralindia":
            raise QuotaExceededError(
                "centralindia already has 4/6 vCPUs occupied by scythe-harvester-vm*; "
                "new VM creation in centralindia is prohibited."
            )
        if not self.can_allocate_vcpus(region, vcpus):
            current = self.regional_vcpu_usage.get(region, 0)
            raise QuotaExceededError(
                f"Region {region} would exceed {MAX_VCPUS_PER_REGION}-vCPU quota "
                f"(current={current}, requested={vcpus})."
            )

    def start_persistent_vm(self, vm_name: str) -> WorkerVM:
        if vm_name not in PERSISTENT_VMS:
            raise ValueError(f"Unknown persistent VM: {vm_name}")
        meta = PERSISTENT_VMS[vm_name]
        rg = meta["rg"]
        with self._lock:
            if (rg, vm_name) not in self.started_persistent_vms:
                self.started_persistent_vms.append((rg, vm_name))
            self._deallocated.discard((rg, vm_name))

        if self.dry_run:
            return WorkerVM(
                name=vm_name,
                rg=rg,
                region=meta["region"],
                vcpus=meta["vcpus"],
                size=meta["size"],
                public_ip=meta["public_ip"],
                is_persistent=True,
            )

        self.az_runner(["vm", "start", "-g", rg, "-n", vm_name], 240)
        info = self.az_runner(
            [
                "vm",
                "show",
                "-g",
                rg,
                "-n",
                vm_name,
                "-d",
                "--query",
                "{ip:publicIps,power:powerState}",
                "-o",
                "json",
            ],
            60,
        )
        ip = str(info.get("ip") or meta["public_ip"]).split(",")[0].strip()
        return WorkerVM(
            name=vm_name,
            rg=rg,
            region=meta["region"],
            vcpus=meta["vcpus"],
            size=meta["size"],
            public_ip=ip,
            is_persistent=True,
        )

    def create_temp_worker(
        self,
        region: str,
        run_id: str,
        ssh_pub_key: Path,
        sizes: tuple[str, ...] = WORKER_VM_SIZES,
    ) -> WorkerVM | None:
        self.assert_quota_for_new_vm(region, WORKER_VM_VCPUS)
        rg_name = f"{TEMP_RG_PREFIX}{region}-{run_id}"
        if rg_name in PROTECTED_RESOURCE_GROUPS or not rg_name.startswith(TEMP_RG_PREFIX):
            raise ValueError(f"Unsafe temporary resource group name: {rg_name}")
        vm_name = f"scythe-w-{region}-{run_id}"[:60]

        with self._lock:
            if rg_name not in self.created_temp_rgs:
                self.created_temp_rgs.append(rg_name)

        if self.dry_run:
            self.regional_vcpu_usage[region] = self.regional_vcpu_usage.get(region, 0) + WORKER_VM_VCPUS
            return WorkerVM(
                name=vm_name,
                rg=rg_name,
                region=region,
                vcpus=WORKER_VM_VCPUS,
                size=sizes[0],
                public_ip="198.51.100.1",
                is_persistent=False,
            )

        self.az_runner(
            [
                "group",
                "create",
                "-n",
                rg_name,
                "-l",
                region,
                "--tags",
                "managed_by=scythe_azure_train_orchestrator",
                f"run_id={run_id}",
                "-o",
                "json",
            ],
            90,
        )

        last_err: Exception | None = None
        for vm_size in sizes:
            try:
                res = self.az_runner(
                    [
                        "vm",
                        "create",
                        "-g",
                        rg_name,
                        "-n",
                        vm_name,
                        "--location",
                        region,
                        "--size",
                        vm_size,
                        "--image",
                        UBUNTU_IMAGE,
                        "--admin-username",
                        "azureuser",
                        "--ssh-key-values",
                        str(ssh_pub_key),
                        "--public-ip-sku",
                        "Standard",
                        "--nsg-rule",
                        "SSH",
                        "--os-disk-size-gb",
                        "64",
                        "--tags",
                        "managed_by=scythe_azure_train_orchestrator",
                        f"run_id={run_id}",
                        "-o",
                        "json",
                    ],
                    360,
                )
                ip = ""
                if isinstance(res, dict):
                    ip = str(res.get("publicIpAddress") or "").strip()
                if not ip:
                    show = self.az_runner(
                        [
                            "vm",
                            "show",
                            "-g",
                            rg_name,
                            "-n",
                            vm_name,
                            "-d",
                            "--query",
                            "{ip:publicIps}",
                            "-o",
                            "json",
                        ],
                        60,
                    )
                    ip = str(show.get("ip") or "").split(",")[0].strip()
                self.regional_vcpu_usage[region] = (
                    self.regional_vcpu_usage.get(region, 0) + WORKER_VM_VCPUS
                )
                return WorkerVM(
                    name=vm_name,
                    rg=rg_name,
                    region=region,
                    vcpus=WORKER_VM_VCPUS,
                    size=vm_size,
                    public_ip=ip,
                    is_persistent=False,
                )
            except Exception as exc:
                last_err = exc
                logger.warning(
                    "VM creation failed in %s with size %s: %s", region, vm_size, exc
                )

        logger.warning(
            "All VM sizes failed in region %s (%s); cleaning up %s",
            region,
            last_err,
            rg_name,
        )
        self.delete_temp_rg(rg_name)
        return None

    def delete_temp_rg(self, rg_name: str) -> None:
        if rg_name in PROTECTED_RESOURCE_GROUPS or not rg_name.startswith(TEMP_RG_PREFIX):
            raise ValueError(f"Refusing to delete protected or non-temp RG: {rg_name}")
        with self._lock:
            if rg_name in self._deleted_rgs:
                return
            self._deleted_rgs.add(rg_name)
        if self.dry_run:
            return
        try:
            self.az_runner(["group", "delete", "-n", rg_name, "--yes", "--no-wait"], 60)
        except Exception as exc:
            logger.critical(
                "Failed deleting temporary RG %s: %s. Delete manually!", rg_name, exc
            )

    def deallocate_persistent_vm(self, rg: str, vm_name: str) -> None:
        with self._lock:
            if (rg, vm_name) in self._deallocated:
                return
            self._deallocated.add((rg, vm_name))
        if self.dry_run:
            return
        try:
            self.az_runner(
                ["vm", "deallocate", "-g", rg, "-n", vm_name, "--no-wait"], 60
            )
        except Exception as exc:
            logger.critical(
                "Failed deallocating VM %s/%s: %s. Deallocate manually!", rg, vm_name, exc
            )

    def wait_for_cleanup_settled(
        self,
        vms: list[tuple[str, str]],
        rgs: list[str],
        timeout_s: int = 240,
        poll_interval_s: int = 5,
    ) -> None:
        if self.dry_run or (not vms and not rgs):
            return
        target_vm_names = {vm_name for _rg, vm_name in vms}
        deadline = time.monotonic() + timeout_s
        while True:
            vm_settled = True
            rg_settled = True
            recognized_response = False

            if target_vm_names:
                try:
                    vm_rows = self.az_runner(
                        [
                            "vm",
                            "list",
                            "-g",
                            PERSISTENT_RG,
                            "-d",
                            "--query",
                            "[].{name:name, powerState:powerState}",
                            "-o",
                            "json",
                        ],
                        60,
                    )
                except Exception as exc:
                    logger.warning("Failed polling persistent VM power states: %s", exc)
                    vm_rows = None
                if isinstance(vm_rows, list) and vm_rows:
                    recognized_response = True
                    states = {
                        str(row.get("name")): str(row.get("powerState") or "")
                        for row in vm_rows
                        if isinstance(row, dict) and row.get("name")
                    }
                    vm_settled = all(
                        states.get(name) == "VM deallocated"
                        for name in target_vm_names
                        if name in states
                    )

            if rgs:
                try:
                    rg_rows = self.az_runner(
                        [
                            "group",
                            "list",
                            "--query",
                            f"[?starts_with(name, '{TEMP_RG_PREFIX}')].name",
                            "-o",
                            "json",
                        ],
                        60,
                    )
                except Exception as exc:
                    logger.warning("Failed polling temporary resource groups: %s", exc)
                    rg_rows = None
                if isinstance(rg_rows, list):
                    recognized_response = True
                    remaining = set(str(x) for x in rg_rows) & set(rgs)
                    rg_settled = len(remaining) == 0

            if not recognized_response or (vm_settled and rg_settled):
                if recognized_response:
                    logger.info(
                        "Azure cleanup settled: persistent VMs deallocated (%s) and 0 temp RGs remaining.",
                        ", ".join(sorted(target_vm_names)) if target_vm_names else "none",
                    )
                return

            if time.monotonic() >= deadline:
                logger.critical(
                    "Azure cleanup settlement timed out after %ds (vm_settled=%s, rg_settled=%s).",
                    timeout_s,
                    vm_settled,
                    rg_settled,
                )
                return
            time.sleep(poll_interval_s)

    def cleanup(self) -> None:
        with self._lock:
            vms = list(self.started_persistent_vms)
            rgs = list(self.created_temp_rgs)
        for rg, vm_name in vms:
            self.deallocate_persistent_vm(rg, vm_name)
        for rg_name in rgs:
            self.delete_temp_rg(rg_name)
        self.wait_for_cleanup_settled(vms, rgs)


def _ssh_base_args(ssh_key: Path) -> list[str]:
    ssh_bin = shutil.which("ssh") or "ssh"
    return [
        ssh_bin,
        "-4",
        "-n",
        "-i",
        str(ssh_key),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=6",
    ]


def _scp_base_args(ssh_key: Path) -> list[str]:
    scp_bin = shutil.which("scp") or "scp"
    return [
        scp_bin,
        "-4",
        "-i",
        str(ssh_key),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=6",
    ]


def run_ssh(
    vm: WorkerVM,
    ssh_key: Path,
    remote_cmd: str,
    timeout: int = 300,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    cmd = [*_ssh_base_args(ssh_key), f"{vm.ssh_user}@{vm.public_ip}", remote_cmd]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, shell=False)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"SSH failed on {vm.name} ({vm.public_ip}) rc={res.returncode}: {res.stderr.strip()}"
        )
    return res


def wait_for_ssh(vm: WorkerVM, ssh_key: Path, max_wait_s: int = 180) -> None:
    deadline = time.monotonic() + max_wait_s
    last_err = ""
    while time.monotonic() < deadline:
        try:
            res = run_ssh(vm, ssh_key, "echo READY", timeout=25, check=False)
            if res.returncode == 0 and "READY" in res.stdout:
                return
            last_err = res.stderr.strip()
        except Exception as exc:
            last_err = str(exc)
        time.sleep(5)
    raise TimeoutError(f"SSH not ready on {vm.name} ({vm.public_ip}): {last_err}")


def scp_upload(vm: WorkerVM, ssh_key: Path, local_path: Path, remote_path: str, timeout: int = 180) -> None:
    cmd = [*_scp_base_args(ssh_key), str(local_path), f"{vm.ssh_user}@{vm.public_ip}:{remote_path}"]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, shell=False)
    if res.returncode != 0:
        raise RuntimeError(f"SCP upload failed to {vm.name}:{remote_path}: {res.stderr.strip()}")


def scp_download(vm: WorkerVM, ssh_key: Path, remote_path: str, local_path: Path, timeout: int = 600) -> None:
    import shlex

    local_path.parent.mkdir(parents=True, exist_ok=True)
    part_path = local_path.with_name(local_path.name + ".part")
    part_path.unlink(missing_ok=True)

    size_res = run_ssh(vm, ssh_key, f"stat -c %s {shlex.quote(remote_path)}", timeout=30, check=False)
    expected_size = int(size_res.stdout.strip()) if size_res.returncode == 0 and size_res.stdout.strip().isdigit() else None

    cmd = [*_scp_base_args(ssh_key), f"{vm.ssh_user}@{vm.public_ip}:{remote_path}", str(part_path)]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, shell=False)
    if res.returncode != 0:
        # Attempt byte-range resume over SSH if partial bytes exist
        if expected_size and part_path.is_file() and 0 < part_path.stat().st_size < expected_size:
            for _ in range(3):
                offset = part_path.stat().st_size
                if offset >= expected_size:
                    break
                ssh_cmd = [
                    *_ssh_base_args(ssh_key),
                    f"{vm.ssh_user}@{vm.public_ip}",
                    f"tail -c +{offset + 1} {shlex.quote(remote_path)}",
                ]
                with part_path.open("ab") as out_fh:
                    r2 = subprocess.run(ssh_cmd, stdout=out_fh, stderr=subprocess.PIPE, timeout=timeout, shell=False)
                if r2.returncode == 0 and part_path.stat().st_size >= expected_size:
                    break
        if not (expected_size and part_path.is_file() and part_path.stat().st_size == expected_size):
            part_path.unlink(missing_ok=True)
            raise RuntimeError(f"SCP download failed from {vm.name}:{remote_path}: {res.stderr.strip()}")

    if expected_size is not None and part_path.stat().st_size != expected_size:
        got = part_path.stat().st_size
        part_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"SCP download truncated from {vm.name}:{remote_path}: got {got} bytes, expected {expected_size}"
        )
    part_path.replace(local_path)


def safe_extract_tar(tar_path: Path, dest_dir: Path) -> list[Path]:
    """Extract tar archive safely, rejecting path traversal and symlinks."""
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            if not member.isfile() or member.issym() or member.islnk():
                continue
            pure = PurePosixPath(member.name)
            if pure.is_absolute() or ".." in pure.parts:
                raise ValueError(f"Unsafe tar member path: {member.name}")
            out_path = (dest_root / pure.as_posix()).resolve()
            if not out_path.is_relative_to(dest_root):
                raise ValueError(f"Tar member escapes destination: {member.name}")
            stream = tf.extractfile(member)
            if stream is None:
                continue
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with stream, out_path.open("wb") as out_f:
                shutil.copyfileobj(stream, out_f)
            extracted.append(out_path)
    return extracted


def _fetch_bytes_url(url: str, timeout: int = 45) -> bytes | None:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SCYTHE-Research-Collector/1.0 (+https://github.com/armaan-1207/SCYTHE)"},
    )

    def _do_urllib() -> bytes | None:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                logger.info("Feed %s returned HTTP %s; skipping", url, resp.status)
                return None
            return resp.read(64 * 1024 * 1024)

    pool = ThreadPoolExecutor(max_workers=1)
    fut = pool.submit(_do_urllib)
    try:
        return fut.result(timeout=timeout + 5)
    except urllib.error.HTTPError as exc:
        logger.info("Feed %s returned HTTP %s; skipping", url, exc.code)
        return None
    except Exception as exc:
        curl_bin = shutil.which("curl.exe") or shutil.which("curl")
        if curl_bin:
            try:
                res = subprocess.run(
                    [
                        curl_bin,
                        "-4",
                        "-sSL",
                        "--fail",
                        "--max-time",
                        str(timeout),
                        "-A",
                        "SCYTHE-Research-Collector/1.0",
                        url,
                    ],
                    capture_output=True,
                    timeout=timeout + 5,
                    shell=False,
                )
                if res.returncode == 0 and res.stdout:
                    return res.stdout[: 64 * 1024 * 1024]
            except Exception:
                pass
        logger.info("Feed %s fetch error (%s); skipping", url, exc)
        return None
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _fetch_text_url(url: str, timeout: int = 30) -> str | None:
    raw = _fetch_bytes_url(url, timeout=timeout)
    if raw is None:
        return None
    return raw.decode("utf-8", errors="replace")


def fetch_tranco_top1m_domains(
    min_rank: int = 15000,
    max_rank: int = 120000,
    timeout: int = 60,
) -> list[str]:
    """Fetch Tranco Top-1M CSV zip and extract domains in [min_rank, max_rank]."""
    raw = _fetch_bytes_url("https://tranco-list.eu/top-1m.csv.zip", timeout=timeout)
    if not raw:
        return []
    domains: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            csv_name = zf.namelist()[0]
            with zf.open(csv_name) as stream:
                for line in io.TextIOWrapper(stream, encoding="utf-8", errors="ignore"):
                    parts = line.strip().split(",")
                    if len(parts) != 2 or not parts[0].isdigit():
                        continue
                    rank = int(parts[0])
                    if rank < min_rank:
                        continue
                    if rank > max_rank:
                        break
                    dom = parts[1].strip().lower()
                    if dom:
                        domains.append(dom)
    except Exception as exc:
        logger.warning("Failed parsing Tranco Top-1M zip: %s", exc)
        return []
    logger.info("Fetched %d Tranco Top-1M domains (ranks %d..%d)", len(domains), min_rank, max_rank)
    return domains


def fetch_cisa_gov_domains(timeout: int = 30) -> list[str]:
    """Fetch CISA current-federal.csv .gov domains."""
    txt = _fetch_text_url(
        "https://raw.githubusercontent.com/cisagov/dotgov-data/main/current-federal.csv",
        timeout=timeout,
    )
    if not txt:
        return []
    domains: list[str] = []
    for row in csv.DictReader(io.StringIO(txt)):
        dom = (row.get("Domain name") or "").strip().lower()
        if dom:
            domains.append(dom)
    logger.info("Fetched %d CISA .gov domains", len(domains))
    return domains


def fetch_live_phishing_feeds(max_candidates: int = 6000) -> list[dict[str, str]]:
    """Fetch live phishing URLs across verified feeds, interleaving fresh sources."""
    per_source: dict[str, list[dict[str, str]]] = {}

    # 1. PhishStats v2 API (/api/phishing, newest first)
    ps_items: list[dict[str, str]] = []
    for page in range(1, 26):
        ps_text = _fetch_text_url(
            f"https://phishstats.info:2096/api/phishing?_sort=-id&_size=100&_p={page}",
            timeout=25,
        )
        if not ps_text:
            break
        try:
            items = json.loads(ps_text)
        except json.JSONDecodeError:
            break
        if not isinstance(items, list) or not items:
            break
        for item in items:
            if isinstance(item, dict) and item.get("url"):
                ps_items.append({"url": str(item["url"]).strip(), "source": "phishstats_v2"})
    if ps_items:
        per_source["phishstats_v2"] = ps_items
        logger.info("Fetched %d raw URLs from PhishStats v2", len(ps_items))

    # 2. Phishunt feed.txt
    ph_text = _fetch_text_url("https://phishunt.io/feed.txt", timeout=25)
    if ph_text:
        ph_items = [
            {"url": line.strip(), "source": "phishunt"}
            for line in ph_text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if ph_items:
            per_source["phishunt"] = ph_items
            logger.info("Fetched %d raw URLs from Phishunt", len(ph_items))

    # 3. PhishTank online-valid.csv (newest-first; cap at newest 20000 to avoid stale 2013-2023 rows)
    pt_text = _fetch_text_url("https://data.phishtank.com/data/online-valid.csv", timeout=45)
    if pt_text:
        reader = csv.DictReader(io.StringIO(pt_text))
        pt_items: list[dict[str, str]] = []
        for row in reader:
            u = (row.get("url") or "").strip()
            if u:
                pt_items.append({"url": u, "source": "phishtank"})
                if len(pt_items) >= 20000:
                    break
        if pt_items:
            per_source["phishtank"] = pt_items
            logger.info("Fetched %d newest raw URLs from PhishTank", len(pt_items))

    # 4. OpenPhish & Phishing.Database (NEW-today + ACTIVE) & URLhaus
    for feed_name, feed_url, cap in (
        ("openphish", "https://openphish.com/feed.txt", None),
        (
            "phishing_database",
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today.txt",
            None,
        ),
        (
            "phishing_database_active",
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
            60000,
        ),
        ("urlhaus", "https://urlhaus.abuse.ch/downloads/csv_recent/", None),
    ):
        txt = _fetch_text_url(feed_url, timeout=20 if feed_name == "phishing_database_active" else 15)
        if not txt:
            continue
        feed_items: list[dict[str, str]] = []
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if feed_name == "urlhaus":
                parts = [p.strip().strip('"') for p in s.split(",")]
                if len(parts) > 2 and parts[2].startswith(("http://", "https://")):
                    feed_items.append({"url": parts[2], "source": feed_name})
            elif s.startswith(("http://", "https://")):
                feed_items.append({"url": s, "source": feed_name})
            if cap is not None and len(feed_items) >= cap:
                break
        if feed_items:
            per_source[feed_name] = feed_items
            logger.info("Fetched %d raw URLs from %s", len(feed_items), feed_name)

    # Round-robin interleave across sources so fresh feeds are never starved by PhishTank
    candidates: list[dict[str, str]] = []
    buckets = list(per_source.values())
    max_bucket = max((len(b) for b in buckets), default=0)
    for idx in range(max_bucket):
        for bucket in buckets:
            if idx < len(bucket):
                candidates.append(bucket[idx])
                if len(candidates) >= max_candidates * 4:
                    return candidates
    return candidates


def _phish_v33_priority_key(url_str: str) -> tuple[int, int]:
    """Prioritize bare-root typosquats and non-login/parking/redirect URLs for v33."""
    try:
        parsed = urlsplit(url_str)
    except ValueError:
        return (9, 0)
    path = parsed.path or "/"
    query = parsed.query or ""
    pq = f"{path}?{query}".lower()
    host = (parsed.hostname or "").lower()
    is_bare_root = path in ("", "/") and not query
    has_login = any(k in pq for k in ("login", "signin", "sign-in", "logon", "auth"))
    has_redir_or_park = any(
        k in pq for k in ("redirect", "redir", "goto", "next=", "url=", "target=", "park", "click", "track")
    )
    is_typosquat = False
    if host:
        try:
            is_typosquat = bool(check_confusable_homoglyph(host).get("detected"))
        except Exception:
            is_typosquat = False
        if not is_typosquat:
            dom = (_TLD_EXTRACTOR(host).domain or "").lower()
            is_typosquat = "-" in dom
    if is_bare_root and is_typosquat:
        return (0, len(url_str))
    if not has_login and (has_redir_or_park or not is_bare_root):
        return (1, len(url_str))
    if is_bare_root:
        return (2, len(url_str))
    return (3, len(url_str))


def collect_candidate_urls(
    holdout: HoldoutExclusionFilter,
    tranco_path: Path = DEFAULT_TRANCO_PATH,
    benign_target: int = 2500,
    phishing_target: int = 1500,
    resolve_dns: bool = True,
    seed: int = 42,
    phishing_feeds_override: list[dict[str, str]] | None = None,
    skip_urls: set[str] | None = None,
    allowed_buckets: set[int] | frozenset[int] | None = None,
    profile: str = "v32",
    tranco_tail_override: list[str] | None = None,
    cisa_gov_override: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build holdout-disjoint, SSRF-checked benign and phishing seed lists."""
    rng = random.Random(seed)
    if profile == "v33" and allowed_buckets is None:
        allowed_buckets = TRAINING_PARTITION_BUCKETS

    benign_seed_cap = max(benign_target, int(benign_target * (2.5 if profile == "v33" else 2.0)))
    phish_seed_cap = max(phishing_target, int(phishing_target * 6.0))

    raw_benign: list[dict[str, str]] = []
    if profile == "v33":
        tail_domains = (
            list(tranco_tail_override)
            if tranco_tail_override is not None
            else fetch_tranco_top1m_domains(min_rank=15000, max_rank=120000)
        )
        if allowed_buckets is not None:
            tail_domains = [
                d for d in tail_domains if domain_partition_bucket(d) in allowed_buckets
            ]
        rng.shuffle(tail_domains)
        v33_subpaths = (
            "/login",
            "/search?q=docs",
            "/search?q=cloud+security",
            "/oauth/authorize?client_id=web&scope=openid",
            "/products?page=2",
            "/",
        )
        tail_items: list[dict[str, str]] = []
        for idx, dom in enumerate(tail_domains[: max(benign_seed_cap * 2, 4000)]):
            sp = v33_subpaths[idx % len(v33_subpaths)]
            scheme = "http" if idx % 10 == 0 else "https"
            cohort = (
                "tranco_tail_query_auth"
                if ("?" in sp or "login" in sp or "oauth" in sp)
                else "tranco_tail_nav"
            )
            tail_items.append(
                {"url": f"{scheme}://{dom}{sp}", "label": "0", "cohort": cohort, "source": "tranco_top1m"}
            )

        gov_domains = (
            list(cisa_gov_override)
            if cisa_gov_override is not None
            else fetch_cisa_gov_domains()
        )
        if allowed_buckets is not None:
            gov_domains = [
                d for d in gov_domains if domain_partition_bucket(d) in allowed_buckets
            ]
        rng.shuffle(gov_domains)
        gov_items = [
            {"url": f"https://{dom}/", "label": "0", "cohort": "cisa_gov", "source": "cisa_gov"}
            for dom in gov_domains
        ]

        # Interleave Tranco tail query/auth/nav (~75%), CISA .gov (~15%), and curated auth/minimal (~10%)
        curated_items: list[dict[str, str]] = [
            {"url": u, "label": "0", "cohort": "benign_auth", "source": "curated_auth_portal"}
            for u in AUTH_PORTAL_BENIGN_URLS
        ] + [
            {"url": u, "label": "0", "cohort": "minimal_html", "source": "curated_minimal_html"}
            for u in MINIMAL_HTML_BENIGN_URLS
        ]
        t_idx = g_idx = c_idx = 0
        while t_idx < len(tail_items) or g_idx < len(gov_items):
            for _ in range(5):
                if t_idx < len(tail_items):
                    raw_benign.append(tail_items[t_idx])
                    t_idx += 1
            if g_idx < len(gov_items):
                raw_benign.append(gov_items[g_idx])
                g_idx += 1
            if c_idx < len(curated_items) and (t_idx % 10 == 0):
                raw_benign.append(curated_items[c_idx])
                c_idx += 1
        raw_benign.extend(curated_items[c_idx:])
    else:
        # 1. Minimal / bare clean HTML pages
        for u in MINIMAL_HTML_BENIGN_URLS:
            raw_benign.append({"url": u, "label": "0", "cohort": "minimal_html", "source": "curated_minimal_html"})

        # 2. Genuine benign auth/login portals + trusted allowlist
        for u in AUTH_PORTAL_BENIGN_URLS:
            raw_benign.append({"url": u, "label": "0", "cohort": "benign_auth", "source": "curated_auth_portal"})
        for dom in TRUSTED_ALLOWLIST_FALLBACK:
            raw_benign.append({"url": f"https://{dom}/", "label": "0", "cohort": "trusted_allowlist", "source": "trusted_allowlist"})
            raw_benign.append({"url": f"https://www.{dom}/", "label": "0", "cohort": "trusted_allowlist", "source": "trusted_allowlist"})

    # 3. Stratified Tranco Top 10K sample + internal routes (primary for v32, fallback for v33)
    tranco_domains: list[str] = []
    if tranco_path.is_file():
        with tranco_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    tranco_domains.append(d)

    # Stratify across rank buckets (top 500, 500..3000, 3000..10000)
    top_bucket = tranco_domains[:500]
    mid_bucket = tranco_domains[500:3000]
    tail_bucket = tranco_domains[3000:]
    rng.shuffle(top_bucket)
    rng.shuffle(mid_bucket)
    rng.shuffle(tail_bucket)
    interleaved: list[str] = []
    max_len = max(len(top_bucket), len(mid_bucket), len(tail_bucket), 0)
    for idx in range(max_len):
        if idx < len(top_bucket):
            interleaved.append(top_bucket[idx])
        if idx < len(mid_bucket):
            interleaved.append(mid_bucket[idx])
        if idx < len(tail_bucket):
            interleaved.append(tail_bucket[idx])

    internal_paths = ("/login", "/signin", "/about", "/docs", "/pricing")
    for idx, dom in enumerate(interleaved):
        prefix = "https://www." if idx % 3 == 0 else "https://"
        raw_benign.append({"url": f"{prefix}{dom}/", "label": "0", "cohort": "tranco_homepage", "source": "tranco_top10k"})
        if idx < 1200:
            subpath = internal_paths[idx % len(internal_paths)]
            raw_benign.append(
                {"url": f"https://{dom}{subpath}", "label": "0", "cohort": "tranco_internal", "source": "tranco_top10k"}
            )

    raw_phish = (
        list(phishing_feeds_override)
        if phishing_feeds_override is not None
        else fetch_live_phishing_feeds(max_candidates=phish_seed_cap)
    )
    if profile == "v33" and raw_phish:
        fresh_sources = ("openphish", "phishunt", "phishing_database")
        secondary_sources = ("phishing_database_active", "phishtank", "phishstats_v2")
        by_src: dict[str, list[dict[str, str]]] = {}
        other_src: list[dict[str, str]] = []
        for item in raw_phish:
            src = item.get("source", "unknown")
            if src in fresh_sources or src in secondary_sources:
                by_src.setdefault(src, []).append(item)
            else:
                other_src.append(item)
        for src_list in by_src.values():
            rng.shuffle(src_list)
            src_list.sort(key=lambda it: _phish_v33_priority_key(it["url"]))
        rng.shuffle(other_src)
        other_src.sort(key=lambda it: _phish_v33_priority_key(it["url"]))
        prioritized: list[dict[str, str]] = []
        for group in (fresh_sources, secondary_sources):
            src_lists = [by_src[s] for s in group if by_src.get(s)]
            max_src = max((len(lst) for lst in src_lists), default=0)
            for idx in range(max_src):
                for lst in src_lists:
                    if idx < len(lst):
                        prioritized.append(lst[idx])
        prioritized.extend(other_src)
        raw_phish = prioritized

    def _filter_batch(
        items: list[dict[str, str]],
        label_int: int,
        cap: int,
        max_per_domain: int,
    ) -> list[dict[str, Any]]:
        seen_urls: set[str] = set(skip_urls or ())
        per_domain_counts: dict[str, int] = {}
        pre_dns: list[dict[str, Any]] = []
        pre_dns_mult = 2.5 if (profile == "v33" and label_int == 1) else 1.6
        for item in items:
            canon = normalize_url(item["url"])
            if not canon or canon in seen_urls:
                continue
            excluded, _reason = holdout.is_url_excluded(canon)
            if excluded:
                continue
            ok_struct, _ = check_ssrf_url(canon, resolve_dns=False)
            if not ok_struct:
                continue
            if allowed_buckets is not None:
                bucket = domain_partition_bucket(canon)
                if bucket is None or bucket not in allowed_buckets:
                    continue
            reg_dom = extract_registrable_domain(canon)
            if per_domain_counts.get(reg_dom, 0) >= max_per_domain:
                continue
            seen_urls.add(canon)
            per_domain_counts[reg_dom] = per_domain_counts.get(reg_dom, 0) + 1
            pre_dns.append(
                {
                    "url": canon,
                    "registrable_domain": reg_dom,
                    "label": label_int,
                    "cohort": item.get("cohort", "phishing_feed" if label_int == 1 else "benign"),
                    "source": item.get("source", "unknown"),
                    "in_prior_exclusions": holdout.is_prior_excluded(canon),
                }
            )
            if len(pre_dns) >= int(cap * pre_dns_mult):
                break

        if not resolve_dns:
            return pre_dns[:cap]

        accepted: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=32) as pool:
            fut_map = {pool.submit(check_ssrf_url, rec["url"], True): rec for rec in pre_dns}
            for fut in as_completed(fut_map):
                rec = fut_map[fut]
                try:
                    ok, _ = fut.result()
                except Exception:
                    ok = False
                if ok:
                    accepted.append(rec)
                    if len(accepted) >= cap:
                        for pending in fut_map:
                            pending.cancel()
                        break
        return accepted[:cap]

    benign_seeds = _filter_batch(raw_benign, 0, benign_seed_cap, max_per_domain=2)
    phishing_seeds = _filter_batch(raw_phish, 1, phish_seed_cap, max_per_domain=2)
    logger.info(
        "Prepared %d benign seeds and %d phishing seeds (0 holdout overlap, allowed_buckets=%s).",
        len(benign_seeds),
        len(phishing_seeds),
        sorted(allowed_buckets) if allowed_buckets is not None else "all",
    )
    return benign_seeds, phishing_seeds


def build_salvage_remote_script() -> str:
    """Return remote Python script to inspect and salvage scythe-vm2-data."""
    return r'''#!/usr/bin/env python3
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

OUT_DIR = Path("/tmp/scythe_salvage_stage")
OUT_DIR.mkdir(parents=True, exist_ok=True)
MOUNT_POINT = Path("/mnt/scythe_vm2_data")
HOLDOUT_PATH = Path("/tmp/holdout_filter.json")

holdout = {"domains": set(), "urls": set(), "hosts_no_www": set(), "image_sha256s": set()}
if HOLDOUT_PATH.is_file():
    raw_h = json.loads(HOLDOUT_PATH.read_text(encoding="utf-8"))
    holdout = {k: set(v) for k, v in raw_h.items()}

def ensure_mounted():
    # Check if already mounted anywhere
    mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace").splitlines()
    for line in mounts:
        parts = line.split()
        if len(parts) >= 2 and (
            "scythe" in parts[1].lower()
            or parts[1].startswith("/data")
            or parts[0].endswith(("sdc1", "sdc", "sdb1", "sdb"))
        ) and parts[1] != "/mnt":
            return Path(parts[1])
    lun0 = Path("/dev/disk/azure/scsi1/lun0")
    dev = None
    if lun0.exists():
        dev = lun0.resolve()
        part1 = Path(str(dev) + "1")
        if part1.exists():
            dev = part1
    if dev is None and Path("/dev/sdc1").exists():
        dev = Path("/dev/sdc1")
    elif dev is None and Path("/dev/sdc").exists():
        dev = Path("/dev/sdc")
    if dev is None:
        return None
    subprocess.run(["sudo", "mkdir", "-p", str(MOUNT_POINT)], check=False)
    res = subprocess.run(["sudo", "mount", "-o", "ro", str(dev), str(MOUNT_POINT)], capture_output=True, text=True)
    if res.returncode != 0:
        res2 = subprocess.run(["sudo", "mount", str(dev), str(MOUNT_POINT)], capture_output=True, text=True)
        if res2.returncode != 0:
            return None
    return MOUNT_POINT

mount_root = ensure_mounted()
inventory = []
search_roots = []
if mount_root and mount_root.exists():
    search_roots.append(mount_root)
for extra in (Path("/home/azureuser"), Path("/opt")):
    if extra.exists():
        search_roots.append(extra)

interesting_exts = {".jsonl", ".json", ".csv", ".tsv", ".parquet", ".png", ".jpg", ".jpeg", ".npy", ".npz", ".txt", ".gz", ".zip"}
for root in search_roots:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".cache", ".venv", "venv", "lost+found", "__pycache__", ".ssh", ".local"}]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix.lower() in interesting_exts or any(k in fn.lower() for k in ("phish", "tranco", "zenodo", "urlhaus", "phiusiil", "holdout", "manifest")):
                try:
                    st = p.stat()
                    inventory.append({"path": str(p), "size_bytes": st.st_size, "ext": p.suffix.lower()})
                except OSError:
                    pass

(OUT_DIR / "vm2_inventory.json").write_text(
    json.dumps({"mount_root": str(mount_root) if mount_root else None, "file_count": len(inventory), "files": inventory[:5000]}, indent=2),
    encoding="utf-8",
)

# Package compact datasets (< 50 MB per file, up to 400 MB total) from mount_root (excluding raw OS/venv files)
copied = []
total_bytes = 0
MAX_TOTAL = 400 * 1024 * 1024
if mount_root and mount_root.exists():
    data_out = OUT_DIR / "files"
    data_out.mkdir(parents=True, exist_ok=True)
    for item in inventory:
        p = Path(item["path"])
        if not str(p).startswith(str(mount_root)):
            continue
        if item["size_bytes"] > 50 * 1024 * 1024 or total_bytes + item["size_bytes"] > MAX_TOTAL:
            continue
        rel = p.relative_to(mount_root)
        dest = data_out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            if p.suffix.lower() in {".png", ".jpg", ".jpeg"}:
                sha = hashlib.sha256(p.read_bytes()).hexdigest()
                if sha in holdout["image_sha256s"]:
                    continue
            shutil.copy2(p, dest)
            total_bytes += item["size_bytes"]
            copied.append(str(rel))
        except Exception:
            pass

(OUT_DIR / "salvage_copied.json").write_text(
    json.dumps({"copied_count": len(copied), "total_bytes": total_bytes, "files": copied[:2000]}, indent=2),
    encoding="utf-8",
)

tar_out = Path("/tmp/scythe_vm2_salvage.tar.gz")
with tarfile.open(tar_out, "w:gz") as tf:
    tf.add(OUT_DIR, arcname=".")
print(json.dumps({"mount_root": str(mount_root), "inventory_files": len(inventory), "copied_files": len(copied), "tar_bytes": tar_out.stat().st_size}))
'''


def build_worker_script() -> str:
    """Return self-contained two-stage capture + MobileCLIP-S0 worker Python script."""
    return r'''#!/usr/bin/env python3
"""Remote Azure worker: Stage A (Playwright SwiftShader) -> Stage B (MobileCLIP-S0)."""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import difflib
import hashlib
import importlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import sys
import tarfile
import time
import urllib.request
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup
import numpy as np
from PIL import Image, ImageStat
import tldextract

_TLD = tldextract.TLDExtract(suffix_list_urls=())
_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "rebrand.ly",
})
_CONFUSABLE_SUBS = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("0", "o"),
    ("1", "l"),
    ("3", "e"),
    ("5", "s"),
    ("@", "a"),
    ("ii", "ll"),
    ("ll", "u"),
    ("q", "g"),
)
_PROTECTED_BRANDS = frozenset({
    "microsoft", "google", "amazon", "paypal", "apple", "docusign",
    "netflix", "facebook", "instagram", "chase", "bankofamerica",
    "wellsfargo", "coinbase", "binance", "metamask", "phantom",
    "dropbox", "adobe", "salesforce", "crowdstrike", "okta",
    "stripe", "steam", "discord", "roblox", "bet365",
    "usps", "fedex", "dhl", "ups", "att", "verizon",
    "icloud", "office", "sharepoint", "linkedin", "ebay", "walmart",
    "kraken", "ledger", "trezor", "post",
})
_SORTED_PROTECTED_BRANDS = tuple(sorted(_PROTECTED_BRANDS))


def _compile_confusable_replacer(subs):
    mapping = dict(subs)
    ordered = sorted(mapping.keys(), key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(src) for src in ordered))
    return pattern, mapping


_CONFUSABLE_FULL_RE, _CONFUSABLE_FULL_MAP = _compile_confusable_replacer(_CONFUSABLE_SUBS)
_CONFUSABLE_NO_LLU_RE, _CONFUSABLE_NO_LLU_MAP = _compile_confusable_replacer(
    tuple(pair for pair in _CONFUSABLE_SUBS if pair != ("ll", "u"))
)


def _apply_confusable_subs(text: str, include_llu: bool = True) -> str:
    if include_llu:
        return _CONFUSABLE_FULL_RE.sub(lambda m: _CONFUSABLE_FULL_MAP[m.group(0)], text)
    return _CONFUSABLE_NO_LLU_RE.sub(lambda m: _CONFUSABLE_NO_LLU_MAP[m.group(0)], text)
_IPV6_BLOCKED = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("::/96"),
)
_IPV4_BLOCKED = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.0.0/24"),
)

DOM_SNAPSHOT_SCRIPT = """
() => {
  const qsa = (sel) => Array.from(document.querySelectorAll(sel));
  const origin = location.origin;
  const links = qsa('a[href]');
  const iframes = qsa('iframe');
  const hiddenIframes = iframes.filter(f => {
    const s = getComputedStyle(f);
    return s.display === 'none' || s.visibility === 'hidden' || f.offsetWidth === 0 || f.offsetHeight === 0;
  });
  const forms = qsa('form');
  const crossDomainFormCount = forms.map(f => f.action || origin).filter(u => {
    try { return new URL(u, origin).origin !== origin; } catch (e) { return false; }
  }).length;
  const allInputs = qsa('input');
  const passwordInputs = allInputs.filter(el => (el.getAttribute('type') || '').toLowerCase() === 'password');
  const emailInputs = allInputs.filter(el => (el.getAttribute('type') || '').toLowerCase() === 'email');
  const scripts = qsa('script');
  const visibleText = document.body ? (document.body.innerText || '') : '';
  return {
    page_title: document.title || "",
    password_field_count: passwordInputs.length,
    email_field_count: emailInputs.length,
    submit_button_count: qsa('input[type=submit], button[type=submit]').length,
    cross_domain_form_count: crossDomainFormCount,
    visible_text_length: visibleText.length,
    visible_text_sample: visibleText.slice(0, 8000),
    hyperlink_count: links.length,
    iframe_count: iframes.length,
    hidden_iframe_count: hiddenIframes.length,
    script_count: scripts.length,
  };
}
"""


def strip_www(host: str) -> str:
    h = (host or "").strip().rstrip(".").lower()
    while h.startswith("www."):
        h = h[4:]
    return h


def normalize_url(raw: str) -> str | None:
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    if not raw or len(raw) > 8192:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or parsed.username or parsed.password:
            return None
        host = (parsed.hostname or "").rstrip(".").lower().encode("idna").decode("ascii")
        if not host or any(c.isspace() for c in host):
            return None
        try:
            is_v6 = ipaddress.ip_address(host).version == 6
        except ValueError:
            is_v6 = False
        auth = f"[{host}]" if is_v6 else host
        port = parsed.port
        netloc = auth if port is None or (scheme == "https" and port == 443) or (scheme == "http" and port == 80) else f"{auth}:{port}"
        return urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))
    except (ValueError, UnicodeError):
        return None


def reg_domain(host_or_url: str) -> str:
    raw = (host_or_url or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            h = urlsplit(raw).hostname or ""
        except ValueError:
            h = ""
    else:
        head = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        try:
            ipaddress.ip_address(head.strip("[]"))
            h = head.strip("[]")
        except ValueError:
            try:
                h = urlsplit(f"//{raw}").hostname or ""
            except ValueError:
                h = head.split(":", 1)[0]
    h = h.strip().rstrip(".").lower()
    if not h:
        return ""
    try:
        ipaddress.ip_address(h.strip("[]"))
        return h.strip("[]")
    except ValueError:
        pass
    ext = _TLD(h)
    return str(getattr(ext, "top_domain_under_public_suffix", None) or getattr(ext, "registered_domain", None) or h).strip().rstrip(".").lower()


def domain_partition_bucket(url_or_host: str) -> int | None:
    key = reg_domain(url_or_host)
    if not key:
        return None
    return int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16) % 10


def is_bucket_allowed(url_or_host: str, allowed_buckets: set[int] | None) -> bool:
    if allowed_buckets is None:
        return True
    b = domain_partition_bucket(url_or_host)
    return b is not None and b in allowed_buckets


def is_public_ip(addr: ipaddress._BaseAddress) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if not addr.is_global or addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_private or addr.is_reserved or addr.is_unspecified:
        return False
    if addr.version == 4:
        return not any(addr in n for n in _IPV4_BLOCKED)
    return not any(addr in n for n in _IPV6_BLOCKED)


def is_target_allowed(url: str) -> bool:
    try:
        p = urlsplit(url)
        if p.scheme.lower() not in {"http", "https"} or p.username or p.password:
            return False
        if p.port == 0:
            return False
        h = (p.hostname or "").rstrip(".").lower()
        if not h or h in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
            return False
        h = h.encode("idna").decode("ascii")
        try:
            return is_public_ip(ipaddress.ip_address(h))
        except ValueError:
            pass
        infos = socket.getaddrinfo(h, None, type=socket.SOCK_STREAM)
        if not infos:
            return False
        for info in infos:
            if not is_public_ip(ipaddress.ip_address(info[4][0].split("%")[0])):
                return False
        return True
    except Exception:
        return False


def _is_one_edit_insert_delete(candidate: str, target: str) -> bool:
    if abs(len(candidate) - len(target)) != 1:
        return False
    longer, shorter = (candidate, target) if len(candidate) > len(target) else (target, candidate)
    i = 0
    j = 0
    diffs = 0
    while i < len(longer) and j < len(shorter):
        if longer[i] != shorter[j]:
            diffs += 1
            if diffs > 1:
                return False
            i += 1
        else:
            i += 1
            j += 1
    return True


def _has_adjacent_dup_collapse_match(candidate: str, brand: str) -> bool:
    if len(candidate) != len(brand) + 1:
        return False
    for idx in range(len(candidate) - 1):
        if candidate[idx] == candidate[idx + 1]:
            if candidate[:idx] + candidate[idx + 1:] == brand:
                return True
    return False


def check_homoglyph(host: str) -> bool:
    if not host:
        return False
    ext = _TLD(host.lower())
    dp = (getattr(ext, "domain", "") or "").lower()
    if not dp or dp in _PROTECTED_BRANDS:
        return False

    norm_full = _apply_confusable_subs(dp, include_llu=True)
    norm_no_llu = _apply_confusable_subs(dp, include_llu=False)
    candidates = []
    for cand in (norm_full, norm_no_llu):
        if cand != dp and cand not in candidates:
            candidates.append(cand)
    for normalized in candidates:
        for b in _SORTED_PROTECTED_BRANDS:
            if normalized == b:
                return True
        for b in _SORTED_PROTECTED_BRANDS:
            if len(b) >= 5 and b in normalized and b not in dp:
                return True

    split_tokens = [tok for tok in re.split(r"[-_]", dp) if tok]
    for raw_tok in split_tokens:
        if raw_tok in _PROTECTED_BRANDS:
            continue
        tok_candidates = []
        for tok_norm in (
            _apply_confusable_subs(raw_tok, include_llu=True),
            _apply_confusable_subs(raw_tok, include_llu=False),
        ):
            if tok_norm != raw_tok and tok_norm not in tok_candidates:
                tok_candidates.append(tok_norm)
        for norm_tok in tok_candidates:
            for b in _SORTED_PROTECTED_BRANDS:
                if norm_tok == b:
                    return True
            for b in _SORTED_PROTECTED_BRANDS:
                if len(b) >= 5 and b in norm_tok and b not in raw_tok:
                    return True

    edit_tokens = [dp]
    for raw_tok in split_tokens:
        if raw_tok not in _PROTECTED_BRANDS and raw_tok not in edit_tokens:
            edit_tokens.append(raw_tok)

    for tok in edit_tokens:
        for b in _SORTED_PROTECTED_BRANDS:
            if len(b) < 5 or tok == b:
                continue
            if len(tok) == len(b):
                if sum(1 for x, y in zip(tok, b) if x != y) == 1:
                    return True
            elif abs(len(tok) - len(b)) == 1 and "-" not in tok and "_" not in tok:
                if _has_adjacent_dup_collapse_match(tok, b) or (
                    len(b) >= 7 and _is_one_edit_insert_delete(tok, b)
                ):
                    return True
    return False


_RDAP_CACHE: dict[str, float | None] = {}
_RDAP_BACKOFF_UNTIL = 0.0


def lookup_rdap_expiration_days(domain: str, now_dt: datetime) -> float | None:
    global _RDAP_BACKOFF_UNTIL
    if not domain or "." not in domain:
        return None
    if domain in _RDAP_CACHE:
        return _RDAP_CACHE[domain]
    if time.monotonic() < _RDAP_BACKOFF_UNTIL:
        return None
    rdap_url = f"https://rdap.org/domain/{domain}"
    if not is_target_allowed(rdap_url):
        _RDAP_CACHE[domain] = None
        return None
    try:
        req = urllib.request.Request(rdap_url, headers={"User-Agent": "SCYTHE-RDAP/1.0"})
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            if resp.status != 200:
                if resp.status == 429:
                    _RDAP_BACKOFF_UNTIL = time.monotonic() + 30.0
                _RDAP_CACHE[domain] = None
                return None
            data = json.loads(resp.read(262144).decode("utf-8", errors="replace"))
        for ev in data.get("events") or []:
            if isinstance(ev, dict) and ev.get("eventAction") == "expiration" and ev.get("eventDate"):
                exp_dt = datetime.fromisoformat(str(ev["eventDate"]).replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                days = round((exp_dt - now_dt).total_seconds() / 86400.0, 4)
                _RDAP_CACHE[domain] = days
                return days
    except Exception as exc:
        if "429" in str(exc):
            _RDAP_BACKOFF_UNTIL = time.monotonic() + 30.0
    _RDAP_CACHE[domain] = None
    return None


def extract_dom_features(html_text: str, final_url: str) -> dict:
    soup = BeautifulSoup(html_text[:5 * 1024 * 1024], "html.parser")
    t = soup.find("title")
    title = (t.get_text(strip=True) if t else "")[:500]
    forms = soup.find_all("form", limit=500)
    inputs = soup.find_all("input", limit=500)
    scripts = soup.find_all("script", limit=500)
    links = [a["href"][:2048] for a in soup.find_all("a", href=True, limit=500)]
    form_actions = [urljoin(final_url, f.get("action", ""))[:2048] for f in forms]
    return {
        "title": title,
        "forms": len(forms),
        "form_actions": form_actions,
        "inputs": len(inputs),
        "links": links,
        "scripts": len(scripts),
        "final_url": final_url,
    }


def _compare_dicts(a: dict, b: dict) -> float:
    keys = set(a.keys()) | set(b.keys())
    if not keys:
        return 1.0
    m = 0.0
    for k in keys:
        va, vb = a.get(k), b.get(k)
        if isinstance(va, list) or isinstance(vb, list):
            sa, sb = set(va or []), set(vb or [])
            u = sa | sb
            m += (len(sa & sb) / len(u)) if u else 1.0
        else:
            m += 1.0 if va == vb else 0.0
    return m / len(keys)


def _compare_images(path_a: Path, path_b: Path) -> float:
    with Image.open(path_a) as ia, Image.open(path_b) as ib:
        ga = np.asarray(ia.convert("L").resize((64, 64)), dtype=float)
        gb = np.asarray(ib.convert("L").resize((64, 64)), dtype=float)
        return float(max(0.0, 1.0 - np.mean(np.abs(ga - gb)) / 255.0))


def compute_consistency(
    browser_png: Path,
    browser_dom: dict,
    browser_text: str,
    bot_png: Path | None,
    bot_dom: dict | None,
    bot_text: str | None,
    bot_final_url: str,
) -> dict:
    if bot_png is None or bot_dom is None or not bot_png.is_file():
        return {
            "consistency_score": 1.0,
            "cloaking_suspected": False,
            "reduced_confidence": True,
            "indeterminate_categories": ["screenshot", "dom", "metadata", "ocr"],
        }
    sim_ss = _compare_images(browser_png, bot_png)
    sim_dom = _compare_dicts(browser_dom, bot_dom)
    t_sim = difflib.SequenceMatcher(
        None,
        (browser_dom.get("title") or "").strip(),
        (bot_dom.get("title") or "").strip(),
    ).ratio()
    b_url = browser_dom.get("final_url") or ""
    u_match = 1.0 if (not b_url and not bot_final_url) or (b_url and b_url == bot_final_url) else 0.0
    sim_meta = (t_sim + u_match) / 2.0

    bn = " ".join((browser_text or "").lower().split())
    sn = " ".join((bot_text or "").lower().split())
    indeterminate_ocr = not bn and not sn
    if not bn or not sn:
        sim_ocr = 1.0 if indeterminate_ocr else 0.0
    else:
        ta, tb = set(bn.split()), set(sn.split())
        dice = (2.0 * len(ta & tb)) / (len(ta) + len(tb))
        sim_ocr = float(max(difflib.SequenceMatcher(None, bn[:4000], sn[:4000]).ratio(), dice))

    weights = {"screenshot": 0.3125, "dom": 0.25, "metadata": 0.1875, "ocr": 0.25}
    if indeterminate_ocr:
        active = {k: v for k, v in weights.items() if k != "ocr"}
        wsum = sum(active.values())
        score = sum((sim_ss if k == "screenshot" else sim_dom if k == "dom" else sim_meta) * (v / wsum) for k, v in active.items())
        reduced = True
        indet = ["ocr"]
    else:
        score = sim_ss * weights["screenshot"] + sim_dom * weights["dom"] + sim_meta * weights["metadata"] + sim_ocr * weights["ocr"]
        reduced = False
        indet = []

    return {
        "consistency_score": round(float(score), 4),
        "cloaking_suspected": bool(score < 0.6),
        "reduced_confidence": reduced,
        "indeterminate_categories": indet,
        "channel_similarities": {
            "screenshot": round(sim_ss, 4),
            "dom": round(sim_dom, 4),
            "metadata": round(sim_meta, 4),
            "ocr": round(sim_ocr, 4),
        },
    }


def compute_scan_signals(browser_features: dict, sandbox_features: dict, consistency: dict) -> dict:
    dom = (browser_features or {}).get("dom") or {}
    forms = (sandbox_features or {}).get("form_metrics") or {}
    raw = {
        "browser_dom_form_count": dom.get("forms"),
        "browser_dom_script_count": dom.get("scripts"),
        "browser_dom_link_count": len(dom["links"]) if isinstance(dom.get("links"), list) else None,
        "sandbox_password_field_count": forms.get("password_field_count"),
        "sandbox_cross_domain_form_count": forms.get("cross_domain_form_count"),
        "consistency_score": consistency.get("consistency_score"),
        "consistency_cloaking_suspected": int(consistency["cloaking_suspected"])
        if type(consistency.get("cloaking_suspected")) is bool else None,
    }
    if consistency.get("reduced_confidence") is True:
        raw["consistency_score"] = None
        raw["consistency_cloaking_suspected"] = None
    bounds = {
        "browser_dom_form_count": (0, None),
        "browser_dom_script_count": (0, None),
        "browser_dom_link_count": (0, None),
        "sandbox_password_field_count": (0, None),
        "sandbox_cross_domain_form_count": (0, None),
        "consistency_score": (0, 1),
        "consistency_cloaking_suspected": (0, 1),
    }
    out = {}
    for k, (lo, hi) in bounds.items():
        val = raw[k]
        ok = not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(val) and val >= lo and (hi is None or val <= hi)
        out[k] = val if ok else None
        out[f"{k}_available"] = int(ok)
    return out


def standardize_image(img: Image.Image) -> Image.Image:
    rgb = img.convert("RGB")
    if rgb.width < 400 or rgb.height < 250:
        raise ValueError("incompatible_viewport")
    w, h = rgb.size
    ratio = 960 / 401
    if w / h < ratio:
        h = round(w / ratio)
        rgb = rgb.crop((0, 0, w, h))
    else:
        w = round(h * ratio)
        left = (rgb.width - w) // 2
        rgb = rgb.crop((left, 0, left + w, h))
    rgb = rgb.resize((960, 401), Image.Resampling.LANCZOS)
    if ImageStat.Stat(rgb.convert("L")).stddev[0] < 2.0:
        raise ValueError("near_uniform_image")
    return rgb


async def wait_for_paint_and_hydration(page, max_ms: int = 2500) -> None:
    deadline = time.monotonic() + (max_ms / 1000.0)

    async def _settle():
        rem_ms = max(50, int((deadline - time.monotonic()) * 1000))
        await page.evaluate(
            """async (timeoutMs) => {
                const dl = Date.now() + timeoutMs;
                const race = (p, ms) => Promise.race([p.catch(() => undefined), new Promise(r => setTimeout(r, Math.max(0, ms)))]);
                if (document.fonts && document.fonts.ready) {
                    await race(document.fonts.ready, dl - Date.now());
                }
                await race(new Promise(r => typeof requestAnimationFrame === "function" ? requestAnimationFrame(() => requestAnimationFrame(r)) : setTimeout(r, 16)), Math.min(250, Math.max(0, dl - Date.now())));
            }""",
            rem_ms,
        )
        waited = False
        while time.monotonic() < deadline:
            st = await page.evaluate(
                """() => {
                    const ready = document.readyState === "complete";
                    const roots = Array.from(document.querySelectorAll("#root, #app, #__next"));
                    const empty = roots.some(el => el.childElementCount === 0 && (el.textContent || "").trim().length === 0);
                    return { ready, empty };
                }"""
            )
            if st.get("ready") and not st.get("empty"):
                break
            sl = min(0.15, deadline - time.monotonic())
            if sl <= 0:
                break
            waited = True
            await asyncio.sleep(sl)
        if waited and time.monotonic() < deadline:
            await page.evaluate(
                """async (ms) => { await Promise.race([new Promise(r => typeof requestAnimationFrame === "function" ? requestAnimationFrame(r) : setTimeout(r, 16)), new Promise(r => setTimeout(r, Math.min(200, Math.max(0, ms))))]); }""",
                max(16, int((deadline - time.monotonic()) * 1000)),
            )

    try:
        await asyncio.wait_for(_settle(), timeout=max_ms / 1000.0)
    except Exception:
        pass


def is_holdout_hit(url: str, img_sha: str | None, holdout: dict) -> bool:
    if img_sha and img_sha.lower() in holdout["image_sha256s"]:
        return True
    canon = normalize_url(url)
    if not canon:
        return True
    if canon in holdout["urls"] or url.strip() in holdout["urls"]:
        return True
    host = (urlsplit(canon).hostname or "").lower()
    if strip_www(host) in holdout["hosts_no_www"]:
        return True
    rd = reg_domain(host)
    if rd in holdout["domains"] or reg_domain(strip_www(host)) in holdout["domains"]:
        return True
    return False


async def capture_stage_a(
    seeds: list[dict],
    work_dir: Path,
    holdout: dict,
    worker_id: str,
    concurrency: int,
    max_seconds: int = 2700,
    allowed_buckets: set[int] | None = None,
) -> list[dict]:
    from playwright.async_api import async_playwright

    images_dir = work_dir / "images"
    tmp_dir = work_dir / "tmp_bot"
    images_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)

    chromium_args = [
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--use-gl=angle",
        "--use-angle=swiftshader",
        "--enable-unsafe-swiftshader",
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-features=QUIC,HttpsFirstBalancedModeAutoEnable,WebRtcHideLocalIpsWithMdns",
    ]
    normal_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    bot_ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

    records: list[dict] = []
    chunk_size = 80
    deadline_ts = time.monotonic() + max_seconds
    partial_path = work_dir / "telemetry_partial.jsonl"
    _route_dns_cache: dict[str, tuple[float, bool]] = {}

    def _is_route_allowed(req_url: str) -> bool:
        try:
            host = (urlsplit(req_url).hostname or "").rstrip(".").lower()
        except ValueError:
            return False
        now = time.monotonic()
        if host:
            cached = _route_dns_cache.get(host)
            if cached is not None and (now - cached[0]) < 60.0:
                return cached[1]
        allowed = is_target_allowed(req_url)
        if host:
            if len(_route_dns_cache) > 8192:
                _route_dns_cache.clear()
            _route_dns_cache[host] = (now, allowed)
        return allowed

    async def _ssrf_route(route):
        u = route.request.url
        if u.startswith(("data:", "blob:", "about:")):
            await route.continue_()
            return
        if await asyncio.to_thread(_is_route_allowed, u):
            await route.continue_()
        else:
            await route.abort()

    async with async_playwright() as pw:
        for b_start in range(0, len(seeds), chunk_size):
            if time.monotonic() >= deadline_ts:
                print(f"[Stage A] Soft deadline reached at chunk {b_start}/{len(seeds)}; proceeding to Stage B.", flush=True)
                break
            batch = seeds[b_start : b_start + chunk_size]
            browser = await pw.chromium.launch(headless=True, args=chromium_args)

            async def _run_one(idx: int, seed: dict) -> dict | None:
                if time.monotonic() >= deadline_ts:
                    return None
                url = seed["url"]
                if not is_target_allowed(url) or is_holdout_hit(url, None, holdout) or not is_bucket_allowed(url, allowed_buckets):
                    return None
                capture_id = f"{worker_id}_{b_start + idx:05d}_{hashlib.sha256(url.encode()).hexdigest()[:10]}"
                ctx = None
                bot_ctx = None
                bot_png = tmp_dir / f"{capture_id}_bot.png"

                async def _inner_capture() -> dict | None:
                    nonlocal ctx, bot_ctx
                    ctx = await browser.new_context(
                        viewport={"width": 1366, "height": 768},
                        user_agent=normal_ua,
                        accept_downloads=False,
                        service_workers="block",
                        ignore_https_errors=True,
                    )
                    await ctx.route("**/*", _ssrf_route)
                    page = await ctx.new_page()
                    page.on("dialog", lambda d: asyncio.create_task(d.dismiss()))
                    resp = await page.goto(url, wait_until="domcontentloaded", timeout=10000)
                    if resp is None or resp.status >= 400:
                        return None
                    req_hop = resp.request
                    while req_hop is not None:
                        if is_holdout_hit(req_hop.url, None, holdout) or not is_bucket_allowed(req_hop.url, allowed_buckets):
                            return None
                        req_hop = req_hop.redirected_from
                    await wait_for_paint_and_hydration(page, max_ms=2500)
                    final_url = page.url
                    if not is_target_allowed(final_url) or is_holdout_hit(final_url, None, holdout) or not is_bucket_allowed(final_url, allowed_buckets):
                        return None

                    html_text = await page.content()
                    snap = await page.evaluate(DOM_SNAPSHOT_SCRIPT)
                    png_bytes = await page.screenshot(type="png", full_page=False)
                    img_sha = hashlib.sha256(png_bytes).hexdigest()
                    if is_holdout_hit(final_url, img_sha, holdout):
                        return None

                    png_path = images_dir / f"{img_sha}.png"
                    if not png_path.exists():
                        png_path.write_bytes(png_bytes)

                    try:
                        with Image.open(png_path) as im:
                            standardize_image(im)
                        visual_status = "ok"
                    except (ValueError, OSError) as ve:
                        visual_status = str(ve)

                    browser_dom = extract_dom_features(html_text, final_url)
                    browser_features = {"dom": browser_dom}
                    sandbox_features = {
                        "sandbox_available": True,
                        "form_metrics": {
                            "password_field_count": snap.get("password_field_count", 0),
                            "cross_domain_form_count": snap.get("cross_domain_form_count", 0),
                            "email_field_count": snap.get("email_field_count", 0),
                            "submit_button_count": snap.get("submit_button_count", 0),
                        },
                        "hyperlink_count": snap.get("hyperlink_count", 0),
                        "script_count": snap.get("script_count", 0),
                        "visible_text_length": snap.get("visible_text_length", 0),
                        "iframe_count": snap.get("iframe_count", 0),
                        "hidden_iframe_count": snap.get("hidden_iframe_count", 0),
                    }

                    bot_dom = None
                    bot_text = None
                    bot_final_url = ""
                    try:
                        bot_ctx = await browser.new_context(
                            viewport={"width": 1366, "height": 768},
                            user_agent=bot_ua,
                            accept_downloads=False,
                            service_workers="block",
                            ignore_https_errors=True,
                        )
                        await bot_ctx.route("**/*", _ssrf_route)
                        bpage = await bot_ctx.new_page()
                        bpage.on("dialog", lambda d: asyncio.create_task(d.dismiss()))
                        bresp = await bpage.goto(url, wait_until="domcontentloaded", timeout=5000)
                        if bresp is not None and bresp.status < 400:
                            await wait_for_paint_and_hydration(bpage, max_ms=1000)
                            bot_final_url = bpage.url
                            bhtml = await bpage.content()
                            bsnap = await bpage.evaluate(DOM_SNAPSHOT_SCRIPT)
                            bpng = await bpage.screenshot(type="png", full_page=False)
                            bot_png.write_bytes(bpng)
                            bot_dom = extract_dom_features(bhtml, bot_final_url)
                            bot_text = bsnap.get("visible_text_sample") or ""
                    except Exception:
                        bot_dom = None
                    finally:
                        if bot_ctx is not None:
                            try:
                                await asyncio.wait_for(bot_ctx.close(), timeout=5.0)
                            except Exception:
                                pass
                            bot_ctx = None

                    consistency = compute_consistency(
                        png_path,
                        browser_dom,
                        snap.get("visible_text_sample") or "",
                        bot_png if bot_dom is not None else None,
                        bot_dom,
                        bot_text,
                        bot_final_url,
                    )
                    if bot_png.exists():
                        bot_png.unlink(missing_ok=True)

                    now_dt = datetime.now(timezone.utc)
                    now_iso = now_dt.isoformat()
                    canon_final = normalize_url(final_url) or seed["url"]
                    final_host = (urlsplit(canon_final).hostname or "").lower()
                    final_reg_dom = reg_domain(final_host)
                    rdap_days = await asyncio.to_thread(lookup_rdap_expiration_days, final_reg_dom, now_dt)

                    scythe_obs = {
                        "brand_homoglyph_detected": {
                            "provider": "scythe_url_intel",
                            "algorithm": "confusable_homoglyph_v1",
                            "unit": "boolean",
                            "status": "observed",
                            "value": 1.0 if check_homoglyph(final_host) else 0.0,
                            "label_derived": False,
                            "capture_id": capture_id,
                            "observed_at": now_iso,
                        },
                        "url_shortener_used": {
                            "provider": "scythe_url_intel",
                            "algorithm": "shortener_domain_match_v1",
                            "unit": "boolean",
                            "status": "observed",
                            "value": 1.0 if (final_host in _SHORTENERS or final_reg_dom in _SHORTENERS) else 0.0,
                            "label_derived": False,
                            "capture_id": capture_id,
                            "observed_at": now_iso,
                        },
                        "domain_expiration_duration_days": {
                            "provider": "public_rdap",
                            "algorithm": "rdap_expiration_days_v1",
                            "unit": "days",
                            "status": "observed" if rdap_days is not None else "unavailable",
                            "value": float(rdap_days) if rdap_days is not None else None,
                            "label_derived": False,
                            "capture_id": capture_id,
                            "observed_at": now_iso,
                        },
                    }
                    scan_signals = compute_scan_signals(browser_features, sandbox_features, consistency)
                    return {
                        "sample_id": capture_id,
                        "capture_id": capture_id,
                        "worker_id": worker_id,
                        "seed_url": seed["url"],
                        "canonical_url": canon_final,
                        "registrable_domain": final_reg_dom,
                        "seed_registrable_domain": seed["registrable_domain"],
                        "label": int(seed["label"]),
                        "cohort": seed.get("cohort"),
                        "source": seed.get("source"),
                        "in_prior_exclusions": bool(seed.get("in_prior_exclusions", False)),
                        "navigation_status": int(resp.status),
                        "captured_at_utc": now_iso,
                        "visual_status": visual_status,
                        "near_uniform_image": visual_status == "near_uniform_image",
                        "image": {
                            "path": f"images/{img_sha}.png",
                            "sha256": img_sha,
                        },
                        "browser_features": browser_features,
                        "sandbox_features": sandbox_features,
                        "consistency_report": consistency,
                        "scan_signals": scan_signals,
                        "scythe_observations": scythe_obs,
                    }

                try:
                    return await asyncio.wait_for(_inner_capture(), timeout=35.0)
                except Exception:
                    return None
                finally:
                    if bot_png.exists():
                        bot_png.unlink(missing_ok=True)
                    if bot_ctx is not None:
                        try:
                            await asyncio.wait_for(bot_ctx.close(), timeout=5.0)
                        except Exception:
                            pass
                    if ctx is not None:
                        try:
                            await asyncio.wait_for(ctx.close(), timeout=5.0)
                        except Exception:
                            pass

            q: asyncio.Queue[tuple[int, dict]] = asyncio.Queue()
            for i, s in enumerate(batch):
                q.put_nowait((i, s))
            chunk_recs: list[dict] = []

            async def _worker_loop() -> None:
                while True:
                    if time.monotonic() >= deadline_ts:
                        return
                    try:
                        idx, seed = q.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                    try:
                        rec = await _run_one(idx, seed)
                        if rec is not None:
                            chunk_recs.append(rec)
                            records.append(rec)
                            with partial_path.open("a", encoding="utf-8") as pfh:
                                pfh.write(json.dumps(rec) + "\n")
                    finally:
                        q.task_done()

            await asyncio.gather(*[_worker_loop() for _ in range(max(1, concurrency))])
            try:
                await asyncio.wait_for(browser.close(), timeout=10.0)
            except Exception:
                pass
            print(f"[Stage A] Chunk {b_start + len(batch)}/{len(seeds)} -> {len(records)} captured (+{len(chunk_recs)})", flush=True)
    return records


def encode_stage_b(records: list[dict], work_dir: Path, contract_path: Path, encoder_root: Path) -> list[dict]:
    import torch
    import torch.nn.functional as F
    from torchvision.transforms import InterpolationMode, functional as T

    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    vendor = (encoder_root / "vendor" / "ml-mobileclip").resolve()
    ckpt = (encoder_root / contract["encoder_ref"]["checkpoint_relative_path"]).resolve()
    sys.path.insert(0, str(vendor))
    try:
        mobileclip = importlib.import_module("mobileclip")
        torch.set_num_threads(min(4, os.cpu_count() or 1))
        encoder, _, preprocess = mobileclip.create_model_and_transforms(
            "mobileclip_s0", pretrained=str(ckpt), reparameterize=True, device="cpu"
        )
    finally:
        sys.path.remove(str(vendor))
    encoder.eval()
    for p in encoder.parameters():
        p.requires_grad_(False)

    emb_dir = work_dir / "embeddings"
    emb_dir.mkdir(parents=True, exist_ok=True)
    encoded_cache: dict[str, str] = {}

    for rec in records:
        if rec.get("visual_status") != "ok":
            rec["visual_available"] = False
            rec["embedding"] = None
            continue
        sha = rec["image"]["sha256"]
        if sha in encoded_cache:
            rec["visual_available"] = True
            rec["embedding"] = {"path": encoded_cache[sha], "dim": 512, "dtype": "float32"}
            continue
        img_path = work_dir / rec["image"]["path"]
        try:
            with Image.open(img_path) as raw:
                std = standardize_image(raw)
            resized = T.resize(std, 256, interpolation=InterpolationMode.BILINEAR)
            left = T.crop(resized, 0, 0, 256, 256)
            right = T.crop(resized, 0, resized.width - 256, 256, 256)
            tensors = [preprocess(left), preprocess(std), preprocess(right)]
            with torch.inference_mode():
                vecs = F.normalize(encoder.encode_image(torch.stack(tensors).float()).float(), dim=-1).cpu().numpy()
            vec = vecs.mean(axis=0)
            norm = float(np.linalg.norm(vec))
            if vec.shape != (512,) or not np.isfinite(vec).all() or norm <= 0:
                raise ValueError("invalid_embedding")
            vec = (vec / norm).astype(np.float32)
            rel_npy = f"embeddings/{sha}.npy"
            np.save(work_dir / rel_npy, vec)
            encoded_cache[sha] = rel_npy
            rec["visual_available"] = True
            rec["embedding"] = {"path": rel_npy, "dim": 512, "dtype": "float32"}
        except Exception as exc:
            rec["visual_available"] = False
            rec["visual_status"] = f"encode_error:{exc}"
            rec["embedding"] = None
    return records


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", type=Path, required=True)
    ap.add_argument("--seeds", type=Path, required=True)
    ap.add_argument("--holdout", type=Path, required=True)
    ap.add_argument("--skip-urls", type=Path, default=None)
    ap.add_argument("--contract", type=Path, required=True)
    ap.add_argument("--encoder-root", type=Path, required=True)
    ap.add_argument("--worker-id", required=True)
    ap.add_argument("--concurrency", type=int, default=3)
    ap.add_argument("--max-seconds", type=int, default=2700)
    ap.add_argument("--fetch-remote-phish", action="store_true")
    ap.add_argument("--worker-index", type=int, default=0)
    ap.add_argument("--num-remote-workers", type=int, default=1)
    ap.add_argument("--allowed-buckets", default="")
    args = ap.parse_args()

    allowed_buckets: set[int] | None = None
    if args.allowed_buckets.strip():
        allowed_buckets = {int(tok.strip()) for tok in args.allowed_buckets.split(",") if tok.strip()}

    seeds = json.loads(args.seeds.read_text(encoding="utf-8"))
    raw_h = json.loads(args.holdout.read_text(encoding="utf-8"))
    holdout = {k: set(v) for k, v in raw_h.items()}
    skip_set: set[str] = set()
    if args.skip_urls is not None and args.skip_urls.is_file():
        skip_set = set(json.loads(args.skip_urls.read_text(encoding="utf-8")))

    if args.fetch_remote_phish:
        seen = {s["url"] for s in seeds} | skip_set
        remote_phish: list[dict] = []
        dom_counts: dict[str, int] = {}
        n_mod = max(1, int(args.num_remote_workers))
        w_idx = int(args.worker_index) % n_mod
        for url in (
            "https://openphish.com/feed.txt",
            "https://phishunt.io/feed.txt",
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today.txt",
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
        ):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "SCYTHE-Worker/1.0"})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    if resp.status == 200:
                        added = 0
                        for line in resp.read().decode("utf-8", errors="replace").splitlines():
                            u = normalize_url(line.strip())
                            if not u or u in seen:
                                continue
                            if (hashlib.sha256(u.encode()).digest()[0] % n_mod) != w_idx:
                                continue
                            if is_holdout_hit(u, None, holdout):
                                continue
                            if not is_bucket_allowed(u, allowed_buckets):
                                continue
                            rd = reg_domain(u)
                            if dom_counts.get(rd, 0) >= 1:
                                continue
                            if not is_target_allowed(u):
                                continue
                            seen.add(u)
                            dom_counts[rd] = dom_counts.get(rd, 0) + 1
                            remote_phish.append({
                                "url": u,
                                "registrable_domain": rd,
                                "label": 1,
                                "cohort": "remote_phish_feed",
                                "source": "remote_openphish_or_phishdb",
                                "in_prior_exclusions": False,
                            })
                            added += 1
                            if added >= 600:
                                break
            except Exception:
                pass
        if remote_phish:
            # Interleave remote phishing seeds with existing seeds so both are sampled early
            merged: list[dict] = []
            max_len = max(len(seeds), len(remote_phish))
            for i in range(max_len):
                if i < len(seeds):
                    merged.append(seeds[i])
                if i < len(remote_phish):
                    merged.append(remote_phish[i])
            seeds = merged

    records = asyncio.run(
        capture_stage_a(
            seeds,
            args.work_dir,
            holdout,
            args.worker_id,
            args.concurrency,
            max_seconds=args.max_seconds,
            allowed_buckets=allowed_buckets,
        )
    )
    records = encode_stage_b(records, args.work_dir, args.contract, args.encoder_root)

    telem_path = args.work_dir / "telemetry.jsonl"
    with telem_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")

    tar_path = args.work_dir / f"shard_{args.worker_id}.tar.gz"
    with tarfile.open(tar_path, "w:gz", compresslevel=1) as tf:
        tf.add(telem_path, arcname="telemetry.jsonl")
        if (args.work_dir / "images").exists():
            tf.add(args.work_dir / "images", arcname="images")
        if (args.work_dir / "embeddings").exists():
            tf.add(args.work_dir / "embeddings", arcname="embeddings")
    print(json.dumps({"worker_id": args.worker_id, "records": len(records), "tar_bytes": tar_path.stat().st_size}))


if __name__ == "__main__":
    main()
'''


def build_worker_bootstrap_script() -> str:
    """Return Ubuntu 22.04 setup script installing Chromium deps, Playwright, and CPU PyTorch."""
    return """#!/usr/bin/env bash
set -euo pipefail
WORK_ROOT="$HOME/scythe_worker"
mkdir -p "$WORK_ROOT"
command -v cloud-init >/dev/null 2>&1 && timeout 180 cloud-init status --wait >/dev/null 2>&1 || true
if [ ! -d "$WORK_ROOT/venv" ]; then
  sudo apt-get -o DPkg::Lock::Timeout=120 update -y
  sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y python3-venv python3-pip \
    libnss3 libatk-bridge2.0-0 libgtk-3-0 libgbm1 libasound2 libxss1 libxshmfence1 \
    libx11-xcb1 libxkbcommon0 libcups2 libdrm2 libxcomposite1 libxdamage1 libxfixes3 \
    libxrandr2 libpango-1.0-0 libcairo2 fonts-liberation fontconfig fonts-noto-core
  python3 -m venv "$WORK_ROOT/venv"
fi
"$WORK_ROOT/venv/bin/pip" install --no-cache-dir --upgrade pip -q
"$WORK_ROOT/venv/bin/pip" install --no-cache-dir --quiet \
  torch torchvision --index-url https://download.pytorch.org/whl/cpu
"$WORK_ROOT/venv/bin/pip" install --no-cache-dir --quiet \
  playwright beautifulsoup4 pillow numpy tldextract timm open_clip_torch
"$WORK_ROOT/venv/bin/playwright" install chromium
sudo "$WORK_ROOT/venv/bin/playwright" install-deps chromium || true
"$WORK_ROOT/venv/bin/python" "$WORK_ROOT/bootstrap_mobileclip_encoder.py" \
  --contract "$WORK_ROOT/visual_feature_contract.json" \
  --target "$WORK_ROOT/mobileclip-dataset"
"$WORK_ROOT/venv/bin/python" -c "import torch, torchvision, timm, open_clip, playwright, bs4, PIL, numpy, tldextract; print('IMPORTS_OK')"
df -h /
echo "BOOTSTRAP_OK"
"""


def salvage_vm2_data(
    mgr: AzureResourceManager,
    output_dir: Path,
    holdout: HoldoutExclusionFilter,
    ssh_key: Path,
) -> dict[str, Any]:
    """Start scythe-harvester-vm-2, inspect/salvage scythe-vm2-data, filter holdout, download."""
    salvage_dir = output_dir / "salvaged"
    salvage_dir.mkdir(parents=True, exist_ok=True)
    if mgr.dry_run:
        summary = {"status": "dry_run", "salvage_dir": str(salvage_dir), "filtered_holdout_rows": 0}
        (salvage_dir / "salvage_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        return summary

    vm2 = mgr.start_persistent_vm("scythe-harvester-vm-2")
    wait_for_ssh(vm2, ssh_key, max_wait_s=180)

    with tempfile.TemporaryDirectory(prefix="scythe-salvage-") as tmp:
        tmp_path = Path(tmp)
        holdout_json = tmp_path / "holdout_filter.json"
        holdout_json.write_text(json.dumps(holdout.to_worker_payload()), encoding="utf-8")
        remote_py = tmp_path / "salvage_remote.py"
        remote_py.write_text(build_salvage_remote_script(), encoding="utf-8")

        scp_upload(vm2, ssh_key, holdout_json, "/tmp/holdout_filter.json")
        scp_upload(vm2, ssh_key, remote_py, "/tmp/salvage_remote.py")
        res = run_ssh(vm2, ssh_key, "sudo python3 /tmp/salvage_remote.py", timeout=600)
        logger.info("vm-2 salvage output: %s", res.stdout.strip())

        tar_local = tmp_path / "scythe_vm2_salvage.tar.gz"
        scp_download(vm2, ssh_key, "/tmp/scythe_vm2_salvage.tar.gz", tar_local, timeout=600)
        safe_extract_tar(tar_local, salvage_dir)
        run_ssh(
            vm2,
            ssh_key,
            "sudo rm -rf /tmp/scythe_salvage_stage /tmp/scythe_vm2_salvage.tar.gz /tmp/holdout_filter.json /tmp/salvage_remote.py",
            timeout=60,
            check=False,
        )

    # Local post-download holdout sanitization across salvaged JSONL/CSV/images
    removed_holdout = 0
    for fpath in list(salvage_dir.rglob("*")):
        if not fpath.is_file():
            continue
        if fpath.suffix.lower() in {".png", ".jpg", ".jpeg"}:
            sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
            if holdout.is_image_excluded(sha):
                fpath.unlink()
                removed_holdout += 1
        elif fpath.suffix.lower() == ".jsonl":
            kept_lines: list[str] = []
            for raw_line in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
                if not raw_line.strip():
                    continue
                try:
                    row = json.loads(raw_line)
                except json.JSONDecodeError:
                    continue
                u = row.get("canonical_url") or row.get("url") or row.get("final_url") or ""
                img_sha = (row.get("image") or {}).get("sha256") or row.get("image_sha256") or ""
                excl_u, _ = holdout.is_url_excluded(str(u)) if u else (False, None)
                if excl_u or (img_sha and holdout.is_image_excluded(str(img_sha))):
                    removed_holdout += 1
                    continue
                kept_lines.append(json.dumps(row))
            fpath.write_text("\n".join(kept_lines) + ("\n" if kept_lines else ""), encoding="utf-8")

    inv_path = salvage_dir / "vm2_inventory.json"
    inv = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.is_file() else {}
    summary = {
        "status": "completed",
        "mount_root": inv.get("mount_root"),
        "inventory_file_count": inv.get("file_count", 0),
        "removed_holdout_items": removed_holdout,
        "salvage_dir": str(salvage_dir),
    }
    (salvage_dir / "salvage_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def validate_training_record(
    record: dict[str, Any],
    holdout: HoldoutExclusionFilter,
    output_dir: Path,
    contract: dict[str, Any],
    allowed_buckets: set[int] | frozenset[int] | None = None,
) -> tuple[bool, str | None]:
    """Validate zero holdout leakage, partition buckets, embedding geometry, scan_signals, and scythe_observations."""
    for url_key in ("seed_url", "canonical_url"):
        val = record.get(url_key)
        if val:
            excl, reason = holdout.is_url_excluded(str(val))
            if excl:
                return False, f"{url_key}:{reason}"
            if allowed_buckets is not None:
                bucket = domain_partition_bucket(str(val))
                if bucket is None or bucket not in allowed_buckets:
                    return False, f"{url_key}:outside_allowed_buckets"
    for dom_key in ("registrable_domain", "seed_registrable_domain"):
        dom_val = str(record.get(dom_key) or "").strip().rstrip(".").lower()
        if dom_val:
            if (
                dom_val in holdout.holdout_domains
                or extract_registrable_domain(dom_val) in holdout.holdout_domains
            ):
                return False, f"{dom_key}:holdout_registrable_domain"
            if allowed_buckets is not None:
                bucket = domain_partition_bucket(dom_val)
                if bucket is None or bucket not in allowed_buckets:
                    return False, f"{dom_key}:outside_allowed_buckets"
    img = record.get("image") or {}
    img_sha = str(img.get("sha256") or "").strip().lower()
    if not img_sha or holdout.is_image_excluded(img_sha):
        return False, "holdout_image_sha256"
    img_file = output_dir / str(img.get("path") or "")
    if not img_file.is_file():
        return False, "missing_image_file"
    actual_sha = hashlib.sha256(img_file.read_bytes()).hexdigest()
    if actual_sha != img_sha or holdout.is_image_excluded(actual_sha):
        return False, "holdout_or_mismatched_image_sha256"

    if record.get("visual_available"):
        emb = record.get("embedding") or {}
        npy_path = output_dir / str(emb.get("path") or "")
        if not npy_path.is_file():
            return False, "missing_embedding_file"
        vec = np.load(npy_path)
        if vec.shape != (512,) or vec.dtype != np.float32 or not np.isfinite(vec).all():
            return False, "invalid_embedding_shape_or_dtype"
        norm = float(np.linalg.norm(vec))
        if abs(norm - 1.0) > 1e-2:
            return False, f"invalid_embedding_norm:{norm:.4f}"

    # Verify scan_signals parity with fusion_signals.extract_scan_signals
    expected_signals = extract_scan_signals(
        record.get("browser_features"),
        record.get("sandbox_features"),
        record.get("consistency_report"),
    )
    if record.get("scan_signals") != expected_signals:
        return False, "scan_signals_contract_mismatch"

    # Verify scythe_observations parity with scythe_observations.extract_scythe_observations
    obs_contract = dict(contract)
    obs_contract["observation_specs"] = OBSERVATION_SPECS
    obs_res = extract_scythe_observations(
        record.get("scythe_observations"),
        obs_contract,
        record.get("capture_id"),
        reference_time=record.get("captured_at_utc"),
    )
    if obs_res.get("brand_homoglyph_detected_available") != 1 or obs_res.get("url_shortener_used_available") != 1:
        return False, "scythe_observations_contract_mismatch"

    return True, None


def run_detached_remote_job(
    vm: WorkerVM,
    ssh_key: Path,
    inner_cmd: str,
    log_path: str,
    rc_path: str,
    max_wait_s: int,
    poll_interval_s: int = 15,
    ssh_runner: Callable[..., subprocess.CompletedProcess[str]] = run_ssh,
    progress_probe: str | None = None,
) -> str:
    """Launch a remote command detached via Python Popen(close_fds=True) and poll via short SSH calls."""
    import shlex

    wrapped = f"{inner_cmd}; echo $? > {shlex.quote(rc_path)}"
    py_launcher = (
        "import subprocess, sys; "
        "log_f = open(sys.argv[1], 'wb'); "
        "subprocess.Popen(['bash', '-c', sys.argv[2]], "
        "stdin=subprocess.DEVNULL, stdout=log_f, stderr=subprocess.STDOUT, "
        "start_new_session=True, close_fds=True)"
    )
    launch_cmd = (
        f"rm -f {shlex.quote(rc_path)} && "
        f"python3 -c {shlex.quote(py_launcher)} {shlex.quote(log_path)} {shlex.quote(wrapped)}"
    )
    ssh_runner(vm, ssh_key, launch_cmd, timeout=30, check=True)

    deadline = time.monotonic() + max_wait_s
    consecutive_ssh_errors = 0
    last_log_ts = time.monotonic()
    poll_cmd = f"if [ -f {shlex.quote(rc_path)} ]; then echo DONE:$(cat {shlex.quote(rc_path)}); else echo RUNNING; fi"
    if progress_probe:
        poll_cmd = f"{poll_cmd}; {progress_probe}"

    while time.monotonic() < deadline:
        time.sleep(poll_interval_s)
        try:
            res = ssh_runner(vm, ssh_key, poll_cmd, timeout=25, check=False)
        except Exception as exc:
            consecutive_ssh_errors += 1
            logger.warning("Transient SSH poll error on %s (%d/15): %s", vm.name, consecutive_ssh_errors, exc)
            if consecutive_ssh_errors >= 15:
                raise RuntimeError(f"SSH polling lost connectivity to {vm.name}: {exc}") from exc
            continue

        if res.returncode != 0:
            consecutive_ssh_errors += 1
            logger.warning(
                "Transient SSH poll rc=%s on %s (%d/15): %s",
                res.returncode,
                vm.name,
                consecutive_ssh_errors,
                res.stderr.strip(),
            )
            if consecutive_ssh_errors >= 15:
                raise RuntimeError(f"SSH polling failed repeatedly on {vm.name}: {res.stderr.strip()}")
            continue

        consecutive_ssh_errors = 0
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        status_line = lines[0] if lines else ""
        if status_line.startswith("DONE:"):
            rc_val = status_line.split(":", 1)[1].strip()
            tail_res = ssh_runner(vm, ssh_key, f"tail -n 30 {shlex.quote(log_path)} 2>/dev/null || true", timeout=25, check=False)
            tail_txt = tail_res.stdout.strip()
            if rc_val != "0":
                raise RuntimeError(f"Remote job failed on {vm.name} (rc={rc_val}):\n{tail_txt}")
            return tail_txt

        if time.monotonic() - last_log_ts >= 60:
            extra = lines[1] if len(lines) > 1 else ""
            logger.info("Worker %s running (%s)", vm.name, extra or "alive")
            last_log_ts = time.monotonic()

    raise TimeoutError(f"Remote job on {vm.name} timed out after {max_wait_s}s")


def _run_worker_shard(
    vm: WorkerVM,
    worker_id: str,
    seeds: list[dict[str, Any]],
    holdout_payload_path: Path,
    ssh_key: Path,
    output_dir: Path,
    concurrency: int,
    fetch_remote_phish: bool,
    max_seconds: int = 1500,
    skip_urls_path: Path | None = None,
    worker_index: int = 0,
    num_remote_workers: int = 1,
    allowed_buckets: set[int] | frozenset[int] | None = None,
) -> Path | None:
    wait_for_ssh(vm, ssh_key, max_wait_s=300)
    with tempfile.TemporaryDirectory(prefix=f"scythe-w-{worker_id}-") as tmp:
        tmp_path = Path(tmp)
        bootstrap_sh = tmp_path / "bootstrap.sh"
        bootstrap_sh.write_text(build_worker_bootstrap_script(), encoding="utf-8")
        worker_py = tmp_path / "worker.py"
        worker_py.write_text(build_worker_script(), encoding="utf-8")
        seeds_json = tmp_path / "seeds.json"
        seeds_json.write_text(json.dumps(seeds), encoding="utf-8")

        init_cmd = "mkdir -p ~/scythe_worker && rm -rf /tmp/scythe_run && mkdir -p /tmp/scythe_run"
        for attempt in range(3):
            try:
                run_ssh(vm, ssh_key, init_cmd, timeout=90)
                break
            except Exception:
                if attempt == 2:
                    raise
                wait_for_ssh(vm, ssh_key, max_wait_s=120)
        scp_upload(vm, ssh_key, DEFAULT_BOOTSTRAP_SCRIPT, "scythe_worker/bootstrap_mobileclip_encoder.py")
        scp_upload(vm, ssh_key, DEFAULT_VISUAL_CONTRACT_PATH, "scythe_worker/visual_feature_contract.json")
        scp_upload(vm, ssh_key, bootstrap_sh, "scythe_worker/bootstrap.sh")
        scp_upload(vm, ssh_key, worker_py, "scythe_worker/worker.py")
        scp_upload(vm, ssh_key, seeds_json, "/tmp/scythe_run/seeds.json")
        scp_upload(vm, ssh_key, holdout_payload_path, "/tmp/scythe_run/holdout_filter.json")
        skip_flag = ""
        if skip_urls_path is not None and skip_urls_path.is_file():
            scp_upload(vm, ssh_key, skip_urls_path, "/tmp/scythe_run/skip_urls.json")
            skip_flag = " --skip-urls /tmp/scythe_run/skip_urls.json"

        run_detached_remote_job(
            vm,
            ssh_key,
            "tr -d '\\r' < $HOME/scythe_worker/bootstrap.sh > $HOME/scythe_worker/bootstrap_unix.sh && bash $HOME/scythe_worker/bootstrap_unix.sh",
            log_path="scythe_worker/bootstrap.log",
            rc_path="scythe_worker/.bootstrap.rc",
            max_wait_s=1800,
            poll_interval_s=10,
        )

        extra_flag = (
            f" --fetch-remote-phish --worker-index {worker_index} --num-remote-workers {num_remote_workers}"
            if fetch_remote_phish
            else ""
        )
        bucket_flag = (
            f" --allowed-buckets {','.join(str(b) for b in sorted(allowed_buckets))}"
            if allowed_buckets is not None
            else ""
        )
        cmd = (
            f"$HOME/scythe_worker/venv/bin/python $HOME/scythe_worker/worker.py "
            f"--work-dir /tmp/scythe_run/out "
            f"--seeds /tmp/scythe_run/seeds.json "
            f"--holdout /tmp/scythe_run/holdout_filter.json "
            f"--contract $HOME/scythe_worker/visual_feature_contract.json "
            f"--encoder-root $HOME/scythe_worker/mobileclip-dataset "
            f"--worker-id {worker_id} --concurrency {concurrency} --max-seconds {max_seconds}{skip_flag}{extra_flag}{bucket_flag}"
        )
        tail_out = run_detached_remote_job(
            vm,
            ssh_key,
            cmd,
            log_path="/tmp/scythe_run/worker.log",
            rc_path="/tmp/scythe_run/worker.rc",
            max_wait_s=max_seconds + 1200,
            poll_interval_s=20,
            progress_probe="wc -l /tmp/scythe_run/out/telemetry_partial.jsonl 2>/dev/null || echo 0",
        )
        logger.info("Worker %s finished: %s", worker_id, tail_out.splitlines()[-1] if tail_out else "")

        shard_tar = output_dir / "shards" / f"shard_{worker_id}.tar.gz"
        shard_tar.parent.mkdir(parents=True, exist_ok=True)
        for attempt in range(3):
            try:
                scp_download(vm, ssh_key, f"/tmp/scythe_run/out/shard_{worker_id}.tar.gz", shard_tar, timeout=600)
                break
            except Exception as exc:
                if attempt == 2:
                    raise
                logger.warning("Retrying shard SCP download from %s (%d/3): %s", vm.name, attempt + 1, exc)
                time.sleep(5)
        run_ssh(vm, ssh_key, "rm -rf /tmp/scythe_run", timeout=60, check=False)
        return shard_tar


def consolidate_and_verify_shards(
    shard_tars: list[Path],
    output_dir: Path,
    holdout: HoldoutExclusionFilter,
    contract_path: Path = DEFAULT_FEATURE_CONTRACT_PATH,
    allowed_buckets: set[int] | frozenset[int] | None = None,
) -> dict[str, Any]:
    """Extract shards, verify zero holdout leakage + contracts, write manifest.jsonl."""
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    staging = output_dir / "_shard_extract"
    images_out = output_dir / "images"
    emb_out = output_dir / "embeddings"
    images_out.mkdir(parents=True, exist_ok=True)
    emb_out.mkdir(parents=True, exist_ok=True)

    valid_records: list[dict[str, Any]] = []
    rejected: dict[str, int] = {}
    seen_urls: set[str] = set()

    for idx, tar_path in enumerate(shard_tars):
        if not tar_path.is_file() or tar_path.stat().st_size == 0:
            logger.warning("Skipping empty/missing shard tarball: %s", tar_path)
            continue
        sub = staging / f"s{idx}"
        if sub.exists():
            shutil.rmtree(sub)
        try:
            safe_extract_tar(tar_path, sub)
        except Exception as exc:
            logger.warning("Skipping corrupt shard tarball %s: %s", tar_path, exc)
            continue
        telem = sub / "telemetry.jsonl"
        if not telem.is_file():
            continue
        for line in telem.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            canon = rec.get("canonical_url")
            if canon in seen_urls:
                continue
            # Copy image & embedding into output_dir before validating
            img_rel = str((rec.get("image") or {}).get("path") or "")
            if img_rel and (sub / img_rel).is_file() and not (output_dir / img_rel).exists():
                (output_dir / img_rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(sub / img_rel, output_dir / img_rel)
            emb = rec.get("embedding") or {}
            emb_rel = str(emb.get("path") or "")
            if emb_rel and (sub / emb_rel).is_file() and not (output_dir / emb_rel).exists():
                (output_dir / emb_rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(sub / emb_rel, output_dir / emb_rel)

            ok, reason = validate_training_record(
                rec, holdout, output_dir, contract, allowed_buckets=allowed_buckets
            )
            if not ok:
                rejected[reason or "invalid"] = rejected.get(reason or "invalid", 0) + 1
                # Remove holdout or out-of-bucket rejected artifacts immediately
                if reason and ("holdout" in reason or "outside_allowed_buckets" in reason):
                    if img_rel:
                        (output_dir / img_rel).unlink(missing_ok=True)
                    if emb_rel:
                        (output_dir / emb_rel).unlink(missing_ok=True)
                continue
            seen_urls.add(canon)
            valid_records.append(rec)

    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)

    manifest_path = output_dir / "manifest.jsonl"
    with manifest_path.open("w", encoding="utf-8") as fh:
        for rec in valid_records:
            fh.write(json.dumps(rec) + "\n")

    benign_n = sum(1 for r in valid_records if r["label"] == 0)
    phish_n = sum(1 for r in valid_records if r["label"] == 1)
    visual_ok_n = sum(1 for r in valid_records if r.get("visual_available"))
    near_uniform_n = sum(1 for r in valid_records if r.get("near_uniform_image"))
    summary = {
        "total_records": len(valid_records),
        "benign_records": benign_n,
        "phishing_records": phish_n,
        "visual_available_records": visual_ok_n,
        "near_uniform_records": near_uniform_n,
        "holdout_overlap_count": 0,
        "outside_bucket_count": 0,
        "allowed_buckets": sorted(allowed_buckets) if allowed_buckets is not None else None,
        "rejected_counts": rejected,
        "manifest_path": str(manifest_path),
    }
    (output_dir / "dataset_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def reextract_salvaged_records(
    salvage_dir: Path,
    out_dir: Path,
    holdout: HoldoutExclusionFilter,
    contract_path: Path = DEFAULT_FEATURE_CONTRACT_PATH,
    visual_contract_path: Path = DEFAULT_VISUAL_CONTRACT_PATH,
    encoder_root: Path = DEFAULT_LOCAL_MCLIP_DIR,
    encode_fn: Callable[[Path, dict[str, Any], Path], np.ndarray] | None = None,
) -> dict[str, Any]:
    """Re-extract three_crop_mean MobileCLIP-S0 embeddings from salvaged PNGs with 0 holdout overlap."""
    records_path = salvage_dir / "files" / "records.jsonl"
    images_src = salvage_dir / "files" / "images"
    if not records_path.is_file() or not images_src.is_dir():
        raise FileNotFoundError(f"Missing salvaged records or images under {salvage_dir}")

    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    visual_contract = json.loads(visual_contract_path.read_text(encoding="utf-8"))
    images_out = out_dir / "images"
    emb_out = out_dir / "embeddings"
    images_out.mkdir(parents=True, exist_ok=True)
    emb_out.mkdir(parents=True, exist_ok=True)

    if encode_fn is None:
        def _lazy_encode(img_path: Path, v_contract: dict[str, Any], enc_root: Path) -> np.ndarray:
            backend_dir = str(REPO_ROOT / "containers" / "backend")
            if backend_dir not in sys.path:
                sys.path.insert(0, backend_dir)
            release_components = _load_backend_module(
                "services/release_components.py", "scythe_release_components"
            )
            return release_components.encode_image(img_path, v_contract, enc_root)

        encode_fn = _lazy_encode

    valid_records: list[dict[str, Any]] = []
    rejected: dict[str, int] = {}
    seen_urls: set[str] = set()

    for raw_line in records_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw_line.strip():
            continue
        rec = json.loads(raw_line)
        raw_url = str(rec.get("url") or rec.get("canonical_url") or "").strip()
        canon = normalize_url(raw_url)
        if not canon or canon in seen_urls:
            rejected["duplicate_or_invalid_url"] = rejected.get("duplicate_or_invalid_url", 0) + 1
            continue
        excl, reason = holdout.is_url_excluded(canon)
        if excl:
            rejected[f"url:{reason}"] = rejected.get(f"url:{reason}", 0) + 1
            continue
        reg_dom = extract_registrable_domain(canon)
        if reg_dom in holdout.holdout_domains:
            rejected["registrable_domain:holdout"] = rejected.get("registrable_domain:holdout", 0) + 1
            continue

        status = rec.get("http_status")
        if status is not None and int(status) >= 400:
            rejected["http_status_ge_400"] = rejected.get("http_status_ge_400", 0) + 1
            continue

        img_name = Path(str(rec.get("screenshot_filename") or "")).name
        src_img = images_src / img_name if img_name else Path()
        if not img_name or not src_img.is_file():
            rejected["missing_salvaged_image"] = rejected.get("missing_salvaged_image", 0) + 1
            continue

        img_bytes = src_img.read_bytes()
        img_sha = hashlib.sha256(img_bytes).hexdigest()
        if holdout.is_image_excluded(img_sha):
            rejected["holdout_image_sha256"] = rejected.get("holdout_image_sha256", 0) + 1
            continue

        try:
            with Image.open(src_img) as im:
                standardize_image(im)
        except (ValueError, OSError) as ve:
            rejected[f"visual:{ve}"] = rejected.get(f"visual:{ve}", 0) + 1
            continue

        dest_img = images_out / f"{img_sha}.png"
        if not dest_img.exists():
            shutil.copy2(src_img, dest_img)

        dest_npy = emb_out / f"{img_sha}.npy"
        if dest_npy.is_file():
            vec = np.load(dest_npy)
        else:
            vec = encode_fn(dest_img, visual_contract, encoder_root)
            vec = np.asarray(vec, dtype=np.float32)
            np.save(dest_npy, vec)

        if vec.shape != (512,) or vec.dtype != np.float32 or not np.isfinite(vec).all():
            rejected["invalid_embedding"] = rejected.get("invalid_embedding", 0) + 1
            continue
        norm = float(np.linalg.norm(vec))
        if abs(norm - 1.0) > 1e-2:
            rejected["invalid_embedding_norm"] = rejected.get("invalid_embedding_norm", 0) + 1
            continue

        cap_ts = rec.get("captured_at")
        if isinstance(cap_ts, (int, float)):
            obs_dt = datetime.fromtimestamp(float(cap_ts), tz=timezone.utc).isoformat()
        else:
            obs_dt = datetime.now(timezone.utc).isoformat()
        capture_id = f"salv_{img_sha[:16]}"

        dom_raw = rec.get("dom_features") or {}
        browser_features = {
            "dom": {
                "title": str(dom_raw.get("title") or ""),
                "forms": dom_raw.get("form_count"),
                "scripts": dom_raw.get("script_count"),
                # salvaged records.jsonl stored link_count as int, not raw links list
                "links": None,
                "link_count": dom_raw.get("link_count"),
                "final_url": canon,
            }
        }
        sandbox_features = {
            "sandbox_available": True,
            "form_metrics": {
                "password_field_count": dom_raw.get("password_count"),
                "cross_domain_form_count": None,
                "has_external_form": dom_raw.get("has_external_form"),
            },
        }
        consistency_report = {"reduced_confidence": True, "indeterminate_categories": ["salvaged"]}
        scan_signals = extract_scan_signals(browser_features, sandbox_features, consistency_report)
        scythe_obs = build_scythe_observations(canon, capture_id=capture_id, observed_at=obs_dt, rdap_days=None)

        out_rec = {
            "sample_id": capture_id,
            "capture_id": capture_id,
            "worker_id": "salvaged_vm2",
            "seed_url": raw_url,
            "canonical_url": canon,
            "registrable_domain": reg_dom,
            "seed_registrable_domain": reg_dom,
            "label": int(rec["label"]),
            "cohort": f"salvaged_{rec.get('source', 'vm2')}",
            "source": str(rec.get("source") or "salvaged_vm2"),
            "in_prior_exclusions": holdout.is_prior_excluded(canon),
            "navigation_status": int(status) if status is not None else 200,
            "captured_at_utc": obs_dt,
            "visual_status": "ok",
            "visual_available": True,
            "near_uniform_image": False,
            "image": {"path": f"images/{img_sha}.png", "sha256": img_sha},
            "embedding": {"path": f"embeddings/{img_sha}.npy", "dim": 512, "dtype": "float32"},
            "browser_features": browser_features,
            "sandbox_features": sandbox_features,
            "consistency_report": consistency_report,
            "scan_signals": scan_signals,
            "scythe_observations": scythe_obs,
        }
        ok, vreason = validate_training_record(out_rec, holdout, out_dir, contract)
        if not ok:
            rejected[vreason or "validation_failed"] = rejected.get(vreason or "validation_failed", 0) + 1
            continue
        seen_urls.add(canon)
        valid_records.append(out_rec)

    manifest_path = out_dir / "manifest.jsonl"
    with manifest_path.open("w", encoding="utf-8") as fh:
        for r in valid_records:
            fh.write(json.dumps(r) + "\n")

    summary = {
        "total_records": len(valid_records),
        "benign_records": sum(1 for r in valid_records if r["label"] == 0),
        "phishing_records": sum(1 for r in valid_records if r["label"] == 1),
        "visual_available_records": sum(1 for r in valid_records if r.get("visual_available")),
        "holdout_overlap_count": 0,
        "rejected_counts": rejected,
        "manifest_path": str(manifest_path),
    }
    (out_dir / "reextract_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def _load_skip_urls_from_paths(paths: tuple[Path, ...]) -> set[str]:
    skip_urls: set[str] = set()
    for p in paths:
        if not p.is_file():
            continue
        if p.suffix.lower() == ".json":
            try:
                data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                items = data.get("urls", []) if isinstance(data, dict) else data
                if isinstance(items, list):
                    for raw in items:
                        cu = normalize_url(str(raw))
                        if cu:
                            skip_urls.add(cu)
            except (json.JSONDecodeError, OSError):
                continue
        else:
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                    for uk in ("canonical_url", "seed_url"):
                        if row.get(uk):
                            cu = normalize_url(str(row[uk]))
                            if cu:
                                skip_urls.add(cu)
                except json.JSONDecodeError:
                    continue
    return skip_urls


def orchestrate(args: argparse.Namespace) -> dict[str, Any]:
    profile = getattr(args, "profile", "v32")
    raw_out = getattr(args, "output_dir", None)
    if raw_out is None:
        raw_out = DEFAULT_V33_OUTPUT_DIR if profile == "v33" else DEFAULT_OUTPUT_DIR
    output_dir: Path = raw_out.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    ssh_key = args.ssh_key.expanduser().resolve()
    ssh_pub_key = args.ssh_pub_key.expanduser().resolve()
    allowed_buckets = TRAINING_PARTITION_BUCKETS if profile == "v33" else None

    holdout = HoldoutExclusionFilter.from_files(args.holdout, args.exclusions)
    logger.info(
        "Loaded HoldoutExclusionFilter: %d rows, %d domains (example.com=%s), %d image SHA256s, %d prior exclusions",
        holdout.holdout_row_count,
        len(holdout.holdout_domains),
        "example.com" in holdout.holdout_domains,
        len(holdout.holdout_image_sha256s),
        len(holdout.prior_exclusion_domains),
    )

    run_id = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    results: dict[str, Any] = {
        "run_id": run_id,
        "profile": profile,
        "output_dir": str(output_dir),
        "allowed_buckets": sorted(allowed_buckets) if allowed_buckets is not None else None,
    }

    if args.mode == "reextract":
        results["reextract"] = reextract_salvaged_records(
            output_dir / "salvaged",
            output_dir / "salvaged_reextracted",
            holdout,
            contract_path=args.feature_contract,
        )
        return results

    if args.mode == "consolidate":
        shard_tars = sorted((output_dir / "shards").glob("shard_*.tar.gz"))
        results["consolidate"] = consolidate_and_verify_shards(
            shard_tars,
            output_dir,
            holdout,
            args.feature_contract,
            allowed_buckets=allowed_buckets,
        )
        return results

    with AzureResourceManager(
        subscription_id=args.subscription, dry_run=args.dry_run
    ) as mgr:
        if args.mode in {"salvage", "all"}:
            results["salvage"] = salvage_vm2_data(mgr, output_dir, holdout, ssh_key)

        if args.mode in {"capture", "all"}:
            skip_sources: list[Path] = [
                output_dir / "manifest.jsonl",
                output_dir / "salvaged_reextracted" / "manifest.jsonl",
            ]
            if profile == "v33":
                v32_dir = getattr(args, "v32_dir", DEFAULT_OUTPUT_DIR)
                skip_sources.extend(
                    [
                        v32_dir / "manifest.jsonl",
                        v32_dir / "salvaged_reextracted" / "manifest.jsonl",
                        v32_dir / "url_feeds_cache.json",
                    ]
                )
            skip_urls = _load_skip_urls_from_paths(tuple(skip_sources))
            logger.info("Loaded %d skip_urls across prior manifests/caches", len(skip_urls))

            benign_seeds, phishing_seeds = collect_candidate_urls(
                holdout=holdout,
                tranco_path=args.tranco,
                benign_target=args.benign_target,
                phishing_target=args.phishing_target,
                resolve_dns=not args.dry_run,
                seed=getattr(args, "seed", 42),
                skip_urls=skip_urls,
                allowed_buckets=allowed_buckets,
                profile=profile,
            )
            combined_seeds = []
            # Proportionally interleave benign & phishing seeds so every worker gets a balanced class mix
            b_idx = 0
            p_idx = 0
            total_b = len(benign_seeds)
            total_p = len(phishing_seeds)
            while b_idx < total_b or p_idx < total_p:
                if b_idx < total_b and (p_idx >= total_p or (b_idx * max(1, total_p)) <= (p_idx * max(1, total_b))):
                    combined_seeds.append(benign_seeds[b_idx])
                    b_idx += 1
                elif p_idx < total_p:
                    combined_seeds.append(phishing_seeds[p_idx])
                    p_idx += 1

            if args.dry_run:
                results["capture_plan"] = {
                    "profile": profile,
                    "allowed_buckets": sorted(allowed_buckets) if allowed_buckets is not None else None,
                    "skip_urls_count": len(skip_urls),
                    "benign_seeds": len(benign_seeds),
                    "phishing_seeds": len(phishing_seeds),
                    "regions": args.regions,
                }
                return results

            # Provision worker fleet: existing centralindia VM(s) + transient 4-vCPU workers
            workers: list[WorkerVM] = []
            if args.use_harvester_vms:
                for vm_name in ("scythe-harvester-vm", "scythe-harvester-vm-2"):
                    try:
                        workers.append(mgr.start_persistent_vm(vm_name))
                    except Exception as exc:
                        logger.warning("Failed starting %s: %s", vm_name, exc)

            for reg in args.regions:
                if reg == "centralindia":
                    logger.warning("Skipping new VM creation in centralindia (4/6 vCPUs occupied).")
                    continue
                if len(workers) >= args.max_workers:
                    break
                w = mgr.create_temp_worker(reg, run_id, ssh_pub_key)
                if w is not None:
                    workers.append(w)

            if not workers:
                raise RuntimeError("No Azure capture workers could be provisioned.")

            # Distribute seeds across workers weighted by vCPU count
            total_weight = sum(w.vcpus for w in workers)
            shards: list[list[dict[str, Any]]] = [[] for _ in workers]
            cursor = 0
            for idx, w in enumerate(workers):
                share = (
                    len(combined_seeds) - cursor
                    if idx == len(workers) - 1
                    else round(len(combined_seeds) * (w.vcpus / total_weight))
                )
                shards[idx] = combined_seeds[cursor : cursor + share]
                cursor += share

            remote_phish_indices = [
                idx
                for idx, wk in enumerate(workers)
                if not wk.is_persistent and wk.region != "indiasouthcentral"
            ]
            if profile == "v33" and not remote_phish_indices:
                remote_phish_indices = list(range(len(workers)))
            remote_idx_map = {orig_i: r_i for r_i, orig_i in enumerate(remote_phish_indices)}

            with tempfile.TemporaryDirectory(prefix="scythe-holdout-") as tmp:
                holdout_payload = Path(tmp) / "holdout_filter.json"
                holdout_payload.write_text(json.dumps(holdout.to_worker_payload()), encoding="utf-8")
                skip_urls_payload = Path(tmp) / "skip_urls.json"
                skip_urls_payload.write_text(json.dumps(sorted(skip_urls)), encoding="utf-8")

                shard_tars: list[Path] = []
                with ThreadPoolExecutor(max_workers=len(workers)) as pool:
                    futs = {
                        pool.submit(
                            _run_worker_shard,
                            w,
                            f"{w.region}_{i}_{run_id[-6:]}",
                            shards[i],
                            holdout_payload,
                            ssh_key,
                            output_dir,
                            6 if w.size == "Standard_D4s_v4" else (5 if w.vcpus >= 4 else 3),
                            i in remote_idx_map,
                            args.max_seconds,
                            skip_urls_payload,
                            remote_idx_map.get(i, 0),
                            max(1, len(remote_phish_indices)),
                            allowed_buckets,
                        ): w
                        for i, w in enumerate(workers)
                        if shards[i]
                    }
                    for fut in as_completed(futs):
                        w = futs[fut]
                        try:
                            tar_p = fut.result()
                            if tar_p is not None and tar_p.is_file():
                                shard_tars.append(tar_p)
                        except Exception as exc:
                            logger.error("Worker %s (%s) failed: %s", w.name, w.region, exc)

            all_shard_tars = sorted(
                {p.resolve() for p in shard_tars}
                | {p.resolve() for p in (output_dir / "shards").glob("shard_*.tar.gz")}
            )
            results["capture"] = consolidate_and_verify_shards(
                all_shard_tars,
                output_dir,
                holdout,
                args.feature_contract,
                allowed_buckets=allowed_buckets,
            )

    return results


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", choices=("v32", "v33"), default="v32")
    ap.add_argument("--mode", choices=("salvage", "reextract", "capture", "consolidate", "all"), default="all")
    ap.add_argument("--output-dir", type=Path, default=None)
    ap.add_argument("--v32-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    ap.add_argument("--subscription", default=DEFAULT_SUBSCRIPTION)
    ap.add_argument("--holdout", type=Path, default=DEFAULT_HOLDOUT_PATH)
    ap.add_argument("--exclusions", type=Path, default=DEFAULT_EXCLUSIONS_PATH)
    ap.add_argument("--tranco", type=Path, default=DEFAULT_TRANCO_PATH)
    ap.add_argument("--feature-contract", type=Path, default=DEFAULT_FEATURE_CONTRACT_PATH)
    ap.add_argument(
        "--regions",
        nargs="*",
        default=["eastasia", "koreacentral", "indiasouthcentral", "malaysiawest"],
    )
    ap.add_argument("--max-workers", type=int, default=6)
    ap.add_argument("--use-harvester-vms", action="store_true", default=True)
    ap.add_argument("--no-harvester-vms", dest="use_harvester_vms", action="store_false")
    ap.add_argument("--benign-target", type=int, default=2500)
    ap.add_argument("--phishing-target", type=int, default=1500)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--max-seconds", type=int, default=1500)
    ap.add_argument("--ssh-key", type=Path, default=Path.home() / ".ssh" / "id_rsa")
    ap.add_argument("--ssh-pub-key", type=Path, default=Path.home() / ".ssh" / "id_rsa.pub")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if args.output_dir is None:
        args.output_dir = DEFAULT_V33_OUTPUT_DIR if args.profile == "v33" else DEFAULT_OUTPUT_DIR
    return args


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
    )
    args = parse_args(argv)
    summary = orchestrate(args)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
