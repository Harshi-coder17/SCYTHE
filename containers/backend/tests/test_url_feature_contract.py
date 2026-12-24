import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from services.model_features import url_features
from services.model_features.url_features import (
    CONFUSABLE_SUBS,
    FEATURE_NAMES,
    FEATURE_NAMES_V1,
    FEATURE_NAMES_V2,
    FEATURE_NAMES_V3,
    FEATURE_NAMES_V4,
    PROTECTED_BRANDS,
    build_url_feature_vector,
    check_confusable_homoglyph,
    observed_features,
)

def test_runtime_url_features_match_training_contract():
    # Frozen independent training outputs are checked in so Linux CI and a
    # standalone repository do not import Windows research binary dependencies.
    fixture = json.loads((Path(__file__).parent / "fixtures/url_feature_contract_v1.json").read_text(encoding="utf-8"))
    assert fixture["version"] == "training_url_feature_golden_v1"
    assert len(fixture["source_sha256"]) == 64
    assert FEATURE_NAMES == tuple(fixture["feature_names"])
    for case in fixture["cases"]:
        result = build_url_feature_vector(case["raw"])
        assert result["status"] == "observed"
        assert result["canonical_url"] == case["canonical_url"]
        assert result["values"] == case["values"]


def test_invalid_urls_fail_closed_without_safe_looking_vector():
    for raw in ("", "ftp://example.com/file", "https://user:secret@example.com/", "x" * 8193, None):
        result = build_url_feature_vector(raw)
        assert result["status"] == "unavailable"
        assert result["values"] is None
        assert result["reason"] == "invalid_http_url"


def test_ipv6_literals_remain_valid_and_keep_ip_features():
    result = build_url_feature_vector("https://[2001:db8::1]:8443/path")
    assert result["status"] == "observed"
    assert result["canonical_url"] == "https://[2001:db8::1]:8443/path"
    assert result["values"][3] == 1
    assert result["values"][14] == 1


def test_backend_pinned_tldextract_api_is_supported(monkeypatch):
    # tldextract 5.1.2, pinned by the backend image, predates the renamed
    # top_domain_under_public_suffix property.
    monkeypatch.setattr(url_features, "_extractor", lambda _host: SimpleNamespace(
        registered_domain="bit.ly", subdomain="www"))
    result = build_url_feature_vector("https://www.bit.ly/path")
    assert result["status"] == "observed"
    assert result["values"][13] == 1



def test_feature_name_versions_remain_backward_compatible_and_v4_extends_v3():
    assert len(FEATURE_NAMES) == 15
    assert FEATURE_NAMES_V1 == FEATURE_NAMES
    assert len(FEATURE_NAMES_V2) == 18
    assert FEATURE_NAMES_V2[:15] == FEATURE_NAMES
    assert FEATURE_NAMES_V2[15:] == (
        "is_paas_subdomain",
        "subdomain_entropy",
        "brand_in_subdomain_mismatch",
    )
    assert len(FEATURE_NAMES_V3) == 28
    assert FEATURE_NAMES_V3[:18] == FEATURE_NAMES_V2
    assert FEATURE_NAMES_V3[18:] == (
        "tld_abuse_risk",
        "digit_ratio_host",
        "digit_ratio_url",
        "vowel_ratio_domain",
        "directory_depth",
        "path_longest_token_length",
        "has_credential_keyword",
        "consecutive_special_chars",
        "non_standard_port",
        "tld_in_subdomain",
    )
    assert len(FEATURE_NAMES_V4) == 30
    assert FEATURE_NAMES_V4 == FEATURE_NAMES_V3 + (
        "brand_hyphenated_domain",
        "brand_confusable_domain",
    )

    sample = "https://paypal-support-portal.com/login"
    assert len(build_url_feature_vector(sample)["values"]) == 15
    assert len(build_url_feature_vector(sample, feature_names=FEATURE_NAMES_V2)["values"]) == 18
    assert len(build_url_feature_vector(sample, feature_names=FEATURE_NAMES_V3)["values"]) == 28
    v4_res = build_url_feature_vector(sample, feature_names=FEATURE_NAMES_V4)
    assert v4_res["status"] == "observed"
    assert v4_res["feature_names"] == list(FEATURE_NAMES_V4)
    assert len(v4_res["values"]) == 30


def test_protected_brands_and_confusable_subs_contracts():
    expected_existing_brands = {
        "microsoft", "google", "amazon", "paypal", "apple", "docusign",
        "netflix", "facebook", "instagram", "chase", "bankofamerica",
        "wellsfargo", "coinbase", "binance", "metamask", "phantom",
        "dropbox", "adobe", "salesforce", "crowdstrike", "okta",
    }
    expected_added_brands = {
        "stripe", "steam", "discord", "roblox", "bet365",
        "usps", "fedex", "dhl", "ups", "att", "verizon",
        "icloud", "office", "sharepoint", "linkedin", "ebay", "walmart",
        "kraken", "ledger", "trezor", "post",
    }
    expected_brands = frozenset(expected_existing_brands | expected_added_brands)
    assert len(expected_brands) == 42
    assert isinstance(PROTECTED_BRANDS, frozenset)
    assert PROTECTED_BRANDS == expected_brands

    expected_subs = (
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
    assert len(CONFUSABLE_SUBS) == 11
    assert CONFUSABLE_SUBS == expected_subs


@pytest.mark.parametrize(
    ("host", "expected_brand"),
    [
        ("netfiix.sbs", "netflix"),
        ("netfiix-login.sbs", "netflix"),
        ("miicrosoft-auth.com", "microsoft"),
        ("we11sfargo-login.com", "wellsfargo"),
        ("wellsfarg0-login.com", "wellsfargo"),
        ("paypa1-support.com", "paypal"),
        ("micros0ft.com", "microsoft"),
        ("g00gle.com", "google"),
        ("faceb00k.com", "facebook"),
        ("0kta-login.com", "okta"),
        ("0kta.com", "okta"),
        ("gooqle.com", "google"),
        ("arnazon.com", "amazon"),
        ("clocusign.com", "docusign"),
    ],
)
def test_check_confusable_homoglyph_detects_positive_cases(host, expected_brand):
    result = check_confusable_homoglyph(host)
    assert result["detected"] is True
    assert result["target_brand"] == expected_brand


@pytest.mark.parametrize(
    "host",
    [
        "",
        # Official brands verbatim
        "netflix.com",
        "wellsfargo.com",
        "paypal.com",
        "att.com",
        "ups.com",
        "post.com",
        "stripe.com",
        "amazon.com",
        # Verbatim brand + hyphenated/compound words (must NOT trigger 95.0 homoglyph hard-block)
        "stripe-billing.com",
        "amazon-cloud.com",
        "google-cloud.com",
        "microsoft-cloud.com",
        "adobe-cloud.com",
        "ups-cloud.com",
        "cloud-okta.com",
        "myamazoncloud.com",
        "paypal-support-portal.com",
        # Short-brand benign English words (3-4 char brands must NOT 1-edit or substring match)
        "host.com",
        "port.com",
        "art.com",
        "apt.com",
        "vps.com",
        "gps.com",
        "batt1e.com",
        "c0mpost.com",
        "huffp0st.com",
        "washington-post.com",
    ],
)
def test_check_confusable_homoglyph_false_positive_guards(host):
    result = check_confusable_homoglyph(host)
    assert result["detected"] is False
    assert result["target_brand"] is None


@pytest.mark.parametrize(
    ("url", "expected_hyphenated", "expected_confusable"),
    [
        ("https://paypal-support-portal.com/login", 1, 0),
        ("https://att-bills.com/", 1, 0),
        ("https://post-tracking-verify.com/parcel", 1, 0),
        ("https://stripe-billing.com/update", 1, 0),
        ("https://washington-post.com/politics", 0, 0),
        ("https://example.com/", 0, 0),
        ("https://paypal.com/signin", 0, 0),
        ("https://netfiix-login.sbs/auth", 0, 1),
        ("https://paypa1-support.com/login", 0, 1),
        ("https://gooqle.com/", 0, 1),
    ],
)
def test_v4_brand_hyphenated_and_confusable_domain_semantics(url, expected_hyphenated, expected_confusable):
    vector = build_url_feature_vector(url, feature_names=FEATURE_NAMES_V4)
    assert vector["status"] == "observed"
    by_name = dict(zip(vector["feature_names"], vector["values"], strict=True))
    assert by_name["brand_hyphenated_domain"] == expected_hyphenated
    assert by_name["brand_confusable_domain"] == expected_confusable
    assert isinstance(by_name["brand_hyphenated_domain"], int)
    assert isinstance(by_name["brand_confusable_domain"], int)

    obs = observed_features(vector["canonical_url"], url.split("//", 1)[1].split("/", 1)[0])
    assert obs["brand_hyphenated_domain"] == expected_hyphenated
    assert obs["brand_confusable_domain"] == expected_confusable
