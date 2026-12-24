"""
Unit tests for ConsistencyEngine across DOM comparison, metadata matching,
logo analysis, and dynamic weight renormalization when categories are indeterminate.
"""

import pytest
import json
import numpy as np
from PIL import Image
from unittest.mock import patch
from consistency_engine.consistency_engine import ConsistencyEngine, MISMATCH_THRESHOLD


@pytest.mark.parametrize("pixel_fallback", [False, True])
def test_mismatched_screenshots_produce_json_native_scores_and_booleans(tmp_path, pixel_fallback, monkeypatch):
    import consistency_engine.consistency_engine as module
    if pixel_fallback:
        monkeypatch.setattr(module, "_HAS_IMAGEHASH", False)
    image_a, image_b = tmp_path / "a.png", tmp_path / "b.png"
    # Checkerboard versus its inverse exercises the perceptual-hash path;
    # the pixel-difference fallback also computes through NumPy scalars.
    pixels = (np.indices((64, 64)).sum(axis=0) % 2 * 255).astype(np.uint8)
    Image.fromarray(pixels).save(image_a)
    Image.fromarray(255 - pixels).save(image_b)
    engine = ConsistencyEngine()
    screenshot = engine.compare_screenshots(str(image_a), str(image_b))
    comparisons = {"screenshot": screenshot, **{name: {"similarity": 0.0, "indeterminate": True}
                                               for name in ("ocr", "dom", "metadata", "logo")}}
    report = engine.generate_consistency_report(comparisons)
    assert type(screenshot["similarity"]) is float
    assert type(report["consistency_score"]) is float
    assert type(report["cloaking_suspected"]) is bool
    assert report["cloaking_suspected"] is (screenshot["similarity"] < MISMATCH_THRESHOLD)
    assert json.loads(json.dumps(report, allow_nan=False)) == report


def test_numpy_score_at_cloaking_threshold_serializes_without_changing_decision():
    engine = ConsistencyEngine()
    comparisons = {name: {"similarity": np.float64(MISMATCH_THRESHOLD), "indeterminate": name != "screenshot"}
                   for name in ("screenshot", "ocr", "dom", "metadata", "logo")}
    report = engine.generate_consistency_report(comparisons)
    assert type(report["cloaking_suspected"]) is bool and report["cloaking_suspected"] is False
    assert json.loads(json.dumps(report, allow_nan=False))["consistency_score"] == MISMATCH_THRESHOLD


def test_compare_dom_when_sandbox_html_not_available():
    engine = ConsistencyEngine()
    result = engine.compare_dom(
        browser_dom={"title": "Test"},
        sandbox_html_path="/fake/path/sandbox.html",
        sandbox_html_available=False
    )
    assert result["indeterminate"] is True
    assert result["similarity"] == 1.0
    assert result.get("reason") == "sandbox_html_not_available"
    assert result["sandbox_dom"] == {}


@patch("consistency_engine.consistency_engine.extract_features")
def test_compare_dom_when_sandbox_html_available(mock_extract):
    mock_extract.return_value = {"title": "Test", "forms": 1}
    engine = ConsistencyEngine()
    
    # Exact match
    result_match = engine.compare_dom(
        browser_dom={"title": "Test", "forms": 1},
        sandbox_html_path="/fake/path/sandbox.html",
        sandbox_html_available=True
    )
    assert result_match["indeterminate"] is False
    assert result_match["similarity"] == 1.0
    
    # Mismatch
    mock_extract.return_value = {"title": "Different", "forms": 2}
    result_mismatch = engine.compare_dom(
        browser_dom={"title": "Test", "forms": 1},
        sandbox_html_path="/fake/path/sandbox.html",
        sandbox_html_available=True
    )
    assert result_mismatch["indeterminate"] is False
    assert result_mismatch["similarity"] < 1.0


def test_compare_metadata_matching_and_mismatching():
    engine = ConsistencyEngine()
    
    match = engine.compare_metadata(
        browser_dom={"title": "Secure Login", "final_url": "https://example.com/login"},
        sandbox_metadata={"title": "Secure Login", "final_url": "https://example.com/login"}
    )
    assert match["similarity"] == 1.0
    assert match["final_url_match"] is True
    assert match["indeterminate"] is False
    
    mismatch = engine.compare_metadata(
        browser_dom={"title": "Secure Login", "final_url": "https://example.com/login"},
        sandbox_metadata={"title": "Hacked Site", "final_url": "https://evil.phish/login"}
    )
    assert mismatch["similarity"] < MISMATCH_THRESHOLD
    assert mismatch["final_url_match"] is False


@patch("consistency_engine.consistency_engine.analyze_screenshot")
def test_compare_logo_indeterminate_when_both_none(mock_analyze):
    mock_analyze.return_value = {"logo": None}
    engine = ConsistencyEngine()
    result = engine.compare_logo(
        browser_vision={"logo": None},
        sandbox_png_path="/fake/path.png"
    )
    assert result["indeterminate"] is True
    assert result["similarity"] == 1.0


@patch("consistency_engine.consistency_engine.analyze_screenshot")
def test_compare_logo_mismatch_triggers_zero_similarity(mock_analyze):
    mock_analyze.return_value = {"logo": {"brand": "Microsoft"}}
    engine = ConsistencyEngine()
    result = engine.compare_logo(
        browser_vision={"logo": {"brand": "PayPal"}},
        sandbox_png_path="/fake/path.png"
    )
    assert result["indeterminate"] is False
    assert result["similarity"] == 0.0


def test_generate_consistency_report_renormalizes_weights_and_detects_cloaking():
    engine = ConsistencyEngine()
    
    comparisons = {
        "screenshot": {"similarity": 0.5, "indeterminate": False},
        "ocr": {"similarity": 1.0, "indeterminate": True},  # will be excluded
        "dom": {"similarity": 1.0, "indeterminate": True},  # will be excluded
        "metadata": {"similarity": 0.5, "indeterminate": False},
        "logo": {"similarity": 0.0, "indeterminate": False},  # brand mismatch triggers cloaking
    }
    
    report = engine.generate_consistency_report(comparisons)
    assert report["cloaking_suspected"] is True
    assert "logo" in report["mismatches"]
    assert "screenshot" in report["mismatches"]
    assert report["reduced_confidence"] is True
    assert set(report["indeterminate_categories"]) == {"ocr", "dom"}


def test_analyze_with_unavailable_sandbox_stays_indeterminate_without_false_cloaking():
    engine = ConsistencyEngine()
    report = engine.analyze(
        browser_artifacts={
            "features": {
                "dom": {"title": "GitHub Login", "final_url": "https://github.com/login"},
                "ocr_text": "Sign in to GitHub",
                "vision": {"logo": {"brand": "GitHub"}},
            },
            "png_path": "/nonexistent/browser.png",
            "html_path": "/nonexistent/browser.html",
        },
        sandbox_artifacts={
            "metadata": {"sandbox_available": False},
            "png_path": "/nonexistent/sandbox.png",
            "html_path": "/nonexistent/browser.html",
            "sandbox_available": False,
            "sandbox_html_available": False,
        },
    )
    assert report["cloaking_suspected"] is False
    assert report["mismatches"] == []
    assert report["reduced_confidence"] is True
    assert report["sandbox_available"] is False
    assert set(report["indeterminate_categories"]) == {"screenshot", "ocr", "dom", "metadata", "logo"}


@patch("consistency_engine.consistency_engine.extract_text")
def test_compare_ocr_tolerates_whitespace_and_column_reordering(mock_extract):
    mock_extract.return_value = "Docs Downloads Community\nPython 3.13 released\nLatest News"
    engine = ConsistencyEngine()
    result = engine.compare_ocr(
        "Python 3.13 released   Downloads Docs Community",
        "/fake/sandbox.png",
    )
    assert result["indeterminate"] is False
    assert result["similarity"] >= MISMATCH_THRESHOLD

    mock_extract.return_value = "Verify your bank billing details immediately"
    different = engine.compare_ocr("GitHub Sign in Explore Repositories", "/fake/sandbox.png")
    assert different["similarity"] < MISMATCH_THRESHOLD
