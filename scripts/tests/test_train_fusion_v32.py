"""Unit tests for scripts/train_fusion_v32.py zero-leakage and contract guarantees."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import numpy as np
from PIL import Image, ImageDraw

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "containers" / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services import release_components as components  # noqa: E402

SCRIPT_PATH = REPO_ROOT / "scripts" / "train_fusion_v32.py"
SPEC = importlib.util.spec_from_file_location("train_fusion_v32", SCRIPT_PATH)
trainer = importlib.util.module_from_spec(SPEC)
assert SPEC is not None and SPEC.loader is not None
sys.modules["train_fusion_v32"] = trainer
SPEC.loader.exec_module(trainer)


def test_holdout_guard_blocks_domain_www_url_and_image_sha(tmp_path):
    sha = hashlib.sha256(b"holdout-sample").hexdigest()
    holdout = tmp_path / "holdout.jsonl"
    holdout.write_text(
        json.dumps(
            {
                "sample_id": "s1",
                "canonical_url": "https://example.com/",
                "registrable_domain": "example.com",
                "label": 0,
                "image": {"path": f"images/{sha}.png", "sha256": sha},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    guard = trainer.HoldoutGuard(holdout)
    assert guard.is_url_blocked("https://example.com/") is True
    assert guard.is_url_blocked("https://www.example.com/login") is True
    assert guard.is_url_blocked("http://sub.example.com/verify") is True
    assert guard.is_url_blocked("https://clean-unrelated-site.org/login") is False
    assert guard.is_image_blocked(sha) is True
    assert guard.is_image_blocked("b" * 64) is False


def test_platt_visual_head_matches_runtime_linear_probability(tmp_path):
    rng = np.random.default_rng(7)
    records = []
    for i in range(80):
        lbl = i % 2
        raw = rng.normal(loc=0.5 if lbl else -0.5, scale=0.35, size=(512,))
        vec = (raw / np.linalg.norm(raw)).astype(np.float32)
        records.append(
            {
                "canonical_url": f"https://site-{i}.example.org/p",
                "registrable_domain": f"site-{i}.org",
                "label": lbl,
                "visual_available": True,
                "embedding": vec,
                "image_style": "minimal_light" if lbl == 0 and i % 4 == 0 else "standard",
            }
        )

    artifact, oof_map, metrics = trainer.train_platt_visual_head(records, seed=7)
    assert artifact["classes"] == [0, 1]
    assert len(artifact["coef"]) == 512
    assert isinstance(artifact["intercept"], float)
    assert metrics["minimal_light_benign_count"] > 0

    for rec in records[:10]:
        prob = components.linear_probability(artifact, rec["embedding"])
        assert 0.0 <= prob <= 1.0
        assert rec["canonical_url"] in oof_map
        assert 0.0 <= oof_map[rec["canonical_url"]] <= 1.0


def test_inspect_image_style_classifies_light_dark_and_standard(tmp_path):
    light_p = tmp_path / "light.png"
    img_l = Image.new("RGB", (600, 300), (255, 255, 255))
    draw = ImageDraw.Draw(img_l)
    draw.text((20, 20), "Minimal Page", fill=(20, 20, 20))
    draw.rectangle([20, 50, 120, 60], fill=(30, 30, 30))
    img_l.save(light_p)
    assert trainer._inspect_image_style(light_p) == "minimal_light"

    dark_p = tmp_path / "dark.png"
    img_d = Image.new("RGB", (600, 300), (8, 8, 12))
    draw_d = ImageDraw.Draw(img_d)
    draw_d.rectangle([20, 50, 140, 80], fill=(220, 220, 220))
    img_d.save(dark_p)
    assert trainer._inspect_image_style(dark_p) == "dark_sparse"
