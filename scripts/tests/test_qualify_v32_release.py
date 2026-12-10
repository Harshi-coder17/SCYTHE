"""Unit tests for scripts/qualify_v32_release.py staging and warmup isolation."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "qualify_v32_release.py"
SPEC = importlib.util.spec_from_file_location("qualify_v32_release", SCRIPT_PATH)
qual = importlib.util.module_from_spec(SPEC)
assert SPEC is not None and SPEC.loader is not None
sys.modules["qualify_v32_release"] = qual
SPEC.loader.exec_module(qual)


def test_prepare_warmup_bundle_rejects_holdout_and_picks_disjoint_record(tmp_path):
    hold_sha = hashlib.sha256(b"hold").hexdigest()
    train_sha = hashlib.sha256(b"train").hexdigest()
    hold_rows = [
        {
            "sample_id": "h1",
            "canonical_url": "https://example.com/",
            "registrable_domain": "example.com",
            "label": 0,
            "image": {"path": f"images/{hold_sha}.png", "sha256": hold_sha},
        }
    ]

    train_dir = tmp_path / "train"
    (train_dir / "images").mkdir(parents=True)
    (train_dir / "images" / f"{hold_sha}.png").write_bytes(b"hold")
    (train_dir / "images" / f"{train_sha}.png").write_bytes(b"train")
    manifest = train_dir / "manifest.jsonl"
    manifest.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "sample_id": "bad_overlap",
                        "canonical_url": "https://example.com/sub",
                        "registrable_domain": "example.com",
                        "label": 0,
                        "visual_available": True,
                        "image": {"path": f"images/{hold_sha}.png", "sha256": hold_sha},
                    }
                ),
                json.dumps(
                    {
                        "sample_id": "good_train",
                        "canonical_url": "https://clean-warmup.org/home",
                        "registrable_domain": "clean-warmup.org",
                        "label": 0,
                        "visual_available": True,
                        "captured_at_utc": "2026-12-08T10:00:00+00:00",
                        "image": {"path": f"images/{train_sha}.png", "sha256": train_sha},
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    warmup_manifest = qual.prepare_warmup_bundle(tmp_path / "warmup", [manifest], hold_rows)
    assert warmup_manifest.is_file()
    m_doc = json.loads(warmup_manifest.read_text(encoding="utf-8"))
    assert m_doc["role"] == "training_warmup"
    rec = json.loads((tmp_path / "warmup" / m_doc["record"]["path"]).read_text(encoding="utf-8"))
    assert rec["canonical_url"] == "https://clean-warmup.org/home"
    assert rec["registrable_domain"] == "clean-warmup.org"
    assert rec["image"]["sha256"] == train_sha


def test_build_source_archive_is_reproducible(tmp_path):
    tar_a = tmp_path / "a.tar.gz"
    tar_b = tmp_path / "b.tar.gz"
    sha_a = qual.build_source_archive(tar_a)
    sha_b = qual.build_source_archive(tar_b)
    assert len(sha_a) == 64
    assert sha_a == sha_b
